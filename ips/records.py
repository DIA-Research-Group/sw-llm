"""Normalizacao dos logs vindos do pipeline de ingestao.

O Logstash grava o JSON do Nginx sob a chave ``nginx`` (``json { target =>
"nginx" }``). O detector original lia os campos no nivel raiz e falhava com
``KeyError``; aqui aceitamos os dois formatos e devolvemos registros planos.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable

NGINX_FIELDS = (
    "remote_addr",
    "request_method",
    "request_uri",
    "status",
    "request_time",
    "body_bytes_sent",
    "http_user_agent",
    "http_referrer",
)
# Campos do formato de log estendido (expostos ao detector so com rich_log)
RICH_FIELDS = ("request", "host", "request_length")
NUMERIC_FIELDS = ("status", "request_time", "body_bytes_sent", "request_length")


def parse_ts(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    # Python < 3.11 nao aceita nanossegundos; corta para microssegundos.
    if "." in text:
        head, _, tail = text.partition(".")
        digits = "".join(ch for ch in tail if ch.isdigit())
        tz = tail[len(digits):]
        text = f"{head}.{digits[:6]}{tz}"
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return None


def _num(value: Any) -> float | None:
    try:
        if value in (None, "", "-"):
            return None
        return float(value)
    except (TypeError, ValueError):
        return None


class Labeler:
    def __init__(self, attack_ips: Iterable[str], benign_ips: Iterable[str]):
        self.attack = set(attack_ips)
        self.benign = set(benign_ips)

    def __call__(self, ip: str | None) -> str:
        if ip in self.attack:
            return "attack"
        if ip in self.benign:
            return "benign"
        return "unknown"


def normalize(source: dict[str, Any], labeler: Labeler | None = None) -> dict[str, Any] | None:
    """Converte um documento (ES/Redis/JSONL) em registro plano ou None."""
    nested = source.get("nginx") if isinstance(source.get("nginx"), dict) else None
    origin = nested if nested is not None else source
    if not any(k in origin for k in ("status", "request_time", "remote_addr")):
        return None  # ex.: telemetria do Juice Shop sem campos HTTP

    rec: dict[str, Any] = {k: origin.get(k) for k in NGINX_FIELDS}
    for k in RICH_FIELDS:
        if origin.get(k) not in (None, ""):
            rec[k] = origin[k]
    for k in NUMERIC_FIELDS:
        if k in rec:
            rec[k] = _num(rec[k])
    if rec["status"] is not None:
        rec["status"] = int(rec["status"])
    rec["timestamp"] = source.get("@timestamp") or origin.get("timestamp") or source.get("timestamp")
    rec["ts"] = source.get("ts") if isinstance(source.get("ts"), (int, float)) else parse_ts(rec["timestamp"])
    rec["kind"] = source.get("kind", "http")
    if rec["kind"] == "conn":
        rec["open_connections"] = source.get("open_connections")
    if labeler is not None:
        rec["label"] = labeler(rec["remote_addr"])
    else:
        rec["label"] = source.get("label", "unknown")
    return rec


UNTRUSTED_FIELDS = ("request_uri", "request", "http_user_agent", "http_referrer", "host")
HIDDEN_FIELDS = {"label", "ts", "iforest_score", "iforest_pred", "gnn_score", "gnn_pred", "kind", "emulated_block",
                 "_l1x"}


def truncate(value: Any, max_len: int | None) -> Any:
    if max_len is None or not isinstance(value, str) or len(value) <= max_len:
        return value
    return value[:max_len] + f"...[+{len(value) - max_len} chars]"


def llm_view(rec: dict[str, Any], max_field_len: int | None = None) -> dict[str, Any]:
    """Campos enviados ao LLM (sem rotulos de ground truth nem metadados internos).

    ``anomaly_score`` (saida -1/1 do ``predict`` do iForest) e mantido porque o
    detector original o incluia no contexto enviado ao modelo. ``max_field_len``
    trunca os campos controlados pelo cliente (URI, user-agent, referrer...).
    """
    view = {k: v for k, v in rec.items() if k not in HIDDEN_FIELDS and v is not None}
    if max_field_len is not None:
        for k in UNTRUSTED_FIELDS:
            if k in view:
                view[k] = truncate(view[k], max_field_len)
    if rec.get("kind") == "conn":
        view = {"event": "open_tcp_connections_snapshot", **view}
    return view


def suspicion(rec: dict[str, Any]) -> tuple:
    """Chave de ordenacao (maior = mais suspeito): classes de payload, alerta da
    Camada 1, erro HTTP, caracteres especiais e, no desempate, o escore do iForest."""
    from ips.features import special_char_ratio
    from ips.kg import payload_tokens

    status = rec.get("status") or 0
    score = rec.get("iforest_score")
    return (len(payload_tokens(rec)), int(bool(rec.get("iforest_pred") or rec.get("gnn_pred"))), int(status >= 400),
            round(special_char_ratio(rec.get("request_uri") or ""), 3), -score if score is not None else 0.0)


def ranked_summary(window: list[dict[str, Any]], top_k: int, max_field_len: int | None
                   ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Contexto compacto para o LLM: (resumo por IP, top-K requisicoes mais suspeitas).

    Substitui os ``max_context_logs`` primeiros logs da janela (em ordem de
    chegada, dominados por quem gera mais trafego) por um resumo de todos os
    IPs da janela e apenas as requisicoes que mais carregam evidencia.
    Requisicoes repetidas (mesmo IP, metodo, URI e status) aparecem uma vez,
    com ``count``.
    """
    from collections import Counter

    from ips.kg import payload_tokens, ua_family

    http = [r for r in window if r.get("kind", "http") == "http" and r.get("remote_addr")]
    conns = [r for r in window if r.get("kind") == "conn" and r.get("remote_addr")]
    by_ip: dict[str, list[dict[str, Any]]] = {}
    for r in http:
        by_ip.setdefault(r["remote_addr"], []).append(r)
    max_conns: dict[str, int] = {}
    for c in conns:
        max_conns[c["remote_addr"]] = max(max_conns.get(c["remote_addr"], 0), int(c.get("open_connections") or 0))

    summary = []
    for ip in sorted(set(by_ip) | set(max_conns)):
        reqs = by_ip.get(ip, [])
        n = len(reqs)
        row: dict[str, Any] = {"event": "ip_summary", "remote_addr": ip, "requests": n}
        if n:
            ts = [r["ts"] for r in reqs if r.get("ts") is not None]
            span = max(ts) - min(ts) if len(ts) > 1 else 0.0
            statuses = [int(r.get("status") or 0) for r in reqs]
            tokens: Counter[str] = Counter(t for r in reqs for t in payload_tokens(r))
            row.update(
                requests_per_s=round(n / span, 2) if span > 0 else None,
                rate_4xx=round(sum(400 <= s < 500 for s in statuses) / n, 3),
                rate_5xx=round(sum(s >= 500 for s in statuses) / n, 3),
                unique_uris=len({r.get("request_uri") for r in reqs}),
                methods=dict(Counter(r.get("request_method") or "-" for r in reqs)),
                user_agents=[u for u, _ in Counter(ua_family(r.get("http_user_agent")) for r in reqs).most_common(3)],
                payload_classes=dict(tokens),
                layer1_flagged=sum(bool(r.get("iforest_pred") or r.get("gnn_pred")) for r in reqs),
            )
        if ip in max_conns:
            row["max_open_connections"] = max_conns[ip]
        summary.append({k: v for k, v in row.items() if v not in (None, {}, [])})

    groups: dict[tuple, dict[str, Any]] = {}
    for r in sorted(http, key=suspicion, reverse=True):
        key = (r["remote_addr"], r.get("request_method"), r.get("request_uri"), r.get("status"))
        if key in groups:
            groups[key]["count"] += 1
        elif len(groups) < top_k:
            groups[key] = {"rec": r, "count": 1}
    top = []
    for g in groups.values():
        rec = dict(g["rec"])
        if g["count"] > 1:
            rec["count"] = g["count"]
        top.append(rec)
    return summary, top


def strip_rich(rec: dict[str, Any]) -> dict[str, Any]:
    """Remove os campos estendidos (detector original nao os conhecia)."""
    for k in RICH_FIELDS:
        rec.pop(k, None)
    return rec

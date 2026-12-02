"""Features da Camada 1 (``iforest_feature_set``).

* ``basic``    – original: ``request_time``, ``status``, ``body_bytes_sent``;
* ``lexical``  – por requisicao (13): as tres originais + metodo, classe de
  status e sinais lexicos da URI/user-agent (tamanho, profundidade, caracteres
  especiais, entropia, classes de payload de ``ips.kg.TOKEN_PATTERNS``);
* ``windowed`` – por IP em janela deslizante de ``iforest_window_s`` (15):
  volume, diversidade de URIs, taxa de erros, latencia/tamanho e o maximo dos
  sinais lexicos. Cada requisicao recebe o vetor da janela do seu IP que
  termina nela.

Com tres features numericas, ataques de aplicacao (ZAP, Log4Shell,
Shellshock, traversal) tem a mesma latencia/tamanho do trafego benigno e o
iForest treinado no aquecimento quase nao os ve (recall 0,01-0,12 no piloto).

``windowed`` e com estado (historico por IP): cada registro deve passar uma
unica vez por ``transform``. A janela e calculada uma vez por IP e por lote
(termina no ultimo log do IP no lote, ~1 s de resolucao com o poll padrao):
recalcular por requisicao seria quadratico para um scanner com milhares de
requisicoes por janela.
"""
from __future__ import annotations

import math
from collections import Counter, defaultdict, deque
from typing import Any

import numpy as np

from ips.kg import TOKEN_PATTERNS

BASIC = ["request_time", "status", "body_bytes_sent"]
LEXICAL = BASIC + [
    "method_code", "is_4xx", "is_5xx", "uri_len", "query_len", "path_depth",
    "special_char_ratio", "uri_entropy", "payload_token_count", "ua_is_scanner",
]
WINDOWED = [
    "req_count", "unique_uri_ratio", "unique_methods", "mean_inter_arrival_ms",
    "rate_4xx", "rate_5xx", "mean_req_time", "p95_req_time", "mean_body_bytes", "std_body_bytes",
    "max_uri_len", "max_special_char_ratio", "max_uri_entropy", "total_payload_hits", "ua_is_scanner",
]
FEATURE_SETS = {"basic": BASIC, "lexical": LEXICAL, "windowed": WINDOWED}

METHODS = {"GET": 0, "HEAD": 1, "POST": 2, "PUT": 3, "PATCH": 4, "DELETE": 5, "OPTIONS": 6}
SPECIALS = ("'", '"', "<", ">", "../", "%", ";", "=", "(", ")", "{", "}", "|", "`", "$")
_PAYLOAD = {k: v for k, v in TOKEN_PATTERNS.items() if k != "scanner"}
_SCANNER = TOKEN_PATTERNS["scanner"]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def special_char_ratio(text: str) -> float:
    if not text:
        return 0.0
    return sum(text.count(s) * len(s) for s in SPECIALS) / len(text)


def payload_hits(rec: dict[str, Any]) -> int:
    """Numero de classes de payload (sqli, xss, traversal...) na requisicao."""
    text = f"{rec.get('request_uri') or ''} {rec.get('http_user_agent') or ''} {rec.get('http_referrer') or ''}"
    return sum(bool(p.search(text)) for p in _PAYLOAD.values())


def is_scanner(rec: dict[str, Any]) -> int:
    return int(bool(_SCANNER.search(rec.get("http_user_agent") or "")))


def lexical_features(rec: dict[str, Any]) -> dict[str, float]:
    uri = rec.get("request_uri") or ""
    path, _, query = uri.partition("?")
    status = int(rec.get("status") or 0)
    return {
        "request_time": float(rec["request_time"]),
        "status": float(status),
        "body_bytes_sent": float(rec["body_bytes_sent"]),
        "method_code": float(METHODS.get((rec.get("request_method") or "").upper(), 7)),
        "is_4xx": float(400 <= status < 500),
        "is_5xx": float(status >= 500),
        "uri_len": float(len(uri)),
        "query_len": float(len(query)),
        "path_depth": float(sum(1 for s in path.split("/") if s)),
        "special_char_ratio": special_char_ratio(uri),
        "uri_entropy": shannon_entropy(uri),
        "payload_token_count": float(payload_hits(rec)),
        "ua_is_scanner": float(is_scanner(rec)),
    }


def window_features(items: list[tuple[float, dict[str, Any], dict[str, float]]]) -> dict[str, float]:
    """``items``: (ts, registro, features lexicas) do IP dentro da janela, em ordem."""
    n = len(items)
    ts = [t for t, _, _ in items]
    lex = [x for _, _, x in items]
    rts = np.array([x["request_time"] for x in lex])
    sizes = np.array([x["body_bytes_sent"] for x in lex])
    gaps = np.diff(ts) * 1000.0 if n > 1 else np.array([])
    return {
        "req_count": float(n),
        "unique_uri_ratio": len({r.get("request_uri") for _, r, _ in items}) / n,
        "unique_methods": float(len({r.get("request_method") for _, r, _ in items})),
        # -1 = sem intervalo observavel (uma unica requisicao na janela)
        "mean_inter_arrival_ms": float(gaps.mean()) if len(gaps) else -1.0,
        "rate_4xx": sum(x["is_4xx"] for x in lex) / n,
        "rate_5xx": sum(x["is_5xx"] for x in lex) / n,
        "mean_req_time": float(rts.mean()),
        "p95_req_time": float(np.quantile(rts, 0.95)),
        "mean_body_bytes": float(sizes.mean()),
        "std_body_bytes": float(sizes.std()),
        "max_uri_len": max(x["uri_len"] for x in lex),
        "max_special_char_ratio": max(x["special_char_ratio"] for x in lex),
        "max_uri_entropy": max(x["uri_entropy"] for x in lex),
        "total_payload_hits": sum(x["payload_token_count"] for x in lex),
        "ua_is_scanner": max(x["ua_is_scanner"] for x in lex),
    }


class FeatureExtractor:
    def __init__(self, feature_set: str = "basic", window_s: float = 10.0, basic_features: list[str] | None = None):
        if feature_set not in FEATURE_SETS:
            raise ValueError(f"feature_set={feature_set!r} invalido; opcoes: {sorted(FEATURE_SETS)}")
        self.feature_set = feature_set
        self.window_s = window_s
        # basic respeita iforest_features (configuravel no modelo original)
        self.names = list(basic_features or BASIC) if feature_set == "basic" else list(FEATURE_SETS[feature_set])
        self.history: dict[str, deque] = defaultdict(deque)

    def valid(self, rec: dict[str, Any]) -> bool:
        if self.feature_set == "basic":
            return all(rec.get(f) is not None for f in self.names)
        if any(rec.get(f) is None for f in BASIC):
            return False
        return self.feature_set == "lexical" or (rec.get("remote_addr") is not None and rec.get("ts") is not None)

    def transform(self, records: list[dict[str, Any]]) -> list[list[float] | None]:
        """Vetores do lote, na ordem de ``records`` (``None`` = registro invalido)."""
        if self.feature_set == "basic":
            return [[float(r[f]) for f in self.names] if self.valid(r) else None for r in records]
        lex = [lexical_features(r) if self.valid(r) else None for r in records]
        if self.feature_set == "lexical":
            return [[x[f] for f in self.names] if x is not None else None for x in lex]
        touched: dict[str, None] = {}
        for r, x in zip(records, lex):
            if x is not None:
                self.history[r["remote_addr"]].append((float(r["ts"]), r, x))
                touched[r["remote_addr"]] = None
        vec_by_ip: dict[str, list[float]] = {}
        for ip in touched:
            hist = self.history[ip]
            if any(hist[i][0] > hist[i + 1][0] for i in range(len(hist) - 1)):
                self.history[ip] = hist = deque(sorted(hist, key=lambda it: it[0]))
            end = hist[-1][0]
            while hist and hist[0][0] < end - self.window_s:
                hist.popleft()
            win = window_features(list(hist))
            vec_by_ip[ip] = [win[f] for f in self.names]
        return [vec_by_ip[r["remote_addr"]] if x is not None else None for r, x in zip(records, lex)]

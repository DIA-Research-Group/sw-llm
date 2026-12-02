"""Deteccao de anomalias estruturais com GNN (#13, fase 4).

Implementa um autoencoder de grafo no estilo DOMINANT (Ding et al., SDM 2019):
encoder GCN de 2 camadas, decoder de atributos (GCN) e decoder de estrutura
(produto interno). O escore de anomalia de um no e a combinacao dos erros de
reconstrucao de atributos e de estrutura.

Grafo: bipartido IP <-> template de endpoint, construido sobre fatias de
``gnn_slice_s`` segundos. O modelo e treinado nas fatias do periodo de
aquecimento (somente trafego benigno, antes do inicio do ataque) e, depois,
cada IP da fatia corrente com erro acima do limiar calibrado
(quantil ``gnn_quantile`` dos erros de treino) marca seus logs com
``gnn_pred=1``. No pipeline o GNN atua em OU com o iForest.

``gnn_safe`` (correcao: FPR 0,50-0,85 no piloto, com ~6 fatias e ~3 IPs
benignos no aquecimento o modelo memorizava as fatias de treino e o limiar,
tirado dos proprios erros de treino, ficava baixo demais):

* limiar calibrado nas ultimas ``gnn_holdout_frac`` fatias do aquecimento,
  fora do treino (que tambem servem para early stopping);
* regularizacao: weight decay, dropout no encoder e early stopping;
* persistencia: o IP so e marcado depois de ficar acima do limiar por
  ``gnn_consecutive_slices`` fatias seguidas;
* features lexicas nos nos (classes de payload e entropia maxima da URI).
"""
from __future__ import annotations

import logging
from collections import defaultdict
from typing import Any

import numpy as np

from ips.kg import endpoint_template, ua_family

log = logging.getLogger("ips.gnn")
N_FEATURES = 8
N_FEATURES_LEXICAL = 10


def _features(reqs: list[dict[str, Any]], other_key: str, lexical: bool = False) -> list[float]:
    n = len(reqs)
    statuses = [int(r.get("status") or 0) for r in reqs]
    rts = [float(r.get("request_time") or 0) for r in reqs]
    sizes = [float(r.get("body_bytes_sent") or 0) for r in reqs]
    feats = [
        np.log1p(n),
        sum(s >= 400 for s in statuses) / n,
        np.log1p(np.mean(rts)),
        np.log1p(np.mean(sizes)),
        np.log1p(len({r[other_key] for r in reqs})),
        sum(400 <= s < 500 for s in statuses) / n,
        sum(s >= 500 for s in statuses) / n,
        np.log1p(len({ua_family(r.get("http_user_agent")) for r in reqs})),
    ]
    if lexical:
        from ips.features import payload_hits, shannon_entropy

        feats += [np.log1p(sum(payload_hits(r) for r in reqs) / n),
                  max(shannon_entropy(r.get("request_uri") or "") for r in reqs)]
    return feats


def build_graph(records: list[dict[str, Any]], lexical: bool = False):
    """Retorna (ips, X, A) com nos [IPs..., endpoints...]."""
    n_feat = N_FEATURES_LEXICAL if lexical else N_FEATURES
    by_ip: dict[str, list] = defaultdict(list)
    by_ep: dict[str, list] = defaultdict(list)
    for r in records:
        ip = r.get("remote_addr")
        if not ip or r.get("status") is None:
            continue
        rr = {**r, "_ep": endpoint_template(r.get("request_uri")), "_ip": ip}
        by_ip[ip].append(rr)
        by_ep[rr["_ep"]].append(rr)
    ips, eps = sorted(by_ip), sorted(by_ep)
    if not ips:
        return [], np.zeros((0, n_feat)), np.zeros((0, 0))
    idx = {ip: i for i, ip in enumerate(ips)}
    idx.update({ep: len(ips) + j for j, ep in enumerate(eps)})
    n = len(ips) + len(eps)
    X = np.zeros((n, n_feat))
    A = np.zeros((n, n))
    for ip, reqs in by_ip.items():
        X[idx[ip]] = _features(reqs, "_ep", lexical)
        for r in reqs:
            A[idx[ip], idx[r["_ep"]]] = 1.0
            A[idx[r["_ep"]], idx[ip]] = 1.0
    for ep, reqs in by_ep.items():
        X[idx[ep]] = _features(reqs, "_ip", lexical)
    return ips, X, A


class GNNScorer:
    def __init__(self, cfg):
        try:
            import torch  # noqa: F401
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError("gnn: true exige PyTorch (pip install -r requirements-gnn.txt)") from exc
        self.cfg = cfg
        self.slice_s = cfg.gnn_slice_s
        self.buffer: list[dict[str, Any]] = []
        self.warm: list[dict[str, Any]] = []
        self.start: float | None = None
        self.model = None
        self.mu = self.sd = None
        self.threshold: float | None = None
        self.train_nodes = 0
        self.holdout_nodes = 0
        self.epochs_run = 0
        self.flagged_ips: set[str] = set()
        self.safe = bool(getattr(cfg, "gnn_safe", False))
        self.n_feat = N_FEATURES_LEXICAL if self.safe else N_FEATURES
        self.above_since: dict[str, float] = {}  # persistencia (gnn_safe)

    # ---------------------------------------------------------------- dados
    def observe(self, records: list[dict[str, Any]], now: float) -> None:
        if self.start is None:
            self.start = now
        http = [r for r in records if r.get("ts") is not None]
        if self.model is None:
            self.warm.extend(http)
            if now - self.start >= self.cfg.gnn_warmup_s:
                self.train()
        self.buffer.extend(http)
        cutoff = now - self.slice_s
        self.buffer = [r for r in self.buffer if r["ts"] >= cutoff]

    def _slices(self, records: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
        if not records:
            return []
        t0 = min(r["ts"] for r in records)
        groups: dict[int, list] = defaultdict(list)
        for r in records:
            groups[int((r["ts"] - t0) // self.slice_s)].append(r)
        return [g for _, g in sorted(groups.items())]

    # ------------------------------------------------------------- modelo
    def _norm_adj(self, A):
        import torch

        A_hat = A + torch.eye(A.shape[0])
        d = A_hat.sum(1).pow(-0.5)
        return d[:, None] * A_hat * d[None, :]

    def _make_model(self):
        import torch
        from torch import nn

        hidden = self.cfg.gnn_hidden
        n_feat = self.n_feat
        p_drop = self.cfg.gnn_dropout if self.safe else 0.0

        class Dominant(nn.Module):
            def __init__(self):
                super().__init__()
                self.e1 = nn.Linear(n_feat, hidden)
                self.e2 = nn.Linear(hidden, hidden)
                self.d1 = nn.Linear(hidden, hidden)
                self.d2 = nn.Linear(hidden, n_feat)
                self.drop = nn.Dropout(p_drop)

            def forward(self, X, An):
                h = self.drop(torch.relu(An @ self.e1(X)))
                z = torch.relu(An @ self.e2(h))
                xa = torch.relu(An @ self.d1(z))
                x_hat = An @ self.d2(xa)
                a_hat = torch.sigmoid(z @ z.T)
                return x_hat, a_hat

        return Dominant()

    def _errors(self, X, A, alpha: float = 0.8):
        import torch

        x_hat, a_hat = self.model(X, self._norm_adj(A))
        attr = ((X - x_hat) ** 2).sum(1).sqrt()
        struct = ((A - a_hat) ** 2).sum(1).sqrt()
        return alpha * attr + (1 - alpha) * struct

    def _tensor_graph(self, records):
        import torch

        ips, X, A = build_graph(records, self.safe)
        if not ips:
            return ips, None, None
        X = (X - self.mu) / self.sd
        return ips, torch.tensor(X, dtype=torch.float32), torch.tensor(A, dtype=torch.float32)

    def train(self) -> None:
        import torch

        torch.manual_seed(self.cfg.iforest_random_state)
        graphs = [build_graph(s, self.safe) for s in self._slices(self.warm)]
        graphs = [g for g in graphs if g[0]]
        if not graphs:
            log.warning("GNN: sem trafego no aquecimento; adiando treino")
            self.start = None
            self.warm = []
            return
        n_hold = 0
        if self.safe and len(graphs) >= 2:
            n_hold = min(len(graphs) - 1, max(1, int(round(len(graphs) * self.cfg.gnn_holdout_frac))))
        fit_graphs, hold_graphs = graphs[: len(graphs) - n_hold], graphs[len(graphs) - n_hold:]
        allX = np.vstack([g[1] for g in fit_graphs])
        self.mu, self.sd = allX.mean(0), allX.std(0) + 1e-6

        def tensors(gs):
            return [(torch.tensor((X - self.mu) / self.sd, dtype=torch.float32), torch.tensor(A, dtype=torch.float32))
                    for _, X, A in gs]

        tg, th = tensors(fit_graphs), tensors(hold_graphs)
        self.model = self._make_model()
        wd = self.cfg.gnn_weight_decay if self.safe else 0.0
        opt = torch.optim.Adam(self.model.parameters(), lr=5e-3, weight_decay=wd)
        best, best_state, stale = float("inf"), None, 0
        for epoch in range(self.cfg.gnn_epochs):
            self.model.train()
            opt.zero_grad()
            loss = sum(self._errors(X, A).pow(2).mean() for X, A in tg) / len(tg)
            loss.backward()
            opt.step()
            self.epochs_run = epoch + 1
            if th:  # early stopping pela perda nas fatias separadas
                self.model.eval()
                with torch.no_grad():
                    val = float(sum(self._errors(X, A).pow(2).mean() for X, A in th) / len(th))
                if val < best - 1e-6:
                    best, stale = val, 0
                    best_state = {k: v.clone() for k, v in self.model.state_dict().items()}
                else:
                    stale += 1
                    if stale >= self.cfg.gnn_patience:
                        break
        if best_state is not None:
            self.model.load_state_dict(best_state)
        self.model.eval()
        calib = list(zip(hold_graphs, th)) if th else list(zip(fit_graphs, tg))
        with torch.no_grad():
            ip_err = np.concatenate([self._errors(X, A)[: len(ips)].numpy() for (ips, _, _), (X, A) in calib])
        self.train_nodes = int(sum(len(g[0]) for g in fit_graphs))
        self.holdout_nodes = int(sum(len(g[0]) for g in hold_graphs))
        self.threshold = float(np.quantile(ip_err, self.cfg.gnn_quantile))
        log.info("GNN treinado: %d fatias (+%d de calibracao), %d nos-IP, %d epocas, limiar=%.3f",
                 len(fit_graphs), len(hold_graphs), self.train_nodes, self.epochs_run, self.threshold)
        self.warm = []

    # ------------------------------------------------------------- escore
    def score(self, records: list[dict[str, Any]], now: float) -> None:
        if self.model is None:
            return
        import torch

        ips, X, A = self._tensor_graph(self.buffer)
        if not ips:
            return
        with torch.no_grad():
            err = self._errors(X, A)[: len(ips)].numpy()
        by_ip = dict(zip(ips, err))
        hold_s = (self.cfg.gnn_consecutive_slices - 1) * self.slice_s if self.safe else 0.0
        persistent: dict[str, bool] = {}
        for ip, e in by_ip.items():
            if e > self.threshold:
                self.above_since.setdefault(ip, now)
                persistent[ip] = now - self.above_since[ip] >= hold_s
            else:
                self.above_since.pop(ip, None)
                persistent[ip] = False
        for r in records:
            e = by_ip.get(r.get("remote_addr"))
            if e is None:
                continue
            r["gnn_score"] = float(e)
            r["gnn_pred"] = int(persistent[r["remote_addr"]])
            if r["gnn_pred"]:
                self.flagged_ips.add(r["remote_addr"])

    def summary(self) -> dict[str, Any]:
        return {"trained": self.model is not None, "threshold": self.threshold, "safe": self.safe,
                "train_ip_nodes": self.train_nodes, "holdout_ip_nodes": self.holdout_nodes,
                "epochs_run": self.epochs_run, "flagged_ips": sorted(self.flagged_ips)}

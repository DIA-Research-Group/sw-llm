"""Camada 1: filtro estatistico (Isolation Forest, LOF ou One-Class SVM).

Alem da predicao, expoe o escore continuo (``decision_function``) para que a
analise da #20 possa construir curvas ROC/PR e matrizes de confusao. Os tres
modelos gravam nas mesmas colunas (``iforest_score``/``iforest_pred``) para
que as metricas ``iforest_*`` da analise comparem os modelos diretamente; em
todos, escore maior = mais normal.

Modelo (``layer1``):

* ``iforest`` – original (``IsolationForest``);
* ``lof``     – ``LocalOutlierFactor(novelty=True)`` sobre ``RobustScaler``;
* ``ocsvm``   – ``OneClassSVM(kernel="rbf")`` sobre ``RobustScaler``.
  Os dois ultimos dependem de distancias e por isso sao escalados; o iForest
  e invariante a escala por feature e fica sem scaler (identico ao original).

Features (``iforest_feature_set``, ver ``ips.features``): ``basic`` (original),
``lexical`` e ``windowed``. As duas ultimas nao existem no
``trafego_base.csv`` e exigem ``iforest_fit: warmup``; ate o fim do
aquecimento nao ha modelo e os logs ficam sem predicao.

Modos de treino (``iforest_fit``):

* ``baseline_csv`` – original: ``trafego_base.csv`` filtrado (status 200, < 2 s);
* ``warmup`` – comeca com o modelo original e, ao fim do aquecimento (somente
  trafego benigno, antes do ataque), e retreinado com os logs reais do Nginx.
  Corrige a baseline idealizada (7 rotas, tempo medido no cliente, so 200).

Limiar (``iforest_threshold_quantile``): ``None`` usa ``predict`` com o
``contamination`` configurado; um valor q marca como anomalia os escores
abaixo do quantil q dos escores benignos (FPR esperado ~ q). Com
``iforest_cal_split`` > 0 o quantil e medido no trecho final do aquecimento,
fora do treino (no proprio treino os escores sao otimistas e o FPR real fica
acima de q). ``iforest_threshold_margin_iqr`` desce o limiar k IQRs dos
escores de calibracao: com aquecimento curto (~30 janelas de calibracao no
piloto) o quantil de 1% e so o minimo de uma amostra pequena.
"""
from __future__ import annotations

import logging
import warnings
from typing import Any

import numpy as np
import pandas as pd

from ips.features import FeatureExtractor

log = logging.getLogger("ips.layer1")
CACHE_KEY = "_l1x"  # vetor de features calculado uma vez por registro (observe + score)


class Layer1Filter:
    def __init__(self, cfg):
        self.cfg = cfg
        self.kind = cfg.layer1
        self.extractor = FeatureExtractor(cfg.iforest_feature_set, cfg.iforest_window_s, cfg.iforest_features)
        self.features = self.extractor.names
        self.model = None
        self.threshold: float | None = None
        self.n_train = 0
        self.n_calibration = 0
        self.fitted_on = None
        self.warm: list[list[float]] = []
        self.warm_start: float | None = None

    # ----------------------------------------------------------------- treino
    def _make_model(self, n: int):
        cfg = self.cfg
        if self.kind == "iforest":
            from sklearn.ensemble import IsolationForest

            return IsolationForest(n_estimators=cfg.iforest_n_estimators, contamination=cfg.iforest_contamination,
                                   random_state=cfg.iforest_random_state)
        from sklearn.pipeline import make_pipeline
        from sklearn.preprocessing import RobustScaler

        if self.kind == "lof":
            from sklearn.neighbors import LocalOutlierFactor

            est = LocalOutlierFactor(n_neighbors=max(1, min(cfg.lof_n_neighbors, n - 1)), novelty=True,
                                     contamination=cfg.iforest_contamination)
        else:
            from sklearn.svm import OneClassSVM

            nu = cfg.iforest_contamination if isinstance(cfg.iforest_contamination, float) else 0.1
            est = OneClassSVM(kernel="rbf", gamma="scale", nu=nu)
        return make_pipeline(RobustScaler(), est)

    def _subsample(self, X: np.ndarray) -> np.ndarray:
        """LOF/OCSVM escalam com n^2: limita o treino (amostra uniforme e deterministica)."""
        cap = self.cfg.l1_max_train_samples
        if self.kind == "iforest" or len(X) <= cap:
            return X
        idx = np.random.default_rng(self.cfg.iforest_random_state).choice(len(X), cap, replace=False)
        return X[np.sort(idx)]

    def _fit(self, X: np.ndarray, source: str, cal_split: float = 0.0) -> None:
        q = self.cfg.iforest_threshold_quantile
        X_train, X_cal = X, X
        if q is not None and cal_split > 0:
            k = int(round(len(X) * (1 - cal_split)))
            if k >= 2 and len(X) - k >= 1:
                X_train, X_cal = X[:k], X[k:]  # ordem temporal: calibra no trecho final
        X_train = self._subsample(X_train)
        model = self._make_model(len(X_train))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            model.fit(X_train)
            self.threshold = None
            if q is not None:
                cal = model.decision_function(X_cal)
                self.threshold = float(np.quantile(cal, q))
                if self.cfg.iforest_threshold_margin_iqr:
                    iqr = float(np.subtract(*np.quantile(cal, [0.75, 0.25])))
                    self.threshold -= self.cfg.iforest_threshold_margin_iqr * iqr
        self.model, self.n_train, self.fitted_on = model, len(X_train), source
        self.n_calibration = len(X_cal) if X_cal is not X else 0

    def fit_baseline(self, csv_path: str | None = None) -> int:
        if self.extractor.feature_set != "basic":
            return 0  # features ausentes no CSV: o modelo nasce no aquecimento
        df = pd.read_csv(csv_path or self.cfg.baseline_csv)
        for col in self.features:
            df[col] = pd.to_numeric(df[col], errors="coerce")
        # Mesmo filtro do detector original: so trafego legitimo (200 e < 2 s)
        df = df[(df["request_time"] < 2.0) & (df["status"] == 200)].dropna(subset=self.features)
        self._fit(df[self.features].to_numpy(dtype=float), "baseline_csv")
        return self.n_train

    def _vectors(self, records: list[dict[str, Any]]) -> list[list[float] | None]:
        todo = [r for r in records if CACHE_KEY not in r]
        for r, v in zip(todo, self.extractor.transform(todo)):
            r[CACHE_KEY] = v
        return [r[CACHE_KEY] for r in records]

    def observe(self, records: list[dict[str, Any]], now: float) -> None:
        """Acumula logs do aquecimento e retreina ao final (iforest_fit=warmup)."""
        vectors = self._vectors(records)  # mantem o historico das janelas por IP sempre atualizado
        if self.cfg.iforest_fit != "warmup" or self.fitted_on == "warmup":
            return
        if self.warm_start is None:
            self.warm_start = now
        self.warm.extend(v for v in vectors if v is not None)
        if now - self.warm_start < self.cfg.iforest_warmup_s:
            return
        if len(self.warm) < self.cfg.iforest_min_warmup_samples:
            log.warning("Camada 1: so %d logs no aquecimento; mantendo modelo do CSV", len(self.warm))
            self.fitted_on = "warmup"  # nao tenta de novo
            self.warm = []
            return
        self._fit(np.array(self.warm), "warmup", self.cfg.iforest_cal_split)
        log.info("Camada 1 (%s/%s) retreinada no aquecimento com %d logs (limiar=%s, calibracao=%d)",
                 self.kind, self.extractor.feature_set, self.n_train, self.threshold, self.n_calibration)
        self.warm = []

    # ----------------------------------------------------------------- escore
    def score(self, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Anota ``iforest_score``/``iforest_pred``/``anomaly_score`` e devolve os validos."""
        vectors = self._vectors(records)
        for r in records:
            r.pop(CACHE_KEY, None)
        pairs = [(r, v) for r, v in zip(records, vectors) if v is not None]
        if not pairs or self.model is None:
            return [r for r, _ in pairs]
        X = np.array([v for _, v in pairs])
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            scores = self.model.decision_function(X)
            if self.threshold is None:
                anomalous = self.model.predict(X) == -1
            else:
                anomalous = scores < self.threshold
        for (rec, _), a, s in zip(pairs, anomalous, scores):
            rec["anomaly_score"] = -1 if a else 1  # nome/semantica do detector original
            rec["iforest_pred"] = int(a)
            rec["iforest_score"] = float(s)
        return [r for r, _ in pairs]


IForestFilter = Layer1Filter  # nome historico

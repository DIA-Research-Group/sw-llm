"""Camada 1: iForest / LOF / OCSVM, features e calibracao fora do treino."""
import csv
import json
import os

import pytest

from ips.config import DetectorConfig
from ips.detector import Detector
from ips.layer1 import CACHE_KEY, Layer1Filter
from tests.conftest import make_logs


def write(path, recs):
    with open(path, "w") as fh:
        for r in recs:
            fh.write(json.dumps(r) + "\n")
    return str(path)


def run(jsonl, out, **kw):
    cfg = DetectorConfig.from_dict({"log_buffer": "jsonl", "jsonl_path": jsonl, "llm_backend": "mock",
                                    "output_dir": str(out), "enforcement": "log_only", **kw})
    det = Detector(cfg, docker_enabled=False)
    det.run()
    return det, list(csv.DictReader(open(os.path.join(out, "layer1.csv"))))


def rates(rows, after):
    def rate(lab):
        sel = [r for r in rows if r["label"] == lab and float(r["ts"]) > after and r["iforest_pred"] != ""]
        return sum(int(r["iforest_pred"]) for r in sel) / len(sel)
    return rate("attack"), rate("benign")


WARM = {"iforest_fit": "warmup", "iforest_warmup_s": 60, "iforest_threshold_quantile": 0.01}


@pytest.mark.parametrize("model", ["iforest", "lof", "ocsvm"])
def test_windowed_models_detect_attacker(tmp_path, model):
    logs = make_logs(duration=180, attack_start=90)
    path = write(tmp_path / "l.jsonl", logs)
    det, rows = run(path, tmp_path / model, layer1=model, iforest_feature_set="windowed", iforest_cal_split=0.2,
                    iforest_threshold_margin_iqr=1.0, **WARM)
    assert det.layer1.fitted_on == "warmup" and det.layer1.n_calibration > 0
    recall, fpr = rates(rows, logs[0]["ts"] + 90)
    assert recall > 0.9 and fpr < 0.2


def test_windowed_beats_basic_recall(tmp_path):
    logs = make_logs(duration=180, attack_start=90)
    path = write(tmp_path / "l.jsonl", logs)
    _, basic = run(path, tmp_path / "b", **WARM)
    _, win = run(path, tmp_path / "w", iforest_feature_set="windowed", iforest_cal_split=0.2, **WARM)
    t = logs[0]["ts"] + 90
    assert rates(win, t)[0] > rates(basic, t)[0]


def test_no_prediction_before_warmup_model(tmp_path):
    path = write(tmp_path / "l.jsonl", make_logs(duration=120, attack_start=1000))
    det, rows = run(path, tmp_path / "o", iforest_feature_set="lexical", **WARM)
    early = [r for r in rows if float(r["ts"]) < make_logs()[0]["ts"] + 30]
    assert early and all(r["iforest_pred"] == "" for r in early)  # sem modelo do CSV para essas features
    assert det.layer1.fitted_on == "warmup"


def test_calibration_split_is_out_of_sample():
    cfg = DetectorConfig(iforest_fit="warmup", iforest_threshold_quantile=0.05, iforest_cal_split=0.25)
    f = Layer1Filter(cfg)
    import numpy as np

    X = np.random.default_rng(0).normal(size=(400, 3))
    f._fit(X, "warmup", cfg.iforest_cal_split)
    assert f.n_train == 300 and f.n_calibration == 100
    in_sample = Layer1Filter(DetectorConfig(iforest_threshold_quantile=0.05))
    in_sample._fit(X, "warmup")
    assert in_sample.n_train == 400 and in_sample.n_calibration == 0


def test_margin_lowers_threshold():
    import numpy as np

    X = np.random.default_rng(1).normal(size=(300, 3))
    thr = {}
    for m in (0.0, 1.0):
        f = Layer1Filter(DetectorConfig(iforest_threshold_quantile=0.01, iforest_cal_split=0.2,
                                        iforest_threshold_margin_iqr=m))
        f._fit(X, "warmup", 0.2)
        thr[m] = f.threshold
    assert thr[1.0] < thr[0.0]


def test_feature_cache_removed_after_scoring():
    f = Layer1Filter(DetectorConfig())
    f.fit_baseline()
    recs = [dict(r) for r in make_logs(duration=5)]
    f.observe(recs, recs[0]["ts"])
    f.score(recs)
    assert all(CACHE_KEY not in r for r in recs)


def test_ocsvm_and_lof_subsample_large_warmup():
    import numpy as np

    for model in ("lof", "ocsvm"):
        f = Layer1Filter(DetectorConfig(layer1=model, l1_max_train_samples=200))
        f._fit(np.random.default_rng(0).normal(size=(1000, 3)), "warmup")
        assert f.n_train == 200

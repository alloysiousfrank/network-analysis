from pathlib import Path

import pandas as pd

from app.services.dataset import FEATURES, normalize_dataset
from app.services.pipeline import cross_dataset_evaluation, run_analysis

DATA = Path(__file__).parent / "data"


def real(name: str) -> pd.DataFrame:
    return pd.read_csv(DATA / name)


def test_real_datasets_have_canonical_schema():
    for name in ("unsw_real_sample.csv", "cicids_real_sample.csv"):
        frame = real(name)
        assert set(FEATURES).issubset(frame.columns)
        assert frame["label"].isin([0, 1]).all()
        assert frame["attack_cat"].nunique() >= 2
        assert len(frame) == 1000


def test_normalize_official_cicids_columns():
    frame = real("cicids_real_sample.csv").rename(
        columns={
            "duration": " Flow Duration",
            "src_pkts": " Total Fwd Packets",
            "dst_pkts": " Total Backward Packets",
            "src_bytes": "Total Length of Fwd Packets",
            "dst_bytes": " Total Length of Bwd Packets",
            "rate": "Flow Bytes/s",
            "src_load": " Flow IAT Mean",
            "src_jitter": " Flow IAT Std",
            "pkt_size_mean": " Packet Length Mean",
            "attack_cat": " Label",
            "label": "Label",
        }
    )
    normalized = normalize_dataset(frame)
    assert {"duration", "src_pkts", "src_ip", "label", "attack_cat"}.issubset(normalized.columns)
    assert normalized["label"].nunique() == 2
    assert normalized["duration"].notna().all()


def test_hybrid_pipeline_report_contract():
    frame = real("unsw_real_sample.csv")
    result = run_analysis(frame, model_name="random_forest", test_size=0.25, anomaly_threshold=0.95)

    report = result.report
    assert report["dataset"]["rows"] > 0
    assert len(report["comparison"]) == 4
    for key in ("accuracy", "precision", "recall", "f1", "roc_auc", "false_positive_rate"):
        value = report["hybrid"]["metrics"][key]
        assert 0.0 <= value <= 1.0
    assert report["hybrid"]["metrics"]["recall"] >= report["anomaly"]["metrics"]["recall"] - 0.05
    assert len(report["explanation"]["global_importance"]) > 0
    # The real UNSW-NB15 CSV has no IP columns, so no host graph is invented.
    assert report["graph"]["summary"]["nodes"] == 0
    assert len(result.alerts) > 0
    assert {"priority", "reason", "score", "record_index"} <= set(result.alerts[0])
    assert result.alerts[0]["narrative"]
    assert isinstance(result.alerts[0]["evidence"], list)
    assert result.alerts[0]["mitre_tactic"]
    assert result.model_bundle and len(result.model_bundle) > 1000
    assert len(report["score_distribution"]) == 10


def test_cross_dataset_evaluation_runs():
    train = real("unsw_real_sample.csv")
    test = real("cicids_real_sample.csv")
    result = cross_dataset_evaluation(train, test, "logistic_regression")
    assert result["test"]["rows"] == 1000
    assert 0.0 <= result["supervised"]["f1"] <= 1.0
    assert 0.0 <= result["anomaly"]["recall"] <= 1.0

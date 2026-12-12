from app.services.dataset import (
    FEATURES,
    generate_cicids_like,
    generate_unsw_like,
    normalize_dataset,
)
from app.services.pipeline import cross_dataset_evaluation, run_analysis


def test_demo_datasets_have_canonical_schema():
    for frame in (generate_unsw_like(400), generate_cicids_like(400)):
        assert set(FEATURES).issubset(frame.columns)
        assert frame["label"].isin([0, 1]).all()
        assert frame["attack_cat"].nunique() >= 3
        assert len(frame) == 400


def test_normalize_cicids_columns():
    raw = generate_cicids_like(120).rename(
        columns={
            "duration": "Flow Duration",
            "src_pkts": "Total Fwd Packets",
            "dst_pkts": "Total Backward Packets",
            "src_bytes": "Total Length of Fwd Packets",
            "dst_bytes": "Total Length of Bwd Packets",
            "src_ip": "Source IP",
            "dst_ip": "Destination IP",
            "attack_cat": "Attack Category",
            "label": "Label",
        }
    )
    normalized = normalize_dataset(raw)
    assert {"duration", "src_pkts", "src_ip", "label", "attack_cat"}.issubset(normalized.columns)
    assert normalized["label"].nunique() == 2


def test_hybrid_pipeline_report_contract():
    frame = generate_unsw_like(700)
    result = run_analysis(frame, model_name="random_forest", test_size=0.25, anomaly_threshold=0.95)

    report = result.report
    assert report["dataset"]["rows"] > 0
    assert len(report["comparison"]) == 4
    for key in ("accuracy", "precision", "recall", "f1", "roc_auc", "false_positive_rate"):
        value = report["hybrid"]["metrics"][key]
        assert 0.0 <= value <= 1.0
    assert report["hybrid"]["metrics"]["recall"] >= report["anomaly"]["metrics"]["recall"] - 0.05
    assert len(report["explanation"]["global_importance"]) > 0
    assert len(report["graph"]["nodes"]) > 0
    assert len(result.alerts) > 0
    assert {"priority", "reason", "score", "record_index"} <= set(result.alerts[0])
    assert result.alerts[0]["narrative"]
    assert isinstance(result.alerts[0]["evidence"], list)
    assert result.alerts[0]["mitre_tactic"]
    assert result.model_bundle and len(result.model_bundle) > 1000
    assert len(report["score_distribution"]) == 10


def test_cross_dataset_evaluation_runs():
    train = generate_unsw_like(500, seed=1)
    test = generate_cicids_like(500, seed=2)
    result = cross_dataset_evaluation(train, test, "logistic_regression")
    assert result["test"]["rows"] == 500
    assert 0.0 <= result["supervised"]["f1"] <= 1.0
    assert 0.0 <= result["anomaly"]["recall"] <= 1.0

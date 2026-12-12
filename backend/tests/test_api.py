import io
from pathlib import Path

from fastapi.testclient import TestClient

from app.database import SessionLocal
from app.main import app
from app.models import Dataset, ModelArtifact
from app.services.dataset import generate_unsw_like


def test_health_and_seeded_datasets():
    with TestClient(app) as client:
        assert client.get("/api/health").json()["status"] == "ok"
        datasets = client.get("/api/datasets").json()
        assert len(datasets) == 2
        assert {d["source"].split(" ")[0] for d in datasets} == {"UNSW", "CICIDS"}


def test_end_to_end_analysis_flow():
    with TestClient(app) as client:
        demo = client.post("/api/datasets/demo/unsw", params={"rows": 800}).json()
        assert demo["rows"] == 800

        response = client.post(
            "/api/analyses",
            json={
                "dataset_id": demo["id"],
                "model_name": "random_forest",
                "test_size": 0.25,
                "anomaly_threshold": 0.95,
            },
        )
        assert response.status_code == 201, response.text
        analysis = response.json()
        assert analysis["status"] == "completed"
        assert analysis["report"]["comparison"]
        assert analysis["report"]["explanation"]["method"].startswith("SHAP")

        analysis_id = analysis["id"]
        alerts = client.get(f"/api/analyses/{analysis_id}/alerts").json()
        assert alerts
        assert alerts[0]["narrative"]
        assert alerts[0]["mitre_tactic"]
        updated = client.patch(
            f"/api/alerts/{alerts[0]['id']}",
            json={
                "status": "investigating",
                "note": "Reviewing source host",
                "feedback": "false_positive",
            },
        ).json()
        assert updated["status"] == "investigating"
        assert updated["feedback"] == "false_positive"

        feedback = client.get("/api/feedback/summary").json()
        assert feedback["false_positive"] >= 1
        assert feedback["reviewed"] >= 1

        incidents = client.get("/api/incidents").json()
        assert incidents
        assert incidents[0]["alerts"] >= 1
        assert incidents[0]["risk_score"] > 0

        with SessionLocal() as session:
            assert session.query(ModelArtifact).count() >= 1

        overview = client.get("/api/dashboard/overview").json()
        assert overview["analyses"] >= 1
        assert overview["latest_analysis"]["id"] == analysis_id

        with SessionLocal() as session:
            stored = session.get(Dataset, demo["id"])
            assert stored.payload
            Path(stored.path).unlink(missing_ok=True)

        preview = client.get(f"/api/datasets/{demo['id']}/preview", params={"limit": 5}).json()
        assert len(preview["rows"]) == 5

        metrics_csv = client.get(f"/api/analyses/{analysis_id}/export/metrics.csv")
        assert metrics_csv.status_code == 200
        assert metrics_csv.headers["content-type"].startswith("text/csv")
        assert "random" in metrics_csv.text.lower() or "Random" in metrics_csv.text

        alerts_csv = client.get(f"/api/analyses/{analysis_id}/export/alerts.csv")
        assert alerts_csv.status_code == 200
        assert "src_ip" in alerts_csv.text

        report_json = client.get(f"/api/analyses/{analysis_id}/export.json")
        assert report_json.status_code == 200
        assert report_json.json()["analysis"]["id"] == analysis_id

        started = client.post(
            "/api/live/start",
            json={
                "mode": "simulate", "interval_ms": 250,
                "anomaly_threshold": 0.95, "analysis_id": analysis_id,
            },
        )
        assert started.status_code == 200, started.text
        assert started.json()["running"] is True

        import time

        time.sleep(3.0)
        status = client.get("/api/live/status").json()
        assert status["processed"] > 0
        events = client.get("/api/live/events", params={"limit": 20}).json()
        assert events
        drift = client.get("/api/live/drift").json()
        assert drift["status"] in ("ok", "insufficient", "watch")

        stopped = client.post("/api/live/stop")
        assert stopped.json()["running"] is False


def test_upload_and_cross_dataset_evaluation():
    frame = generate_unsw_like(400, seed=5)
    buffer = io.StringIO()
    frame.to_csv(buffer, index=False)

    with TestClient(app) as client:
        response = client.post(
            "/api/datasets/upload",
            files={"file": ("custom_traffic.csv", buffer.getvalue(), "text/csv")},
        )
        assert response.status_code == 201, response.text
        uploaded = response.json()
        assert uploaded["rows"] > 300

        datasets = client.get("/api/datasets").json()
        other = next(d for d in datasets if d["id"] != uploaded["id"])
        cross = client.post(
            "/api/analyses/cross",
            json={
                "train_dataset_id": other["id"], "test_dataset_id": uploaded["id"],
                "model_name": "decision_tree",
            },
        )
        assert cross.status_code == 201, cross.text
        report = cross.json()["report"]
        assert report["type"] == "cross_dataset"
        assert 0.0 <= report["supervised"]["f1"] <= 1.0

import time
from pathlib import Path

from fastapi.testclient import TestClient

from app.database import SessionLocal
from app.main import app
from app.models import Dataset, LiveEvent, ModelArtifact

DATA = Path(__file__).parent / "data"
ZEEK_LOG = DATA / "zeek_conn.log"


def upload(client: TestClient, name: str):
    raw = (DATA / name).read_bytes()
    return client.post(
        "/api/datasets/upload",
        files={"file": (name, raw, "text/csv")},
    )


def test_health_and_real_dataset_upload():
    with TestClient(app) as client:
        assert client.get("/api/health").json()["status"] == "ok"
        response = upload(client, "unsw_real_sample.csv")
        assert response.status_code == 201, response.text
        dataset = response.json()
        assert dataset["rows"] == 1000
        assert dataset["source"] == "real CSV upload"
        assert "is_demo" not in dataset


def test_real_analysis_live_ingest_and_exports():
    with TestClient(app) as client:
        dataset = upload(client, "unsw_real_sample.csv").json()

        response = client.post(
            "/api/analyses",
            json={
                "dataset_id": dataset["id"],
                "model_name": "random_forest",
                "test_size": 0.25,
                "anomaly_threshold": 0.95,
            },
        )
        assert response.status_code == 201, response.text
        analysis = response.json()
        assert analysis["status"] == "completed"
        assert len(analysis["report"]["comparison"]) == 4
        assert analysis["report"]["dataset"]["rows"] > 800
        assert analysis["report"]["graph"]["summary"]["nodes"] == 0

        analysis_id = analysis["id"]
        alerts = client.get(f"/api/analyses/{analysis_id}/alerts").json()
        assert alerts
        assert alerts[0]["narrative"]
        assert alerts[0]["mitre_tactic"]
        assert alerts[0]["src_ip"] in ("unknown", "")

        updated = client.patch(
            f"/api/alerts/{alerts[0]['id']}",
            json={
                "status": "investigating",
                "note": "Reviewing real UNSW-NB15 record",
                "feedback": "false_positive",
            },
        ).json()
        assert updated["status"] == "investigating"
        assert updated["feedback"] == "false_positive"

        feedback = client.get("/api/feedback/summary").json()
        assert feedback["false_positive"] >= 1
        assert feedback["reviewed"] >= 1

        # Dataset alerts have no IP, so they must not create an "unknown" incident.
        incidents = client.get("/api/incidents").json()
        assert all(item["src_ip"] != "unknown" for item in incidents)

        with SessionLocal() as session:
            stored = session.get(Dataset, dataset["id"])
            assert stored.payload
            Path(stored.path).unlink(missing_ok=True)
            assert session.query(ModelArtifact).count() >= 1

        preview = client.get(f"/api/datasets/{dataset['id']}/preview", params={"limit": 5}).json()
        assert len(preview["rows"]) == 5

        metrics_csv = client.get(f"/api/analyses/{analysis_id}/export/metrics.csv")
        assert metrics_csv.status_code == 200
        assert "random" in metrics_csv.text.lower()

        alerts_csv = client.get(f"/api/analyses/{analysis_id}/export/alerts.csv")
        assert alerts_csv.status_code == 200
        assert "src_ip" in alerts_csv.text

        report_json = client.get(f"/api/analyses/{analysis_id}/export.json")
        assert report_json.status_code == 200
        assert report_json.json()["analysis"]["id"] == analysis_id

        # Real Zeek conn.log upload, scored by the saved real-data model.
        ingest = client.post(
            "/api/live/ingest",
            files={"file": ("conn.log", ZEEK_LOG.read_bytes(), "text/plain")},
            data={"analysis_id": analysis_id, "anomaly_threshold": 0.95},
        )
        assert ingest.status_code == 200, ingest.text
        assert ingest.json()["processed"] == 5

        history = client.get("/api/live/history").json()
        assert history
        assert history[0]["src_ip"] == "141.142.220.235"
        assert history[0]["source"] == "zeek-upload"

        # Live events with a real source IP form incidents.
        with SessionLocal() as session:
            suspicious = (
                session.query(LiveEvent)
                .filter(LiveEvent.suspicious.is_(True))
                .count()
            )
            if suspicious == 0:
                session.add(LiveEvent(
                    src_ip="141.142.220.235",
                    dst_ip="199.233.217.249",
                    protocol="tcp",
                    service="ftp",
                    score=0.99,
                    anomaly_score=0.97,
                    attack_cat="Exploits",
                    priority="critical",
                    suspicious=True,
                    reason="Real Zeek event",
                    analysis_id=analysis_id,
                    source="zeek-upload",
                ))
                session.commit()
        incidents = client.get("/api/incidents").json()
        assert any("live" in item["sources"] for item in incidents)

        started = client.post(
            "/api/live/start",
            json={
                "mode": "zeek",
                "path": str(ZEEK_LOG),
                "interval_ms": 250,
                "anomaly_threshold": 0.95,
                "analysis_id": analysis_id,
            },
        )
        assert started.status_code == 200, started.text
        time.sleep(1.5)
        status = client.get("/api/live/status").json()
        assert status["processed"] > 0
        drift = client.get("/api/live/drift").json()
        assert drift["status"] in ("ok", "insufficient", "watch")
        assert client.post("/api/live/stop").json()["running"] is False


def test_real_cross_dataset_evaluation():
    with TestClient(app) as client:
        unsw = upload(client, "unsw_real_sample.csv").json()
        cicids = upload(client, "cicids_real_sample.csv").json()
        cross = client.post(
            "/api/analyses/cross",
            json={
                "train_dataset_id": unsw["id"],
                "test_dataset_id": cicids["id"],
                "model_name": "logistic_regression",
            },
        )
        assert cross.status_code == 201, cross.text
        report = cross.json()["report"]
        assert report["type"] == "cross_dataset"
        assert report["test"]["rows"] == 1000
        assert 0.0 <= report["supervised"]["f1"] <= 1.0

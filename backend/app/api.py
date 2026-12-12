"""REST API routes for datasets, analyses, alerts and the dashboard."""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile
from sqlalchemy import func
from sqlalchemy.orm import Session

from .config import DEFAULT_ANOMALY_THRESHOLD, DEFAULT_TEST_SIZE, MAX_ALERTS
from .database import SessionLocal, get_db
from .models import Alert, Analysis, Dataset, LiveEvent, ModelArtifact
from .schemas import (
    AlertOut,
    AlertUpdate,
    AnalysisOut,
    AnalysisRequest,
    AnalysisSummary,
    CrossEvalRequest,
    DatasetOut,
    LiveIngestRequest,
    LiveStartRequest,
)
from .services.dataset import (
    load_csv_bytes,
    load_dataset,
    normalize_dataset,
    save_dataset,
)
from .services.pipeline import MODEL_LABELS, cross_dataset_evaluation, run_analysis

router = APIRouter(prefix="/api")


def _dataset_or_404(db: Session, dataset_id: int) -> Dataset:
    dataset = db.get(Dataset, dataset_id)
    if dataset is None:
        raise HTTPException(status_code=404, detail="Dataset not found")
    return dataset


def _dataset_frame(db: Session, dataset: Dataset):
    """Load a real dataset from disk or from its database copy."""
    path = Path(dataset.path)
    if path.exists():
        return load_dataset(str(path))
    if dataset.payload:
        return load_csv_bytes(bytes(dataset.payload))
    raise HTTPException(
        status_code=400,
        detail="The dataset file is missing. Upload the real CSV again.",
    )


def _analysis_or_404(db: Session, analysis_id: int) -> Analysis:
    analysis = db.get(Analysis, analysis_id)
    if analysis is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return analysis


def _summary(analysis: Analysis, dataset_name: str | None = None) -> AnalysisSummary:
    report = analysis.report or {}
    return AnalysisSummary(
        id=analysis.id,
        dataset_id=analysis.dataset_id,
        model_name=analysis.model_name,
        status=analysis.status,
        duration_seconds=analysis.duration_seconds,
        created_at=analysis.created_at,
        dataset_name=dataset_name or (analysis.dataset.name if analysis.dataset else None),
        rows=report.get("dataset", {}).get("rows"),
        flagged=report.get("hybrid", {}).get("flagged"),
    )


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "NetSentry AI API"}


@router.get("/datasets", response_model=list[DatasetOut])
def list_datasets(db: Session = Depends(get_db)):
    return db.query(Dataset).order_by(Dataset.created_at.desc()).all()


@router.get("/datasets/{dataset_id}/preview")
def preview_dataset(dataset_id: int, limit: int = Query(50, ge=1, le=500), db: Session = Depends(get_db)):
    dataset = _dataset_or_404(db, dataset_id)
    df = _dataset_frame(db, dataset)
    sample = df.head(limit).fillna("")
    return {
        "dataset": DatasetOut.model_validate(dataset).model_dump(),
        "columns": list(df.columns),
        "rows": sample.to_dict(orient="records"),
    }


@router.delete("/datasets/{dataset_id}", status_code=204)
def delete_dataset(dataset_id: int, db: Session = Depends(get_db)):
    dataset = _dataset_or_404(db, dataset_id)
    for analysis in db.query(Analysis).filter(Analysis.dataset_id == dataset.id).all():
        db.query(Alert).filter(Alert.analysis_id == analysis.id).delete()
        db.query(ModelArtifact).filter(ModelArtifact.analysis_id == analysis.id).delete()
        db.query(LiveEvent).filter(LiveEvent.analysis_id == analysis.id).delete()
        db.delete(analysis)
    db.delete(dataset)
    db.commit()
    return Response(status_code=204)


@router.post("/datasets/upload", response_model=DatasetOut, status_code=201)
async def upload_dataset(file: UploadFile = File(...), db: Session = Depends(get_db)):
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Upload a CSV file.")
    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="The file is empty.")
    try:
        df = load_csv_bytes(raw)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Could not parse CSV: {exc}") from exc
    if len(df) < 50:
        raise HTTPException(status_code=400, detail="Dataset needs at least 50 usable rows.")
    if df["label"].nunique() < 2:
        raise HTTPException(status_code=400, detail="Dataset needs both normal and attack records.")

    safe_name = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in file.filename)
    path = save_dataset(df, safe_name)
    dataset = Dataset(
        name=file.filename.rsplit(".", 1)[0],
        source="real CSV upload",
        description=(
            "Real network-flow CSV mapped onto the canonical UNSW-NB15/CICIDS2017 "
            "feature schema. Missing values stay missing."
        ),
        path=str(path),
        payload=path.read_bytes(),
        rows=len(df),
        columns=len(df.columns),
    )
    db.add(dataset)
    db.commit()
    db.refresh(dataset)
    return dataset


@router.post("/analyses", response_model=AnalysisOut, status_code=201)
def create_analysis(payload: AnalysisRequest, db: Session = Depends(get_db)):
    dataset = _dataset_or_404(db, payload.dataset_id)
    df = _dataset_frame(db, dataset)
    analysis = Analysis(
        dataset_id=dataset.id,
        model_name=payload.model_name,
        status="running",
        report={},
    )
    db.add(analysis)
    db.commit()
    db.refresh(analysis)
    try:
        result = run_analysis(
            df,
            model_name=payload.model_name,
            test_size=payload.test_size or DEFAULT_TEST_SIZE,
            anomaly_threshold=payload.anomaly_threshold
            if payload.anomaly_threshold is not None
            else DEFAULT_ANOMALY_THRESHOLD,
            analysis_tag=str(analysis.id),
        )
    except Exception as exc:
        analysis.status = "failed"
        analysis.report = {"error": str(exc)}
        db.commit()
        raise HTTPException(status_code=400, detail=f"Analysis failed: {exc}") from exc

    analysis.status = "completed"
    analysis.report = result.report
    analysis.duration_seconds = result.report["timings"]["total_seconds"]
    db.add(analysis)
    db.commit()
    db.refresh(analysis)

    for item in result.alerts:
        db.add(Alert(analysis_id=analysis.id, **item))
    if result.model_bundle:
        db.add(ModelArtifact(analysis_id=analysis.id, payload=result.model_bundle))
    db.commit()
    db.refresh(analysis)
    return AnalysisOut(
        id=analysis.id,
        dataset_id=analysis.dataset_id,
        model_name=analysis.model_name,
        status=analysis.status,
        duration_seconds=analysis.duration_seconds,
        created_at=analysis.created_at,
        report=analysis.report,
    )


@router.get("/analyses", response_model=list[AnalysisSummary])
def list_analyses(
    limit: int = Query(30, ge=1, le=200),
    dataset_id: int | None = None,
    include_cross: bool = False,
    db: Session = Depends(get_db),
):
    query = db.query(Analysis)
    if dataset_id:
        query = query.filter(Analysis.dataset_id == dataset_id)
    fetch = limit if include_cross else min(limit * 4, 800)
    analyses = query.order_by(Analysis.created_at.desc()).limit(fetch).all()
    if not include_cross:
        # Cross-dataset runs have a different report shape and are not selectable
        # as the dashboard's active detection analysis.
        analyses = [
            item for item in analyses
            if (item.report or {}).get("type") != "cross_dataset"
        ]
    return [_summary(a, a.dataset.name if a.dataset else None) for a in analyses[:limit]]


@router.get("/analyses/{analysis_id}", response_model=AnalysisOut)
def get_analysis(analysis_id: int, db: Session = Depends(get_db)):
    analysis = _analysis_or_404(db, analysis_id)
    return AnalysisOut(
        id=analysis.id,
        dataset_id=analysis.dataset_id,
        model_name=analysis.model_name,
        status=analysis.status,
        duration_seconds=analysis.duration_seconds,
        created_at=analysis.created_at,
        report=analysis.report,
    )


@router.delete("/analyses/{analysis_id}", status_code=204)
def delete_analysis(analysis_id: int, db: Session = Depends(get_db)):
    analysis = _analysis_or_404(db, analysis_id)
    db.query(Alert).filter(Alert.analysis_id == analysis.id).delete()
    db.query(ModelArtifact).filter(ModelArtifact.analysis_id == analysis.id).delete()
    db.delete(analysis)
    db.commit()


@router.post("/analyses/cross", status_code=201)
def cross_evaluate(payload: CrossEvalRequest, db: Session = Depends(get_db)):
    train = _dataset_or_404(db, payload.train_dataset_id)
    test = _dataset_or_404(db, payload.test_dataset_id)
    if train.id == test.id:
        raise HTTPException(status_code=400, detail="Choose two different datasets.")
    try:
        train_df = normalize_dataset(_dataset_frame(db, train))
        test_df = normalize_dataset(_dataset_frame(db, test))
        result = cross_dataset_evaluation(train_df, test_df, payload.model_name)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Cross evaluation failed: {exc}") from exc

    report = {
        "type": "cross_dataset",
        "train_dataset": {"id": train.id, "name": train.name},
        "test_dataset": {"id": test.id, "name": test.name},
        "active_model": payload.model_name,
        **result,
    }
    analysis = Analysis(
        dataset_id=train.id,
        model_name=payload.model_name,
        status="completed",
        duration_seconds=result["supervised"]["train_seconds"],
        report=report,
    )
    db.add(analysis)
    db.commit()
    db.refresh(analysis)
    return {"analysis_id": analysis.id, "report": report}


@router.get("/analyses/{analysis_id}/alerts", response_model=list[AlertOut])
def analysis_alerts(analysis_id: int, db: Session = Depends(get_db)):
    _analysis_or_404(db, analysis_id)
    return (
        db.query(Alert)
        .filter(Alert.analysis_id == analysis_id)
        .order_by(Alert.score.desc(), Alert.anomaly_score.desc())
        .limit(MAX_ALERTS)
        .all()
    )


@router.get("/alerts", response_model=list[AlertOut])
def list_alerts(
    status: str | None = None,
    priority: str | None = None,
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    query = db.query(Alert)
    if status:
        query = query.filter(Alert.status == status)
    if priority:
        query = query.filter(Alert.priority == priority)
    return query.order_by(Alert.created_at.desc(), Alert.score.desc()).limit(limit).all()


@router.patch("/alerts/{alert_id}", response_model=AlertOut)
def update_alert(alert_id: int, payload: AlertUpdate, db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    if payload.status is not None:
        alert.status = payload.status
    if payload.note is not None:
        alert.note = payload.note
    if payload.feedback is not None:
        alert.feedback = payload.feedback
    db.commit()
    db.refresh(alert)
    return alert


@router.get("/dashboard/overview")
def dashboard_overview(db: Session = Depends(get_db)):
    latest = db.query(Analysis).order_by(Analysis.created_at.desc()).first()
    latest_report = latest.report if latest and latest.status == "completed" else {}
    total_alerts = db.query(Alert).count()
    open_alerts = db.query(Alert).filter(Alert.status == "open").count()
    critical = db.query(Alert).filter(Alert.priority == "critical", Alert.status == "open").count()
    recent_alerts = (
        db.query(Alert).order_by(Alert.created_at.desc(), Alert.score.desc()).limit(8).all()
    )
    priority_counts = dict(
        db.query(Alert.priority, func.count(Alert.id)).group_by(Alert.priority).all()
    )
    timeline_rows = (
        db.query(Analysis).order_by(Analysis.created_at.desc()).limit(12).all()
    )
    timeline = [
        {
            "id": a.id,
            "label": a.created_at.strftime("%d %b %H:%M"),
            "flagged": (a.report or {}).get("hybrid", {}).get("flagged", 0),
            "recall": (a.report or {}).get("hybrid", {}).get("metrics", {}).get("recall", 0),
            "precision": (a.report or {}).get("hybrid", {}).get("metrics", {}).get("precision", 0),
        }
        for a in reversed(timeline_rows)
    ]
    return {
        "datasets": db.query(Dataset).count(),
        "analyses": db.query(Analysis).count(),
        "alerts": {
            "total": total_alerts,
            "open": open_alerts,
            "critical_open": critical,
            "by_priority": priority_counts,
        },
        "latest_analysis": {
            "id": latest.id,
            "dataset": latest.dataset.name if latest and latest.dataset else None,
            "model": MODEL_LABELS.get(latest.model_name, latest.model_name) if latest else None,
            "created_at": latest.created_at if latest else None,
            "hybrid": latest_report.get("hybrid", {}),
            "anomaly": latest_report.get("anomaly", {}),
            "label_distribution": latest_report.get("eda", {}).get("label_distribution", {}),
            "attack_cat_distribution": latest_report.get("eda", {}).get("attack_cat_distribution", {}),
            "timings": latest_report.get("timings", {}),
        } if latest else None,
        "recent_alerts": [AlertOut.model_validate(a).model_dump() for a in recent_alerts],
        "timeline": timeline,
        "model_comparison": latest_report.get("comparison", []),
    }


# ---------------------------------------------------------------------------
# Report exports
# ---------------------------------------------------------------------------

def _download(content: str, filename: str, media_type: str) -> Response:
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/analyses/{analysis_id}/export.json")
def export_report_json(analysis_id: int, db: Session = Depends(get_db)):
    analysis = _analysis_or_404(db, analysis_id)
    payload = {
        "analysis": {
            "id": analysis.id,
            "dataset_id": analysis.dataset_id,
            "model": analysis.model_name,
            "created_at": analysis.created_at.isoformat(),
        },
        "report": analysis.report,
    }
    return _download(
        json.dumps(payload, indent=2, default=str),
        f"netsentry_analysis_{analysis.id}.json",
        "application/json",
    )


@router.get("/analyses/{analysis_id}/export/metrics.csv")
def export_metrics_csv(analysis_id: int, db: Session = Depends(get_db)):
    analysis = _analysis_or_404(db, analysis_id)
    report = analysis.report or {}
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([
        "scope", "model", "accuracy", "precision", "recall", "f1",
        "roc_auc", "pr_auc", "false_positive_rate", "train_seconds",
    ])
    for row in report.get("comparison", []):
        writer.writerow([
            "supervised", row.get("name"), row.get("accuracy"), row.get("precision"),
            row.get("recall"), row.get("f1"), row.get("roc_auc"), row.get("pr_auc"),
            row.get("false_positive_rate"), row.get("train_seconds"),
        ])
    for scope in ("anomaly", "hybrid"):
        metrics = report.get(scope, {}).get("metrics", {})
        writer.writerow([
            scope, report.get("active_model_label", ""), metrics.get("accuracy"),
            metrics.get("precision"), metrics.get("recall"), metrics.get("f1"),
            metrics.get("roc_auc"), metrics.get("pr_auc"),
            metrics.get("false_positive_rate"), "",
        ])
    return _download(
        buffer.getvalue(),
        f"netsentry_metrics_{analysis.id}.csv",
        "text/csv",
    )


@router.get("/analyses/{analysis_id}/export/alerts.csv")
def export_alerts_csv(analysis_id: int, db: Session = Depends(get_db)):
    analysis = _analysis_or_404(db, analysis_id)
    alerts = (
        db.query(Alert)
        .filter(Alert.analysis_id == analysis.id)
        .order_by(Alert.score.desc())
        .all()
    )
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([
        "priority", "status", "src_ip", "dst_ip", "attack_cat", "score",
        "anomaly_score", "reason", "analyst_note", "created_at",
    ])
    for alert in alerts:
        writer.writerow([
            alert.priority, alert.status, alert.src_ip, alert.dst_ip,
            alert.attack_cat, alert.score, alert.anomaly_score, alert.reason,
            alert.note, alert.created_at.isoformat(),
        ])
    return _download(
        buffer.getvalue(),
        f"netsentry_alerts_{analysis.id}.csv",
        "text/csv",
    )


# ---------------------------------------------------------------------------
# Live monitoring (real Zeek conn.log only)
# ---------------------------------------------------------------------------

def _bundle_source(db: Session, analysis: Analysis) -> Path | bytes:
    from .config import MODEL_DIR

    bundle_path = MODEL_DIR / f"{analysis.id}.joblib"
    artifact = db.get(ModelArtifact, analysis.id)
    if bundle_path.exists():
        return bundle_path
    if artifact is not None:
        # The container filesystem resets on restart; the database copy survives.
        return artifact.payload
    raise HTTPException(
        status_code=400,
        detail="The trained model files are missing. Run a new analysis, then start monitoring.",
    )


def _analysis_for_live(db: Session, analysis_id: int | None) -> Analysis:
    if analysis_id is not None:
        return _analysis_or_404(db, analysis_id)
    analysis = (
        db.query(Analysis)
        .filter(Analysis.status == "completed")
        .order_by(Analysis.created_at.desc())
        .first()
    )
    if analysis is None:
        raise HTTPException(status_code=400, detail="Run an analysis before starting live monitoring.")
    return analysis


@router.post("/live/start")
def start_live_monitoring(payload: LiveStartRequest, db: Session = Depends(get_db)):
    analysis = _analysis_for_live(db, payload.analysis_id)
    bundle_source = _bundle_source(db, analysis)
    try:
        from .services.live import monitor

        status = monitor.start(
            mode=payload.mode,
            path=payload.path,
            interval_ms=payload.interval_ms,
            threshold=payload.anomaly_threshold,
            analysis_id=analysis.id,
            bundle_source=bundle_source,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return status


@router.post("/live/ingest")
async def ingest_live_log(
    file: UploadFile = File(...),
    analysis_id: int = Form(...),
    anomaly_threshold: float = Form(0.95),
    db: Session = Depends(get_db),
):
    """Upload a real Zeek conn.log and score every record immediately."""
    analysis = _analysis_or_404(db, analysis_id)
    bundle_source = _bundle_source(db, analysis)
    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="The Zeek log is empty.")
    text = raw.decode("utf-8", errors="replace")
    from .services.live import monitor

    return monitor.ingest(
        text.splitlines(), analysis.id, anomaly_threshold, bundle_source,
        source="zeek-upload",
    )


@router.post("/live/ingest/lines")
def ingest_live_lines(payload: LiveIngestRequest, db: Session = Depends(get_db)):
    """Accept real Zeek lines from the tailing agent."""
    analysis = _analysis_or_404(db, payload.analysis_id)
    bundle_source = _bundle_source(db, analysis)
    from .services.live import monitor

    return monitor.ingest(
        payload.lines, analysis.id, payload.anomaly_threshold, bundle_source,
        source="zeek-agent",
    )


@router.post("/live/stop")
def stop_live_monitoring():
    from .services.live import monitor

    return monitor.stop()


@router.get("/live/status")
def live_status():
    from .services.live import monitor

    status = monitor.status()
    db = SessionLocal()
    try:
        status["stored_events"] = db.query(LiveEvent).count()
        status["stored_suspicious"] = (
            db.query(LiveEvent).filter(LiveEvent.suspicious.is_(True)).count()
        )
    finally:
        db.close()
    return status


@router.get("/live/events")
def live_events(limit: int = Query(60, ge=1, le=300), since_id: int = 0):
    from .services.live import monitor

    return monitor.recent(limit=limit, since_id=since_id)


@router.get("/live/history")
def live_history(limit: int = Query(100, ge=1, le=500), db: Session = Depends(get_db)):
    events = (
        db.query(LiveEvent)
        .order_by(LiveEvent.created_at.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "id": event.id,
            "timestamp": event.created_at.isoformat(),
            "src_ip": event.src_ip,
            "dst_ip": event.dst_ip,
            "protocol": event.protocol,
            "service": event.service,
            "src_bytes": event.src_bytes,
            "dst_bytes": event.dst_bytes,
            "duration": event.duration,
            "score": event.score,
            "anomaly_score": event.anomaly_score,
            "attack_cat": event.attack_cat,
            "priority": event.priority,
            "suspicious": event.suspicious,
            "reason": event.reason,
            "mitre_technique": event.mitre_technique,
            "mitre_tactic": event.mitre_tactic,
            "narrative": event.narrative,
            "source": event.source,
            "analysis_id": event.analysis_id,
        }
        for event in events
    ]


@router.delete("/live/history", status_code=204)
def clear_live_history(source: str | None = None, db: Session = Depends(get_db)):
    """Maintenance: clear stored live events, optionally for one source."""
    query = db.query(LiveEvent)
    if source:
        query = query.filter(LiveEvent.source == source)
    query.delete(synchronize_session=False)
    db.commit()
    return Response(status_code=204)


@router.get("/live/drift")
def live_drift():
    from .services.live import monitor

    return monitor.drift()


# ---------------------------------------------------------------------------
# Incident correlation and analyst feedback
# ---------------------------------------------------------------------------

@router.get("/incidents")
def list_incidents(limit: int = Query(20, ge=1, le=100), db: Session = Depends(get_db)):
    """Group alerts by source IP into correlated incidents."""
    alerts = (
        db.query(Alert)
        .order_by(Alert.created_at.desc(), Alert.score.desc())
        .limit(2000)
        .all()
    )
    groups: dict[str, dict[str, Any]] = {}
    for alert in alerts:
        key = (alert.src_ip or "").strip()
        if key.lower() in ("", "unknown", "nan", "none"):
            continue
        group = groups.setdefault(key, {
            "src_ip": key,
            "alerts": 0,
            "open_alerts": 0,
            "categories": {},
            "priorities": {},
            "max_score": 0.0,
            "first_seen": alert.created_at,
            "last_seen": alert.created_at,
            "analyses": set(),
            "mitre": {},
            "feedback": {"confirmed": 0, "false_positive": 0, "unknown": 0},
            "sources": set(),
        })
        group["sources"].add("dataset")
        group["alerts"] += 1
        if alert.status == "open":
            group["open_alerts"] += 1
        group["categories"][alert.attack_cat] = group["categories"].get(alert.attack_cat, 0) + 1
        group["priorities"][alert.priority] = group["priorities"].get(alert.priority, 0) + 1
        group["feedback"][alert.feedback or "unknown"] = group["feedback"].get(alert.feedback or "unknown", 0) + 1
        group["max_score"] = max(group["max_score"], alert.score or 0.0)
        group["first_seen"] = min(group["first_seen"], alert.created_at)
        group["last_seen"] = max(group["last_seen"], alert.created_at)
        group["analyses"].add(alert.analysis_id)
        if alert.mitre_technique:
            group["mitre"][alert.mitre_technique] = alert.mitre_tactic

    # Real Zeek events also form incidents. Dataset files without IP columns
    # are skipped above, so no host is invented.
    live_events = (
        db.query(LiveEvent)
        .filter(LiveEvent.suspicious.is_(True))
        .order_by(LiveEvent.created_at.desc())
        .limit(2000)
        .all()
    )
    for event in live_events:
        key = (event.src_ip or "").strip()
        if key.lower() in ("", "unknown", "nan", "none"):
            continue
        group = groups.setdefault(key, {
            "src_ip": key,
            "alerts": 0,
            "open_alerts": 0,
            "categories": {},
            "priorities": {},
            "max_score": 0.0,
            "first_seen": event.created_at,
            "last_seen": event.created_at,
            "analyses": set(),
            "mitre": {},
            "feedback": {"confirmed": 0, "false_positive": 0, "unknown": 0},
            "sources": set(),
        })
        group["sources"].add("live")
        group["alerts"] += 1
        group["open_alerts"] += 1
        group["categories"][event.attack_cat] = group["categories"].get(event.attack_cat, 0) + 1
        group["priorities"][event.priority] = group["priorities"].get(event.priority, 0) + 1
        group["max_score"] = max(group["max_score"], event.score or 0.0)
        group["first_seen"] = min(group["first_seen"], event.created_at)
        group["last_seen"] = max(group["last_seen"], event.created_at)
        if event.analysis_id is not None:
            group["analyses"].add(event.analysis_id)
        if event.mitre_technique:
            group["mitre"][event.mitre_technique] = event.mitre_tactic

    incidents: list[dict[str, Any]] = []
    for group in groups.values():
        category_count = len(group["categories"])
        critical = group["priorities"].get("critical", 0)
        risk = min(
            100,
            round(
                group["alerts"] * 5
                + critical * 12
                + category_count * 9
                + group["max_score"] * 30
                + len(group["analyses"]) * 4,
                1,
            ),
        )
        severity = "critical" if risk >= 80 else "high" if risk >= 55 else "medium" if risk >= 30 else "low"
        incidents.append({
            "src_ip": group["src_ip"],
            "alerts": group["alerts"],
            "open_alerts": group["open_alerts"],
            "categories": [
                {"name": name, "count": count}
                for name, count in sorted(group["categories"].items(), key=lambda item: -item[1])
            ],
            "priorities": group["priorities"],
            "max_score": round(group["max_score"], 4),
            "risk_score": risk,
            "severity": severity,
            "first_seen": group["first_seen"],
            "last_seen": group["last_seen"],
            "analyses": sorted(group["analyses"]),
            "mitre": [
                {"technique": technique, "tactic": tactic}
                for technique, tactic in group["mitre"].items()
            ],
            "feedback": group["feedback"],
            "sources": sorted(group["sources"]),
        })
    incidents.sort(key=lambda item: (-item["risk_score"], -item["alerts"]))
    return incidents[:limit]


@router.get("/feedback/summary")
def feedback_summary(db: Session = Depends(get_db)):
    confirmed = db.query(Alert).filter(Alert.feedback == "confirmed").count()
    false_positive = db.query(Alert).filter(Alert.feedback == "false_positive").count()
    unknown = db.query(Alert).filter(Alert.feedback == "unknown").count()
    reviewed = confirmed + false_positive
    per_category = []
    rows = (
        db.query(Alert.attack_cat, func.count(Alert.id))
        .filter(Alert.feedback == "false_positive")
        .group_by(Alert.attack_cat)
        .all()
    )
    for category, count in rows:
        per_category.append({"attack_cat": category, "false_positives": int(count)})
    per_category.sort(key=lambda item: -item["false_positives"])
    return {
        "confirmed": confirmed,
        "false_positive": false_positive,
        "unknown": unknown,
        "reviewed": reviewed,
        "precision_on_reviewed": round(confirmed / reviewed, 4) if reviewed else None,
        "false_positives_by_category": per_category[:10],
    }

"""REST API routes for datasets, analyses, alerts and the dashboard."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

import pandas as pd
from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from sqlalchemy import func
from sqlalchemy.orm import Session

from .config import DEFAULT_ANOMALY_THRESHOLD, DEFAULT_TEST_SIZE, MAX_ALERTS
from .database import get_db
from .models import Alert, Analysis, Dataset
from .schemas import (
    AlertOut,
    AlertUpdate,
    AnalysisOut,
    AnalysisRequest,
    AnalysisSummary,
    CrossEvalRequest,
    DatasetOut,
)
from .services.dataset import (
    generate_cicids_like,
    generate_unsw_like,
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
    df = load_dataset(dataset.path)
    sample = df.head(limit).fillna("")
    return {
        "dataset": DatasetOut.model_validate(dataset).model_dump(),
        "columns": list(df.columns),
        "rows": sample.to_dict(orient="records"),
    }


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
        source="upload",
        description="Uploaded CSV mapped onto the canonical UNSW/CICIDS feature schema.",
        path=str(path),
        rows=len(df),
        columns=len(df.columns),
    )
    db.add(dataset)
    db.commit()
    db.refresh(dataset)
    return dataset


@router.post("/datasets/demo/{kind}", response_model=DatasetOut, status_code=201)
def create_demo_dataset(kind: str, rows: int = Query(6000, ge=300, le=20000), db: Session = Depends(get_db)):
    if kind not in ("unsw", "cicids"):
        raise HTTPException(status_code=400, detail="kind must be 'unsw' or 'cicids'")
    df = generate_unsw_like(rows) if kind == "unsw" else generate_cicids_like(rows)
    name = f"UNSW-NB15 demo ({len(df)} rows)" if kind == "unsw" else f"CICIDS2017 demo ({len(df)} rows)"
    path = save_dataset(df, f"demo_{kind}_{datetime.now(timezone.utc).timestamp():.0f}.csv")
    dataset = Dataset(
        name=name,
        source=f"{kind.upper()} (synthetic demo)",
        description=(
            "Synthetic demo traffic with the schema of the official dataset. "
            "Replace it with the real CSV for research results."
        ),
        path=str(path),
        rows=len(df),
        columns=len(df.columns),
        is_demo=True,
    )
    db.add(dataset)
    db.commit()
    db.refresh(dataset)
    return dataset


@router.post("/analyses", response_model=AnalysisOut, status_code=201)
def create_analysis(payload: AnalysisRequest, db: Session = Depends(get_db)):
    dataset = _dataset_or_404(db, payload.dataset_id)
    df = load_dataset(dataset.path)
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
    db: Session = Depends(get_db),
):
    query = db.query(Analysis)
    if dataset_id:
        query = query.filter(Analysis.dataset_id == dataset_id)
    analyses = query.order_by(Analysis.created_at.desc()).limit(limit).all()
    return [_summary(a, a.dataset.name if a.dataset else None) for a in analyses]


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
    db.delete(analysis)
    db.commit()


@router.post("/analyses/cross", status_code=201)
def cross_evaluate(payload: CrossEvalRequest, db: Session = Depends(get_db)):
    train = _dataset_or_404(db, payload.train_dataset_id)
    test = _dataset_or_404(db, payload.test_dataset_id)
    if train.id == test.id:
        raise HTTPException(status_code=400, detail="Choose two different datasets.")
    try:
        train_df = normalize_dataset(load_dataset(train.path))
        test_df = normalize_dataset(load_dataset(test.path))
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

"""Pydantic request/response schemas."""
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class DatasetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    source: str
    description: str
    rows: int
    columns: int
    created_at: datetime


class AnalysisRequest(BaseModel):
    dataset_id: int
    model_name: str = Field(default="random_forest", pattern="^(logistic_regression|decision_tree|random_forest|xgboost)$")
    test_size: float = Field(default=0.25, gt=0.1, lt=0.6)
    anomaly_threshold: float = Field(default=0.6, ge=0.0, le=1.0)


class CrossEvalRequest(BaseModel):
    train_dataset_id: int
    test_dataset_id: int
    model_name: str = Field(default="random_forest", pattern="^(logistic_regression|decision_tree|random_forest|xgboost)$")


class AnalysisSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    dataset_id: int
    model_name: str
    status: str
    duration_seconds: float
    created_at: datetime
    dataset_name: str | None = None
    rows: int | None = None
    flagged: int | None = None


class AnalysisOut(BaseModel):
    id: int
    dataset_id: int
    model_name: str
    status: str
    duration_seconds: float
    created_at: datetime
    report: dict[str, Any]


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    analysis_id: int
    priority: str
    status: str
    reason: str
    src_ip: str
    dst_ip: str
    attack_cat: str
    score: float
    anomaly_score: float
    record_index: int
    note: str
    mitre_technique: str = ""
    mitre_tactic: str = ""
    feedback: str = "unknown"
    narrative: str = ""
    evidence: list | None = None
    created_at: datetime


class AlertUpdate(BaseModel):
    status: str | None = Field(default=None, pattern="^(open|investigating|acknowledged|resolved)$")
    note: str | None = None
    feedback: str | None = Field(default=None, pattern="^(unknown|confirmed|false_positive)$")


class ExplainRequest(BaseModel):
    record_index: int


class LiveStartRequest(BaseModel):
    mode: str = Field(default="zeek", pattern="^zeek$")
    path: str | None = None
    interval_ms: int = Field(default=900, ge=200, le=10000)
    anomaly_threshold: float = Field(default=0.95, ge=0.5, le=0.99)
    analysis_id: int | None = None


class LiveIngestRequest(BaseModel):
    analysis_id: int
    lines: list[str] = Field(min_length=1, max_length=5000)
    anomaly_threshold: float = Field(default=0.95, ge=0.5, le=0.99)

"""Database tables: datasets, analyses and alerts."""
from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, Float, ForeignKey, Index, Integer, LargeBinary, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Dataset(Base):
    __tablename__ = "datasets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    source: Mapped[str] = mapped_column(String(80), default="upload")
    description: Mapped[str] = mapped_column(Text, default="")
    path: Mapped[str] = mapped_column(String(500), nullable=False)
    payload: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    rows: Mapped[int] = mapped_column(Integer, default=0)
    columns: Mapped[int] = mapped_column(Integer, default=0)
    is_demo: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    analyses: Mapped[list["Analysis"]] = relationship(back_populates="dataset")


class Analysis(Base):
    __tablename__ = "analyses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dataset_id: Mapped[int] = mapped_column(ForeignKey("datasets.id"), nullable=False)
    model_name: Mapped[str] = mapped_column(String(80), default="random_forest")
    status: Mapped[str] = mapped_column(String(40), default="completed")
    duration_seconds: Mapped[float] = mapped_column(Float, default=0.0)
    report: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    dataset: Mapped[Dataset] = relationship(back_populates="analyses")
    alerts: Mapped[list["Alert"]] = relationship(back_populates="analysis")
    artifact: Mapped["ModelArtifact | None"] = relationship(back_populates="analysis")


class ModelArtifact(Base):
    """Trained bundle stored in the database so restarts do not lose models."""

    __tablename__ = "model_artifacts"

    analysis_id: Mapped[int] = mapped_column(
        ForeignKey("analyses.id", ondelete="CASCADE"), primary_key=True
    )
    payload: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    analysis: Mapped[Analysis] = relationship(back_populates="artifact")


class LiveEvent(Base):
    __tablename__ = "live_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    src_ip: Mapped[str] = mapped_column(String(64), default="")
    dst_ip: Mapped[str] = mapped_column(String(64), default="")
    protocol: Mapped[str] = mapped_column(String(20), default="")
    service: Mapped[str] = mapped_column(String(40), default="")
    src_bytes: Mapped[int] = mapped_column(Integer, default=0)
    dst_bytes: Mapped[int] = mapped_column(Integer, default=0)
    duration: Mapped[float] = mapped_column(Float, default=0.0)
    score: Mapped[float] = mapped_column(Float, default=0.0)
    anomaly_score: Mapped[float] = mapped_column(Float, default=0.0)
    attack_cat: Mapped[str] = mapped_column(String(60), default="Normal")
    priority: Mapped[str] = mapped_column(String(20), default="normal")
    suspicious: Mapped[bool] = mapped_column(default=False)
    reason: Mapped[str] = mapped_column(Text, default="")
    mitre_technique: Mapped[str] = mapped_column(String(20), default="")
    mitre_tactic: Mapped[str] = mapped_column(String(60), default="")
    narrative: Mapped[str] = mapped_column(Text, default="")
    source: Mapped[str] = mapped_column(String(30), default="zeek")
    analysis_id: Mapped[int | None] = mapped_column(
        ForeignKey("analyses.id"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (Index("ix_live_events_created_at", "created_at"),)


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    analysis_id: Mapped[int] = mapped_column(ForeignKey("analyses.id"), nullable=False)
    priority: Mapped[str] = mapped_column(String(20), default="medium")
    status: Mapped[str] = mapped_column(String(20), default="open")
    reason: Mapped[str] = mapped_column(Text, default="")
    src_ip: Mapped[str] = mapped_column(String(64), default="")
    dst_ip: Mapped[str] = mapped_column(String(64), default="")
    attack_cat: Mapped[str] = mapped_column(String(60), default="Unknown")
    score: Mapped[float] = mapped_column(Float, default=0.0)
    anomaly_score: Mapped[float] = mapped_column(Float, default=0.0)
    record_index: Mapped[int] = mapped_column(Integer, default=-1)
    note: Mapped[str] = mapped_column(Text, default="")
    mitre_technique: Mapped[str] = mapped_column(String(20), default="")
    mitre_tactic: Mapped[str] = mapped_column(String(60), default="")
    feedback: Mapped[str] = mapped_column(String(20), default="unknown")
    narrative: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    analysis: Mapped[Analysis] = relationship(back_populates="alerts")

    __table_args__ = (
        Index("ix_alerts_analysis_id", "analysis_id"),
        Index("ix_alerts_src_ip", "src_ip"),
    )

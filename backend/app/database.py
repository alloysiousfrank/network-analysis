"""SQLAlchemy engine and session management."""
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import DATABASE_URL, ensure_dirs

ensure_dirs()

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _light_migrations() -> None:
    """Add columns introduced after the first release without Alembic.

    This keeps SQLite development databases and existing PostgreSQL deployments
    usable. New installs get the full schema from ``create_all``.
    """
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    additions = [
        ("datasets", "payload", "BYTEA"),
        ("live_events", "analysis_id", "INTEGER"),
        ("alerts", "mitre_technique", "VARCHAR(20) DEFAULT ''"),
        ("alerts", "mitre_tactic", "VARCHAR(60) DEFAULT ''"),
        ("alerts", "feedback", "VARCHAR(20) DEFAULT 'unknown'"),
        ("alerts", "narrative", "TEXT DEFAULT ''"),
        ("alerts", "evidence", "JSON"),
        ("live_events", "mitre_technique", "VARCHAR(20) DEFAULT ''"),
        ("live_events", "mitre_tactic", "VARCHAR(60) DEFAULT ''"),
        ("live_events", "narrative", "TEXT DEFAULT ''"),
    ]
    statements: list[str] = []
    for table, column, ddl in additions:
        if table in tables:
            columns = {item["name"] for item in inspector.get_columns(table)}
            if column not in columns:
                statements.append(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
    with engine.begin() as connection:
        for statement in statements:
            connection.execute(text(statement))
        for index in (
            "CREATE INDEX IF NOT EXISTS ix_alerts_analysis_id ON alerts (analysis_id)",
            "CREATE INDEX IF NOT EXISTS ix_alerts_src_ip ON alerts (src_ip)",
            "CREATE INDEX IF NOT EXISTS ix_live_events_created_at ON live_events (created_at)",
        ):
            try:
                connection.execute(text(index))
            except Exception:
                pass


def init_db() -> None:
    from . import models  # noqa: F401  (register tables)

    Base.metadata.create_all(bind=engine)
    _light_migrations()

"""Runtime configuration for the NetSentry AI backend."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("NETSENTRY_DATA_DIR", BASE_DIR / "data"))
DATASET_DIR = DATA_DIR / "datasets"
MODEL_DIR = DATA_DIR / "models"

DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{DATA_DIR / 'netsentry.db'}")

CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "CORS_ORIGINS",
        "http://localhost:3000,http://localhost:5173,http://127.0.0.1:5173",
    ).split(",")
    if origin.strip()
]

# Model defaults
DEFAULT_TEST_SIZE = 0.25
DEFAULT_ANOMALY_THRESHOLD = 0.95
RANDOM_STATE = 42
SHAP_SAMPLE_SIZE = 120
MAX_ALERTS = 120


def ensure_dirs() -> None:
    DATASET_DIR.mkdir(parents=True, exist_ok=True)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

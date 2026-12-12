import os
import tempfile

# Isolate every test run from the development database and dataset folder.
os.environ.setdefault("NETSENTRY_DATA_DIR", tempfile.mkdtemp(prefix="netsentry-tests-"))

from app.config import ensure_dirs  # noqa: E402

ensure_dirs()

"""NetSentry AI FastAPI application entry point."""
import logging
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .api import router
from .config import CORS_ORIGINS
from .database import SessionLocal, init_db
from .models import Dataset
from .services.dataset import generate_cicids_like, generate_unsw_like, save_dataset
from .services.bootstrap import seed_demo_datasets


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    seed_demo_datasets()
    yield


app = FastAPI(
    title="NetSentry AI",
    description=(
        "Explainable hybrid network intrusion detection and unknown anomaly "
        "intelligence API."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_origin_regex=r"https://.*\.(vercel\.app|agent37\.app|onrender\.com)",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
logger = logging.getLogger("netsentry")

MAX_REQUEST_BYTES = 100 * 1024 * 1024  # 100 MB dataset upload limit


@app.middleware("http")
async def production_guard(request: Request, call_next):
    """Request IDs, upload limits, security headers and access logging."""
    request_id = request.headers.get("x-request-id") or uuid.uuid4().hex[:12]
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_REQUEST_BYTES:
        return JSONResponse(
            {"detail": "Upload is too large. The maximum size is 100 MB."},
            status_code=413,
            headers={"X-Request-ID": request_id},
        )
    started = time.perf_counter()
    try:
        response = await call_next(request)
    except Exception:
        logger.exception("Unhandled error request_id=%s path=%s", request_id, request.url.path)
        raise
    elapsed_ms = (time.perf_counter() - started) * 1000
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    if not request.url.path.startswith("/api/health"):
        logger.info(
            "%s %s %s %.1fms request_id=%s",
            request.method, request.url.path, response.status_code, elapsed_ms, request_id,
        )
    return response


@app.get("/")
def root() -> dict[str, str]:
    return {"name": "NetSentry AI", "docs": "/docs", "health": "/api/health"}

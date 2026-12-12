"""NetSentry AI FastAPI application entry point."""
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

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


@app.get("/")
def root() -> dict[str, str]:
    return {"name": "NetSentry AI", "docs": "/docs", "health": "/api/health"}

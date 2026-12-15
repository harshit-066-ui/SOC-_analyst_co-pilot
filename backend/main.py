"""Cyber Defense Harness — L1 -> L2 -> Part 2 -> L3 API + Evaluation Lab."""

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from l1.api.ingestion_routes import router as l1_router
from l2.api.enrichment_routes import router as l2_router
from l3.api.analysis_routes import router as l3_router
from part2.api.assessment_routes import router as part2_router
from pipeline.routes import router as pipeline_router
from evaluation.routes import router as eval_router
from intel.routes import router as intel_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan.

    External-intelligence background synchronisation is opt-in
    (INTEL_SYNC_ON_STARTUP, default off) and runs on a daemon thread,
    fully independent of request/event processing.  When disabled,
    startup performs no intelligence-related network activity at all.
    """
    from intel.config import INTEL_SYNC_INTERVAL_SECONDS, INTEL_SYNC_ON_STARTUP

    if INTEL_SYNC_ON_STARTUP:
        from intel.sync import start_background_sync

        start_background_sync(interval_seconds=INTEL_SYNC_INTERVAL_SECONDS)
    yield


app = FastAPI(
    title="Cyber Defense Harness — L1, L2, Part 2 & L3",
    description=(
        "Event Collection, Normalization, Enrichment, Rules & Risk Assessment, "
        "LLM Reasoning, Judge & XAI — with Evaluation Lab"
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(l1_router)
app.include_router(l2_router)
app.include_router(part2_router)
app.include_router(l3_router)
app.include_router(pipeline_router)
app.include_router(eval_router)
app.include_router(intel_router)

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")


@app.get("/")
async def root():
    index = FRONTEND_DIR / "index.html"
    if index.exists():
        return FileResponse(index)
    return {"message": "L1 API running. Place frontend at backend/../frontend/index.html"}


@app.get("/eval-lab")
async def eval_lab():
    """Serve the Evaluation Lab frontend page."""
    page = FRONTEND_DIR / "eval_lab.html"
    if page.exists():
        return FileResponse(page)
    return {"message": "Evaluation Lab frontend not found at frontend/eval_lab.html"}


@app.get("/health")
async def health():
    return {"status": "ok", "modules": ["L1", "L2", "Part2", "L3", "EvaluationLab"]}

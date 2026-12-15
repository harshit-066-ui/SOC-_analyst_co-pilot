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
from sigma_engine.routes import router as sigma_router
from contentmgr.routes import router as content_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan.

    - Sigma rules are loaded once from the local repository (fast,
      local files only) and cached for reuse; failures degrade to
      "no Sigma rules" without affecting anything else.
    - External-intelligence background synchronisation starts
      automatically (INTEL_SYNC_ON_STARTUP, default on) on a daemon
      thread, reusing a fresh cache when available, fully independent
      of request/event processing.  An explicit
      INTEL_SYNC_ON_STARTUP=false in the environment opts out.
    """
    try:
        from sigma_engine.engine import get_sigma_engine

        get_sigma_engine().ensure_loaded()
    except Exception:
        pass  # Sigma is additive only — never block startup

    from intel.config import INTEL_SYNC_INTERVAL_SECONDS, INTEL_SYNC_ON_STARTUP

    if INTEL_SYNC_ON_STARTUP:
        from intel.sync import start_background_sync

        start_background_sync(interval_seconds=INTEL_SYNC_INTERVAL_SECONDS)

    # Optional (default off): kick off a SigmaHQ content sync in the
    # background at startup.  Manual sync remains available anytime via
    # POST /api/content/sync/sigmahq — downloads never block startup.
    import os as _os

    if _os.getenv("CONTENT_SIGMAHQ_SYNC_ON_STARTUP", "").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    ):
        from contentmgr.manager import start_sigmahq_sync_once

        start_sigmahq_sync_once()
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
app.include_router(sigma_router)
app.include_router(content_router)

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

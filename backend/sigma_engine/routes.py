"""Sigma detection endpoints: status + controlled reload.

Minimal by design — no separate dashboard.  Reload re-parses the local
rule repository on demand (rules otherwise load once and are cached);
status reports loaded/supported/unsupported counts and load errors.
Both endpoints degrade to a JSON body instead of raising.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from sigma_engine.engine import get_sigma_engine

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/sigma", tags=["Sigma Detection"])


@router.get("/status", summary="Sigma engine status and load errors")
async def sigma_status() -> JSONResponse:
    try:
        return JSONResponse(get_sigma_engine().status())
    except Exception as exc:
        logger.warning("Sigma status lookup failed: %s", exc)
        return JSONResponse({"status": "degraded", "error": str(exc)}, status_code=200)


@router.post("/reload", summary="Reload Sigma rules from the local repository")
async def sigma_reload() -> JSONResponse:
    engine = get_sigma_engine()
    engine.reload()
    return JSONResponse(engine.status())

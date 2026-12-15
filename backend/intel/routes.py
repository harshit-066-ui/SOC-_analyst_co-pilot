"""External intelligence endpoints (status + manual sync trigger).

Deliberately minimal: synchronisation is background-only, so POST /sync
starts a daemon thread and returns immediately; clients poll GET /status
for cache counts and operational counters.  Neither endpoint participates
in event processing, and both degrade to a JSON error body instead of
raising into the application.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from intel import cache, config, stats
from intel.sync import is_sync_running, start_sync_once

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/intel", tags=["External Intelligence"])


@router.get("/status", summary="External intelligence cache and counter status")
async def intel_status() -> JSONResponse:
    try:
        return JSONResponse(
            {
                "enabled": config.INTEL_ENABLED,
                "sync_running": is_sync_running(),
                "sync_on_startup": config.INTEL_SYNC_ON_STARTUP,
                "cache": {
                    store: cache.get_meta(store) for store in cache.STORES
                },
                "counters": stats.snapshot_counters(),
            }
        )
    except Exception as exc:
        logger.warning("Intelligence status lookup failed: %s", exc)
        return JSONResponse(
            {"enabled": config.INTEL_ENABLED, "status": "degraded", "error": str(exc)},
            status_code=200,
        )


@router.post("/sync", summary="Start background intelligence synchronisation")
async def intel_sync() -> JSONResponse:
    started = start_sync_once()
    return JSONResponse(
        {
            "started": started,
            "already_running": not started,
            "detail": (
                "Synchronisation started in the background; poll GET /api/intel/status."
                if started
                else "A synchronisation is already running."
            ),
        },
        status_code=202,
    )

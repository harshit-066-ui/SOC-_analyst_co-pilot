"""Content-manager endpoints: status, rule review, sync, RAG indexing.

All mutating actions are analyst-driven and validated against the
manifest state machine; nothing downloaded is ever activated without
explicit approval + activation through these endpoints.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from contentmgr import manager, store

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/content", tags=["Detection Content Manager"])


@router.get("/status", summary="Threat-intelligence and content status")
async def content_status() -> JSONResponse:
    try:
        result = manager.content_status()
        result["sigmahq_sync_running"] = manager.is_sync_running()
        return JSONResponse(result)
    except Exception as exc:
        logger.warning("Content status lookup failed: %s", exc)
        return JSONResponse({"status": "degraded", "error": str(exc)}, status_code=200)


@router.get("/rules", summary="List external Sigma rules (paginated)")
async def list_rules(
    status: str | None = None,
    q: str | None = None,
    limit: int = 25,
    offset: int = 0,
) -> JSONResponse:
    total, items = store.list_rules(status=status, query=q, limit=limit, offset=offset)
    return JSONResponse({"total": total, "limit": limit, "offset": offset, "items": items})


@router.post("/sync/sigmahq", summary="Start SigmaHQ synchronisation (background)")
async def sync_sigmahq_endpoint() -> JSONResponse:
    started = manager.start_sigmahq_sync_once()
    return JSONResponse(
        {
            "started": started,
            "already_running": not started,
            "detail": (
                "SigmaHQ synchronisation started in the background; poll GET /api/content/status."
                if started
                else "A SigmaHQ synchronisation is already running."
            ),
        },
        status_code=202,
    )


@router.post("/rules/action", summary="Approve / activate / disable / reject a rule")
async def rule_action(key: str, action: str) -> JSONResponse:
    try:
        entry = manager.apply_action(key, action)
        return JSONResponse(entry)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


@router.post("/index-rag", summary="Index synchronized intelligence into RAG")
async def index_rag() -> JSONResponse:
    try:
        written = manager.index_intelligence_into_rag()
        return JSONResponse({"indexed_documents": written})
    except Exception as exc:
        logger.warning("RAG intelligence indexing failed: %s", exc)
        return JSONResponse({"error": str(exc)}, status_code=500)

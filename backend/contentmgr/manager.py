"""Threat-intelligence & detection-content manager (orchestration).

Aggregates the existing intelligence/sigma subsystems behind one status
surface and owns the analyst approval workflow for external Sigma rules.
Synchronisation itself reuses ``intel.sync`` (MITRE/KEV) and
``contentmgr.sigma_sync`` (SigmaHQ); this module adds no duplicate
clients, caches, or parsers.
"""

from __future__ import annotations

import logging
import threading
from typing import Any

from contentmgr import store
from contentmgr.sigma_sync import sync_sigmahq

logger = logging.getLogger(__name__)

_THREAD_LOCK = threading.Lock()
_SYNC_THREAD: threading.Thread | None = None


def _reload_sigma_engine() -> None:
    try:
        from sigma_engine.engine import get_sigma_engine

        get_sigma_engine().reload()
    except Exception as exc:
        logger.warning("Sigma engine reload after content change failed: %s", exc)


def content_status() -> dict[str, Any]:
    """Aggregated status across SigmaHQ content, intel caches, Sigma, RAG."""
    status: dict[str, Any] = {"sigmahq": store.status_summary()}

    try:
        from intel import cache as intel_cache
        from intel.stats import snapshot_counters

        status["intelligence"] = {
            "enabled": True,
            "cache": {name: intel_cache.get_meta(name) for name in intel_cache.STORES},
            "counters": snapshot_counters(),
        }
    except Exception as exc:
        status["intelligence"] = {"status": "degraded", "error": str(exc)}

    try:
        from sigma_engine.engine import get_sigma_engine

        status["sigma_engine"] = get_sigma_engine().status()
    except Exception as exc:
        status["sigma_engine"] = {"status": "degraded", "error": str(exc)}

    try:
        from vectorstore.documents import intel_documents

        status["rag_indexable_documents"] = len(intel_documents())
    except Exception:
        status["rag_indexable_documents"] = 0

    return status


def is_sync_running() -> bool:
    with _THREAD_LOCK:
        return _SYNC_THREAD is not None and _SYNC_THREAD.is_alive()


def start_sigmahq_sync_once() -> bool:
    """Start a one-off SigmaHQ synchronisation on a daemon thread."""
    global _SYNC_THREAD
    with _THREAD_LOCK:
        if _SYNC_THREAD is not None and _SYNC_THREAD.is_alive():
            return False
        _SYNC_THREAD = threading.Thread(
            target=_sync_and_reload,
            name="contentmgr-sigmahq-sync",
            daemon=True,
        )
        _SYNC_THREAD.start()
        return True


def _sync_and_reload() -> None:
    try:
        summary = sync_sigmahq()
        if summary.get("active_removed"):
            _reload_sigma_engine()
    except Exception as exc:  # thread must never die loudly
        logger.warning("SigmaHQ sync thread failed unexpectedly: %s", exc)


def apply_action(key: str, action: str) -> dict[str, Any]:
    """Analyst workflow: approve / activate / disable / reject.

    Activation copies the staged candidate into the engine's active
    external directory and reloads the engine; disabling/rejecting
    removes any active copy first.  Raises ValueError on invalid
    transitions (surfaced as HTTP 400 by the routes layer).
    """
    entry = store.transition(key, action)
    if action == "activate":
        store.write_active_from_candidate(key)
        _reload_sigma_engine()
    elif action in ("disable", "reject"):
        store.remove_active(key)
        _reload_sigma_engine()
    logger.info("Content rule %s -> %s (%s)", key, entry.get("status"), action)
    return entry


def index_intelligence_into_rag() -> int:
    """Upsert synchronized intelligence documents into the vector store.

    Idempotent (deterministic document IDs): re-running updates the same
    Qdrant points.  Documents are embedded in chunks by the existing
    store.  Returns the number of documents indexed this call.
    """
    from vectorstore.documents import intel_documents
    from vectorstore.store import get_knowledge_store

    documents = intel_documents()
    if not documents:
        return 0
    store_qdrant = get_knowledge_store()
    written = 0
    chunk_size = 64
    for start in range(0, len(documents), chunk_size):
        written += store_qdrant.upsert_documents(
            documents[start : start + chunk_size]
        )
    logger.info("Indexed %d intelligence documents into RAG store", written)
    return written

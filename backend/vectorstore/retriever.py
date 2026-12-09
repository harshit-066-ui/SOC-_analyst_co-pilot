"""Retrieval entrypoint for the future LLM stage.

    SecurityAssessment -> assessment_to_text -> KnowledgeStore.search

Nothing here builds prompts or calls an LLM; it only returns the knowledge a
rule finding should be reasoned about with.
"""

from __future__ import annotations

import logging
from typing import Any

from embeddings import alert_to_text, assessment_to_text
from part2.models.security_alert import SecurityAlert
from part2.models.security_assessment import SecurityAssessment
from vectorstore.store import get_knowledge_store

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Execution-time measurement (BGE-M3 embedding + Qdrant search latency).
# Accumulated per retrieval call so the performance report can attribute
# real RAG time to batches and to the pipeline component breakdown.
# ---------------------------------------------------------------------------

RAG_TIMINGS: list[float] = []


def reset_rag_timings() -> None:
    """Clear the accumulated RAG timings (start of a new measurement)."""
    RAG_TIMINGS.clear()


def consume_rag_timings() -> float:
    """Return the sum of RAG timings since the last reset, then clear."""
    total = sum(RAG_TIMINGS)
    RAG_TIMINGS.clear()
    return total


def retrieve_for_text(
    text: str,
    top_k: int | None = None,
    filters: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Knowledge relevant to a free-form security query."""

    import time as _time

    _start = _time.perf_counter()
    try:
        return get_knowledge_store().search(text, top_k=top_k, filters=filters)
    except Exception as exc:
        logger.warning("Vector retrieval failed for text query: %s", exc)
        return []
    finally:
        RAG_TIMINGS.append(_time.perf_counter() - _start)


def retrieve_for_alert(
    alert: SecurityAlert,
    top_k: int | None = None,
    filters: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Knowledge relevant to a Part 2 rule finding."""

    return retrieve_for_text(alert_to_text(alert), top_k=top_k, filters=filters)


def retrieve_for_assessment(
    assessment: SecurityAssessment,
    top_k: int | None = None,
    filters: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Knowledge relevant to a Part 2 security assessment."""

    return retrieve_for_text(
        assessment_to_text(assessment), top_k=top_k, filters=filters
    )

"""Configuration for the lightweight Knowledge Graph / GraphRAG module.

All values are environment-driven with sensible defaults.  Nothing here
requires new dependencies — pure Python standard library only.
"""

from __future__ import annotations

import os


def _bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default


class KGConfig:
    """Runtime configuration for the Knowledge Graph."""

    # Master switch.  When False, graph construction and retrieval are
    # skipped entirely and the pipeline behaves exactly as before.
    enabled: bool = _bool("KG_ENABLED", True)

    # --- Construction bounds -------------------------------------------
    max_nodes: int = _int("KG_MAX_NODES", 500)
    """Maximum distinct nodes per graph build.  Prevents runaway memory
    on very large event batches."""

    max_relationships: int = _int("KG_MAX_RELATIONSHIPS", 1000)
    """Maximum distinct relationships per graph build."""

    # --- Retrieval bounds ----------------------------------------------
    max_traversal_depth: int = _int("KG_MAX_TRAVERSAL_DEPTH", 2)
    """Maximum BFS hops from the alert's event nodes."""

    max_returned_nodes: int = _int("KG_MAX_RETURNED_NODES", 50)
    """Maximum node descriptors included in the LLM prompt context."""

    max_returned_relationships: int = _int(
        "KG_MAX_RETURNED_RELATIONSHIPS", 100
    )
    """Maximum relationship descriptors included in the LLM prompt context."""

    max_context_chars: int = _int("KG_MAX_CONTEXT_CHARS", 2000)
    """Maximum characters of graph context appended to the LLM prompt."""

    # --- Node/relationship limits per alert ----------------------------
    max_entities_per_event: int = _int("KG_MAX_ENTITIES_PER_EVENT", 20)
    """Cap on entity nodes extracted from a single event, preventing a
    single bloated event from dominating the graph."""

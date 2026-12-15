"""Operational counters for external-intelligence activity.

Follows the existing measurement pattern in this codebase
(``l2.enricher.ENTITY_TIMINGS``, ``vectorstore.retriever.RAG_TIMINGS``):
module-level accumulators with snapshot/reset helpers, here extended to
counts so the Evaluation Lab's Benchmark Section C can take before/after
snapshots per configuration.  Counters are process-local and monotonic;
a snapshot delta is therefore an exact count for the measured window.

Local cache lookups are counted separately from external API requests and
are never reported as API requests.
"""

from __future__ import annotations

import threading

_LOCK = threading.Lock()

_COUNTER_KEYS = (
    "requests_mitre_background",
    "requests_mitre_live",
    "requests_nvd_background",
    "requests_nvd_live",
    "requests_cisa_background",
    "requests_cisa_live",
    "cache_lookups",
    "cache_hits",
    "api_failures",
)

_TIME_KEYS = (
    "cache_lookup_time_ms",
    "live_lookup_time_ms",
    "sync_time_ms",
)

_SOURCES = ("mitre", "nvd", "cisa")

_COUNTS: dict[str, int] = {key: 0 for key in _COUNTER_KEYS}
_TIMES_MS: dict[str, float] = {key: 0.0 for key in _TIME_KEYS}
_FAILURES_BY_SOURCE: dict[str, int] = {source: 0 for source in _SOURCES}


def record_request(source: str, kind: str) -> None:
    """Count one actual outbound HTTP request attempt.

    ``source`` is one of ``mitre`` / ``nvd`` / ``cisa``; ``kind`` is
    ``background`` (synchronisation) or ``live`` (during event processing).
    """
    key = f"requests_{source}_{kind}"
    with _LOCK:
        if key in _COUNTS:
            _COUNTS[key] += 1


def record_cache_lookup(hit: bool, elapsed_ms: float) -> None:
    """Count one local-cache lookup and accumulate its measured time."""
    with _LOCK:
        _COUNTS["cache_lookups"] += 1
        if hit:
            _COUNTS["cache_hits"] += 1
        _TIMES_MS["cache_lookup_time_ms"] += max(0.0, float(elapsed_ms))


def record_live_lookup(elapsed_ms: float) -> None:
    """Accumulate measured time spent in live external lookups."""
    with _LOCK:
        _TIMES_MS["live_lookup_time_ms"] += max(0.0, float(elapsed_ms))


def record_sync_duration(elapsed_ms: float) -> None:
    """Accumulate measured background-synchronisation duration."""
    with _LOCK:
        _TIMES_MS["sync_time_ms"] += max(0.0, float(elapsed_ms))


def record_api_failure(source: str) -> None:
    """Count one failed external API request (per source and in total)."""
    with _LOCK:
        _COUNTS["api_failures"] += 1
        if source in _FAILURES_BY_SOURCE:
            _FAILURES_BY_SOURCE[source] += 1


def snapshot_counters() -> dict:
    """Return a copy of all counters (counts, times, per-source failures)."""
    with _LOCK:
        snapshot: dict = dict(_COUNTS)
        snapshot.update(_TIMES_MS)
        snapshot["api_failures_by_source"] = dict(_FAILURES_BY_SOURCE)
        return snapshot

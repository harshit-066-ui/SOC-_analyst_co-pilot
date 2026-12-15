"""Background synchronisation of MITRE ATT&CK and CISA KEV intelligence.

Synchronisation runs on a daemon thread, independent of event processing:
it downloads each source once, parses/validates the payload, and upserts
changed records into the local JSON cache.  A failed or invalid sync
leaves previously cached intelligence untouched.  NVD is intentionally
*not* bulk-synchronised here — it is fetched selectively per CVE by
``intel.service`` (cache-first), per the performance requirements.

The ATT&CK STIX bundle is a single ~50 MB document with no delta API, so
"incremental" here means record-level upsert: unchanged records are kept
as-is and only added/updated counts are reported.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any

from intel import cache, config, stats
from intel.clients import IntelAPIError, fetch_json
from intel.parsers import parse_kev_catalog, parse_mitre_bundle

logger = logging.getLogger(__name__)

_THREAD_LOCK = threading.Lock()
_SYNC_THREAD: threading.Thread | None = None


def _failed(source: str, exc: Exception, elapsed_ms: float) -> dict[str, Any]:
    logger.warning("Intelligence sync failed for %s: %s (elapsed %.1f ms)", source, exc, elapsed_ms)
    stats.record_sync_duration(elapsed_ms)
    return {
        "source": source,
        "status": "failed",
        "error": str(exc),
        "duration_ms": round(elapsed_ms, 2),
        "added": 0,
        "updated": 0,
        "unchanged": 0,
    }


def sync_mitre() -> dict[str, Any]:
    """Synchronise MITRE ATT&CK techniques/tactics into the local cache."""
    started = time.perf_counter()
    try:
        payload, _elapsed = fetch_json(
            config.MITRE_ATTACK_URL,
            source="mitre",
            kind="background",
            timeout=max(float(config.INTEL_HTTP_TIMEOUT_SECONDS), 120.0),
            max_retries=2,
        )
        techniques, tactics = parse_mitre_bundle(payload)

        now = cache.now_iso()
        for record in techniques.values():
            record["synced_at"] = now
        for record in tactics.values():
            record["synced_at"] = now
        technique_counts = cache.upsert_records(
            "mitre_techniques", techniques, config.MITRE_ATTACK_URL
        )
        tactic_counts = cache.upsert_records(
            "mitre_tactics", tactics, config.MITRE_ATTACK_URL
        )
    except (IntelAPIError, ValueError) as exc:
        return _failed("mitre_attack", exc, (time.perf_counter() - started) * 1000.0)
    except Exception as exc:  # cache-write failures must not kill the thread
        return _failed("mitre_attack", exc, (time.perf_counter() - started) * 1000.0)
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    stats.record_sync_duration(elapsed_ms)
    logger.info(
        "MITRE ATT&CK sync complete | techniques=%s tactics=%s | %.1f ms",
        technique_counts, tactic_counts, elapsed_ms,
    )
    return {
        "source": "mitre_attack",
        "status": "completed",
        "duration_ms": round(elapsed_ms, 2),
        "techniques": technique_counts,
        "tactics": tactic_counts,
    }


def sync_cisa_kev() -> dict[str, Any]:
    """Synchronise the CISA KEV catalog into the local cache."""
    started = time.perf_counter()
    try:
        payload, _elapsed = fetch_json(
            config.CISA_KEV_URL,
            source="cisa",
            kind="background",
            timeout=float(config.INTEL_HTTP_TIMEOUT_SECONDS),
            max_retries=2,
        )
        records = parse_kev_catalog(payload)

        catalog_updated = payload.get("dateReleased") if isinstance(payload, dict) else None
        now = cache.now_iso()
        for record in records.values():
            record["synced_at"] = now
            if catalog_updated and not record.get("source_last_updated"):
                record["source_last_updated"] = catalog_updated
        counts = cache.upsert_records("cisa_kev", records, config.CISA_KEV_URL)
    except (IntelAPIError, ValueError) as exc:
        return _failed("cisa_kev", exc, (time.perf_counter() - started) * 1000.0)
    except Exception as exc:  # cache-write failures must not kill the thread
        return _failed("cisa_kev", exc, (time.perf_counter() - started) * 1000.0)
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    stats.record_sync_duration(elapsed_ms)
    logger.info("CISA KEV sync complete | %s | %.1f ms", counts, elapsed_ms)
    return {
        "source": "cisa_kev",
        "status": "completed",
        "duration_ms": round(elapsed_ms, 2),
        **counts,
    }


def sync_all() -> dict[str, Any]:
    """Synchronise all bulk intelligence sources (MITRE + CISA KEV)."""
    started = time.perf_counter()
    summary = {
        "started_at": cache.now_iso(),
        "mitre_attack": sync_mitre(),
        "cisa_kev": sync_cisa_kev(),
        "duration_ms": round((time.perf_counter() - started) * 1000.0, 2),
        "finished_at": cache.now_iso(),
    }
    logger.info("Intelligence sync finished | %.1f ms", summary["duration_ms"])
    return summary


def is_sync_running() -> bool:
    with _THREAD_LOCK:
        return _SYNC_THREAD is not None and _SYNC_THREAD.is_alive()


def _cache_is_fresh(interval_seconds: float) -> bool:
    """True when both bulk stores were synced within the last interval.

    Reusing a fresh cache avoids unnecessary repeated synchronisation
    (notably the large ATT&CK bundle) on every application restart.
    """
    from datetime import datetime, timezone

    for store in ("mitre_techniques", "cisa_kev"):
        synced_at = cache.get_meta(store).get("synced_at")
        if not synced_at:
            return False
        try:
            parsed = datetime.fromisoformat(str(synced_at).replace("Z", "+00:00"))
        except ValueError:
            return False
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - parsed).total_seconds()
        if age > max(60.0, float(interval_seconds)):
            return False
    return True


def _run_loop(interval_seconds: float) -> None:
    while True:
        try:
            if _cache_is_fresh(interval_seconds):
                logger.info(
                    "Intelligence cache is fresh; reusing it without re-synchronising"
                )
            else:
                sync_all()
        except Exception as exc:  # a sync thread must never die loudly
            logger.warning("Intelligence background sync raised unexpectedly: %s", exc)
        time.sleep(max(60.0, float(interval_seconds)))


def start_background_sync(interval_seconds: float | None = None) -> bool:
    """Start the background sync loop if not already running.

    Returns True if a new thread was started, False if one was already
    running.  The thread is a daemon: it never blocks application exit.
    """
    global _SYNC_THREAD
    with _THREAD_LOCK:
        if _SYNC_THREAD is not None and _SYNC_THREAD.is_alive():
            return False
        interval = (
            float(interval_seconds)
            if interval_seconds is not None
            else float(config.INTEL_SYNC_INTERVAL_SECONDS)
        )
        _SYNC_THREAD = threading.Thread(
            target=_run_loop,
            args=(interval,),
            name="intel-background-sync",
            daemon=True,
        )
        _SYNC_THREAD.start()
        logger.info("Intelligence background sync started (interval %.0fs)", interval)
        return True


def start_sync_once() -> bool:
    """Start a one-off synchronisation on a daemon thread (manual trigger)."""
    global _SYNC_THREAD
    with _THREAD_LOCK:
        if _SYNC_THREAD is not None and _SYNC_THREAD.is_alive():
            return False
        _SYNC_THREAD = threading.Thread(
            target=sync_all,
            name="intel-sync-once",
            daemon=True,
        )
        _SYNC_THREAD.start()
        return True

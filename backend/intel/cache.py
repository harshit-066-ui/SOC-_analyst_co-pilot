"""Local intelligence cache — JSON files under the existing output directory.

Reuses the project's existing file-storage convention (the Evaluation Lab
persists experiments as JSON under ``backend/output/``); no new database is
introduced.  One JSON file per store holds a small provenance envelope plus
a ``records`` mapping keyed by source record identifier::

    {
      "source": "cisa_kev",
      "source_url": "https://www.cisa.gov/.../known_exploited_vulnerabilities.json",
      "synced_at": "2026-12-15T...Z",
      "records": {"CVE-2021-44228": { ...record with provenance... }}
    }

Reads are served from a lazily-loaded in-process index (loaded once from
disk, invalidated only when a synchronisation writes new data), so the
normal event-processing path performs dict lookups only.  Writes happen
exclusively during background synchronisation / selective NVD refresh and
replace the file atomically (temp file + rename), so a failed sync can
never corrupt or delete previously cached intelligence.
"""

from __future__ import annotations

import copy
import json
import logging
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from intel.config import INTEL_CACHE_DIR

logger = logging.getLogger(__name__)

# Store name -> file name inside INTEL_CACHE_DIR.
STORES: dict[str, str] = {
    "mitre_techniques": "mitre_techniques.json",
    "mitre_tactics": "mitre_tactics.json",
    "cisa_kev": "cisa_kev.json",
    "nvd_cves": "nvd_cves.json",
}

# Keys that change on every refresh and must be ignored when deciding
# whether a record actually changed during upsert comparison.
_VOLATILE_KEYS = {"synced_at", "retrieved_at"}

_LOCK = threading.RLock()
_INDEX: dict[str, dict[str, Any]] = {}


def now_iso() -> str:
    """Current UTC timestamp as an ISO-8601 string with ``Z`` suffix."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _path(store: str) -> Path:
    return INTEL_CACHE_DIR / STORES[store]


def _empty_envelope(store: str) -> dict[str, Any]:
    return {"source": store, "source_url": "", "synced_at": None, "records": {}}


def _read_envelope(store: str) -> dict[str, Any]:
    """Read a store file from disk; missing/corrupt files yield an empty
    envelope (never an exception in the processing path)."""
    path = _path(store)
    if not path.exists():
        return _empty_envelope(store)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict) or not isinstance(data.get("records"), dict):
            logger.warning("Intelligence cache store %s is malformed; treating as empty", store)
            return _empty_envelope(store)
        return data
    except Exception as exc:  # unreadable cache must not break processing
        logger.warning("Intelligence cache store %s unreadable (%s); treating as empty", store, exc)
        return _empty_envelope(store)


def get_envelope(store: str) -> dict[str, Any]:
    """Return the (in-memory) envelope for a store, loading from disk once."""
    with _LOCK:
        if store not in _INDEX:
            _INDEX[store] = _read_envelope(store)
        return _INDEX[store]


def get_records(store: str) -> dict[str, Any]:
    """Return the records mapping for a store (read-only; do not mutate)."""
    return get_envelope(store).get("records", {})


def get_meta(store: str) -> dict[str, Any]:
    """Return provenance metadata for a store (counts/timestamps only)."""
    envelope = get_envelope(store)
    return {
        "source": envelope.get("source", store),
        "source_url": envelope.get("source_url", ""),
        "synced_at": envelope.get("synced_at"),
        "record_count": len(envelope.get("records", {})),
    }


def _write_envelope(store: str, envelope: dict[str, Any]) -> None:
    INTEL_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    path = _path(store)
    tmp_path = path.parent / (path.name + ".tmp")
    with open(tmp_path, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(envelope, ensure_ascii=False))
    tmp_path.replace(path)


def save_store(store: str, records: dict[str, Any], source_url: str) -> None:
    """Replace a store's records wholesale (used after a validated sync)."""
    envelope = {
        "source": store,
        "source_url": source_url,
        "synced_at": now_iso(),
        "records": records,
    }
    with _LOCK:
        _write_envelope(store, envelope)
        _INDEX[store] = envelope


def _canonical(record: dict[str, Any]) -> str:
    comparable = {k: v for k, v in record.items() if k not in _VOLATILE_KEYS}
    return json.dumps(comparable, sort_keys=True, ensure_ascii=False, default=str)


def upsert_records(
    store: str,
    new_records: dict[str, Any],
    source_url: str,
) -> dict[str, int]:
    """Merge ``new_records`` into a store, updating only changed records.

    Returns added/updated/unchanged/total counts.  Existing records not
    present in ``new_records`` are retained (a partial or failed sync must
    never delete previously synchronised intelligence).
    """
    with _LOCK:
        envelope = copy.deepcopy(get_envelope(store))
        current: dict[str, Any] = envelope.get("records", {})
        added = updated = unchanged = 0
        for record_id, record in new_records.items():
            existing = current.get(record_id)
            if existing is None:
                current[record_id] = record
                added += 1
            elif _canonical(existing) != _canonical(record):
                current[record_id] = record
                updated += 1
            else:
                unchanged += 1
        envelope["records"] = current
        envelope["source_url"] = source_url or envelope.get("source_url", "")
        envelope["synced_at"] = now_iso()
        _write_envelope(store, envelope)
        _INDEX[store] = envelope
        return {
            "added": added,
            "updated": updated,
            "unchanged": unchanged,
            "total": len(current),
        }


def invalidate(store: str) -> None:
    """Drop the in-memory index for a store (next read reloads from disk)."""
    with _LOCK:
        _INDEX.pop(store, None)

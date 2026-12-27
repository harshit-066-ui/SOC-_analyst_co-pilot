"""Lightweight local MITRE ATT&CK cache.

Provides read-only access to locally cached MITRE ATT&CK technique and
tactic data. Replaces the removed ``intel.cache`` module for MITRE lookups.
No external API calls are made — all data is read from local JSON files.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_CACHE_DIR = Path(__file__).resolve().parent / "output" / "intelligence_cache"


def now_iso() -> str:
    """Current UTC timestamp as an ISO-8601 string with ``Z`` suffix."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _read_json(path: Path) -> dict[str, Any]:
    """Read a JSON file, returning an empty dict on any failure."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            return data
    except Exception as exc:  # noqa: BLE001
        logger.warning("Failed to read %s: %s", path, exc)
    return {}


def get_records(store: str) -> dict[str, Any]:
    """Return the records mapping for a store.

    Parameters
    ----------
    store:
        One of ``"mitre_techniques"``, ``"mitre_tactics"``,
        ``"cisa_kev"``, or ``"nvd_cves"``.

    Returns
    -------
    dict
        The records mapping from the store file, or an empty dict if the
        file does not exist or cannot be read.
    """
    path = _CACHE_DIR / f"{store}.json"
    data = _read_json(path)
    records = data.get("records", {})
    if isinstance(records, dict):
        return records
    return {}


def get_meta(store: str) -> dict[str, Any]:
    """Return provenance metadata for a store."""
    path = _CACHE_DIR / f"{store}.json"
    data = _read_json(path)
    return {
        "source": data.get("source", store),
        "source_url": data.get("source_url", ""),
        "synced_at": data.get("synced_at"),
        "record_count": len(data.get("records", {})),
    }
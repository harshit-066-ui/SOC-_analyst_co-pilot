"""External detection-content manifest store (approval workflow state).

The manifest (runtime state under ``backend/output/content_manager/``,
following the project's existing output-storage convention) tracks every
downloaded SigmaHQ rule by repository path: identity, content hash,
version, validation outcome, provenance, and analyst approval status.
Downloaded rule *content* lives in ``backend/sigma_rules_external/``:
``candidates/`` (validated, not yet active) and ``active/`` (approved +
activated — the only external directory the Sigma engine loads).
Project-authored local rules under ``backend/sigma_rules/`` are never
written by this module.
"""

from __future__ import annotations

import json
import logging
import threading
from pathlib import Path
from typing import Any

import local_intel_cache as intel_cache
from l1.config import OUTPUT_DIR
from sigma_engine.config import SIGMA_EXTERNAL_RULES_DIR

logger = logging.getLogger(__name__)

BACKEND_DIR = Path(__file__).resolve().parent.parent
EXTERNAL_ROOT = BACKEND_DIR / "sigma_rules_external"
CANDIDATES_DIR = EXTERNAL_ROOT / "candidates"
ACTIVE_DIR = SIGMA_EXTERNAL_RULES_DIR
MANIFEST_DIR = OUTPUT_DIR / "content_manager"
MANIFEST_PATH = MANIFEST_DIR / "manifest.json"

STATUSES = (
    "PENDING",
    "VALIDATED",
    "APPROVED",
    "ACTIVE",
    "DISABLED",
    "UNSUPPORTED",
    "REJECTED",
)

# action -> (allowed from-statuses, to-status)
TRANSITIONS: dict[str, tuple[tuple[str, ...], str]] = {
    "approve": (("VALIDATED", "PENDING"), "APPROVED"),
    "activate": (("APPROVED",), "ACTIVE"),
    "disable": (("VALIDATED", "APPROVED", "ACTIVE"), "DISABLED"),
    "reject": (("PENDING", "VALIDATED", "APPROVED"), "REJECTED"),
}

_LOCK = threading.RLock()


def _empty_manifest() -> dict[str, Any]:
    return {"meta": {}, "rules": {}}


def load_manifest() -> dict[str, Any]:
    with _LOCK:
        if not MANIFEST_PATH.exists():
            return _empty_manifest()
        try:
            data = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or not isinstance(data.get("rules"), dict):
                logger.warning("Content manifest malformed; treating as empty")
                return _empty_manifest()
            data.setdefault("meta", {})
            return data
        except Exception as exc:
            logger.warning("Content manifest unreadable (%s); treating as empty", exc)
            return _empty_manifest()


def save_manifest(manifest: dict[str, Any]) -> None:
    with _LOCK:
        MANIFEST_DIR.mkdir(parents=True, exist_ok=True)
        tmp = MANIFEST_PATH.parent / (MANIFEST_PATH.name + ".tmp")
        tmp.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        tmp.replace(MANIFEST_PATH)


def get_entry(key: str) -> dict[str, Any] | None:
    entry = load_manifest().get("rules", {}).get(key)
    return entry if isinstance(entry, dict) else None


def upsert_entry(entry: dict[str, Any]) -> None:
    with _LOCK:
        manifest = load_manifest()
        manifest["rules"][entry["key"]] = entry
        save_manifest(manifest)


def set_last_sync(summary: dict[str, Any]) -> None:
    with _LOCK:
        manifest = load_manifest()
        manifest["meta"]["last_sync"] = summary
        save_manifest(manifest)


def list_rules(
    status: str | None = None,
    query: str | None = None,
    limit: int = 25,
    offset: int = 0,
) -> tuple[int, list[dict[str, Any]]]:
    """Filtered, paginated manifest listing sorted by source path."""
    rules = load_manifest().get("rules", {})
    items = [r for r in rules.values() if isinstance(r, dict)]
    if status:
        items = [r for r in items if r.get("status") == status.upper()]
    if query:
        q = query.strip().lower()
        items = [
            r
            for r in items
            if q in str(r.get("title", "")).lower()
            or q in str(r.get("rule_id", "")).lower()
            or q in str(r.get("key", "")).lower()
        ]
    items.sort(key=lambda r: str(r.get("key", "")))
    total = len(items)
    limit = max(1, min(int(limit), 200))
    offset = max(0, int(offset))
    return total, items[offset : offset + limit]


def status_summary() -> dict[str, Any]:
    manifest = load_manifest()
    rules = manifest.get("rules", {})
    by_status = {status: 0 for status in STATUSES}
    for entry in rules.values():
        if isinstance(entry, dict) and entry.get("status") in by_status:
            by_status[entry["status"]] += 1
    return {
        "manifest_rules": len(rules),
        "by_status": by_status,
        "last_sync": manifest.get("meta", {}).get("last_sync"),
        "candidates_dir": str(CANDIDATES_DIR),
        "active_dir": str(ACTIVE_DIR),
    }


def transition(key: str, action: str) -> dict[str, Any]:
    """Apply an analyst status transition. Raises ValueError if invalid."""
    action = action.strip().lower()
    if action not in TRANSITIONS:
        raise ValueError(f"unknown action '{action}'")
    allowed_from, target = TRANSITIONS[action]
    with _LOCK:
        manifest = load_manifest()
        entry = manifest.get("rules", {}).get(key)
        if entry is None:
            raise ValueError(f"unknown rule key '{key}'")
        current = entry.get("status", "PENDING")
        if current not in allowed_from:
            raise ValueError(
                f"cannot {action} rule in status {current} "
                f"(allowed from: {', '.join(allowed_from)})"
            )
        entry["status"] = target
        stamp = {
            "approve": "approved_at",
            "activate": "activated_at",
            "disable": "disabled_at",
            "reject": "rejected_at",
        }[action]
        entry[stamp] = now_iso()
        entry["updated_at"] = entry[stamp]
        manifest["rules"][key] = entry
        save_manifest(manifest)
        return entry


def candidate_path(key: str) -> Path:
    return CANDIDATES_DIR / key


def active_path(key: str) -> Path:
    return ACTIVE_DIR / key


def write_candidate(key: str, content: bytes) -> None:
    path = candidate_path(key)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)


def remove_candidate(key: str) -> None:
    path = candidate_path(key)
    if path.exists():
        path.unlink()


def write_active_from_candidate(key: str) -> None:
    src = candidate_path(key)
    if not src.exists():
        raise ValueError(f"candidate content missing for rule '{key}'; re-sync required")
    dst = active_path(key)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(src.read_bytes())


def remove_active(key: str) -> None:
    path = active_path(key)
    if path.exists():
        path.unlink()

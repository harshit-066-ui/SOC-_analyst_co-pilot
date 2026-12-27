"""SigmaHQ synchronisation + validation pipeline (runtime only).

Downloads the official SigmaHQ repository archive once per sync,
parses/validates every rule in memory, and records outcomes in the
content manifest.  Downloaded YAML is **data only**: it is parsed with
``yaml.safe_load`` and stored as text — never executed.  Nothing here
runs at import time or during development; synchronisation happens only
when explicitly triggered (endpoint/admin UI) at application runtime.

Validation pipeline per rule:
  parse → engine-support check → field-compatibility check →
  duplicate/conflict detection → status assignment
  (VALIDATED / UNSUPPORTED / REJECTED).  Validated rules are staged as
  candidates but are **not** loaded by the Sigma engine until an
  analyst approves and activates them (see ``contentmgr.manager``).
"""

from __future__ import annotations

import hashlib
import io
import logging
import os
import re
import time
import zipfile
from typing import Any

import httpx

from contentmgr import store
import local_intel_cache as intel_cache
from sigma_engine import loader
from sigma_engine.field_mapper import FIELD_ALIASES

logger = logging.getLogger(__name__)

SIGMAHQ_ARCHIVE_URL = os.getenv(
    "SIGMAHQ_ARCHIVE_URL",
    "https://github.com/SigmaHQ/sigma/archive/refs/heads/master.zip",
)
"""Official SigmaHQ repository archive (single-request download)."""

_SYNC_TIMEOUT = float(os.getenv("CONTENT_SYNC_TIMEOUT_SECONDS", "120") or 120)
_MAX_RULE_BYTES = 1_000_000
_MAX_TOTAL_RULE_BYTES = 64 * 1024 * 1024
_MAX_RULE_FILES = 10_000
_GITHUB_USER_AGENT = "SOC-Analyst-Co-Pilot/content-sync"

# Dotted normalized-event schema fields (in addition to FIELD_ALIASES),
# used for the field-compatibility check.
_SCHEMA_FIELDS = {
    "eventid", "timestamp", "sourceplatform", "sourcetype", "eventtype",
    "action", "message", "severity", "sourceip", "destinationip",
    "sourceport", "destinationport", "hostname", "username",
    "processname", "protocol",
}


def _known_fields() -> set[str]:
    known = set(_SCHEMA_FIELDS) | set(FIELD_ALIASES.keys())
    for candidates in FIELD_ALIASES.values():
        for candidate in candidates:
            known.add(re.sub(r"[^a-z0-9]", "", candidate.lower()))
    return known


def _collect_fields(selection: Any, found: list[str]) -> None:
    if isinstance(selection, dict):
        for field_spec, expected in selection.items():
            base = str(field_spec).split("|")[0].strip()
            if base and base.lower() != "keywords":
                found.append(base)
            _collect_fields(expected, found)
    elif isinstance(selection, list):
        for item in selection:
            _collect_fields(item, found)


def _repo_commit(final_url: str) -> str | None:
    match = re.search(r"/([0-9a-f]{40})(?:/|\.zip|$)", final_url or "")
    return match.group(1) if match else None


def _fetch_archive() -> tuple[bytes, str]:
    """Download the SigmaHQ archive with bounded retries (runtime only)."""
    last_exc: Exception | None = None
    for attempt in range(3):
        try:
            response = httpx.get(
                SIGMAHQ_ARCHIVE_URL,
                headers={"User-Agent": _GITHUB_USER_AGENT},
                timeout=_SYNC_TIMEOUT,
                follow_redirects=True,
            )
            if response.status_code == 429 and attempt < 2:
                retry_after = response.headers.get("Retry-After", "")
                try:
                    wait = min(float(retry_after), 30.0)
                except ValueError:
                    wait = 2.0 * (attempt + 1)
                time.sleep(wait)
                continue
            response.raise_for_status()
            return response.content, str(response.url)
        except httpx.HTTPError as exc:
            last_exc = exc
            if attempt < 2:
                time.sleep(1.0 * (2 ** attempt))
    raise RuntimeError(f"SigmaHQ archive download failed: {last_exc}")


def _iter_rule_entries(archive_bytes: bytes):
    """Yield ``(repo_relative_path, raw_bytes)`` for rules/ YAML entries."""
    total_bytes = 0
    count = 0
    with zipfile.ZipFile(io.BytesIO(archive_bytes)) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename
            if ".." in name.split("/") or name.startswith("/"):
                continue  # traversal guard — never trust archive paths
            parts = name.split("/", 1)
            rel = parts[1] if len(parts) == 2 else name
            if not rel.startswith("rules/"):
                continue
            if not (rel.lower().endswith(".yml") or rel.lower().endswith(".yaml")):
                continue
            if info.file_size > _MAX_RULE_BYTES:
                logger.warning("SigmaHQ rule %s exceeds size cap; skipped", rel)
                continue
            total_bytes += info.file_size
            if total_bytes > _MAX_TOTAL_RULE_BYTES or count >= _MAX_RULE_FILES:
                logger.warning("SigmaHQ sync caps reached; stopping iteration")
                break
            count += 1
            yield rel, zf.read(info)


def _classify(
    raw: bytes,
    rel_path: str,
    *,
    local_rule_ids: set[str],
    manifest_rules: dict[str, Any],
    commit: str | None,
    source_url: str,
) -> dict[str, Any]:
    """Parse + validate one downloaded rule and build its manifest entry."""
    now = intel_cache.now_iso()
    content_hash = hashlib.sha256(raw).hexdigest()
    entry: dict[str, Any] = {
        "key": rel_path,
        "rule_id": None,
        "title": None,
        "description": None,
        "author": None,
        "level": None,
        "tags": [],
        "references": [],
        "logsource": {},
        "category": rel_path.split("/", 1)[0] if "/" in rel_path else "",
        "source_path": rel_path,
        "source_url": source_url,
        "content_hash": content_hash,
        "version": commit,
        "status": "PENDING",
        "validation": {
            "supported": False,
            "unsupported_reasons": [],
            "unknown_fields": [],
            "duplicate_of": None,
            "conflict": False,
            "parse_error": None,
        },
        "fetched_at": now,
        "updated_at": now,
    }

    if not loader.YAML_AVAILABLE or loader.yaml is None:
        entry["status"] = "REJECTED"
        entry["validation"]["parse_error"] = "PyYAML is not available"
        return entry

    try:
        data = loader.yaml.safe_load(raw.decode("utf-8"))
    except Exception as exc:
        entry["status"] = "REJECTED"
        entry["validation"]["parse_error"] = f"YAML parse error: {exc}"
        return entry

    rule, error = loader.parse_rule_data(data, rel_path)
    if error is not None or rule is None:
        entry["status"] = "REJECTED"
        entry["validation"]["parse_error"] = error or "unknown parse error"
        return entry

    entry.update(
        {
            "rule_id": rule.get("id"),
            "title": rule.get("title"),
            "description": rule.get("description"),
            "author": rule.get("author"),
            "level": rule.get("level"),
            "tags": rule.get("tags", []),
            "references": rule.get("references", []),
            "logsource": rule.get("logsource", {}),
        }
    )
    validation = entry["validation"]
    validation["supported"] = bool(rule.get("supported"))
    validation["unsupported_reasons"] = list(rule.get("unsupported_reasons", []))

    # Field-compatibility: fields the mapper cannot resolve.
    used_fields: list[str] = []
    for selection in (rule.get("selections") or {}).values():
        _collect_fields(selection, used_fields)
    known = _known_fields()
    unknown = sorted(
        {
            field
            for field in used_fields
            if re.sub(r"[^a-z0-9]", "", field.lower()) not in known
        }
    )
    validation["unknown_fields"] = unknown

    # Duplicates/conflicts: against local project rules, then manifest.
    rule_id = str(rule.get("id", ""))
    if rule_id in local_rule_ids:
        validation["duplicate_of"] = f"local:{rule_id}"
        entry["status"] = "REJECTED"
        return entry
    for other_key, other in manifest_rules.items():
        if other_key == rel_path or not isinstance(other, dict):
            continue
        if str(other.get("rule_id", "")) == rule_id and other.get("status") in (
            "PENDING",
            "VALIDATED",
            "APPROVED",
            "ACTIVE",
        ):
            validation["duplicate_of"] = other_key
            validation["conflict"] = other.get("content_hash") != content_hash
            entry["status"] = "REJECTED"
            return entry

    if not validation["supported"]:
        entry["status"] = "UNSUPPORTED"
        return entry
    if used_fields and len(unknown) == len(set(used_fields)):
        validation["unsupported_reasons"].append(
            "no selection field is resolvable by the event field mapper"
        )
        entry["status"] = "UNSUPPORTED"
        return entry

    entry["status"] = "VALIDATED"
    return entry


def sync_sigmahq() -> dict[str, Any]:
    """Download, validate, and stage SigmaHQ rules. Never raises."""
    started = time.perf_counter()
    summary: dict[str, Any] = {
        "source": "sigmahq",
        "started_at": intel_cache.now_iso(),
        "status": "failed",
        "duration_ms": 0.0,
        "downloaded": 0,
        "new": 0,
        "updated": 0,
        "unchanged": 0,
        "validated": 0,
        "unsupported": 0,
        "rejected": 0,
        "active_removed": 0,
        "repo_commit": None,
        "error": None,
    }
    try:
        archive_bytes, final_url = _fetch_archive()
        commit = _repo_commit(final_url)
        summary["repo_commit"] = commit

        local_ids = {
            str(r.get("id", ""))
            for r in loader.load_rules().get("rules", [])
            if r.get("id")
        }
        manifest = store.load_manifest()
        manifest_rules: dict[str, Any] = manifest.get("rules", {})

        for rel_path, raw in _iter_rule_entries(archive_bytes):
            summary["downloaded"] += 1
            source_url = (
                f"https://github.com/SigmaHQ/sigma/blob/{commit or 'master'}/{rel_path}"
                if commit
                else f"https://github.com/SigmaHQ/sigma/blob/master/{rel_path}"
            )
            entry = _classify(
                raw,
                rel_path,
                local_rule_ids=local_ids,
                manifest_rules=manifest_rules,
                commit=commit,
                source_url=source_url,
            )
            existing = manifest_rules.get(rel_path)
            if isinstance(existing, dict) and existing.get("content_hash") == entry["content_hash"]:
                # Idempotent re-sync: keep analyst status, refresh provenance.
                entry["status"] = existing.get("status", entry["status"])
                entry["approved_at"] = existing.get("approved_at")
                entry["activated_at"] = existing.get("activated_at")
                summary["unchanged"] += 1
            elif isinstance(existing, dict):
                summary["updated"] += 1
                if existing.get("status") == "ACTIVE":
                    # Changed content must be re-validated/re-approved:
                    # remove the previously active copy immediately.
                    store.remove_active(rel_path)
                    summary["active_removed"] += 1
            else:
                summary["new"] += 1

            if entry["status"] in ("VALIDATED", "APPROVED", "ACTIVE"):
                store.write_candidate(rel_path, raw)
            else:
                store.remove_candidate(rel_path)
                if entry["status"] == "ACTIVE":
                    store.remove_active(rel_path)
                    summary["active_removed"] += 1

            summary[entry["status"].lower()] = (
                summary.get(entry["status"].lower(), 0) + 1
            )
            manifest_rules[rel_path] = entry

        manifest["rules"] = manifest_rules
        summary["status"] = "completed"
        logger.info(
            "SigmaHQ sync complete | downloaded=%d new=%d updated=%d unchanged=%d "
            "validated=%d unsupported=%d rejected=%d",
            summary["downloaded"],
            summary["new"],
            summary["updated"],
            summary["unchanged"],
            summary["validated"],
            summary["unsupported"],
            summary["rejected"],
        )
    except Exception as exc:
        summary["error"] = str(exc)
        logger.warning("SigmaHQ sync failed: %s", exc)

    summary["duration_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
    summary["finished_at"] = intel_cache.now_iso()
    try:
        store.set_last_sync(summary)
    except Exception as exc:  # manifest persistence must not mask the result
        logger.warning("Failed to persist content sync summary: %s", exc)
    return summary

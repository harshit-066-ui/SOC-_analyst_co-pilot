"""ATT&CK tag resolution for Sigma detections: cache → hardcoded → raw.

Reuses the existing external-intelligence MITRE cache
(``intel.cache`` stores ``mitre_techniques`` / ``mitre_tactics``) — no
duplicate client, cache, or synchronisation is introduced here, and no
live MITRE request is ever made during resolution.  Priority:

1. ``mitre_cache`` — metadata from the synchronised ATT&CK cache.
2. ``hardcoded_fallback`` — existing L2 keyword mappings (technique
   names/tactics), then the completed records in
   ``sigma_engine.mitre_fallback`` (tactic IDs, T1071).
3. ``unresolved`` — the raw Sigma identifier with unavailable metadata.

Original Sigma tags/identifiers are always preserved on the result.
"""

from __future__ import annotations

import logging
import re
from typing import Any

import local_intel_cache as intel_cache
from sigma_engine.mitre_fallback import FALLBACK_TACTICS_BY_SLUG, FALLBACK_TECHNIQUES

logger = logging.getLogger(__name__)

_TECHNIQUE_TAG_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)
_TECHNIQUE_SPLIT_RE = re.compile(r"^\s*(T\d{4}(?:\.\d{3})?)\s*(?:[-–:]\s*(.*))?$")


def _slugify_tactic(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.strip().lower()).strip("_")


def _fallback_tactic_by_name(name: str) -> dict | None:
    for record in FALLBACK_TACTICS_BY_SLUG.values():
        if record["name"].lower() == name.strip().lower():
            return record
    return None


def _cache_tactics_by_slug() -> dict[str, dict]:
    index: dict[str, dict] = {}
    try:
        records = intel_cache.get_records("mitre_tactics")
    except Exception:
        return index
    for record in records.values():
        if isinstance(record, dict) and record.get("name"):
            index[_slugify_tactic(str(record["name"]))] = record
    return index


def _cache_tactic_id_by_name(name: str, tactics_by_slug: dict[str, dict]) -> str | None:
    record = tactics_by_slug.get(_slugify_tactic(name))
    if record:
        return record.get("tactic_id")
    fallback = _fallback_tactic_by_name(name)
    return fallback["tactic_id"] if fallback else None


def _existing_hardcoded_technique(technique_id: str) -> dict | None:
    """Find a technique in the existing L2 keyword mappings (unchanged)."""
    try:
        from l2.mapper.mitre_mapper import MAPPINGS
    except Exception:
        return None
    for mapping in MAPPINGS:
        for entry in mapping.get("techniques", []):
            match = _TECHNIQUE_SPLIT_RE.match(str(entry))
            if match and match.group(1).upper() == technique_id:
                tactics = mapping.get("tactics") or []
                tactic_name = str(tactics[0]) if tactics else None
                return {
                    "name": (match.group(2) or "").strip() or None,
                    "tactic_name": tactic_name,
                }
    return None


def _resolve_technique(technique_id: str, tactics_by_slug: dict[str, dict]) -> dict:
    base = {
        "id": technique_id,
        "name": None,
        "description": None,
        "tactic_id": None,
        "tactic_name": None,
        "source_url": None,
        "provenance": "unresolved",
    }

    # 1. Synchronised MITRE cache.
    try:
        cached = intel_cache.get_records("mitre_techniques").get(technique_id)
    except Exception:
        cached = None
    if isinstance(cached, dict) and cached.get("name"):
        tactic_names = cached.get("tactics") or []
        tactic_name = str(tactic_names[0]) if tactic_names else None
        return {
            **base,
            "name": cached.get("name"),
            "description": cached.get("description"),
            "tactic_name": tactic_name,
            "tactic_id": (
                _cache_tactic_id_by_name(tactic_name, tactics_by_slug)
                if tactic_name
                else None
            ),
            "source_url": cached.get("source_url"),
            "provenance": "mitre_cache",
        }

    # 2a. Existing hardcoded keyword mappings.
    existing = _existing_hardcoded_technique(technique_id)
    if existing and existing.get("name"):
        tactic_name = existing.get("tactic_name")
        return {
            **base,
            "name": existing["name"],
            "tactic_name": tactic_name,
            "tactic_id": (
                _cache_tactic_id_by_name(tactic_name, tactics_by_slug)
                if tactic_name
                else None
            ),
            "provenance": "hardcoded_fallback",
        }

    # 2b. Completed fallback records for integrated Sigma rules.
    fallback = FALLBACK_TECHNIQUES.get(technique_id)
    if fallback:
        tactic_name = fallback.get("tactic_name")
        return {
            **base,
            "name": fallback.get("name"),
            "tactic_name": tactic_name,
            "tactic_id": (
                _cache_tactic_id_by_name(tactic_name, tactics_by_slug)
                if tactic_name
                else None
            ),
            "provenance": "hardcoded_fallback",
        }

    # 3. Unresolved — raw identifier preserved, metadata unavailable.
    return base


def _resolve_tactic(slug: str, tactics_by_slug: dict[str, dict]) -> dict:
    base = {
        "id": None,
        "name": None,
        "description": None,
        "source_url": None,
        "provenance": "unresolved",
        "tag": slug,
    }
    cached = tactics_by_slug.get(slug)
    if cached:
        return {
            **base,
            "id": cached.get("tactic_id"),
            "name": cached.get("name"),
            "description": cached.get("description"),
            "source_url": cached.get("source_url"),
            "provenance": "mitre_cache",
        }
    fallback = FALLBACK_TACTICS_BY_SLUG.get(slug)
    if fallback:
        return {
            **base,
            "id": fallback["tactic_id"],
            "name": fallback["name"],
            "provenance": "hardcoded_fallback",
        }
    return base


def resolve_attack_tags(tags: list[str] | None) -> dict[str, Any]:
    """Resolve Sigma ``attack.*`` tags to technique/tactic metadata.

    Returns ``{"techniques": [...], "tactics": [...]}`` deduplicated by
    identifier, each entry carrying its mapping ``provenance``.
    """
    resolved: dict[str, Any] = {"techniques": [], "tactics": []}
    if not tags:
        return resolved

    tactics_by_slug = _cache_tactics_by_slug()
    seen_techniques: set[str] = set()
    seen_tactics: set[str] = set()

    for raw_tag in tags:
        tag = str(raw_tag).strip().lower()
        if not tag.startswith("attack."):
            continue
        slug = tag[len("attack."):]
        if _TECHNIQUE_TAG_RE.match(slug):
            technique_id = slug.upper()
            if technique_id in seen_techniques:
                continue
            seen_techniques.add(technique_id)
            resolved["techniques"].append(
                _resolve_technique(technique_id, tactics_by_slug)
            )
        elif slug:
            if slug in seen_tactics:
                continue
            seen_tactics.add(slug)
            resolved["tactics"].append(_resolve_tactic(slug, tactics_by_slug))

    return resolved

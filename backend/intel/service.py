"""Cache-first external intelligence lookup for event enrichment.

Lookup priority (mandatory): locally cached API-backed intelligence
first, existing hardcoded intelligence retained alongside as fallback.
This module only *adds* context — it never alters existing fields, rule
inputs, or decisions, and it never raises: any failure results in an
``unavailable``/empty contribution while the caller continues with the
existing hardcoded intelligence exactly as before.

Normal-path cost: in-memory dict lookups against lazily loaded JSON
caches, plus — only for an explicit CVE identifier found in the event
whose NVD record is missing/stale — at most one selective live NVD
request per CVE (bounded count, short timeout, rate-limit respecting).
MITRE/KEV are never queried live during event processing.
"""

from __future__ import annotations

import logging
import re
import time
from datetime import datetime, timezone
from typing import Any

from intel import cache, config, stats

logger = logging.getLogger(__name__)

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_TECHNIQUE_RE = re.compile(r"^\s*(T\d{4}(?:\.\d{3})?)")

_MAX_WALK_CHARS = 10_000


def _now_iso() -> str:
    return cache.now_iso()


def _walk_strings(value: Any, budget: list[int]) -> list[str]:
    """Collect string values from nested event data within a size budget."""
    collected: list[str] = []
    if budget[0] <= 0:
        return collected
    if isinstance(value, str):
        budget[0] -= len(value)
        collected.append(value)
    elif isinstance(value, dict):
        for item in value.values():
            collected.extend(_walk_strings(item, budget))
            if budget[0] <= 0:
                break
    elif isinstance(value, (list, tuple)):
        for item in value:
            collected.extend(_walk_strings(item, budget))
            if budget[0] <= 0:
                break
    return collected


def extract_cve_ids(event: dict[str, Any]) -> list[str]:
    """Return CVE identifiers explicitly present in event data (bounded)."""
    if not isinstance(event, dict):
        return []
    budget = [_MAX_WALK_CHARS]
    text = "\n".join(_walk_strings(event, budget))
    found: list[str] = []
    for match in _CVE_RE.findall(text):
        cve_id = match.upper()
        if cve_id not in found:
            found.append(cve_id)
        if len(found) >= max(0, config.INTEL_MAX_CVES_PER_EVENT):
            break
    return found


def extract_technique_ids(technique_names: list[str] | None) -> list[str]:
    """Parse technique IDs (``T1110``) from existing mapping strings.

    Only IDs already produced by the existing keyword mapper (or rules)
    are looked up — no new ATT&CK mapping is inferred here.
    """
    ids: list[str] = []
    for name in technique_names or []:
        match = _TECHNIQUE_RE.match(str(name))
        if match and match.group(1) not in ids:
            ids.append(match.group(1))
    return ids


def _parse_iso(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _is_fresh(record: dict[str, Any]) -> bool:
    retrieved = _parse_iso(record.get("retrieved_at") or record.get("synced_at"))
    if retrieved is None:
        return False
    age_days = (datetime.now(timezone.utc) - retrieved).total_seconds() / 86400.0
    return age_days <= config.INTEL_NVD_CACHE_TTL_DAYS


def _bounded(record: dict[str, Any]) -> dict[str, Any]:
    """Copy a record with long text fields truncated for bounded output."""
    out = dict(record)
    limit = config.INTEL_MAX_DESCRIPTION_CHARS
    for field in ("description", "short_description", "required_action", "detection", "notes"):
        value = out.get(field)
        if isinstance(value, str) and len(value) > limit:
            out[field] = value[:limit]
    return out


def _lookup_nvd(cve_id: str, acc: dict[str, Any]) -> dict[str, Any] | None:
    """Return a cached or freshly fetched NVD record for one CVE.

    Returns ``None`` when NVD has no record (cached tombstone included).
    A stale cached record is returned (flagged) if a refresh fails.
    """
    from intel.clients import IntelAPIError, fetch_nvd_cves
    from intel.parsers import parse_nvd_cve

    nvd_records = cache.get_records("nvd_cves")
    cached = nvd_records.get(cve_id)
    if isinstance(cached, dict) and _is_fresh(cached):
        return None if cached.get("not_found") else cached

    if not config.INTEL_NVD_LIVE_LOOKUP_ENABLED:
        # Cache-only mode: a stale record is still better than nothing.
        return None if (isinstance(cached, dict) and cached.get("not_found")) else cached

    started = time.perf_counter()
    try:
        cves, _elapsed = fetch_nvd_cves(
            {"cveId": cve_id},
            api_key=config.NVD_API_KEY,
            timeout=float(config.INTEL_NVD_HTTP_TIMEOUT_SECONDS),
            max_retries=1,
            max_retry_wait_seconds=10.0,
        )
    except IntelAPIError as exc:
        stats.record_live_lookup((time.perf_counter() - started) * 1000.0)
        acc["api_failures"] += 1
        logger.warning("Live NVD lookup failed for %s (%s); using cache/fallback", cve_id, exc)
        return cached if not (isinstance(cached, dict) and cached.get("not_found")) else None
    stats.record_live_lookup((time.perf_counter() - started) * 1000.0)

    payload = {
        "totalResults": len(cves),
        "vulnerabilities": [{"cve": cve} for cve in cves],
    }
    try:
        record = parse_nvd_cve(payload, cve_id)
    except ValueError as exc:
        acc["api_failures"] += 1
        logger.warning("Invalid NVD response for %s (%s); not caching", cve_id, exc)
        return cached if not (isinstance(cached, dict) and cached.get("not_found")) else None

    now = _now_iso()
    if record is None:
        # Valid "not found" answer — cache a tombstone to avoid repeating
        # the identical request within the TTL window.
        record = {
            "source": "nvd",
            "source_record_id": cve_id,
            "source_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "cve_id": cve_id,
            "not_found": True,
            "retrieved_at": now,
        }
        stored = record
    else:
        record = {**record, "retrieved_at": now}
        stored = record
    try:
        cache.upsert_records("nvd_cves", {cve_id: stored}, config.NVD_API_BASE_URL)
    except Exception as exc:  # caching must never break processing
        logger.warning("Failed to cache NVD record for %s: %s", cve_id, exc)

    return None if record.get("not_found") else record


def lookup_external_intelligence(
    event: dict[str, Any],
    technique_names: list[str] | None = None,
) -> dict[str, Any]:
    """Look up cached external intelligence relevant to one event.

    Combines (deduplicated by source + record ID, provenance preserved):
    MITRE ATT&CK technique metadata for IDs the existing mapper already
    produced, NVD vulnerability records for CVE IDs explicitly present
    in the event, and CISA KEV membership for those CVEs.  Existing
    hardcoded intelligence is untouched and remains available to callers
    regardless of the outcome here.  Never raises.
    """
    result: dict[str, Any] = {
        "status": "unavailable",
        "mitre": [],
        "vulnerabilities": [],
        "known_exploited": [],
        "cve_ids_found": [],
        "sources_used": [],
        "api_failures": 0,
        "cache_status": {
            "mitre_techniques": 0,
            "cisa_kev": 0,
            "nvd_cves": 0,
        },
    }
    if not config.INTEL_ENABLED:
        result["disabled"] = True
        return result

    try:
        started = time.perf_counter()
        acc = {"api_failures": 0}

        # --- MITRE ATT&CK (cache only, by already-mapped technique ID) ---
        mitre_records = cache.get_records("mitre_techniques")
        result["cache_status"]["mitre_techniques"] = len(mitre_records)
        seen: set[tuple[str, str]] = set()
        for technique_id in extract_technique_ids(technique_names):
            record = mitre_records.get(technique_id)
            if isinstance(record, dict):
                key = ("mitre_attack", technique_id)
                if key not in seen:
                    seen.add(key)
                    result["mitre"].append(_bounded(record))
        if result["mitre"]:
            result["sources_used"].append("mitre_attack_cache")
        stats.record_cache_lookup(bool(result["mitre"]), (time.perf_counter() - started) * 1000.0)

        # --- CVE-driven intelligence (KEV cache + selective NVD) ---------
        cve_ids = extract_cve_ids(event)
        result["cve_ids_found"] = cve_ids
        if cve_ids:
            kev_records = cache.get_records("cisa_kev")
            result["cache_status"]["cisa_kev"] = len(kev_records)
            result["cache_status"]["nvd_cves"] = len(cache.get_records("nvd_cves"))
            for cve_id in cve_ids:
                kev = kev_records.get(cve_id)
                if isinstance(kev, dict):
                    key = ("cisa_kev", cve_id)
                    if key not in seen:
                        seen.add(key)
                        result["known_exploited"].append(_bounded(kev))
                        if "cisa_kev_cache" not in result["sources_used"]:
                            result["sources_used"].append("cisa_kev_cache")
                nvd_record = _lookup_nvd(cve_id, acc)
                if isinstance(nvd_record, dict):
                    key = ("nvd", cve_id)
                    if key not in seen:
                        seen.add(key)
                        bounded = _bounded(nvd_record)
                        if isinstance(nvd_record.get("retrieved_at"), str) and not _is_fresh(nvd_record):
                            bounded["stale"] = True
                        result["vulnerabilities"].append(bounded)
                        source_name = "nvd_cache"
                        if "nvd_cache" not in result["sources_used"]:
                            result["sources_used"].append(source_name)

        result["api_failures"] = acc["api_failures"]
        if result["mitre"] or result["vulnerabilities"] or result["known_exploited"]:
            result["status"] = "available"
        elif acc["api_failures"]:
            result["status"] = "partial"
        return result
    except Exception as exc:  # intelligence is additive only — never fatal
        logger.warning("External intelligence lookup failed (%s); continuing without it", exc)
        result["status"] = "unavailable"
        result["error"] = str(exc)
        return result

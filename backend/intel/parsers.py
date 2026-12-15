"""Pure parsers: external payloads -> slim local intelligence records.

Each parser validates the minimum structure it needs and raises
``ValueError`` on malformed/incomplete input.  Callers treat a parse
failure as "do not touch the cache", so invalid external data can never
overwrite valid cached or hardcoded intelligence.  Parsers perform no
I/O and never fabricate missing fields — absent data stays ``None``/``[]``.
"""

from __future__ import annotations

import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

_MAX_DESCRIPTION_CHARS = 8000
_MAX_REFERENCES = 10

_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_TACTIC_ID_RE = re.compile(r"^TA\d{4}$")


def _clean_text(value: Any, max_chars: int = _MAX_DESCRIPTION_CHARS) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    return text[:max_chars] if len(text) > max_chars else text


def _external_ref(obj: dict[str, Any], pattern: re.Pattern[str]) -> dict[str, Any]:
    """Find the ``mitre-attack`` external reference carrying the ATT&CK ID."""
    refs = obj.get("external_references") or []
    fallback: dict[str, Any] = {}
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        external_id = str(ref.get("external_id", "")).strip()
        if not external_id:
            continue
        if ref.get("source_name") == "mitre-attack" and pattern.match(external_id):
            return ref
        if not fallback and pattern.match(external_id):
            fallback = ref
    return fallback


def _reference_urls(obj: dict[str, Any], limit: int = _MAX_REFERENCES) -> list[str]:
    urls: list[str] = []
    for ref in obj.get("external_references") or []:
        if isinstance(ref, dict) and ref.get("url"):
            urls.append(str(ref["url"]))
        if len(urls) >= limit:
            break
    return urls


def parse_mitre_bundle(data: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    """Parse an ATT&CK STIX bundle into technique and tactic record dicts.

    Returns ``(techniques, tactics)`` keyed by ATT&CK ID (``T1059``,
    ``T1059.001``, ``TA0002``).  Revoked/deprecated objects are skipped.
    Raises ``ValueError`` if the payload is not a recognisable bundle.
    """
    if not isinstance(data, dict) or not isinstance(data.get("objects"), list):
        raise ValueError("MITRE ATT&CK payload is not a STIX bundle with an 'objects' list")

    techniques: dict[str, Any] = {}
    tactics: dict[str, Any] = {}

    for obj in data["objects"]:
        if not isinstance(obj, dict):
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        obj_type = obj.get("type")

        if obj_type == "attack-pattern":
            ref = _external_ref(obj, _TECHNIQUE_ID_RE)
            technique_id = str(ref.get("external_id", "")).strip()
            if not technique_id:
                continue
            tactic_names = [
                str(phase.get("phase_name"))
                for phase in (obj.get("kill_chain_phases") or [])
                if isinstance(phase, dict) and phase.get("phase_name")
            ]
            techniques[technique_id] = {
                "source": "mitre_attack",
                "source_record_id": technique_id,
                "source_url": ref.get("url"),
                "source_last_updated": obj.get("modified"),
                "stix_id": obj.get("id"),
                "technique_id": technique_id,
                "name": obj.get("name"),
                "description": _clean_text(obj.get("description")),
                "tactics": tactic_names,
                "platforms": [str(p) for p in (obj.get("x_mitre_platforms") or [])],
                "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique")),
                "detection": _clean_text(obj.get("x_mitre_detection")),
                "references": _reference_urls(obj),
            }

        elif obj_type == "x-mitre-tactic":
            ref = _external_ref(obj, _TACTIC_ID_RE)
            tactic_id = str(ref.get("external_id", "")).strip()
            if not tactic_id:
                continue
            tactics[tactic_id] = {
                "source": "mitre_attack",
                "source_record_id": tactic_id,
                "source_url": ref.get("url"),
                "source_last_updated": obj.get("modified"),
                "stix_id": obj.get("id"),
                "tactic_id": tactic_id,
                "name": obj.get("name"),
                "description": _clean_text(obj.get("description")),
                "references": _reference_urls(obj),
            }

    if not techniques:
        raise ValueError("MITRE ATT&CK bundle contained no usable attack-pattern objects")
    return techniques, tactics


def parse_kev_catalog(data: Any) -> dict[str, Any]:
    """Parse the CISA KEV JSON catalog into records keyed by uppercase CVE ID."""
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise ValueError("CISA KEV payload has no 'vulnerabilities' list")

    records: dict[str, Any] = {}
    for vuln in data["vulnerabilities"]:
        if not isinstance(vuln, dict):
            continue
        cve_id = str(vuln.get("cveID", "")).strip().upper()
        if not cve_id:
            continue
        cwes: list[str] = []
        for cwe in vuln.get("cwes") or []:
            if isinstance(cwe, dict) and cwe.get("id"):
                cwes.append(str(cwe["id"]))
            elif isinstance(cwe, str):
                cwes.append(cwe)
        records[cve_id] = {
            "source": "cisa_kev",
            "source_record_id": cve_id,
            "source_url": f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={cve_id}",
            "source_last_updated": None,  # catalog-level dateReleased is kept by the caller
            "cve_id": cve_id,
            "vendor_project": vuln.get("vendorProject"),
            "product": vuln.get("product"),
            "vulnerability_name": vuln.get("vulnerabilityName"),
            "short_description": _clean_text(vuln.get("shortDescription")),
            "required_action": _clean_text(vuln.get("requiredAction")),
            "due_date": vuln.get("dueDate"),
            "date_added": vuln.get("dateAdded"),
            "known_ransomware_campaign_use": vuln.get("knownRansomwareCampaignUse"),
            "notes": _clean_text(vuln.get("notes")),
            "cwes": cwes[:10],
        }

    if not records:
        raise ValueError("CISA KEV catalog contained no usable vulnerability records")
    return records


def parse_nvd_cve(data: Any, cve_id: str) -> dict[str, Any] | None:
    """Parse one NVD API 2.0 response for ``cve_id``.

    Returns the slim record, or ``None`` when NVD legitimately has no
    result for the ID (``totalResults == 0``).  Raises ``ValueError`` on
    malformed payloads or an ID mismatch, so callers never cache garbage.
    """
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise ValueError("NVD payload has no 'vulnerabilities' list")

    wanted = cve_id.strip().upper()
    entry: dict[str, Any] | None = None
    for item in data["vulnerabilities"]:
        if isinstance(item, dict) and isinstance(item.get("cve"), dict):
            if str(item["cve"].get("id", "")).upper() == wanted:
                entry = item["cve"]
                break
    if entry is None:
        if data.get("totalResults") in (0, "0") or not data["vulnerabilities"]:
            return None
        raise ValueError(f"NVD response did not contain requested CVE {wanted}")

    description = None
    for desc in entry.get("descriptions") or []:
        if isinstance(desc, dict) and desc.get("lang") == "en":
            description = _clean_text(desc.get("value"))
            break

    cvss_score = cvss_severity = cvss_vector = cvss_version = None
    metrics = entry.get("metrics") or {}
    for key, version in (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        candidates = metrics.get(key) or []
        if not candidates:
            continue
        chosen = next(
            (c for c in candidates if isinstance(c, dict) and c.get("type") == "Primary"),
            candidates[0] if isinstance(candidates[0], dict) else None,
        )
        if not chosen:
            continue
        cvss_data = chosen.get("cvssData") or {}
        cvss_score = cvss_data.get("baseScore")
        cvss_severity = cvss_data.get("baseSeverity") or chosen.get("baseSeverity")
        cvss_vector = cvss_data.get("vectorString")
        cvss_version = version
        break

    affected: list[str] = []
    for config in entry.get("configurations") or []:
        if not isinstance(config, dict):
            continue
        for node in config.get("nodes") or []:
            if not isinstance(node, dict):
                continue
            for match in node.get("cpeMatch") or []:
                if isinstance(match, dict) and match.get("criteria"):
                    criteria = str(match["criteria"])
                    if criteria not in affected:
                        affected.append(criteria)
            if len(affected) >= _MAX_REFERENCES:
                break

    cwes: list[str] = []
    for weakness in entry.get("weaknesses") or []:
        if not isinstance(weakness, dict):
            continue
        for desc in weakness.get("description") or []:
            if isinstance(desc, dict) and desc.get("value"):
                value = str(desc["value"])
                if value not in cwes:
                    cwes.append(value)

    references = [
        str(ref["url"])
        for ref in (entry.get("references") or [])
        if isinstance(ref, dict) and ref.get("url")
    ][:_MAX_REFERENCES]

    return {
        "source": "nvd",
        "source_record_id": wanted,
        "source_url": f"https://nvd.nist.gov/vuln/detail/{wanted}",
        "source_last_updated": entry.get("lastModified"),
        "cve_id": wanted,
        "description": description,
        "cvss_score": cvss_score,
        "cvss_severity": cvss_severity,
        "cvss_vector": cvss_vector,
        "cvss_version": cvss_version,
        "vuln_status": entry.get("vulnStatus"),
        "published": entry.get("published"),
        "affected_products": affected[:_MAX_REFERENCES],
        "cwes": cwes[:10],
        "references": references,
    }

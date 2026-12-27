"""Knowledge documents available for ingestion.

Two sources, both optional for callers:

* ``seed_documents()`` - the small curated set in
  ``knowledge_config/seed_knowledge.json`` used for validation and local runs.
* ``cti_documents()``  - the curated CTI entries already in ``l2/kb`` reused
  as-is, so keyword retrieval (L2) and semantic retrieval share one corpus.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from l2.kb.cti_knowledge_base import KNOWLEDGE_BASE
from vectorstore.store import KnowledgeDocument

SEED_FILE = Path(__file__).parent / "knowledge_config" / "seed_knowledge.json"


def _to_document(entry: dict[str, Any]) -> KnowledgeDocument:
    """Build a document, keeping unknown keys under ``metadata``."""

    known = {
        field: entry[field]
        for field in KnowledgeDocument.__dataclass_fields__
        if field in entry
    }
    extra = {key: value for key, value in entry.items() if key not in known}
    if extra:
        known.setdefault("metadata", {}).update(extra)
    return KnowledgeDocument(**known)


def seed_documents() -> list[KnowledgeDocument]:
    """The curated seed knowledge set."""

    entries = json.loads(SEED_FILE.read_text())
    return [_to_document(entry) for entry in entries]


_INTEL_TECHNIQUE_CAP = 1000
_INTEL_KEV_CAP = 500
_INTEL_NVD_CAP = 500
_INTEL_SIGMA_CAP = 500
_INTEL_TEXT_CHARS = 500


def intel_documents() -> list[KnowledgeDocument]:
    """Synchronized-intelligence documents (MITRE / KEV / NVD / Sigma).

    Built from the local intel caches and the content manifest — no
    network or embedding work happens here.  Bounded and deduplicated;
    returns ``[]`` when no intelligence has been synchronized yet, in
    which case RAG behaves exactly as before this integration.
    """
    documents: list[KnowledgeDocument] = []
    seen: set[str] = set()

    def _add(doc: KnowledgeDocument) -> None:
        if doc.document_id not in seen and doc.text.strip():
            seen.add(doc.document_id)
            documents.append(doc)

    # --- MITRE ATT&CK techniques (synchronized cache) ---
    try:
        import local_intel_cache as intel_cache

        techniques = intel_cache.get_records("mitre_techniques")
    except Exception:
        techniques = {}
    for technique_id in sorted(techniques)[:_INTEL_TECHNIQUE_CAP]:
        record = techniques[technique_id]
        if not isinstance(record, dict) or not record.get("name"):
            continue
        tactics = record.get("tactics") or []
        text = (
            f"{technique_id} {record['name']}: "
            f"{str(record.get('description') or '')[:_INTEL_TEXT_CHARS]}"
        )
        _add(
            KnowledgeDocument(
                document_id=f"mitre:{technique_id}",
                text=text.strip(),
                source="mitre_attack",
                title=str(record["name"]),
                category="mitre_technique",
                technique_id=technique_id,
                tactic=str(tactics[0]) if tactics else "",
                tags=[str(p) for p in (record.get("platforms") or [])],
                metadata={
                    "provenance": "mitre_cache",
                    "source_url": record.get("source_url") or "",
                },
            )
        )

    # --- CISA KEV (most recently added first, bounded) ---
    try:
        import local_intel_cache as intel_cache

        kev_records = intel_cache.get_records("cisa_kev")
    except Exception:
        kev_records = {}
    kev_sorted = sorted(
        (r for r in kev_records.values() if isinstance(r, dict) and r.get("cve_id")),
        key=lambda r: str(r.get("date_added") or ""),
        reverse=True,
    )[:_INTEL_KEV_CAP]
    for record in kev_sorted:
        cve_id = str(record["cve_id"])
        text = (
            f"{cve_id} {record.get('vulnerability_name') or ''}: "
            f"{str(record.get('short_description') or '')[:_INTEL_TEXT_CHARS]} "
            f"Required action: {record.get('required_action') or 'not specified'}"
        )
        _add(
            KnowledgeDocument(
                document_id=f"kev:{cve_id}",
                text=text.strip(),
                source="cisa_kev",
                title=str(record.get("vulnerability_name") or cve_id),
                category="cisa_kev",
                cve=cve_id,
                metadata={
                    "provenance": "cisa_kev_cache",
                    "source_url": record.get("source_url") or "",
                    "due_date": record.get("due_date") or "",
                    "vendor_project": record.get("vendor_project") or "",
                    "product": record.get("product") or "",
                },
            )
        )

    # --- NVD CVE records actually fetched/cached (selective) ---
    try:
        import local_intel_cache as intel_cache

        nvd_records = intel_cache.get_records("nvd_cves")
    except Exception:
        nvd_records = {}
    for cve_id in sorted(nvd_records)[:_INTEL_NVD_CAP]:
        record = nvd_records[cve_id]
        if not isinstance(record, dict) or record.get("not_found"):
            continue
        text = (
            f"{cve_id}: {str(record.get('description') or '')[:_INTEL_TEXT_CHARS]} "
            f"CVSS: {record.get('cvss_score')} ({record.get('cvss_severity') or 'unknown'})"
        )
        _add(
            KnowledgeDocument(
                document_id=f"nvd:{cve_id}",
                text=text.strip(),
                source="nvd",
                title=cve_id,
                category="nvd_cve",
                cve=cve_id,
                severity=str(record.get("cvss_severity") or ""),
                metadata={
                    "provenance": "nvd_cache",
                    "source_url": record.get("source_url") or "",
                    "cvss_score": record.get("cvss_score"),
                },
            )
        )

    # --- Validated external Sigma rule descriptions/references ---
    try:
        from contentmgr.store import load_manifest

        manifest_rules = load_manifest().get("rules", {})
    except Exception:
        manifest_rules = {}
    sigma_entries = [
        entry
        for entry in manifest_rules.values()
        if isinstance(entry, dict)
        and entry.get("status") in ("VALIDATED", "APPROVED", "ACTIVE")
        and entry.get("rule_id")
    ]
    for entry in sorted(sigma_entries, key=lambda e: str(e.get("key", "")))[
        :_INTEL_SIGMA_CAP
    ]:
        rule_id = str(entry["rule_id"])
        text = (
            f"Sigma rule {entry.get('title') or rule_id}: "
            f"{str(entry.get('description') or '')[:_INTEL_TEXT_CHARS]} "
            f"References: {'; '.join(entry.get('references') or [])}"
        )
        _add(
            KnowledgeDocument(
                document_id=f"sigma-external:{rule_id}",
                text=text.strip(),
                source="sigma_external",
                title=str(entry.get("title") or rule_id),
                category="sigma_rule",
                rule_id=rule_id,
                severity=str(entry.get("level") or ""),
                tags=[str(t) for t in (entry.get("tags") or [])],
                metadata={
                    "provenance": "sigma_external_validated",
                    "source_url": entry.get("source_url") or "",
                    "source_path": entry.get("source_path") or "",
                    "status": entry.get("status") or "",
                },
            )
        )

    return documents


def cti_documents() -> list[KnowledgeDocument]:
    """The L2 curated CTI knowledge base as knowledge documents."""

    return [
        KnowledgeDocument(
            document_id=entry["id"],
            text=entry["content"],
            source="l2_cti_kb",
            category=entry.get("category", ""),
            tags=list(entry.get("tags", [])),
        )
        for entry in KNOWLEDGE_BASE
    ]

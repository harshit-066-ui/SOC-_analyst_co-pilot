"""L2 Enrichment Orchestrator."""

import logging
import time
from typing import Any
from l2.models import ContextEnrichedEvent, EnrichmentMetadata
from l2.extractors.entity_extractor import extract_entities
from l2.context.resolvers import resolve_asset_context, resolve_user_context, resolve_threat_context
from l2.mapper.mitre_mapper import map_to_mitre
from l2.kb.cti_knowledge_base import retrieve_context
from intel.service import lookup_external_intelligence

logger = logging.getLogger(__name__)

# Execution-time measurement for entity extraction (per event, accumulated).
ENTITY_TIMINGS: list[float] = []


def reset_entity_timings() -> None:
    """Clear accumulated entity-extraction timings (start of measurement)."""
    ENTITY_TIMINGS.clear()


def consume_entity_timings() -> float:
    """Return the sum of entity-extraction timings, then clear."""
    total = sum(ENTITY_TIMINGS)
    ENTITY_TIMINGS.clear()
    return total


def enrich_event(normalized_event: dict[str, Any]) -> ContextEnrichedEvent:
    """
    Take a normalized L1 event and produce a ContextEnrichedEvent.
    """
    # 1. Extract Entities (timed for the performance report)
    t0 = time.perf_counter()
    entities = extract_entities(normalized_event)
    ENTITY_TIMINGS.append(time.perf_counter() - t0)
    
    # 2. Resolve Context
    asset_ctx = resolve_asset_context(normalized_event)
    user_ctx = resolve_user_context(normalized_event)
    threat_ctx = resolve_threat_context(entities.ips + entities.domains + entities.hashes)
    
    # 3. MITRE ATT&CK Mapping
    mitre_ctx = map_to_mitre(normalized_event)
    
    # 4. CTI / Knowledge Base Retrieval
    # Build query terms from extracted entities and MITRE mapping
    query_terms = []
    query_terms.extend(entities.ips)
    query_terms.extend(entities.domains)
    query_terms.extend(mitre_ctx.techniques)
    if threat_ctx.threat_family:
        query_terms.append(threat_ctx.threat_family)
        
    retrieved_ctx = retrieve_context(query_terms)

    # 4b. External intelligence (cache-first; additive context only).
    # Locally cached MITRE ATT&CK / NVD / CISA KEV records are looked up
    # by the technique IDs the existing mapper already produced and by
    # CVE IDs explicitly present in the event.  Existing hardcoded
    # intelligence above is retained unchanged as fallback, and any
    # failure here simply yields no external context — enrichment,
    # rules, and risk decisions are never affected.
    external_intelligence: dict[str, Any] = {}
    try:
        external_intelligence = lookup_external_intelligence(
            normalized_event, mitre_ctx.techniques
        )
    except Exception as exc:  # lookup_external_intelligence should not raise
        logger.warning("External intelligence lookup unavailable: %s", exc)
        external_intelligence = {}

    # 5. Build Enriched Event
    sources_used = ["local_asset_db", "local_user_db", "local_threat_db", "mitre_mapper", "curated_kb"]
    for source in external_intelligence.get("sources_used", []):
        if source not in sources_used:
            sources_used.append(source)
    metadata = EnrichmentMetadata(
        schema_version="1.0",
        enrichment_status="success",
        sources_used=sources_used
    )

    return ContextEnrichedEvent(
        event=normalized_event,
        entities=entities,
        asset_context=asset_ctx,
        user_context=user_ctx,
        threat_context=threat_ctx,
        mitre_attack=mitre_ctx,
        retrieved_context=retrieved_ctx,
        enrichment_metadata=metadata,
        external_intelligence=external_intelligence
    )

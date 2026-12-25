"""Adapter: Part 2 ``SecurityAssessment`` -> L3 ``SecurityAssessment``.

Part 2 and L3 were built against two different shapes of the same concept:

* Part 2 emits ``{alert: SecurityAlert, risk: RiskAssessment, evidence, mitre_attack}``
* L3 consumes ``{alert_id, alert, triggering_rule, evidence, event_context,
  mitre, risk, retrieved_cti, timestamp}``

This module performs the translation without modifying either layer. The
enriched events produced by L2 are used, when available, to fill
``event_context`` and ``retrieved_cti`` — the two fields Part 2 does not
carry on its own output contract.
"""

from __future__ import annotations

import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

from l2.models import ContextEnrichedEvent
from l3.models.schemas import (
    AlertInfo,
    EventContext,
    MitreMapping,
    RiskInfo,
    SecurityAssessment as L3SecurityAssessment,
    TriggeringRule,
)
from part2.models.security_assessment import (
    RiskAssessment,
    SecurityAssessment as Part2SecurityAssessment,
)

MAX_CTI_ITEMS = 5

TECHNIQUE_PATTERN = re.compile(r"^\s*(T\d{4}(?:\.\d{3})?)\s*(?:[-–:]\s*(.*))?$")


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _first(*values: Any) -> Any:
    for value in values:
        if value not in (None, "", [], {}):
            return value
    return None


def _as_str(value: Any) -> str | None:
    return None if value in (None, "") else str(value)


def _split_technique(technique: str) -> tuple[str, str]:
    """Split an ``"T1110 - Brute Force"`` style string into id and name."""

    match = TECHNIQUE_PATTERN.match(technique)
    if not match:
        return "", technique.strip()
    return match.group(1), (match.group(2) or "").strip()


def _build_mitre(mitre_attack: dict[str, Any]) -> MitreMapping:
    """Accept both the rule-engine shape and the L2 enrichment shape."""

    technique_id = str(mitre_attack.get("technique_id") or "")
    technique_name = str(mitre_attack.get("technique_name") or "")

    techniques = mitre_attack.get("techniques") or []
    if not technique_id and techniques:
        technique_id, parsed_name = _split_technique(str(techniques[0]))
        technique_name = technique_name or parsed_name

    tactic = str(mitre_attack.get("tactic") or "")
    tactics = mitre_attack.get("tactics") or []
    if not tactic and tactics:
        tactic = str(tactics[0])

    return MitreMapping(
        tactic=tactic,
        technique_id=technique_id,
        technique_name=technique_name,
        sub_technique=_as_str(mitre_attack.get("sub_technique")),
    )


def _build_event_context(
    normalized_event: dict[str, Any],
    asset_context: dict[str, Any],
    user_context: dict[str, Any],
    evidence: list[dict[str, Any]],
) -> EventContext:
    source = _as_dict(normalized_event.get("source"))
    destination = _as_dict(normalized_event.get("destination"))
    user = _as_dict(normalized_event.get("user"))
    process = _as_dict(normalized_event.get("process"))
    network = _as_dict(normalized_event.get("network"))
    first_evidence = evidence[0] if evidence else {}

    return EventContext(
        source_platform=str(
            _first(normalized_event.get("source_platform"), "unknown")
        ),
        event_type=str(
            _first(
                normalized_event.get("event_type"),
                first_evidence.get("event_type"),
                "unknown",
            )
        ),
        source_ip=_as_str(
            _first(source.get("ip"), first_evidence.get("source_ip"))
        ),
        destination_ip=_as_str(
            _first(destination.get("ip"), first_evidence.get("destination_ip"))
        ),
        source_port=_as_str(source.get("port")),
        destination_port=_as_str(destination.get("port")),
        hostname=_as_str(
            _first(
                source.get("hostname"),
                asset_context.get("hostname"),
                asset_context.get("asset_id"),
            )
        ),
        username=_as_str(
            _first(
                user.get("name"),
                user_context.get("username"),
                user_context.get("user_id"),
            )
        ),
        process_name=_as_str(process.get("name")),
        protocol=_as_str(network.get("protocol")),
        action=_as_str(normalized_event.get("action")),
        message=_as_str(
            _first(normalized_event.get("message"), first_evidence.get("message"))
        ),
    )


def _build_risk(risk: RiskAssessment) -> RiskInfo:
    factors = [
        f"{factor.get('factor', 'factor')}: value={factor.get('value')}, "
        f"weight={factor.get('weight')}, "
        f"contribution={factor.get('contribution')}"
        for factor in risk.factors
    ]

    return RiskInfo(
        score=max(0.0, min(100.0, float(risk.score))),
        level=risk.level,
        factors=factors,
    )


def _collect_cti(events: list[ContextEnrichedEvent]) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    seen: set[str] = set()

    for event in events:
        for item in event.retrieved_context:
            key = str(
                _first(item.get("id"), item.get("title"), item)
            )
            if key in seen:
                continue
            seen.add(key)
            collected.append(item)
            if len(collected) >= MAX_CTI_ITEMS:
                return collected

    return collected


def _describe_conditions(triggered_conditions: list[dict[str, Any]]) -> str:
    parts: list[str] = []

    for condition in triggered_conditions:
        if condition.get("type") == "threshold":
            nested = _describe_conditions(condition.get("conditions") or [])
            parts.append(
                f"count({condition.get('group_by', 'events')}) >= "
                f"{condition.get('threshold')} within "
                f"{condition.get('window_minutes')} minute(s)"
                + (f" where {nested}" if nested else "")
            )
            continue

        field = condition.get("field")
        if not field:
            continue
        parts.append(
            f"{field} {condition.get('operator', '==')} {condition.get('expected')}"
        )

    return " AND ".join(parts)


def _threshold_of(triggered_conditions: list[dict[str, Any]]) -> Any:
    for condition in triggered_conditions:
        if condition.get("threshold") is not None:
            return condition["threshold"]
    return None


def _retrieve_vector_cti(
    assessment: Part2SecurityAssessment,
    limit: int = MAX_CTI_ITEMS,
) -> list[dict[str, Any]]:
    """Retrieve semantically grounded knowledge chunks via dense embeddings and Qdrant."""
    try:
        from vectorstore.retriever import retrieve_for_assessment

        hits = retrieve_for_assessment(assessment, top_k=limit)
        results: list[dict[str, Any]] = []
        for hit in hits:
            payload = hit.get("payload", {})
            results.append({
                "id": str(hit.get("id") or ""),
                "score": hit.get("score"),
                "content": hit.get("text") or payload.get("text", ""),
                "source": payload.get("source", "vectorstore"),
                "category": payload.get("category", ""),
                "technique_id": payload.get("technique_id", ""),
                "title": payload.get("title", ""),
            })
        return results
    except Exception as exc:
        logger.warning(
            "Semantic CTI retrieval failed: %s; falling back to L2 CTI", exc
        )
        return []


def to_l3_assessment(
    assessment: Part2SecurityAssessment,
    enriched_events: dict[str, ContextEnrichedEvent] | None = None,
    graph_retriever: Any = None,
    graph_config: Any = None,
) -> L3SecurityAssessment:
    """Translate one Part 2 assessment into the L3 input contract.

    ``graph_retriever`` is an optional :class:`knowledge_graph.retriever.GraphRetriever`.
    When supplied, graph-derived context is fetched for this alert and
    carried through as ``graph_context`` on the L3 assessment.  When
    absent (or when graph support is disabled), ``graph_context`` is an
    empty list — existing callers are unaffected.
    """

    alert = assessment.alert
    lookup = enriched_events or {}
    matched = [lookup[eid] for eid in alert.event_ids if eid in lookup]
    normalized_event = matched[0].event if matched else {}

    # External intelligence (MITRE/NVD/KEV cache records) from the first
    # contributing enriched event — already bounded by the intel service.
    external_intelligence: dict[str, Any] = {}
    for event in matched:
        candidate = getattr(event, "external_intelligence", None) or {}
        if candidate.get("mitre") or candidate.get("vulnerabilities") or candidate.get("known_exploited"):
            external_intelligence = candidate
            break

    # 1. Retrieve semantically grounded knowledge from vector store (BGE-M3 + Qdrant)
    vector_cti = _retrieve_vector_cti(assessment, limit=MAX_CTI_ITEMS)
    keyword_cti = _collect_cti(matched)

    # 2. Combine vector hits with Stage 2 CTI, deduplicating by ID/content
    combined_cti: list[dict[str, Any]] = list(vector_cti)
    seen_keys = {
        str(item.get("id") or item.get("content"))
        for item in combined_cti
        if (item.get("id") or item.get("content"))
    }
    for item in keyword_cti:
        key = str(item.get("id") or item.get("content"))
        if key and key not in seen_keys:
            seen_keys.add(key)
            combined_cti.append(item)
        if len(combined_cti) >= MAX_CTI_ITEMS:
            break

    # 3. Graph context — bounded retrieval from the Knowledge Graph.
    #    Runs only when a retriever is supplied; failures degrade to
    #    empty context and never block the pipeline.
    graph_context: list[dict[str, Any]] = []
    if graph_retriever is not None:
        try:
            graph_result = graph_retriever.retrieve(
                alert_id=alert.alert_id,
                enriched_events=matched,
            )
            if isinstance(graph_result, dict) and not graph_result.get("empty", True):
                graph_context = list(graph_result.get("nodes", []))
                # Also attach relationship descriptors under a separate
                # key so the prompt builder can render them.
                graph_context.append(
                    {
                        "_graph_relationships": list(
                            graph_result.get("relationships", [])
                        ),
                        "_graph_source_events": list(
                            graph_result.get("source_events", [])
                        ),
                    }
                )
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("Graph retrieval failed for alert %s: %s", alert.alert_id, exc)
            graph_context = []

    return L3SecurityAssessment(
        alert_id=alert.alert_id,
        alert=AlertInfo(
            rule_id=alert.rule_id,
            rule_name=alert.rule_name,
            description=_describe_conditions(alert.triggered_conditions),
            severity=alert.severity,
        ),
        triggering_rule=TriggeringRule(
            id=alert.rule_id,
            name=alert.rule_name,
            condition=_describe_conditions(alert.triggered_conditions),
            threshold=_threshold_of(alert.triggered_conditions),
        ),
        evidence=assessment.evidence,
        event_context=_build_event_context(
            normalized_event=normalized_event,
            asset_context=alert.asset_context,
            user_context=alert.user_context,
            evidence=assessment.evidence,
        ),
        mitre=_build_mitre(
            _first(assessment.mitre_attack, alert.mitre_attack) or {}
        ),
        risk=_build_risk(assessment.risk),
        retrieved_cti=combined_cti,
        timestamp=alert.timestamp,
        # Carried through unchanged as separate provenance-tagged evidence
        # sections (prompt builder presents them bounded and labelled).
        sigma_detections=list(getattr(assessment, "sigma_detections", []) or []),
        external_intelligence=external_intelligence,
        graph_context=graph_context,
    )


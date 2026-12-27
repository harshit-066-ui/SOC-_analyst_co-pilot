"""Coverage-aware investigation routing (E5 / research evaluation mode).

Sits AFTER deterministic detection (Part 2 rules + risk + Sigma) and BEFORE
any LLM or RAG client is invoked.  Produces an explicit, machine-readable
routing decision for every event.

Coverage outcomes
-----------------
- ``covered``               — a deterministic rule matched and the available
                              evidence sufficiently supports the assessment.
                              No LLM, no RAG.
- ``partially_covered``     — a rule matched but evidence is incomplete,
                              contradictory or the impact is high enough to
                              warrant contextual investigation.
- ``uncovered_suspicious``  — no rule matched, but suspicious indicators or
                              contextual evidence suggest possible malicious
                              activity.
- ``unclassified``          — no rule matched and evidence is insufficient to
                              establish suspicion.  The event is preserved,
                              never silently discarded, and flagged for
                              monitoring / analyst review.

RAG is independently selective: it is only requested when the investigation
needs cybersecurity knowledge that is not already present in the event,
enrichment or rule findings.

This module reuses the indicator primitives from ``l3.routing`` — routing
logic is not duplicated.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from l3.routing import missing_field_count, suspicious_indicators

# Coverage statuses
COVERED = "covered"
PARTIALLY_COVERED = "partially_covered"
UNCOVERED_SUSPICIOUS = "uncovered_suspicious"
UNCLASSIFIED = "unclassified"


@dataclass
class CoverageDecision:
    """Explicit routing decision produced before LLM/RAG invocation."""

    coverage_status: str
    llm_required: bool
    rag_required: bool
    escalation_reason: str
    matched_rule_ids: list[str] = field(default_factory=list)
    suspicious_indicators: list[str] = field(default_factory=list)
    evidence_gaps: list[str] = field(default_factory=list)
    routing_reason: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "coverage_status": self.coverage_status,
            "llm_required": self.llm_required,
            "rag_required": self.rag_required,
            "escalation_reason": self.escalation_reason,
            "matched_rule_ids": list(self.matched_rule_ids),
            "suspicious_indicators": list(self.suspicious_indicators),
            "evidence_gaps": list(self.evidence_gaps),
            "routing_reason": self.routing_reason,
        }


def _get(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def evidence_gaps_for(enriched: Any) -> list[str]:
    """Deterministic list of missing core fields on an enriched event."""
    gaps: list[str] = []
    event = _get(enriched, "event", {}) or {}
    if not isinstance(event, dict):
        return ["event_context_unavailable"]
    source = event.get("source") if isinstance(event.get("source"), dict) else {}
    destination = (
        event.get("destination") if isinstance(event.get("destination"), dict) else {}
    )
    user = event.get("user") if isinstance(event.get("user"), dict) else {}
    process = event.get("process") if isinstance(event.get("process"), dict) else {}
    network = event.get("network") if isinstance(event.get("network"), dict) else {}
    if not source.get("ip") and not destination.get("ip"):
        gaps.append("no_network_endpoints")
    if not user.get("name") and not process.get("name"):
        gaps.append("no_actor_context")
    if not network.get("protocol") and not event.get("protocol"):
        gaps.append("no_protocol")
    if not event.get("message") and not event.get("raw_message"):
        gaps.append("no_message_content")
    return gaps


def _rule_technique_conflict(assessment: Any) -> bool:
    """True when Sigma techniques disagree with the matched rule's MITRE id."""
    mitre = _get(assessment, "mitre")
    rule_tech = str(_get(mitre, "technique_id", "") or "")
    sigma_ids: set[str] = set()
    for det in _get(assessment, "sigma_detections", []) or []:
        for tech in ((_get(det, "attack", {}) or {}).get("techniques") or []):
            if isinstance(tech, dict) and tech.get("id"):
                sigma_ids.add(str(tech["id"]))
    return bool(rule_tech and sigma_ids and rule_tech not in sigma_ids)


def assess_coverage(
    enriched: Any,
    part2_assessment: Any | None,
    sigma_detections: list[dict[str, Any]] | None = None,
) -> CoverageDecision:
    """Classify one event's deterministic coverage and route it.

    Parameters
    ----------
    enriched:
        L2 ContextEnrichedEvent for the event.
    part2_assessment:
        The Part 2 SecurityAssessment whose ``alert.event_ids`` cover this
        event, or ``None`` when no deterministic rule fired.
    sigma_detections:
        Sigma matches for the event (already evaluated by caller).
    """
    sigma_detections = list(sigma_detections or [])
    indicator_count, indicator_reasons = suspicious_indicators(enriched)
    gaps = evidence_gaps_for(enriched)
    missing_fields = missing_field_count(enriched)

    matched_rule_ids: list[str] = []
    if part2_assessment is not None:
        alert = _get(part2_assessment, "alert")
        rid = _get(alert, "rule_id")
        if rid:
            matched_rule_ids.append(str(rid))

    intel = _get(enriched, "external_intelligence", {}) or {}
    intel_present = bool(
        isinstance(intel, dict)
        and (intel.get("mitre") or intel.get("vulnerabilities") or intel.get("known_exploited"))
    )
    conflict = _rule_technique_conflict(part2_assessment) if part2_assessment else False

    # -- A. COVERED -------------------------------------------------------
    if part2_assessment is not None:
        risk = _get(part2_assessment, "risk")
        risk_score = float(_get(risk, "score", 0.0) or 0.0)
        risk_level = str(_get(risk, "level", "") or "").lower()
        evidence_count = len(_get(part2_assessment, "evidence", []) or [])

        insufficient = (
            evidence_count == 0
            or conflict
            or missing_fields >= 3
            or bool(gaps)
        )
        high_impact = risk_level in ("high", "critical") or risk_score >= 50

        if not insufficient and not high_impact and not intel_present:
            return CoverageDecision(
                coverage_status=COVERED,
                llm_required=False,
                rag_required=False,
                escalation_reason="",
                matched_rule_ids=matched_rule_ids,
                suspicious_indicators=indicator_reasons,
                evidence_gaps=gaps,
                routing_reason=(
                    "deterministic_rule_match_with_sufficient_evidence"
                ),
            )

        # -- B. PARTIALLY COVERED -----------------------------------------
        reasons: list[str] = []
        if conflict:
            reasons.append("mitre_technique_conflict")
        if intel_present:
            reasons.append("external_intelligence_correlation")
        if high_impact:
            reasons.append("high_impact_event")
        if evidence_count == 0:
            reasons.append("no_rule_evidence")
        if missing_fields >= 3 or gaps:
            reasons.append("evidence_gaps")
        # RAG only when additional cybersecurity knowledge could resolve the
        # uncertainty (conflict, thin evidence, or intel correlation need).
        rag_required = bool(conflict or intel_present or evidence_count == 0 or gaps)
        return CoverageDecision(
            coverage_status=PARTIALLY_COVERED,
            llm_required=True,
            rag_required=rag_required,
            escalation_reason="+".join(reasons) or "insufficient_rule_evidence",
            matched_rule_ids=matched_rule_ids,
            suspicious_indicators=indicator_reasons,
            evidence_gaps=gaps,
            routing_reason="matched_rule_requires_contextual_investigation",
        )

    # -- C / D. No deterministic rule matched ------------------------------
    if sigma_detections:
        # Sigma-only match: treat as uncovered-but-suspicious (Sigma is
        # evidence, not deterministic coverage).
        return CoverageDecision(
            coverage_status=UNCOVERED_SUSPICIOUS,
            llm_required=True,
            rag_required=bool(indicator_count >= 2 or intel_present),
            escalation_reason="sigma_match_without_deterministic_rule",
            matched_rule_ids=[],
            suspicious_indicators=indicator_reasons,
            evidence_gaps=gaps,
            routing_reason="sigma_only_detection",
        )

    if indicator_count >= 2 or (indicator_count >= 1 and missing_fields >= 2):
        return CoverageDecision(
            coverage_status=UNCOVERED_SUSPICIOUS,
            llm_required=True,
            rag_required=bool(indicator_count >= 3 or intel_present),
            escalation_reason="suspicious_indicators_without_rule_coverage",
            matched_rule_ids=[],
            suspicious_indicators=indicator_reasons,
            evidence_gaps=gaps,
            routing_reason="uncovered_suspicious_event",
        )

    return CoverageDecision(
        coverage_status=UNCLASSIFIED,
        llm_required=False,
        rag_required=False,
        escalation_reason="insufficient_evidence_for_suspicion",
        matched_rule_ids=[],
        suspicious_indicators=indicator_reasons,
        evidence_gaps=gaps,
        routing_reason="unclassified_insufficient_evidence_monitor",
    )

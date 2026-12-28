"""Configuration E — Full Framework (coverage-aware selective LLM).

Pipeline:
  L2 enrichment → Part 2 rules + risk scoring → RAG → coverage-aware
  escalation → LLM (only when required) → conditional Judge → XAI.

Coverage states:
  covered                  — rule matched with sufficient evidence
  partially_covered        — rule matched but evidence incomplete
  uncovered_suspicious     — no rule, but indicators justify escalation
  unclassified_insufficient— no rule and insufficient evidence

Judge runs only for matched-rule events that also received an LLM assessment.
Deterministic risk scores are never modified.
"""

from __future__ import annotations

import logging
import time
from typing import Any

from l2.enricher import consume_entity_timings, reset_entity_timings
from pipeline.orchestrator import enrich_events
from l2.models import ContextEnrichedEvent
from l3.models.schemas import (
    AlertInfo,
    EventContext,
    FinalStatus,
    LLMStatus,
    MitreMapping,
    RiskInfo,
    SecurityAssessment as L3SecurityAssessment,
    TriggeringRule,
)
from l3.orchestrator import Part3Orchestrator
from l3.reasoning.llm_engine import LLMEngine
from l3.reasoning.openrouter_client import OpenRouterClient
from l3.validation.judge import Judge, build_skipped_validation
from l3.xai.explainer import Explainer
from part2.api.assessment_routes import assess_events
from part2.models.security_assessment import SecurityAssessment as Part2Assessment
from performance import TimingCollector

logger = logging.getLogger(__name__)

# Event types that justify escalation when no rule matched.
SUSPICIOUS_EVENT_TYPES = {
    "authentication_failure",
    "authentication_success",
    "process_creation",
    "network_connection",
    "file_modification",
    "registry_modification",
    "dns_query",
    "http_request",
    "privilege_escalation",
    "malware_detected",
    "ransomware_activity",
    "container_escape",
    "cloud_api_call",
    "web_attack",
    "lateral_movement",
    "data_exfiltration",
    "command_execution",
}


def _index_assessments(
    assessments: list[Part2Assessment],
) -> dict[str, list[Part2Assessment]]:
    index: dict[str, list[Part2Assessment]] = {}
    for assessment in assessments:
        for eid in assessment.alert.event_ids:
            index.setdefault(str(eid), []).append(assessment)
    return index


def _build_unmatched_l3(
    enriched: ContextEnrichedEvent,
    alert_id: str,
) -> L3SecurityAssessment:
    """Build an L3 assessment for an event with no deterministic match."""
    event = getattr(enriched, "event", {}) or {}
    mitre = getattr(enriched, "mitre_attack", None)
    tactics = getattr(mitre, "tactics", []) if mitre else []

    def _ip(key: str) -> str | None:
        value = event.get(key)
        return value.get("ip") if isinstance(value, dict) else None

    return L3SecurityAssessment(
        alert_id=alert_id,
        alert=AlertInfo(
            rule_id="",
            rule_name="No deterministic rule matched",
            description="No deterministic rule matched this event.",
            severity="unknown",
        ),
        triggering_rule=TriggeringRule(),
        evidence=[],
        event_context=EventContext(
            source_platform=str(event.get("source_platform", "unknown")),
            event_type=str(event.get("event_type", "unknown")),
            source_ip=_ip("source"),
            destination_ip=_ip("destination"),
            action=event.get("action"),
            message=event.get("message"),
        ),
        mitre=MitreMapping(
            tactic=";".join(str(t) for t in tactics)
            if isinstance(tactics, list)
            else "",
            technique_id="",
            technique_name="",
        ),
        risk=RiskInfo(score=0.0, level="unknown", factors=[]),
        retrieved_cti=[],
    )


def _coverage_for(
    matched: list[Part2Assessment],
    enriched: ContextEnrichedEvent,
) -> tuple[str, Part2Assessment | None]:
    """Return (coverage state, highest-risk matched assessment or None)."""
    if matched:
        best = max(matched, key=lambda a: a.risk.score)
        strong_evidence = len(best.evidence) >= 2 or best.risk.score >= 60
        if best.evidence and strong_evidence:
            return "covered", best
        return "partially_covered", best

    event = getattr(enriched, "event", {}) or {}
    threat = getattr(enriched, "threat_context", None)
    iocs = getattr(threat, "ioc_matches", []) if threat else []
    severity = str(event.get("severity", "low")).lower()
    suspicious = (
        severity in {"high", "critical"}
        or bool(iocs)
        or str(event.get("event_type", "")) in SUSPICIOUS_EVENT_TYPES
    )
    if suspicious:
        return "uncovered_suspicious", None
    return "unclassified_insufficient", None


def _run_event(
    event_id: str,
    matched: list[Part2Assessment],
    enriched: ContextEnrichedEvent,
    enriched_index: dict[str, ContextEnrichedEvent],
    llm_engine: LLMEngine,
    judge: Judge,
    explainer: Explainer,
    orchestrator: Part3Orchestrator,
) -> dict[str, Any]:
    """Process a single event through the coverage-aware E5 pipeline."""
    coverage, best = _coverage_for(matched, enriched)

    t0 = time.perf_counter()
    llm_analysis = None
    llm_status = LLMStatus.UNAVAILABLE
    llm_error = None
    validation = build_skipped_validation()
    final_status = FinalStatus.DETERMINISTIC_ONLY
    processing_decision = ""

    if coverage == "covered":
        l3_input = _to_l3_no_rag(best, enriched_index)
        processing_decision = (
            "Covered by a deterministic rule with sufficient evidence; "
            "LLM escalation and Judge skipped."
        )
    elif coverage == "unclassified_insufficient":
        l3_input = _build_unmatched_l3(enriched, event_id)
        processing_decision = (
            "No rule matched and evidence is insufficient to establish "
            "suspicious behavior; retained for analyst visibility without LLM."
        )
    else:
        # Build L3 input from the matched assessment (if any) or from the
        # enriched event directly. RAG is intentionally not invoked here:
        # evaluation records retrieval separately and the LLM input is the
        # deterministic evidence set.
        l3_input = (
            _to_l3_no_rag(best, enriched_index)
            if best is not None
            else _build_unmatched_l3(enriched, event_id)
        )
        llm_analysis, llm_status, llm_error = llm_engine.analyze(l3_input)
        if llm_analysis is not None:
            if matched:
                validation = judge.validate(llm_analysis, l3_input)
                processing_decision = (
                    "Partially covered or uncovered-suspicious event matched "
                    "a rule and received an LLM assessment; deterministic "
                    "Judge applied."
                )
            else:
                validation = build_skipped_validation()
                processing_decision = (
                    "Uncovered but suspicious event escalated to LLM with no "
                    "matched rule; Judge not applicable."
                )
            final_status = orchestrator._derive_final_status(
                llm_status, validation.status
            )
        else:
            processing_decision = (
                "LLM escalation was attempted but the LLM was unavailable; "
                "deterministic assessment retained."
            )

    explanation = explainer.explain(l3_input)
    if llm_analysis is None and coverage != "unclassified_insufficient":
        processing_decision += " No LLM assessment was produced."

    result = orchestrator.analyze_from_llm(
        l3_input, llm_analysis, llm_status, llm_error
    )
    result.coverage_classification = coverage
    result.processing_decision = processing_decision
    if llm_analysis is None and coverage in {
        "covered",
        "unclassified_insufficient",
    }:
        result.final_status = FinalStatus.DETERMINISTIC_ONLY
        result.llm_status = LLMStatus.UNAVAILABLE
    if llm_analysis is None:
        result.llm_status = LLMStatus.UNAVAILABLE

    latency_ms = (time.perf_counter() - t0) * 1000

    return {
        "event_id": event_id,
        "status": "completed",
        "alert_fired": bool(matched),
        "rule_ids_fired": [a.alert.rule_id for a in matched],
        "rule_names_fired": [a.alert.rule_name for a in matched],
        "risk_score": matched[0].risk.score if matched else None,
        "risk_level": matched[0].risk.level if matched else None,
        "risk_score_source": "deterministic" if matched else "none",
        "coverage_classification": coverage,
        "processing_decision": processing_decision,
        "llm_summary": llm_analysis.summary if llm_analysis else None,
        "llm_reasoning": llm_analysis.reasoning if llm_analysis else None,
        "llm_status": result.llm_status.value,
        "llm_model": (
            llm_analysis.model_metadata.model if llm_analysis else None
        ),
        "llm_recommendation": (
            llm_analysis.analyst_recommendation if llm_analysis else []
        ),
        "judge_status": validation.status.value,
        "judge_issues": validation.issues,
        "judge_checks_passed": validation.checks_passed,
        "judge_checks_total": validation.checks_total,
        "evidence_coverage": validation.evidence_coverage,
        "xai_why_alerted": explanation.why_alerted,
        "xai_why_risk": explanation.why_risk,
        "xai_uncertainty": explanation.uncertainty,
        "mitre_technique_id": l3_input.mitre.technique_id or None,
        "mitre_technique_name": l3_input.mitre.technique_name or None,
        "latency_ms": latency_ms,
        "raw_output": result.model_dump(mode="json"),
    }


def _to_l3_no_rag(
    assessment: Part2Assessment,
    enriched_index: dict[str, ContextEnrichedEvent],
) -> L3SecurityAssessment:
    """Convert a Part 2 assessment to L3 format with RAG retrieval disabled."""
    import integration.part2_to_l3 as adapter_module

    original_retrieve = adapter_module._retrieve_vector_cti

    def _no_rag(assessment_arg, limit=5):  # noqa: ANN001
        return []

    adapter_module._retrieve_vector_cti = _no_rag
    try:
        return adapter_module.to_l3_assessment(
            assessment, enriched_index
        )
    finally:
        adapter_module._retrieve_vector_cti = original_retrieve


def run(
    normalized_events: list[dict[str, Any]],
    max_llm_alerts: int = 20,
    timing: TimingCollector | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Run the coverage-aware full framework. Returns (results, errors)."""
    timing = timing or TimingCollector()
    errors: list[str] = []
    results: list[dict[str, Any]] = []
    run_start = time.perf_counter()

    # Step 1: L2 enrichment
    reset_entity_timings()
    with timing.measure("enrichment"):
        try:
            enriched_list = enrich_events(normalized_events)
        except Exception as exc:
            err = f"[full_framework] L2 enrichment failed: {exc}"
            logger.exception(err)
            return [], errors
    timing.record("entity_extraction", consume_entity_timings(), "completed")

    # Step 2: Part 2 rules + risk scoring
    with timing.measure("part2_rules_and_risk"):
        try:
            assessments = assess_events(enriched_list)
        except Exception as exc:
            err = f"[full_framework] Part2 assessment failed: {exc}"
            logger.exception(err)
            assessments = []

    # Step 3: per-event coverage-aware processing
    llm_engine = LLMEngine(client=OpenRouterClient())
    judge = Judge()
    explainer = Explainer()
    orchestrator = Part3Orchestrator()

    alert_index = _index_assessments(assessments)
    enriched_index = {
        str(e.event.get("event_id")): e for e in enriched_list if e.event.get("event_id")
    }

    for event in normalized_events:
        event_id = str(event.get("event_id", ""))
        matched = alert_index.get(event_id, [])
        enriched = enriched_index.get(event_id)
        if enriched is None:
            # Preserve every event even if enrichment indexing missed it.
            enriched = ContextEnrichedEvent(event=event)
        results.append(
            _run_event(
                event_id,
                matched,
                enriched,
                enriched_index,
                llm_engine,
                judge,
                explainer,
                orchestrator,
            )
        )

    elapsed_ms = (time.perf_counter() - run_start) * 1000
    timing.set_overall(
        "configuration_run_wall_clock_seconds", round(elapsed_ms / 1000, 6)
    )
    timing.set_overall("events_processed", len(normalized_events))
    timing.set_overall(
        "llm_invocations",
        sum(1 for r in results if r.get("llm_summary") is not None),
    )
    timing.set_overall(
        "judge_invocations",
        sum(
            1
            for r in results
            if r.get("judge_status") not in (None, "skipped")
        ),
    )

    return results, errors
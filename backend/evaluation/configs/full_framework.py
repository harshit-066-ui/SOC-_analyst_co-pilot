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
    ValidationStatus,
)
from evaluation.configs.common import (
    llm_metrics_delta,
    llm_metrics_empty,
    llm_metrics_snapshot,
    rag_metrics,
)
from l3.orchestrator import Part3Orchestrator
from l3.reasoning.llm_engine import LLMEngine
from l3.reasoning.openrouter_client import OpenRouterClient
from l3.validation.judge import Judge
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


def _condition_evaluations(
    assessment: Part2Assessment,
) -> list[dict[str, Any]]:
    """Flatten every recorded condition evaluation for a matched alert.

    Each entry carries ``field``, ``operator``, ``expected``, ``actual`` and
    ``matched`` — the deterministic audit trail produced by the rule engine.
    """
    results: list[dict[str, Any]] = []
    alert = getattr(assessment, "alert", None)
    for tc in getattr(alert, "triggered_conditions", None) or []:
        if not isinstance(tc, dict):
            continue
        results.extend(tc.get("results") or [])
        for sub in tc.get("conditions") or []:
            if isinstance(sub, dict):
                results.extend(sub.get("results") or [])
    return results


def _match_quality(assessment: Part2Assessment) -> str:
    """Deterministically grade how well the rule match is grounded.

    Returns ``"sufficient"`` when every recorded condition evaluation
    resolved a concrete observed value and matched, ``"partial"`` when the
    match fired but one or more evaluations lack a concrete actual value or
    show a contradiction, and ``"unverifiable"`` when no condition audit
    trail exists.
    """
    results = _condition_evaluations(assessment)
    if not results:
        return "unverifiable"
    for r in results:
        if r.get("matched") is False or r.get("actual") is None:
            return "partial"
    return "sufficient"


def _coverage_for(
    matched: list[Part2Assessment],
    enriched: ContextEnrichedEvent,
) -> tuple[str, Part2Assessment | None]:
    """Return (coverage state, highest-risk matched assessment or None).

    Classification is based on the quality of the deterministic rule match
    and the consistency of the detection predicate with the observed event
    evidence — never on risk-score thresholds or raw evidence counts.
    """
    if matched:
        best = max(matched, key=lambda a: a.risk.score)
        quality = _match_quality(best)
        if quality == "sufficient":
            return "covered", best
        return "partially_covered", best

    event = getattr(enriched, "event", {}) or {}
    event_type = str(event.get("event_type", "")).lower()
    threat = getattr(enriched, "threat_context", None)
    iocs = getattr(threat, "ioc_matches", []) if threat else []
    severity = str(event.get("severity", "low")).lower()
    suspicious = (
        event_type in SUSPICIOUS_EVENT_TYPES
        or severity in {"high", "critical"}
        or bool(iocs)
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
    llm_client: OpenRouterClient,
    judge: Judge,
    explainer: Explainer,
    orchestrator: Part3Orchestrator,
) -> dict[str, Any]:
    """Process a single event through the coverage-aware E5 pipeline.

    Coverage policy:
      covered                — genuine rule match, fully grounded evidence;
                               RAG retrieval runs, LLM and Judge skipped.
      partially_covered      — genuine rule match with incomplete evidence;
                               RAG retrieval + LLM + Judge (when a valid LLM
                               assessment exists).
      uncovered_suspicious   — no rule match, suspicious indicators;
                               LLM escalation, no RAG, no Judge.
      unclassified_insufficient — no rule match, not confidently suspicious;
                               still escalated to the LLM, no RAG, no Judge.
    """
    coverage, best = _coverage_for(matched, enriched)

    t0 = time.perf_counter()
    llm_before = llm_metrics_snapshot(llm_client)
    llm_analysis = None
    llm_status = LLMStatus.UNAVAILABLE
    llm_error = None
    final_status = FinalStatus.DETERMINISTIC_ONLY
    processing_decision = ""
    llm_metrics = llm_metrics_empty(invoked=False)
    rmetrics = rag_metrics(0, 0)

    if coverage == "covered":
        # Matched event: always perform RAG retrieval so the deterministic
        # assessment is grounded in retrieved CTI, but do not invoke the LLM
        # or the Judge.
        l3_input = _to_l3_with_rag(best, enriched_index)
        _rag_hits = len(getattr(l3_input, "retrieved_cti", []) or [])
        rmetrics = rag_metrics(1, _rag_hits)
        llm_status = LLMStatus.NOT_RUN
        processing_decision = (
            "Covered by a deterministic rule with fully grounded evidence; "
            "RAG evidence retrieved, LLM escalation and Judge skipped."
        )
    elif best is not None:
        # partially_covered: genuine rule match with incomplete evidence.
        # RAG retrieval runs, then the event is escalated to the LLM and the
        # Judge applies because a genuine rule match exists.
        l3_input = _to_l3_with_rag(best, enriched_index)
        _rag_hits = len(getattr(l3_input, "retrieved_cti", []) or [])
        rmetrics = rag_metrics(1, _rag_hits)
        llm_analysis, llm_status, llm_error = llm_engine.analyze(l3_input)
        llm_metrics = llm_metrics_delta(
            llm_before, llm_metrics_snapshot(llm_client),
            succeeded=llm_analysis is not None,
        )
        if llm_analysis is not None:
            processing_decision = (
                "Partially covered event matched a rule but evidence is "
                "incomplete; RAG evidence retrieved and escalated to LLM "
                "with Judge applied to the preserved rule match."
            )
            final_status = orchestrator._derive_final_status(
                llm_status, ValidationStatus.PASSED
            )
        else:
            processing_decision = (
                "Partially covered event matched a rule but evidence is "
                "incomplete; LLM escalation attempted but unavailable — "
                "deterministic assessment retained."
            )
    else:
        # uncovered_suspicious / unclassified_insufficient: valid normalized
        # events with no deterministic match are always escalated to the LLM.
        # No RAG retrieval and no Judge by design.
        l3_input = _build_unmatched_l3(enriched, event_id)
        llm_analysis, llm_status, llm_error = llm_engine.analyze(l3_input)
        llm_metrics = llm_metrics_delta(
            llm_before, llm_metrics_snapshot(llm_client),
            succeeded=llm_analysis is not None,
        )
        if coverage == "uncovered_suspicious":
            processing_decision = (
                "No deterministic rule matched but suspicious indicators "
                "are present; escalated to LLM without RAG or Judge."
            )
        else:
            processing_decision = (
                "No deterministic rule matched and the event could not be "
                "confidently classified; escalated to LLM without RAG or Judge."
            )
        if llm_analysis is not None:
            final_status = orchestrator._derive_final_status(
                llm_status, ValidationStatus.PASSED
            )

    rule_matched = best is not None
    result = orchestrator.analyze_from_llm(
        l3_input, llm_analysis, llm_status, llm_error, rule_matched=rule_matched
    )
    result.coverage_classification = coverage
    result.processing_decision = processing_decision
    if llm_analysis is None and coverage == "covered":
        result.final_status = FinalStatus.DETERMINISTIC_ONLY
        result.llm_status = LLMStatus.NOT_RUN
    explanation = result.explanation
    validation = result.validation

    latency_ms = (time.perf_counter() - t0) * 1000
    judge_executed = (
        validation is not None
        and getattr(validation, "status", None) is not None
        and validation.status.value != "skipped"
    )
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
        **llm_metrics,
        **rmetrics,
        "judge_executed": judge_executed,
    }


def _to_l3_with_rag(
    assessment: Part2Assessment,
    enriched_index: dict[str, ContextEnrichedEvent],
) -> L3SecurityAssessment:
    """Convert a Part 2 assessment to L3 format WITH vector RAG retrieval."""
    import integration.part2_to_l3 as adapter_module

    return adapter_module.to_l3_assessment(
        assessment, enriched_index, retrieve_vector_cti=True
    )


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
    llm_client = OpenRouterClient()
    llm_engine = LLMEngine(client=llm_client)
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
                llm_client,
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
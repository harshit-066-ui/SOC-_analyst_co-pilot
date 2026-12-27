"""Configuration E — Full Framework (coverage-aware selective architecture).

Research evaluation mode (E5).  Pipeline per event:

    L2 enrichment → Part 2 rules (full rules.json) + risk → Sigma →
    coverage assessment → selective RAG / LLM → XAI → Judge (matched-rule
    policy) → final assessment

Coverage outcomes (``l3.coverage``):
    covered               — deterministic rule match, sufficient evidence:
                            no LLM, no RAG.
    partially_covered     — rule matched but evidence incomplete /
                            contradictory / high impact: LLM, RAG if needed.
    uncovered_suspicious  — no rule match but suspicious indicators:
                            LLM, RAG if needed.
    unclassified          — no rule match, insufficient evidence: preserved,
                            flagged for monitoring, no LLM.

Every normalized event produces exactly one result row — unmatched and
unclassified events are never silently discarded.  XAI (deterministic
template explainer) runs for EVERY event.  The deterministic Judge runs
only for LLM-assisted assessments backed by a matched deterministic rule
(existing validation policy — it is not expanded to unmatched events).
The deterministic risk score is never modified by LLM output.
"""

from __future__ import annotations

import logging
import time
from typing import Any

from l2.models import ContextEnrichedEvent
from l3.coverage import assess_coverage
from l3.models.schemas import LLMStatus
from l3.reasoning.llm_engine import LLMEngine
from l3.reasoning.ai_client import AIClient
from l3.routing import (
    build_sigma_only_unit,
    build_unmatched_unit,
    evaluate_sigma_for_events,
    suspicious_indicators,
)
from l3.validation.judge import Judge
from l3.xai.explainer import Explainer
from part2.api.assessment_routes import assess_events
from part2.models.security_assessment import SecurityAssessment
from performance import TimingCollector
from pipeline.orchestrator import (
    DEFAULT_MAX_LLM_ALERTS,
    enrich_events,
    index_by_event_id,
)
from vectorstore.retriever import consume_rag_timings, reset_rag_timings

logger = logging.getLogger(__name__)

_explainer = Explainer()
_judge = Judge()


def _unit_for_event(
    event_id: str,
    enriched: ContextEnrichedEvent | None,
    part2: SecurityAssessment | None,
    sigma_dets: list[dict[str, Any]],
    enriched_index: dict[str, ContextEnrichedEvent],
    decision: Any,
) -> tuple[Any, float]:
    """Build the L3 SecurityAssessment unit used for LLM/XAI/Judge.

    Returns ``(unit, rag_seconds)``.

    - Matched events reuse ``to_l3_assessment`` with RAG gated by the
      coverage decision (``use_rag=decision.rag_required``).
    - Sigma-only / uncovered events reuse the existing routing builders.
    - Unclassified events get a minimal unit purely so the deterministic
      XAI explainer can describe them honestly.
    """
    from integration.part2_to_l3 import to_l3_assessment

    if part2 is not None:
        reset_rag_timings()
        unit = to_l3_assessment(
            part2, enriched_index, use_rag=bool(decision.rag_required)
        )
        return unit, consume_rag_timings()
    if enriched is None:
        return None, 0.0
    if sigma_dets:
        unit = build_sigma_only_unit(enriched, sigma_dets)
    else:
        _count, reasons = suspicious_indicators(enriched)
        unit = build_unmatched_unit(enriched, reasons)
    return unit, 0.0


def _retrieved_evidence(unit: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for cti in getattr(unit, "retrieved_cti", []) or []:
        if isinstance(cti, dict):
            out.append(
                {
                    "doc_id": str(cti.get("id", "")),
                    "title": str(cti.get("title", "")),
                    "source": str(cti.get("source", "")),
                    "score": float(cti.get("score", 0.0) or 0.0),
                    "technique_id": str(cti.get("technique_id", "")),
                    "snippet": str(cti.get("content", ""))[:300],
                }
            )
    return out


def run(
    normalized_events: list[dict[str, Any]],
    max_llm_alerts: int = DEFAULT_MAX_LLM_ALERTS,
    timing: TimingCollector | None = None,
    llm_client: AIClient | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Run the coverage-aware full framework. Returns (results, errors).

    ``llm_client`` is injected by the Evaluation Lab so all configs share
    the same model/base URL; the main app path is unaffected.
    """
    timing = timing or TimingCollector()
    errors: list[str] = []
    results: list[dict[str, Any]] = []
    t0 = time.perf_counter()

    client = llm_client or AIClient()
    llm_engine = LLMEngine(client=client)

    # -- L2 enrichment (all events) --------------------------------------
    from l2.enricher import consume_entity_timings, reset_entity_timings

    reset_entity_timings()
    with timing.measure("enrichment"):
        try:
            enriched = enrich_events(normalized_events)
        except Exception as exc:
            err = f"[full_framework] L2 enrichment failed: {exc}"
            logger.exception(err)
            errors.append(err)
            return [], errors
    timing.record("entity_extraction", consume_entity_timings(), "completed")

    # -- Part 2 rules + risk (all events, full rules.json) ----------------
    with timing.measure("part2_rules_and_risk"):
        try:
            assessments = assess_events(enriched)
        except Exception as exc:
            err = f"[full_framework] Part2 assessment failed: {exc}"
            logger.exception(err)
            errors.append(err)
            assessments = []

    enriched_index = index_by_event_id(enriched)

    # event_id -> covering Part 2 assessment (first wins; alerts may share)
    part2_by_event: dict[str, SecurityAssessment] = {}
    for assessment in assessments:
        for eid in assessment.alert.event_ids:
            part2_by_event.setdefault(str(eid), assessment)

    # Sigma for events NOT covered by a deterministic alert
    covered_ids = set(part2_by_event)
    uncovered_enriched = [
        enriched_index[eid]
        for eid in enriched_index
        if eid not in covered_ids
    ]
    sigma_map = (
        evaluate_sigma_for_events(uncovered_enriched) if uncovered_enriched else {}
    )

    llm_budget = max_llm_alerts
    llm_used = 0
    coverage_counts: dict[str, int] = {}
    rag_total = 0.0

    for idx, event in enumerate(normalized_events):
        event_id = str(event.get("event_id", ""))
        enriched_one = enriched_index.get(event_id)
        part2 = part2_by_event.get(event_id)
        sigma_dets = sigma_map.get(event_id, [])

        t_ev = time.perf_counter()
        try:
            decision = assess_coverage(enriched_one, part2, sigma_dets)
        except Exception as exc:
            err = f"[full_framework] coverage assessment failed for {event_id}: {exc}"
            logger.exception(err)
            errors.append(err)
            decision = assess_coverage(None, None, [])

        coverage_counts[decision.coverage_status] = (
            coverage_counts.get(decision.coverage_status, 0) + 1
        )

        unit, rag_seconds = _unit_for_event(
            event_id, enriched_one, part2, sigma_dets, enriched_index, decision
        )
        rag_total += rag_seconds

        # -- selective LLM -------------------------------------------------
        analysis = None
        llm_status = LLMStatus.UNAVAILABLE
        llm_error: str | None = None
        judge_result = None
        llm_invoked = False

        if decision.llm_required and llm_used < llm_budget and unit is not None:
            llm_used += 1
            llm_invoked = True
            t_llm = time.perf_counter()
            try:
                analysis, llm_status, llm_error = llm_engine.analyze(unit)
            except Exception as exc:
                llm_status = LLMStatus.PARTIAL
                llm_error = str(exc)
                errors.append(
                    f"[full_framework] LLM analysis failed for {event_id}: {exc}"
                )
            timing.accumulate(
                "llm_processing", time.perf_counter() - t_llm, "completed"
            )
            # Judge: matched-rule policy only — deterministic rule-backed
            # LLM assessments are validated; unmatched AI-only findings
            # are not silently expanded into Judge scope.
            if analysis is not None and part2 is not None:
                try:
                    judge_result = _judge.validate(analysis, unit)
                except Exception as exc:
                    logger.warning("Judge validation failed for %s: %s", event_id, exc)
        elif decision.llm_required:
            llm_status = LLMStatus.UNAVAILABLE
            llm_error = "LLM budget exhausted (max_llm_alerts)"
            llm_invoked = False
        else:
            llm_status = LLMStatus.UNAVAILABLE
            llm_error = f"LLM not required: {decision.escalation_reason or decision.coverage_status}"

        # -- XAI for EVERY event -------------------------------------------
        xai = None
        if unit is not None:
            try:
                xai = _explainer.explain(unit)
            except Exception as exc:
                logger.warning("XAI explanation failed for %s: %s", event_id, exc)
                errors.append(f"[full_framework] XAI failed for {event_id}: {exc}")

        latency_ms = (time.perf_counter() - t_ev) * 1000

        # -- assemble result row -------------------------------------------
        if part2 is not None:
            alert = part2.alert
            risk = part2.risk
            mitre = part2.mitre_attack or {}
            results.append(
                {
                    "event_id": event_id,
                    "alert_fired": True,
                    "rule_ids_fired": [alert.rule_id],
                    "rule_names_fired": [alert.rule_name],
                    "risk_score": risk.score,
                    "risk_level": risk.level,
                    "risk_score_source": "deterministic",
                    "retrieved_evidence": _retrieved_evidence(unit),
                    "rag_available": decision.rag_required
                    and bool(getattr(unit, "retrieved_cti", None)),
                    "llm_summary": analysis.summary if analysis else None,
                    "llm_reasoning": analysis.reasoning if analysis else None,
                    "llm_status": llm_status.value if llm_invoked else (
                        "skipped" if decision.llm_required else "not_run"
                    ),
                    "llm_model": client.model if llm_invoked else None,
                    "llm_recommendation": (
                        analysis.analyst_recommendation if analysis else []
                    ),
                    "judge_status": (
                        judge_result.status.value if judge_result else None
                    ),
                    "judge_issues": judge_result.issues if judge_result else [],
                    "judge_checks_passed": (
                        judge_result.checks_passed if judge_result else None
                    ),
                    "judge_checks_total": (
                        judge_result.checks_total if judge_result else None
                    ),
                    "evidence_coverage": (
                        judge_result.evidence_coverage if judge_result else None
                    ),
                    "xai_why_alerted": xai.why_alerted if xai else None,
                    "xai_why_risk": xai.why_risk if xai else None,
                    "xai_uncertainty": xai.uncertainty if xai else None,
                    "mitre_technique_id": mitre.get("technique_id"),
                    "mitre_technique_name": mitre.get("technique_name"),
                    "sigma_detections": list(
                        getattr(part2, "sigma_detections", []) or []
                    ),
                    "latency_ms": latency_ms,
                    "llm_invoked": llm_invoked,
                    "llm_routing_category": decision.coverage_status,
                    "llm_routing_reason": decision.routing_reason,
                    "coverage_status": decision.coverage_status,
                    "escalation_reason": decision.escalation_reason,
                    "monitoring_flag": decision.coverage_status == "unclassified",
                    "error": llm_error,
                    "raw_output": {
                        "coverage": decision.as_dict(),
                        "rag_seconds": rag_seconds,
                    },
                }
            )
        else:
            s_mitre = {}
            if enriched_one is not None and getattr(enriched_one, "mitre_attack", None):
                techs = getattr(enriched_one.mitre_attack, "techniques", []) or []
                s_mitre = {"technique_id": str(techs[0]) if techs else ""}
            results.append(
                {
                    "event_id": event_id,
                    "alert_fired": False,
                    "rule_ids_fired": [],
                    "rule_names_fired": [],
                    "risk_score": None,
                    "risk_level": None,
                    "risk_score_source": "none",
                    "retrieved_evidence": _retrieved_evidence(unit),
                    "rag_available": decision.rag_required
                    and bool(getattr(unit, "retrieved_cti", None)),
                    "llm_summary": analysis.summary if analysis else None,
                    "llm_reasoning": analysis.reasoning if analysis else None,
                    "llm_status": llm_status.value if llm_invoked else (
                        "skipped" if decision.llm_required else "not_run"
                    ),
                    "llm_model": client.model if llm_invoked else None,
                    "llm_recommendation": (
                        analysis.analyst_recommendation if analysis else []
                    ),
                    "judge_status": (
                        judge_result.status.value if judge_result else None
                    ),
                    "judge_issues": judge_result.issues if judge_result else [],
                    "judge_checks_passed": (
                        judge_result.checks_passed if judge_result else None
                    ),
                    "judge_checks_total": (
                        judge_result.checks_total if judge_result else None
                    ),
                    "evidence_coverage": (
                        judge_result.evidence_coverage if judge_result else None
                    ),
                    "xai_why_alerted": xai.why_alerted if xai else None,
                    "xai_why_risk": xai.why_risk if xai else None,
                    "xai_uncertainty": xai.uncertainty if xai else None,
                    "mitre_technique_id": s_mitre.get("technique_id") or None,
                    "mitre_technique_name": None,
                    "sigma_detections": sigma_dets,
                    "latency_ms": latency_ms,
                    "llm_invoked": llm_invoked,
                    "llm_routing_category": decision.coverage_status,
                    "llm_routing_reason": decision.routing_reason,
                    "coverage_status": decision.coverage_status,
                    "escalation_reason": decision.escalation_reason,
                    "monitoring_flag": decision.coverage_status == "unclassified",
                    "error": llm_error,
                    "raw_output": {
                        "coverage": decision.as_dict(),
                        "rag_seconds": rag_seconds,
                    },
                }
            )

    timing.set_overall("total_pipeline_execution_seconds", time.perf_counter() - t0)
    timing.set_overall("coverage_status_counts", coverage_counts)
    timing.set_overall("llm_units_invoked", llm_used)
    timing.set_overall("rag_execution_seconds", rag_total)
    timing.set_overall("total_llm_requests", getattr(client, "request_count", 0) or 0)

    return results, errors

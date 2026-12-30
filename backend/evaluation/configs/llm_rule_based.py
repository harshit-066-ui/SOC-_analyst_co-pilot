"""Configuration C — LLM + Rule-Based.

Pipeline:  L2 enrichment → Part 2 rules + risk scoring → LLM interpretation
Disabled:  RAG, Judge, XAI

The LLM receives the deterministic rule findings when a rule fired and
runs for EVERY eligible event, including events with no deterministic
match. RAG is disabled and the deterministic risk score is never modified.
"""

from __future__ import annotations

import logging
import time
from typing import Any

from l2.enricher import enrich_event
from l2.models import ContextEnrichedEvent
from l3.models.schemas import (
    AlertInfo,
    EventContext,
    LLMAnalysis,
    MitreMapping,
    RiskInfo,
    SecurityAssessment as L3SecurityAssessment,
    TriggeringRule,
)
from evaluation.configs.common import (
    llm_metrics_delta,
    llm_metrics_snapshot,
    rag_metrics,
)
from l3.reasoning.llm_engine import LLMEngine
from l3.reasoning.openrouter_client import LLMUnavailableError, OpenRouterClient
from part2.api.assessment_routes import assess_events
from l3.xai.explainer import Explainer

logger = logging.getLogger(__name__)

_RAG_OFF = rag_metrics(0, 0)


def _index_enriched(
    enriched_list: list[ContextEnrichedEvent],
) -> dict[str, ContextEnrichedEvent]:
    index: dict[str, ContextEnrichedEvent] = {}
    for enriched in enriched_list:
        event = getattr(enriched, "event", {})
        if isinstance(event, dict):
            eid = event.get("event_id")
            if eid is not None:
                index[str(eid)] = enriched
    return index


def _build_l3_unmatched(
    enriched: ContextEnrichedEvent,
    alert_id: str,
) -> L3SecurityAssessment:
    """Build an L3 assessment for an event with no deterministic match.

    This keeps the LLM input contract complete while making the absence of a
    rule explicit rather than presenting an empty alert as a real rule.
    """
    event = getattr(enriched, "event", {}) or {}
    mitre = getattr(enriched, "mitre_attack", None)
    techniques = getattr(mitre, "techniques", []) if mitre else []
    tactic = getattr(mitre, "tactics", []) if mitre else []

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
            source_ip=(event.get("source") or {}).get("ip")
            if isinstance(event.get("source"), dict)
            else None,
            destination_ip=(event.get("destination") or {}).get("ip")
            if isinstance(event.get("destination"), dict)
            else None,
            action=event.get("action"),
            message=event.get("message"),
        ),
        mitre=MitreMapping(
            tactic=";".join(str(t) for t in tactic) if isinstance(tactic, list) else "",
            technique_id="",
            technique_name="",
        ),
        risk=RiskInfo(score=0.0, level="unknown", factors=[]),
        retrieved_cti=[],
    )


def _build_l3_matched(
    assessment: Part2Assessment,
    enriched_index: dict[str, ContextEnrichedEvent],
) -> L3SecurityAssessment:
    """Convert a Part 2 assessment to L3 format with RAG disabled."""
    import integration.part2_to_l3 as adapter_module

    original_retrieve = adapter_module._retrieve_vector_cti

    def _no_rag(assessment_arg, limit=5):  # noqa: ANN001
        return []

    adapter_module._retrieve_vector_cti = _no_rag
    try:
        return adapter_module.to_l3_assessment(
            assessment, enriched_index, retrieve_vector_cti=False
        )
    finally:
        adapter_module._retrieve_vector_cti = original_retrieve


def run(
    normalized_events: list[dict[str, Any]],
    llm_client: OpenRouterClient | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Run LLM + Rule-Based configuration. Returns (results, errors)."""
    errors: list[str] = []
    results: list[dict[str, Any]] = []
    client = llm_client or OpenRouterClient()
    llm_engine = LLMEngine(client=client)

    # Step 1: L2 enrichment
    try:
        enriched_list = [enrich_event(e) for e in normalized_events]
    except Exception as exc:
        err = f"[llm_rule_based] L2 enrichment failed: {exc}"
        logger.exception(err)
        return [], errors

    # Step 2: Part 2 rules + risk scoring
    t0_rule = time.perf_counter()
    try:
        assessments = assess_events(enriched_list)
    except Exception as exc:
        err = f"[llm_rule_based] Part2 assessment failed: {exc}"
        logger.exception(err)
        assessments = []
    rule_elapsed_ms = (time.perf_counter() - t0_rule) * 1000

    enriched_index = _index_enriched(enriched_list)
    alert_index: dict[str, list[Part2Assessment]] = {}
    for assessment in assessments:
        for eid in assessment.alert.event_ids:
            alert_index.setdefault(str(eid), []).append(assessment)

    per_event_rule_ms = rule_elapsed_ms / max(len(normalized_events), 1)

    # Step 3: Every eligible event goes to the LLM, matched or not.
    for event_index, event in enumerate(normalized_events):
        event_id = str(event.get("event_id", ""))
        matched_assessments = alert_index.get(event_id, [])

        if matched_assessments:
            best_assessment = max(
                matched_assessments, key=lambda a: a.risk.score
            )
            t0 = time.perf_counter()
            llm_before = llm_metrics_snapshot(client)
            try:
                l3_input = _build_l3_matched(
                    best_assessment, enriched_index
                )
                llm_analysis, llm_status, llm_error = llm_engine.analyze(
                    l3_input
                )
                latency_ms = (
                    time.perf_counter() - t0
                ) * 1000 + per_event_rule_ms
                llm_metrics = llm_metrics_delta(
                    llm_before, llm_metrics_snapshot(client),
                    succeeded=llm_analysis is not None,
                )

                results.append(
                    {
                        "event_id": event_id,
                        "alert_fired": True,
                        "rule_ids_fired": [
                            a.alert.rule_id for a in matched_assessments
                        ],
                        "rule_names_fired": [
                            a.alert.rule_name for a in matched_assessments
                        ],
                        "risk_score": best_assessment.risk.score,
                        "risk_level": best_assessment.risk.level,
                        "risk_score_source": "deterministic",
                        "llm_summary": (
                            llm_analysis.summary if llm_analysis else None
                        ),
                        "llm_reasoning": (
                            llm_analysis.reasoning if llm_analysis else None
                        ),
                        "llm_status": llm_status.value,
                        "llm_model": client.model,
                        "llm_recommendation": (
                            llm_analysis.analyst_recommendation
                            if llm_analysis
                            else []
                        ),
                        "mitre_technique_id": best_assessment.mitre_attack.get(
                            "technique_id", ""
                        ),
                        "mitre_technique_name": best_assessment.mitre_attack.get(
                            "technique_name", ""
                        ),
                        "xai_why_alerted": Explainer().explain(
                            _build_l3_matched(best_assessment, enriched_index)
                        ).why_alerted,
                        "xai_why_risk": Explainer().explain(
                            _build_l3_matched(best_assessment, enriched_index)
                        ).why_risk,
                        "xai_uncertainty": Explainer().explain(
                            _build_l3_matched(best_assessment, enriched_index)
                        ).uncertainty,
                        "latency_ms": latency_ms,
                        "error": llm_error,
                        "raw_output": (
                            llm_analysis.model_dump(mode="json")
                            if llm_analysis
                            else {}
                        ),
                        **llm_metrics,
                        **_RAG_OFF,
                        "judge_executed": False,
                    }
                )
                continue
            except Exception as exc:
                latency_ms = (
                    time.perf_counter() - t0
                ) * 1000 + per_event_rule_ms
                err = f"[llm_rule_based] LLM step failed for event {event_id}: {exc}"
                logger.exception(err)
                errors.append(err)
                llm_metrics = llm_metrics_delta(
                    llm_before, llm_metrics_snapshot(client), succeeded=False
                )
                results.append(
                    {
                        "event_id": event_id,
                        "alert_fired": True,
                        "rule_ids_fired": [
                            a.alert.rule_id for a in matched_assessments
                        ],
                        "rule_names_fired": [
                            a.alert.rule_name for a in matched_assessments
                        ],
                        "risk_score": best_assessment.risk.score,
                        "risk_level": best_assessment.risk.level,
                        "risk_score_source": "deterministic",
                        "llm_status": "partial",
                        "latency_ms": latency_ms,
                        "error": str(exc),
                        "raw_output": {},
                        **llm_metrics,
                        **_RAG_OFF,
                        "judge_executed": False,
                    }
                )
                continue

        # Unmatched event — still investigated by the LLM (E3).
        t0 = time.perf_counter()
        llm_before = llm_metrics_snapshot(client)
        try:
            l3_input = _build_l3_unmatched(enriched_list[event_index], event_id)
            llm_analysis, llm_status, llm_error = llm_engine.analyze(
                l3_input
            )
            latency_ms = (time.perf_counter() - t0) * 1000 + per_event_rule_ms
            llm_metrics = llm_metrics_delta(
                llm_before, llm_metrics_snapshot(client),
                succeeded=llm_analysis is not None,
            )

            results.append(
                {
                    "event_id": event_id,
                    "alert_fired": False,
                    "rule_ids_fired": [],
                    "rule_names_fired": [],
                    "risk_score": None,
                    "risk_level": None,
                    "risk_score_source": "none",
                    "xai_why_alerted": Explainer().explain(
                        _build_l3_unmatched(enriched_list[event_index], event_id)
                    ).why_alerted,
                    "xai_why_risk": Explainer().explain(
                        _build_l3_unmatched(enriched_list[event_index], event_id)
                    ).why_risk,
                    "xai_uncertainty": Explainer().explain(
                        _build_l3_unmatched(enriched_list[event_index], event_id)
                    ).uncertainty,
                    "llm_summary": (
                        llm_analysis.summary if llm_analysis else None
                    ),
                    "llm_reasoning": (
                        llm_analysis.reasoning if llm_analysis else None
                    ),
                    "llm_status": llm_status.value,
                    "llm_model": client.model,
                    "llm_recommendation": (
                        llm_analysis.analyst_recommendation
                        if llm_analysis
                        else []
                    ),
                    "latency_ms": latency_ms,
                    "error": llm_error,
                    "raw_output": (
                        llm_analysis.model_dump(mode="json")
                        if llm_analysis
                        else {}
                    ),
                    **llm_metrics,
                    **_RAG_OFF,
                    "judge_executed": False,
                }
            )
        except LLMUnavailableError as exc:
            latency_ms = (time.perf_counter() - t0) * 1000 + per_event_rule_ms
            err = f"[llm_rule_based] LLM unavailable for event {event_id}: {exc}"
            logger.warning(err)
            errors.append(err)
            llm_metrics = llm_metrics_delta(
                llm_before, llm_metrics_snapshot(client), succeeded=False
            )
            results.append(
                {
                    "event_id": event_id,
                    "status": "failed",
                    "alert_fired": False,
                    "rule_ids_fired": [],
                    "rule_names_fired": [],
                    "risk_score": None,
                    "risk_level": None,
                    "risk_score_source": "none",
                    "llm_status": "unavailable",
                    "llm_model": client.model,
                    "latency_ms": latency_ms,
                    "error": str(exc),
                    "raw_output": {},
                    **llm_metrics,
                    **_RAG_OFF,
                    "judge_executed": False,
                }
            )
        except Exception as exc:
            latency_ms = (time.perf_counter() - t0) * 1000 + per_event_rule_ms
            err = f"[llm_rule_based] Unexpected error for event {event_id}: {exc}"
            logger.exception(err)
            errors.append(err)
            llm_metrics = llm_metrics_delta(
                llm_before, llm_metrics_snapshot(client), succeeded=False
            )
            results.append(
                {
                    "event_id": event_id,
                    "status": "failed",
                    "alert_fired": False,
                    "rule_ids_fired": [],
                    "rule_names_fired": [],
                    "risk_score": None,
                    "risk_level": None,
                    "risk_score_source": "none",
                    "llm_status": "failed",
                    "llm_model": getattr(client, "model", None),
                    "latency_ms": latency_ms,
                    "error": str(exc),
                    "raw_output": {},
                    **llm_metrics,
                    **_RAG_OFF,
                    "judge_executed": False,
                }
            )

    return results, errors


_build_l3_no_rag = _build_l3_matched
_to_l3_no_rag = _build_l3_matched
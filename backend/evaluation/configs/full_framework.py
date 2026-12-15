"""Configuration E — Proposed Complete Framework.

Uses the complete production pipeline:
  L2 enrichment → Part 2 rules + risk scoring → RAG (BGE-M3/Qdrant) →
  LLM interpretation → Judge validation → deterministic XAI

When called from the Evaluation Lab, an explicit ``llm_client`` is
injected so this configuration uses the same model identifier (and base
URL) as E2–E4, rather than the module-level singletons in
``pipeline.orchestrator`` which may have been created with stale config.

The main application continues to call ``run_pipeline`` directly and is
unaffected by this change.

The deterministic risk score is never modified.
"""

from __future__ import annotations

import logging
import time
from typing import Any

from pipeline.orchestrator import (
    DEFAULT_MAX_LLM_ALERTS,
    MAX_BATCH_SIZE,
    analyze_assessments,
    enrich_events,
    index_by_event_id,
)
from part2.api.assessment_routes import assess_events
from part2.models.security_assessment import SecurityAssessment
from l2.models import ContextEnrichedEvent
from l3.models.schemas import FinalStatus
from performance import TimingCollector

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Inline analysis helper used when an explicit client is injected (eval lab)
# ---------------------------------------------------------------------------


def _analyze_assessments_with_client(
    assessments: list[SecurityAssessment],
    enriched_index: dict[str, ContextEnrichedEvent],
    max_alerts: int,
    timing: TimingCollector,
    part3,
    batch_engine,
    correlation,
) -> list[dict[str, Any]]:
    """Batch-aware L3 analysis using injected components.

    Mirrors ``pipeline.orchestrator.analyze_assessments`` exactly, but
    operates on the eval-local Part3Orchestrator and BatchLLMEngine that
    were constructed with the explicitly supplied AIClient.  The main
    application's module-level singletons are not touched.
    """
    from integration.part2_to_l3 import to_l3_assessment
    from l3.batching import form_batches
    from vectorstore.retriever import consume_rag_timings, reset_rag_timings

    selected = assessments[:max_alerts]

    # L3 input conversion — RAG retrieval runs inside to_l3_assessment
    l3_inputs: dict[str, Any] = {}
    rag_time_per_alert: dict[str, float] = {}
    rag_total = 0.0

    for assessment in selected:
        reset_rag_timings()
        l3_input = to_l3_assessment(assessment, enriched_index)
        rag_elapsed = consume_rag_timings()
        rag_time_per_alert[assessment.alert.alert_id] = rag_elapsed
        rag_total += rag_elapsed
        l3_inputs[assessment.alert.alert_id] = l3_input

    timing.accumulate("rag_vector_retrieval", rag_total)

    # Deterministic correlation
    corr_start = time.perf_counter()
    corr_result = correlation.correlate(list(l3_inputs.values()))
    timing.record("correlation", time.perf_counter() - corr_start, "completed")

    batches = form_batches(corr_result, max_batch_size=MAX_BATCH_SIZE)

    timing.set_overall("total_alerts_received", len(assessments))
    timing.set_overall("total_alerts_processed", len(selected))
    timing.set_overall("total_batches", len(batches))
    timing.set_overall("llm_execution_mode", "batch_aware")

    final_by_id: dict[str, dict[str, Any]] = {}

    for batch in batches:
        batch_start = time.perf_counter()
        batch_alerts = [l3_inputs[aid] for aid in batch.alert_ids]

        llm_result = batch_engine.analyze_batch(batch_alerts, batch, corr_result)
        timing.accumulate("llm_processing", llm_result.elapsed_seconds)

        batch_rag = sum(rag_time_per_alert.get(aid, 0.0) for aid in batch.alert_ids)
        timing.add_batch_record({
            "batch_id": batch.batch_id,
            "correlation_group_id": batch.group_id,
            "alert_ids": list(batch.alert_ids),
            "alert_count": len(batch.alert_ids),
            "elapsed_seconds": round(time.perf_counter() - batch_start, 6),
            "llm_request_count": llm_result.llm_request_count,
            "retry_count": llm_result.retry_count,
            "fallback_model_count": llm_result.fallback_count,
            "rag_execution_time_seconds": round(batch_rag, 6),
            "successful_alert_count": len(llm_result.successful_alerts),
            "failed_alert_count": len(llm_result.failed_alerts),
        })

        for assessment in batch_alerts:
            aid = assessment.alert_id
            analysis, status, error = llm_result.per_alert[aid]
            t_a = time.perf_counter()
            final = part3.analyze_from_llm(assessment, analysis, status, error, timing=timing)
            final_by_id[aid] = final.model_dump(mode="json")
            timing.accumulate("result_assembly", time.perf_counter() - t_a)

    return [
        final_by_id[assessment.alert.alert_id]
        for assessment in selected
        if assessment.alert.alert_id in final_by_id
    ]


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------


def run(
    normalized_events: list[dict[str, Any]],
    max_llm_alerts: int = DEFAULT_MAX_LLM_ALERTS,
    timing: TimingCollector | None = None,
    llm_client=None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Run the complete production pipeline. Returns (results, errors).

    Parameters
    ----------
    normalized_events:
        Already-normalized L1 events.
    max_llm_alerts:
        Cap on the number of alerts that reach the LLM stage.
    timing:
        Optional TimingCollector; a fresh one is created when absent.
    llm_client:
        Optional AIClient injected by the Evaluation Lab orchestrator.
        When supplied, fresh L3 components are built from it so the eval
        run uses the explicitly configured model and base URL.
        When absent (main app path), the production pipeline singletons
        are used unchanged.
    """
    timing = timing or TimingCollector()
    errors: list[str] = []
    results: list[dict[str, Any]] = []

    # Resolve L3 components — injected client (eval) or singletons (main app)
    if llm_client is not None:
        from l3.orchestrator import Part3Orchestrator
        from l3.batching import BatchLLMEngine, CorrelationEngine
        _part3 = Part3Orchestrator(llm_client=llm_client)
        _batch_engine = BatchLLMEngine(client=llm_client)
        _correlation = CorrelationEngine()
        use_inline = True
    else:
        use_inline = False

    # Step 1: L2 enrichment
    t0 = time.perf_counter()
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

    # Step 2: Part 2 rules + risk scoring
    with timing.measure("part2_rules_and_risk"):
        try:
            assessments = assess_events(enriched)
        except Exception as exc:
            err = f"[full_framework] Part2 assessment failed: {exc}"
            logger.exception(err)
            errors.append(err)
            assessments = []

    # Step 3: L3 — RAG + LLM + Judge + XAI
    enriched_index = index_by_event_id(enriched)
    final_assessments: list[dict[str, Any]] = []
    if assessments:
        try:
            if use_inline:
                # Eval path: use injected components so the correct model fires
                final_assessments = _analyze_assessments_with_client(
                    assessments=assessments,
                    enriched_index=enriched_index,
                    max_alerts=max_llm_alerts,
                    timing=timing,
                    part3=_part3,
                    batch_engine=_batch_engine,
                    correlation=_correlation,
                )
            else:
                # Main app path: unchanged production singletons
                final_assessments = analyze_assessments(
                    assessments,
                    enriched_index,
                    max_alerts=max_llm_alerts,
                    timing=timing,
                )
        except Exception as exc:
            err = f"[full_framework] L3 analysis failed: {exc}"
            logger.exception(err)
            errors.append(err)

    total_elapsed_ms = (time.perf_counter() - t0) * 1000

    with timing.measure("result_assembly"):
        # The L3 FinalSecurityAssessment uses alert_id (e.g. "ALT-XXXX") as
        # its key — it does NOT carry event_ids (those live on the Part 2
        # SecurityAlert).  Build two indexes:
        #   alert_id_map  : L3 alert_id  -> FinalSecurityAssessment dict
        #   alert_to_eids : L3 alert_id  -> list of normalized event_ids
        # then resolve event_id -> FinalSecurityAssessment via the bridge.
        alert_id_map: dict[str, dict[str, Any]] = {}
        for fa in final_assessments:
            sec = fa.get("security_assessment", {})
            aid = sec.get("alert_id") or sec.get("alert", {}).get("rule_id")
            # alert_id is the top-level field on SecurityAssessment
            l3_aid = str(fa.get("security_assessment", {}).get("alert_id", ""))
            if l3_aid:
                alert_id_map[l3_aid] = fa

        # Bridge: Part 2 alert_id -> normalized event_ids
        alert_to_eids: dict[str, list[str]] = {}
        for assessment in assessments:
            alert_to_eids[assessment.alert.alert_id] = [
                str(eid) for eid in assessment.alert.event_ids
            ]

        # Build the event_id -> FinalSecurityAssessment lookup
        alert_map: dict[str, dict[str, Any]] = {}
        for l3_aid, fa in alert_id_map.items():
            for eid in alert_to_eids.get(l3_aid, []):
                alert_map[eid] = fa

        # Map Part2 assessments that didn't reach L3 (batch limit)
        part2_map: dict[str, Any] = {}
        for assessment in assessments:
            for eid in assessment.alert.event_ids:
                part2_map[str(eid)] = assessment

        per_event_ms = (time.perf_counter() - t0) * 1000 / max(len(normalized_events), 1)

    for event in normalized_events:
        event_id = str(event.get("event_id", ""))
        fa = alert_map.get(event_id)
        p2 = part2_map.get(event_id)

        if fa:
            sec = fa.get("security_assessment", {})
            alert = sec.get("alert", {})
            risk = sec.get("risk", {})
            validation = fa.get("validation", {})
            explanation = fa.get("explanation", {})
            llm_analysis = fa.get("llm_analysis")
            mitre = sec.get("mitre", {})

            retrieved_evidence = []
            for cti in sec.get("retrieved_cti", []):
                if isinstance(cti, dict):
                    retrieved_evidence.append(
                        {
                            "doc_id": str(cti.get("id", "")),
                            "title": str(cti.get("title", "")),
                            "source": str(cti.get("source", "")),
                            "score": float(cti.get("score", 0.0)),
                            "technique_id": str(cti.get("technique_id", "")),
                            "snippet": str(cti.get("content", ""))[:300],
                        }
                    )

            results.append(
                {
                    "event_id": event_id,
                    "alert_fired": True,
                    "rule_ids_fired": [alert.get("rule_id", "")],
                    "rule_names_fired": [alert.get("rule_name", "")],
                    "risk_score": risk.get("score"),
                    "risk_level": risk.get("level"),
                    "risk_score_source": "deterministic",
                    "retrieved_evidence": retrieved_evidence,
                    "rag_available": len(retrieved_evidence) > 0,
                    "llm_summary": (
                        llm_analysis.get("summary") if llm_analysis else None
                    ),
                    "llm_reasoning": (
                        llm_analysis.get("reasoning") if llm_analysis else None
                    ),
                    "llm_status": fa.get("llm_status", "not_run"),
                    "llm_model": (
                        llm_analysis.get("model_metadata", {}).get("model")
                        if llm_analysis
                        else None
                    ),
                    "llm_recommendation": (
                        llm_analysis.get("analyst_recommendation", [])
                        if llm_analysis
                        else []
                    ),
                    "judge_status": validation.get("status"),
                    "judge_issues": validation.get("issues", []),
                    "judge_checks_passed": validation.get("checks_passed"),
                    "judge_checks_total": validation.get("checks_total"),
                    "evidence_coverage": validation.get("evidence_coverage"),
                    "xai_why_alerted": explanation.get("why_alerted"),
                    "xai_why_risk": explanation.get("why_risk"),
                    "xai_uncertainty": explanation.get("uncertainty"),
                    "mitre_technique_id": mitre.get("technique_id"),
                    "mitre_technique_name": mitre.get("technique_name"),
                    "sigma_detections": list(
                        getattr(p2, "sigma_detections", []) or []
                    ) if p2 is not None else list(
                        (fa.get("security_assessment") or {}).get("sigma_detections") or []
                    ),
                    "latency_ms": per_event_ms,
                    "raw_output": fa,
                }
            )
        elif p2:
            results.append(
                {
                    "event_id": event_id,
                    "alert_fired": True,
                    "rule_ids_fired": [p2.alert.rule_id],
                    "rule_names_fired": [p2.alert.rule_name],
                    "risk_score": p2.risk.score,
                    "risk_level": p2.risk.level,
                    "risk_score_source": "deterministic",
                    "llm_status": "not_run",
                    "mitre_technique_id": p2.mitre_attack.get("technique_id"),
                    "mitre_technique_name": p2.mitre_attack.get("technique_name"),
                    "sigma_detections": list(getattr(p2, "sigma_detections", []) or []),
                    "latency_ms": per_event_ms,
                    "raw_output": p2.model_dump(mode="json"),
                }
            )
        else:
            results.append(
                {
                    "event_id": event_id,
                    "alert_fired": False,
                    "rule_ids_fired": [],
                    "rule_names_fired": [],
                    "risk_score": None,
                    "risk_level": None,
                    "risk_score_source": "none",
                    "llm_status": "not_run",
                    "latency_ms": per_event_ms,
                    "raw_output": {},
                }
            )

    return results, errors

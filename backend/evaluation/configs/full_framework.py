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

from knowledge_graph.builder import GraphBuilder
from knowledge_graph.config import KGConfig
from knowledge_graph.graph import KnowledgeGraph
from knowledge_graph.retriever import GraphRetriever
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
    graph_retriever: GraphRetriever | None = None,
) -> list[dict[str, Any]]:
    """Batch-aware L3 analysis using injected components.

    Mirrors ``pipeline.orchestrator.analyze_assessments`` exactly, but
    operates on the eval-local Part3Orchestrator and BatchLLMEngine that
    were constructed with the explicitly supplied AIClient.  The main
    application's module-level singletons are not touched.

    ``graph_retriever`` is an optional :class:`GraphRetriever` built once
    for the whole evaluation run.  When supplied, graph-derived context
    is attached to each L3 assessment.
    """
    from integration.part2_to_l3 import to_l3_assessment
    from l3.batching import form_batches
    from l3.models.schemas import LLMStatus
    from l3.routing import plan_units
    from vectorstore.retriever import consume_rag_timings, reset_rag_timings

    # Hybrid routing plan (shared with the production pipeline):
    # existing-rule units + Sigma-only/unmatched extras; deterministic-
    # only skips are reason-coded and never reach the batch engine.
    rag_time_per_alert: dict[str, float] = {}
    rag_total_holder = [0.0]

    def _convert(assessment):
        reset_rag_timings()
        l3_input = to_l3_assessment(
            assessment, enriched_index, graph_retriever=graph_retriever
        )
        rag_elapsed = consume_rag_timings()
        rag_time_per_alert[assessment.alert.alert_id] = rag_elapsed
        rag_total_holder[0] += rag_elapsed
        return l3_input

    existing_units, extra_units, decisions, skipped_units = plan_units(
        assessments, enriched_index, max_alerts, _convert
    )
    analyze_units = [
        u for u in existing_units + extra_units if decisions[u.alert_id].analyze
    ]
    l3_inputs: dict[str, Any] = {u.alert_id: u for u in analyze_units}

    timing.accumulate("rag_vector_retrieval", rag_total_holder[0])

    # Deterministic correlation (over LLM-routed units only)
    corr_start = time.perf_counter()
    corr_result = correlation.correlate(list(l3_inputs.values()))
    timing.record("correlation", time.perf_counter() - corr_start, "completed")

    batches = form_batches(corr_result, max_batch_size=MAX_BATCH_SIZE)

    timing.set_overall("total_alerts_received", len(assessments))
    timing.set_overall("total_alerts_processed", len(existing_units))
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
            payload = final.model_dump(mode="json")
            payload["llm_routing"] = decisions[aid].as_dict()
            final_by_id[aid] = payload
            timing.accumulate("result_assembly", time.perf_counter() - t_a)

    # Deterministic-only routed units: no LLM call, labelled skipped.
    for unit in skipped_units:
        decision = decisions[unit.alert_id]
        final = part3.analyze_from_llm(
            unit,
            None,
            LLMStatus.UNAVAILABLE,
            f"LLM skipped by hybrid routing policy: {decision.reason}",
            timing=timing,
        )
        payload = final.model_dump(mode="json")
        payload["llm_routing"] = decision.as_dict()
        payload["llm_status"] = "skipped"
        payload["llm_invoked"] = False
        payload["final_status"] = "deterministic_only"
        final_by_id[unit.alert_id] = payload

    ordered = [
        final_by_id[unit.alert_id]
        for unit in existing_units
        if unit.alert_id in final_by_id
    ]
    ordered.extend(
        final_by_id[unit.alert_id]
        for unit in extra_units
        if unit.alert_id in final_by_id
    )
    return ordered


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

    # -- Graph construction (once per evaluation run) -------------------
    graph: KnowledgeGraph | None = None
    graph_retriever: GraphRetriever | None = None
    if KGConfig().enabled and enriched:
        t_graph = time.perf_counter()
        try:
            builder = GraphBuilder(config=KGConfig())
            graph = builder.build(enriched)
            graph_retriever = GraphRetriever(config=KGConfig())
            timing.accumulate(
                "graph_construction", time.perf_counter() - t_graph
            )
            timing.set_overall("graph_node_count", graph.node_count())
            timing.set_overall(
                "graph_relationship_count", graph.relationship_count()
            )
        except Exception as exc:  # graph build must never fail the pipeline
            logger.warning("Graph construction failed: %s", exc)
            graph = None
            graph_retriever = None

    # Step 3: L3 — RAG + LLM + Judge + XAI
    enriched_index = index_by_event_id(enriched)
    final_assessments: list[dict[str, Any]] = []
    if assessments or enriched:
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
                    graph_retriever=graph_retriever,
                )
            else:
                # Main app path: unchanged production singletons
                final_assessments = analyze_assessments(
                    assessments,
                    enriched_index,
                    max_alerts=max_llm_alerts,
                    timing=timing,
                    graph_retriever=graph_retriever,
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

        # Sigma-only / unmatched routed units carry the event_id in
        # their alert_id (SIGMA-<event_id> / UNMATCHED-<event_id>).
        sigma_fa_map: dict[str, Any] = {}
        for fa in final_assessments:
            routed_aid = str(fa.get("security_assessment", {}).get("alert_id", ""))
            for prefix in ("SIGMA-", "UNMATCHED-"):
                if routed_aid.startswith(prefix):
                    sigma_fa_map[routed_aid[len(prefix) :]] = fa
                    break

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
                    "llm_invoked": bool(
                        (fa.get("llm_routing") or {}).get("analyze", True)
                    ) if fa.get("llm_routing") else None,
                    "llm_routing_category": (fa.get("llm_routing") or {}).get("category", ""),
                    "llm_routing_reason": (fa.get("llm_routing") or {}).get("reason", ""),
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
        elif event_id in sigma_fa_map:
            # Sigma-only / unmatched-suspicious routed unit: no Part 2
            # alert fired, so alert_fired/risk stay honest (False/None)
            # while the AI analysis is retained as an AI-only finding.
            sfa = sigma_fa_map[event_id]
            sec = sfa.get("security_assessment", {})
            s_validation = sfa.get("validation", {})
            s_explanation = sfa.get("explanation", {})
            s_llm = sfa.get("llm_analysis")
            s_mitre = sec.get("mitre", {})
            s_routing = sfa.get("llm_routing") or {}
            s_evidence = []
            for cti in sec.get("retrieved_cti", []):
                if isinstance(cti, dict):
                    s_evidence.append(
                        {
                            "doc_id": str(cti.get("id", "")),
                            "title": str(cti.get("title", "")),
                            "source": str(cti.get("source", "")),
                            "score": float(cti.get("score", 0.0) or 0.0),
                            "technique_id": str(cti.get("technique_id", "")),
                            "snippet": str(cti.get("content", ""))[:300],
                        }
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
                    "retrieved_evidence": s_evidence,
                    "rag_available": len(s_evidence) > 0,
                    "llm_summary": s_llm.get("summary") if s_llm else None,
                    "llm_reasoning": s_llm.get("reasoning") if s_llm else None,
                    "llm_status": sfa.get("llm_status", "not_run"),
                    "llm_invoked": bool(s_routing.get("analyze", False)),
                    "llm_routing_category": s_routing.get("category", ""),
                    "llm_routing_reason": s_routing.get("reason", ""),
                    "llm_model": (
                        s_llm.get("model_metadata", {}).get("model") if s_llm else None
                    ),
                    "llm_recommendation": (
                        s_llm.get("analyst_recommendation", []) if s_llm else []
                    ),
                    "judge_status": s_validation.get("status"),
                    "judge_issues": s_validation.get("issues", []),
                    "judge_checks_passed": s_validation.get("checks_passed"),
                    "judge_checks_total": s_validation.get("checks_total"),
                    "evidence_coverage": s_validation.get("evidence_coverage"),
                    "xai_why_alerted": s_explanation.get("why_alerted"),
                    "xai_why_risk": s_explanation.get("why_risk"),
                    "xai_uncertainty": s_explanation.get("uncertainty"),
                    "mitre_technique_id": s_mitre.get("technique_id"),
                    "mitre_technique_name": s_mitre.get("technique_name"),
                    "sigma_detections": list(sec.get("sigma_detections") or []),
                    "latency_ms": per_event_ms,
                    "raw_output": sfa,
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

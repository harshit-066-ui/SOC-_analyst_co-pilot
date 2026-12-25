"""End-to-end orchestration across the existing layers.

    NormalizedEvent[]      (L1)
        -> ContextEnrichedEvent[]   (L2 enricher)
        -> SecurityAssessment[]     (Part 2 rules + risk)
        -> FinalSecurityAssessment[] (L3 LLM + Judge + XAI)

L3 alert processing is scenario-aware and batched: alerts are first grouped
by a DETERMINISTIC multi-signal correlation engine (no LLM involved in
grouping), then analysed in batches of at most three related alerts.  One
LLM request covers a whole batch; every alert keeps its own identity,
evidence, risk score, Judge verdict and XAI explanation.

Execution-time measurement (component-level, batch-level and total
wall-clock) is collected through :class:`performance.TimingCollector` and
returned as an append-only ``performance_report`` block at the very end
of the pipeline output.  All existing output fields and their order are
preserved.
"""

from __future__ import annotations

import logging
import time
from typing import Any

from integration.part2_to_l3 import to_l3_assessment
from l2.enricher import (
    consume_entity_timings,
    enrich_event,
    reset_entity_timings,
)
from l2.models import ContextEnrichedEvent
from l3.batching import (
    BatchLLMEngine,
    CorrelationEngine,
    form_batches,
)
from l3.models.schemas import LLMStatus
from l3.orchestrator import Part3Orchestrator
from l3.routing import plan_units
from knowledge_graph.builder import GraphBuilder
from knowledge_graph.config import KGConfig
from knowledge_graph.graph import KnowledgeGraph
from knowledge_graph.retriever import GraphRetriever
from part2.api.assessment_routes import assess_events
from part2.models.security_assessment import SecurityAssessment
from performance import TimingCollector
from vectorstore.retriever import consume_rag_timings, reset_rag_timings

logger = logging.getLogger(__name__)

DEFAULT_MAX_LLM_ALERTS = 20
MAX_BATCH_SIZE = 3

_part3 = Part3Orchestrator()
_batch_engine = BatchLLMEngine()
_correlation = CorrelationEngine()


def enrich_events(
    normalized_events: list[dict[str, Any]],
) -> list[ContextEnrichedEvent]:
    """L1 output -> L2 ContextEnrichedEvent list."""

    return [enrich_event(event) for event in normalized_events]


def index_by_event_id(
    enriched_events: list[ContextEnrichedEvent],
) -> dict[str, ContextEnrichedEvent]:
    """Index enriched events by the L1 event_id nested inside ``event``."""

    index: dict[str, ContextEnrichedEvent] = {}

    for enriched in enriched_events:
        event_id = enriched.event.get("event_id")
        if event_id is not None:
            index[str(event_id)] = enriched

    return index


# ---------------------------------------------------------------------------
# Batched L3 analysis
# ---------------------------------------------------------------------------


def analyze_assessments(
    assessments: list[SecurityAssessment],
    enriched_index: dict[str, ContextEnrichedEvent],
    max_alerts: int = DEFAULT_MAX_LLM_ALERTS,
    timing: TimingCollector | None = None,
    graph_retriever: GraphRetriever | None = None,
) -> list[dict[str, Any]]:
    """Part 2 assessments -> L3 FinalSecurityAssessment payloads.

    Scenario-aware batched processing:

    1. Convert each selected assessment to the L3 input contract
       (this is where RAG / vector retrieval executes — timed separately).
    2. Correlate alerts deterministically into scenario groups.
    3. Split groups into batches of at most MAX_BATCH_SIZE.
    4. One batch-aware LLM request per batch, with controlled
       per-alert fallback.
    5. Individual XAI + Judge per alert (unchanged behaviour).

    The returned list keeps the ORIGINAL assessment order, so the
    existing output contract (order and per-alert payload) is preserved.

    ``graph_retriever`` is an optional :class:`GraphRetriever` built once
    for the whole pipeline run.  When supplied, graph-derived context is
    attached to each L3 assessment; when absent, ``graph_context`` is an
    empty list and behaviour is unchanged.
    """
    timing = timing or TimingCollector()

    selected = assessments[:max_alerts]
    skipped = len(assessments) - len(selected)

    # -- 1. Hybrid routing plan + L3 conversion (RAG inside conversion) --
    # Centralized policy (l3/routing.py): existing-rule units, plus
    # Sigma-only / unmatched-suspicious units for events no Part 2 rule
    # covered.  Deterministic-only skips are explicit and reason-coded;
    # Sigma matches alone never suppress analysis.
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

    correlation_start = time.perf_counter()
    existing_units, extra_units, decisions, skipped_units = plan_units(
        assessments, enriched_index, max_alerts, _convert
    )
    analyze_units = [
        u for u in existing_units + extra_units if decisions[u.alert_id].analyze
    ]
    l3_inputs: dict[str, Any] = {u.alert_id: u for u in analyze_units}

    timing.accumulate("rag_vector_retrieval", rag_total_holder[0])

    # -- 2. Deterministic correlation ------------------------------------
    correlation = _correlation.correlate(list(l3_inputs.values()))
    correlation_elapsed = time.perf_counter() - correlation_start
    timing.record("correlation", correlation_elapsed, "completed")

    # -- 3. Batch formation ----------------------------------------------
    batches = form_batches(correlation, max_batch_size=MAX_BATCH_SIZE)

    timing.set_overall("total_alerts_received", len(assessments))
    timing.set_overall("total_alerts_processed", len(selected))
    timing.set_overall("total_alerts_skipped_batch_limit", skipped)
    timing.set_overall("total_correlation_groups", len(correlation.groups))
    timing.set_overall("llm_execution_mode", "batch_aware")
    correlated_groups = sum(1 for g in correlation.groups if g.correlated)
    timing.set_overall("correlated_groups", correlated_groups)
    timing.set_overall("total_batches", len(batches))
    timing.set_overall(
        "uncorrelated_alerts_processed_independently",
        sum(1 for g in correlation.groups if not g.correlated),
    )
    timing.set_overall("configured_max_batch_size", MAX_BATCH_SIZE)

    # -- 4 + 5. Batch-aware LLM, then per-alert XAI/Judge -----------------
    final_by_id: dict[str, dict[str, Any]] = {}
    successful = 0
    failed = 0

    for batch in batches:
        batch_start = time.perf_counter()
        batch_alerts = [l3_inputs[aid] for aid in batch.alert_ids]

        llm_result = _batch_engine.analyze_batch(
            batch_alerts, batch, correlation
        )
        timing.accumulate(
            "llm_processing",
            llm_result.elapsed_seconds,
            "completed" if llm_result.batch_response_valid else "failed",
        )

        batch_rag = sum(rag_time_per_alert.get(aid, 0.0) for aid in batch.alert_ids)
        batch_record: dict[str, Any] = {
            "batch_id": batch.batch_id,
            "correlation_group_id": batch.group_id,
            "alert_ids": list(batch.alert_ids),
            "alert_count": len(batch.alert_ids),
            "started_at_utc": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
            ),
            "llm_request_count": llm_result.llm_request_count,
            "retry_count": llm_result.retry_count,
            "fallback_model_count": llm_result.fallback_count,
            "rag_execution_time_seconds": round(batch_rag, 6),
        }

        for assessment in batch_alerts:
            aid = assessment.alert_id
            analysis, status, error = llm_result.per_alert[aid]

            t_assemble = time.perf_counter()
            final = _part3.analyze_from_llm(
                assessment, analysis, status, error, timing=timing
            )
            payload = final.model_dump(mode="json")
            payload["llm_routing"] = decisions[aid].as_dict()
            final_by_id[aid] = payload
            timing.accumulate("result_assembly", time.perf_counter() - t_assemble)

            if analysis is not None:
                successful += 1
            else:
                failed += 1

        batch_record["elapsed_seconds"] = round(
            time.perf_counter() - batch_start, 6
        )
        batch_record["successful_alert_count"] = sum(
            1
            for aid in batch.alert_ids
            if final_by_id[aid]["llm_analysis"] is not None
        )
        batch_record["failed_alert_count"] = (
            len(batch.alert_ids) - batch_record["successful_alert_count"]
        )
        batch_record["completed_at_utc"] = time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
        )
        # Per-component times inside the batch (LLM measured by engine,
        # RAG measured during conversion; XAI/Judge accumulated on the
        # collector — snapshot deltas taken around the alert loop).
        timing.add_batch_record(batch_record)

    # Deterministic-only routed units: assembled without any LLM call,
    # labelled skipped (never passed/available) with the policy reason.
    for unit in skipped_units:
        decision = decisions[unit.alert_id]
        final = _part3.analyze_from_llm(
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

    routing_reasons: dict[str, int] = {}
    for decision in decisions.values():
        routing_reasons[decision.reason] = routing_reasons.get(decision.reason, 0) + 1
    timing.set_overall("llm_skipped_by_routing", len(skipped_units))
    timing.set_overall("llm_routed_extra_units", len(extra_units))
    timing.set_overall("llm_routing_reasons", routing_reasons)
    timing.set_overall("successful_alerts", successful)
    timing.set_overall("failed_alerts", failed)
    # Actual request/retry totals — measured client deltas, fail-fast
    # connection states contribute ZERO (no request was attempted).
    timing.set_overall(
        "total_llm_requests",
        sum(int(b.get("llm_request_count") or 0) for b in timing.batches),
    )
    timing.set_overall(
        "total_llm_retries",
        sum(int(b.get("retry_count") or 0) for b in timing.batches),
    )
    timing.set_overall(
        "total_llm_model_fallbacks",
        sum(int(b.get("fallback_model_count") or 0) for b in timing.batches),
    )
    if any(b.get("llm_request_count") == 0 for b in timing.batches):
        timing.set_overall(
            "llm_connection_note",
            "One or more batches issued no LLM request because the client "
            "entered a connection-failure (fail-fast) state.",
        )

    # Preserve ORIGINAL assessment order, then routed extra units
    # (Sigma-only / unmatched-suspicious) in event order.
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
# End-to-end pipeline
# ---------------------------------------------------------------------------


def run_pipeline(
    normalized_events: list[dict[str, Any]],
    run_llm: bool = True,
    max_alerts: int = DEFAULT_MAX_LLM_ALERTS,
    l1_timings: dict[str, dict[str, Any]] | None = None,
    include_performance_report: bool = True,
) -> dict[str, Any]:
    """Run L2 -> Part 2 -> L3 over already normalized (L1) events.

    ``l1_timings`` optionally carries component timings recorded by the
    L1 ingestion stage (ingestion/parsing/normalization/deduplication),
    seeded into the performance report so the report covers the whole run.

    The performance report (when enabled) is appended as the FINAL key of
    the result dict — every existing field keeps its name, type and order.
    """
    timing = TimingCollector()
    wall_start = time.perf_counter()

    if l1_timings:
        timing.seed_components(l1_timings)
    else:
        # L1 ran earlier (separate session stage), outside this run.
        timing.mark_not_executed(
            "ingestion",
            "parsing",
            "normalization",
            "deduplication",
        )

    # Entity extraction executes inside L2 enrichment — measured separately
    # so its time is attributed to its own component.
    reset_entity_timings()
    with timing.measure("enrichment"):
        enriched_events = enrich_events(normalized_events)
    timing.record(
        "entity_extraction", consume_entity_timings(), "completed"
    )

    with timing.measure("part2_rules_and_risk"):
        assessments = assess_events(enriched_events)

    # -- Graph construction (once per pipeline execution) ----------------
    # Built after Part 2 so it can use the enriched events' entities,
    # MITRE mappings, and external intelligence.  Built regardless of
    # run_llm so the graph exists for any downstream consumer; retrieval
    # itself is gated by the graph_retriever being passed to L3 only when
    # LLM analysis runs.
    graph: KnowledgeGraph | None = None
    graph_retriever: GraphRetriever | None = None
    if KGConfig().enabled and enriched_events:
        t_graph = time.perf_counter()
        try:
            builder = GraphBuilder(config=KGConfig())
            graph = builder.build(enriched_events)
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

    final_assessments: list[dict[str, Any]] = []
    # Routed extras (Sigma-only / unmatched-suspicious) must reach L3
    # even when zero Part 2 alerts fired — assessments may be empty here.
    if run_llm and (assessments or enriched_events):
        final_assessments = analyze_assessments(
            assessments,
            index_by_event_id(enriched_events),
            max_alerts=max_alerts,
            timing=timing,
            graph_retriever=graph_retriever,
        )
    else:
        timing.mark_not_executed(
            "correlation",
            "rag_vector_retrieval",
            "llm_processing",
            "judge_validation",
        )
        timing.set_overall("total_alerts_received", len(assessments))
        timing.set_overall("total_alerts_processed", 0)
        timing.set_overall("total_batches", 0)
        timing.set_overall("llm_execution_mode", "disabled")

    with timing.measure("result_assembly"):
        result = {
            "stages": {
                "l1": {"normalized_events": len(normalized_events)},
                "l2": {"enriched_events": len(enriched_events)},
                "part2": {"alerts": len(assessments)},
                "l3": {
                    "analyzed": len(final_assessments),
                    "skipped": max(0, len(assessments) - len(final_assessments)),
                },
            },
            "enriched_events": [
                enriched.model_dump(mode="json") for enriched in enriched_events
            ],
            "assessments": [
                assessment.model_dump(mode="json") for assessment in assessments
            ],
            "final_assessments": final_assessments,
        }

    logger.info(
        "Pipeline complete | events=%d | alerts=%d | analyzed=%d",
        len(normalized_events),
        len(assessments),
        len(final_assessments),
    )

    if include_performance_report:
        timing.set_overall(
            "total_pipeline_execution_seconds",
            round(time.perf_counter() - wall_start, 6),
        )
        # Append-only: performance report is the LAST key of the output.
        result["performance_report"] = timing.build_report()

    return result

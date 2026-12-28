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
    """
    timing = timing or TimingCollector()

    selected = assessments[:max_alerts]
    skipped = len(assessments) - len(selected)

    # -- 1. L3 input conversion (RAG retrieval executes inside) ---------
    l3_inputs: dict[str, Any] = {}
    rag_time_per_alert: dict[str, float] = {}
    rag_total = 0.0
    correlation_start = time.perf_counter()

    for assessment in selected:
        reset_rag_timings()
        l3_input = to_l3_assessment(assessment, enriched_index)
        rag_elapsed = consume_rag_timings()
        rag_time_per_alert[assessment.alert.alert_id] = rag_elapsed
        rag_total += rag_elapsed
        l3_inputs[assessment.alert.alert_id] = l3_input

    if rag_total > 0:
        timing.accumulate("rag_vector_retrieval", rag_total)
    else:
        # RAG executed (inside conversion) even when it returned nothing
        # measurable above zero — it did run.
        timing.accumulate("rag_vector_retrieval", rag_total)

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
            final_by_id[aid] = final.model_dump(mode="json")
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

    # Preserve ORIGINAL assessment order in the returned list.
    return [
        final_by_id[assessment.alert.alert_id]
        for assessment in selected
        if assessment.alert.alert_id in final_by_id
    ]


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

    final_assessments: list[dict[str, Any]] = []
    if run_llm and assessments:
        final_assessments = analyze_assessments(
            assessments,
            index_by_event_id(enriched_events),
            max_alerts=max_alerts,
            timing=timing,
        )
    elif run_llm:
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

    # Process unmatched events (no rule matched) through L3 individually.
    matched_event_ids = set()
    for a in assessments:
        for eid in a.alert.event_ids:
            matched_event_ids.add(str(eid))
    unmatched_inputs = []
    for ev in normalized_events:
        eid = str(ev.get("event_id", ""))
        if eid in matched_event_ids:
            continue
        enriched = index_by_event_id(enriched_events).get(eid)
        from integration.part2_to_l3 import to_l3_unmatched_event

        unmatched_inputs.append((eid, to_l3_unmatched_event(ev, enriched)))

    unmatched_results = []
    if run_llm:
        # Apply max_alerts limit to combined work items
        total_work = len(final_assessments) + len(unmatched_inputs)
        # Process within limit
        processed_unmatched = 0
        for eid, l3_input in unmatched_inputs:
            if processed_unmatched >= max(0, max_alerts - len(final_assessments)):
                # Deferred
                fa = _part3.analyze_from_llm(l3_input, None, LLMStatus.DEFERRED, None, rule_matched=False)
                fa.processing_decision = "Deferred: production LLM limit reached (max_alerts)."
                unmatched_results.append(fa.model_dump(mode="json"))
                continue
            try:
                fa = _part3.analyze(l3_input, rule_matched=False)
                unmatched_results.append(fa.model_dump(mode="json"))
                processed_unmatched += 1
            except Exception as exc:
                logger.exception("Unmatched L3 failed for %s: %s", eid, exc)
    # Append unmatched results to final_assessments
    final_assessments = final_assessments + unmatched_results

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
            "event_results": [
                {
                    "event_id": str(ev.get("event_id", "")),
                    "matched_rule": str(ev.get("event_id", "")) in matched_event_ids,
                    "rule_ids": [],
                    "llm_status": "unknown",
                    "processing_decision": "",
                    "deferred": False,
                    "xai_why_alerted": None,
                    "xai_why_risk": None,
                    "xai_uncertainty": None,
                }
                for ev in normalized_events
            ],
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

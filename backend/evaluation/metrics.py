"""Evaluation metrics calculator.

Calculates classification, performance, and quality metrics from
per-case results. All metrics are clearly labelled as unavailable when
their required inputs are missing — no zero-substitution for absent data.
"""

from __future__ import annotations

import math
import statistics
from typing import Any

from evaluation.models import (
    CaseConfigResult,
    CaseOutcome,
    ConfigMetrics,
    ConfigurationID,
    DetectionContentMetrics,
    GroundTruthDataset,
    OperationalPerformance,
)


def classify_case(
    result: CaseConfigResult,
    label: str | None,
) -> CaseOutcome:
    """Assign TP/FP/TN/FN based on alert_fired and ground truth label.

    If no ground truth label is provided, or if the case failed execution/prediction,
    the outcome is UNKNOWN (excluded from TP/FP/TN/FN counts to prevent silent
    false-negative or true-negative bias).

    Parameters
    ----------
    result:
        The configuration result for this case.
    label:
        'malicious', 'benign', or 'suspicious' (or None if no ground truth).
        'suspicious' labels are treated as UNKNOWN — they cannot be classified
        as true positives or true negatives without additional context.
    """
    if label is None or result.status == "failed":
        return CaseOutcome.UNKNOWN
    if label == "suspicious":
        # Suspicious events cannot be definitively classified as TP/FP/TN/FN
        # without additional context, so they are excluded from metrics.
        return CaseOutcome.UNKNOWN
    fired = result.alert_fired
    positive = label == "malicious"
    if fired and positive:
        return CaseOutcome.TRUE_POSITIVE
    if fired and not positive:
        return CaseOutcome.FALSE_POSITIVE
    if not fired and not positive:
        return CaseOutcome.TRUE_NEGATIVE
    # not fired and positive
    return CaseOutcome.FALSE_NEGATIVE


def compute_metrics(
    config_id: ConfigurationID,
    case_results: list[CaseConfigResult],
) -> ConfigMetrics:
    """Compute all available metrics for one configuration.

    Metrics that require ground truth are set to None (not 0) when labels
    are unavailable. The metrics_note field explains any gaps or failure exclusions.
    """
    m = ConfigMetrics(
        config_id=config_id,
        cases_total=len(case_results),
    )

    notes: list[str] = []
    latencies: list[float] = []
    risk_scores: list[float] = []
    coverage_values: list[float] = []
    llm_available = 0
    llm_unavailable = 0
    rag_retrieved = 0
    judge_passed = 0
    judge_failed = 0
    judge_review = 0
    judge_run_count = 0

    has_ground_truth = any(
        r.ground_truth_label is not None for r in case_results
    )
    has_outcome = any(r.outcome != CaseOutcome.UNKNOWN for r in case_results)

    for r in case_results:
        if r.status == "completed":
            m.cases_completed += 1
        elif r.status == "failed":
            m.cases_failed += 1

        # Latency
        if r.latency_ms is not None:
            latencies.append(r.latency_ms)

        # Risk scores
        if r.risk_score is not None:
            risk_scores.append(float(r.risk_score))
            m.risk_score_available_count += 1

        # LLM availability
        if r.llm_status == "available":
            llm_available += 1
        elif r.llm_status in ("unavailable", "partial", "failed"):
            llm_unavailable += 1

        # RAG
        if r.rag_available:
            rag_retrieved += 1

        # Evidence coverage
        if r.evidence_coverage is not None:
            coverage_values.append(float(r.evidence_coverage))

        # Judge outcomes
        if r.judge_status is not None:
            judge_run_count += 1
            if r.judge_status == "passed":
                judge_passed += 1
            elif r.judge_status == "failed":
                judge_failed += 1
            elif r.judge_status == "review":
                judge_review += 1

        # Classification counts
        if r.outcome == CaseOutcome.TRUE_POSITIVE:
            m.tp += 1
        elif r.outcome == CaseOutcome.FALSE_POSITIVE:
            m.fp += 1
        elif r.outcome == CaseOutcome.TRUE_NEGATIVE:
            m.tn += 1
        elif r.outcome == CaseOutcome.FALSE_NEGATIVE:
            m.fn += 1

    # LLM / RAG
    m.llm_available_count = llm_available
    m.llm_unavailable_count = llm_unavailable
    m.rag_retrieved_count = rag_retrieved

    # Evidence grounding rate
    if coverage_values:
        m.evidence_grounding_rate = round(
            statistics.mean(coverage_values), 4
        )

    # Judge
    if judge_run_count > 0:
        m.judge_ran_count = judge_run_count
        m.judge_passed_count = judge_passed
        m.judge_failed_count = judge_failed
        m.judge_review_count = judge_review
        m.judge_pass_rate = round(judge_passed / judge_run_count, 4)

    # Latency
    if latencies:
        m.latency_mean_ms = round(statistics.mean(latencies), 2)
        m.latency_min_ms = round(min(latencies), 2)
        m.latency_max_ms = round(max(latencies), 2)
        sorted_lat = sorted(latencies)
        idx = max(0, math.ceil(0.95 * len(sorted_lat)) - 1)
        m.latency_p95_ms = round(sorted_lat[idx], 2)

    # Risk score stats
    if risk_scores:
        m.risk_score_mean = round(statistics.mean(risk_scores), 2)
        m.risk_score_std = (
            round(statistics.stdev(risk_scores), 2)
            if len(risk_scores) > 1
            else 0.0
        )

    # Document failure exclusions
    if m.cases_failed > 0:
        notes.append(
            f"{m.cases_failed} case(s) failed prediction/execution and were excluded from classification metrics."
        )

    # Classification metrics — only when ground truth is available
    if not has_outcome or not has_ground_truth:
        notes.append(
            "Precision, recall, F1, FPR, FNR: Not available — "
            "no ground truth labels or valid completed predictions provided for this run."
        )
    else:
        tp, fp, tn, fn = m.tp, m.fp, m.tn, m.fn

        # Precision
        if tp + fp > 0:
            m.precision = round(tp / (tp + fp), 4)
        else:
            m.precision = None
            notes.append("Precision: Not available — no positive predictions made.")

        # Recall (sensitivity)
        if tp + fn > 0:
            m.recall = round(tp / (tp + fn), 4)
        else:
            m.recall = None
            notes.append("Recall: Not available — no positive ground-truth cases.")

        # F1
        if m.precision is not None and m.recall is not None:
            p, r = m.precision, m.recall
            if p + r > 0:
                m.f1_score = round(2 * p * r / (p + r), 4)
            else:
                m.f1_score = 0.0
        else:
            m.f1_score = None
            notes.append("F1: Not available — precision or recall unavailable.")

        # False Positive Rate
        if fp + tn > 0:
            m.false_positive_rate = round(fp / (fp + tn), 4)
        else:
            m.false_positive_rate = None
            notes.append("FPR: Not available — no negative ground-truth cases.")

        # False Negative Rate
        if fn + tp > 0:
            m.false_negative_rate = round(fn / (fn + tp), 4)
        else:
            m.false_negative_rate = None
            notes.append("FNR: Not available — no positive ground-truth cases.")

    m.metrics_note = " | ".join(notes) if notes else "All applicable metrics computed."

    # Benchmark Section C (additive): derived from the same case results
    # plus any operational measurements supplied by the orchestrator.
    m.section_c = build_section_c(config_id, case_results)

    # Detection-content metrics (additive): Sigma provenance split etc.
    m.detection_content = build_detection_content_metrics(
        case_results, config_id=config_id
    )

    return m


def build_detection_content_metrics(
    case_results: list[CaseConfigResult],
    *,
    config_id: ConfigurationID | None = None,
    intel_delta: dict[str, Any] | None = None,
    unsupported_rule_count: int | None = None,
    sigma_evaluation_time_ms: float | None = None,
    total_processing_time_ms: float | None = None,
) -> DetectionContentMetrics:
    """Build the additive detection-content block for one configuration.

    Purely derived from case results plus measured deltas supplied by
    the orchestrator.  No existing metric or formula is touched.
    """
    local_count = 0
    external_count = 0
    external_unique_events = 0
    unique_sigma_events = 0
    overlap = 0
    additional_evidence = 0
    rag_hits_on_alerted: list[float] = []
    llm_eligible = 0
    llm_invoked_count = 0
    llm_skipped_count = 0
    llm_skip_reasons: dict[str, int] = {}
    llm_success = 0
    llm_failure = 0
    rag_retrievals = 0
    rag_docs_passed = 0
    judge_passed = judge_failed = judge_review = judge_skipped = 0
    ai_only = 0

    for case in case_results:
        external_here = 0
        sigma_here = 0
        for det in case.sigma_detections or []:
            if not isinstance(det, dict):
                continue
            sigma_here += 1
            if str(det.get("rule_source", "")).startswith("sigma_external"):
                external_count += 1
                external_here += 1
                additional_evidence += len(det.get("matched_evidence") or [])
            else:
                local_count += 1
        if sigma_here:
            unique_sigma_events += 1
        if external_here:
            external_unique_events += 1
            if case.alert_fired:
                overlap += 1
        if case.alert_fired:
            rag_hits_on_alerted.append(float(len(case.retrieved_evidence or [])))

        # Routing observability: invoked/skipped are only counted where
        # a routing decision exists (llm_invoked is not None, set by the
        # orchestrator mapping or the config runners).  E1 stays 0.
        if case.llm_invoked is not None:
            llm_eligible += 1
            if case.llm_invoked:
                llm_invoked_count += 1
            else:
                llm_skipped_count += 1
                reason = case.llm_routing_reason or "skipped"
                llm_skip_reasons[reason] = llm_skip_reasons.get(reason, 0) + 1
        if case.llm_status == "available":
            llm_success += 1
            rag_docs_passed += len(case.retrieved_evidence or [])
            if not case.alert_fired:
                ai_only += 1
        elif case.llm_status in ("unavailable", "partial", "failed"):
            llm_failure += 1
        if case.rag_available:
            rag_retrievals += 1
        if case.judge_status == "passed":
            judge_passed += 1
        elif case.judge_status == "failed":
            judge_failed += 1
        elif case.judge_status == "review":
            judge_review += 1
        elif case.judge_status == "skipped":
            judge_skipped += 1

    cache_hits = cache_lookups = api_requests = sync_failures = None
    if intel_delta:
        cache_hits = _intel_delta_value(intel_delta, "cache_hits")
        cache_lookups = _intel_delta_value(intel_delta, "cache_lookups")
        sync_failures = _intel_delta_value(intel_delta, "api_failures")
        request_keys = (
            "requests_mitre_background",
            "requests_mitre_live",
            "requests_nvd_background",
            "requests_nvd_live",
            "requests_cisa_background",
            "requests_cisa_live",
        )
        partial = [
            _intel_delta_value(intel_delta, key) for key in request_keys
        ]
        api_requests = (
            sum(value for value in partial if value is not None)
            if any(value is not None for value in partial)
            else None
        )

    overhead = None
    if total_processing_time_ms is not None:
        latencies = [
            r.latency_ms for r in case_results if r.latency_ms is not None
        ]
        if latencies:
            overhead = round(float(total_processing_time_ms) - sum(latencies), 2)

    return DetectionContentMetrics(
        local_sigma_detections=local_count,
        external_sigma_detections=external_count,
        external_unique_events=external_unique_events,
        overlap_existing_external=overlap,
        additional_evidence_items=additional_evidence,
        unsupported_rule_count=unsupported_rule_count,
        intelligence_cache_hits=cache_hits,
        intelligence_cache_lookups=cache_lookups,
        external_api_requests=api_requests,
        sync_failures=sync_failures,
        retrieval_hits_per_alerted_case=(
            round(statistics.mean(rag_hits_on_alerted), 4)
            if rag_hits_on_alerted
            else None
        ),
        sigma_evaluation_time_ms=(
            round(float(sigma_evaluation_time_ms), 2)
            if sigma_evaluation_time_ms is not None
            else None
        ),
        processing_overhead_ms=overhead,
        unique_sigma_matched_events=unique_sigma_events,
        llm_eligible_events=llm_eligible,
        llm_invoked_events=llm_invoked_count,
        llm_skipped_events=llm_skipped_count,
        llm_skip_reasons=llm_skip_reasons,
        llm_success_count=llm_success,
        llm_failure_count=llm_failure,
        rag_retrievals=rag_retrievals,
        rag_documents_passed_to_llm=rag_docs_passed,
        judge_passed_count=judge_passed,
        judge_failed_count=judge_failed,
        judge_review_count=judge_review,
        judge_skipped_count=judge_skipped,
        ai_only_findings=ai_only,
    )


# ---------------------------------------------------------------------------
# Benchmark Section C — Operational Performance
# ---------------------------------------------------------------------------

_EXTERNAL_REQUEST_KEYS = (
    "mitre_background",
    "mitre_live",
    "nvd_background",
    "nvd_live",
    "cisa_background",
    "cisa_live",
)


def _intel_delta_value(intel_delta: dict[str, Any] | None, key: str) -> int | None:
    if not intel_delta:
        return None
    value = intel_delta.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def build_section_c(
    config_id: ConfigurationID,
    case_results: list[CaseConfigResult],
    *,
    total_processing_time_ms: float | None = None,
    llm_request_count: int | None = None,
    llm_input_tokens: int | None = None,
    llm_output_tokens: int | None = None,
    token_usage_note: str = "",
    intel_delta: dict[str, Any] | None = None,
) -> OperationalPerformance:
    """Build the additive Section C block for one configuration.

    - C1/C2: ``total_processing_time_ms`` is the measured per-config
      wall clock when the orchestrator supplies it; otherwise the sum
      of recorded per-case latencies is used and labelled as such.
      The average denominator is always ATTEMPTED scenarios.
    - C3–C5: values are taken verbatim from the caller's measured
      counters (LLM request/token deltas); ``None`` stays ``None``
      (reported as N/A) — nothing is estimated.
    - C6/C7: taken from an intelligence-counter snapshot delta when
      supplied; otherwise reported as unavailable (``None``).
    - C8: attempted/completed/failed from case statuses; LLM failures
      from per-case ``llm_status``; API failures only from measured
      intelligence counters.
    """
    notes: list[str] = []
    attempted = len(case_results)
    completed = sum(1 for r in case_results if r.status == "completed")
    failed = sum(1 for r in case_results if r.status == "failed")
    llm_failures = sum(
        1 for r in case_results if r.llm_status in ("unavailable", "failed", "partial")
    )

    total_time_source = ""
    total_ms = total_processing_time_ms
    if total_ms is None:
        latencies = [r.latency_ms for r in case_results if r.latency_ms is not None]
        if latencies:
            total_ms = round(sum(latencies), 2)
            total_time_source = "sum_of_case_latencies"
            notes.append(
                "C1 total falls back to the sum of per-case latencies; "
                "wall-clock measurement is supplied by the experiment orchestrator."
            )
    else:
        total_time_source = "measured_wall_clock"

    average_ms = (
        round(total_ms / attempted, 2)
        if (total_ms is not None and attempted > 0)
        else None
    )

    if intel_delta:
        external_requests = {
            key: _intel_delta_value(intel_delta, f"requests_{key}")
            for key in _EXTERNAL_REQUEST_KEYS
        }
        cache_lookups = _intel_delta_value(intel_delta, "cache_lookups")
        cache_hits = _intel_delta_value(intel_delta, "cache_hits")
        cache_time = intel_delta.get("cache_lookup_time_ms")
        live_time = intel_delta.get("live_lookup_time_ms")
        sync_time = intel_delta.get("sync_time_ms")
        local_cache_lookup_time_ms = (
            round(float(cache_time), 2) if isinstance(cache_time, (int, float)) else None
        )
        live_api_lookup_time_ms = (
            round(float(live_time), 2) if isinstance(live_time, (int, float)) else None
        )
        background_sync_time_ms = (
            round(float(sync_time), 2) if isinstance(sync_time, (int, float)) else None
        )
        api_related_failures = _intel_delta_value(intel_delta, "api_failures")
    else:
        external_requests = {key: None for key in _EXTERNAL_REQUEST_KEYS}
        cache_lookups = None
        cache_hits = None
        local_cache_lookup_time_ms = None
        live_api_lookup_time_ms = None
        background_sync_time_ms = None
        api_related_failures = None
        notes.append(
            "C6/C7 external-API and cache measurements were not instrumented "
            "by this calculation path (the experiment orchestrator supplies measured deltas)."
        )

    if llm_input_tokens is None or llm_output_tokens is None:
        if not token_usage_note:
            token_usage_note = (
                "Token usage not reported by the LLM provider for this run "
                "(reported as N/A; never estimated)."
            )

    return OperationalPerformance(
        total_processing_time_ms=round(total_ms, 2) if total_ms is not None else None,
        average_processing_time_ms=average_ms,
        average_denominator="attempted_scenarios",
        total_time_source=total_time_source,
        llm_request_count=llm_request_count,
        llm_input_tokens=llm_input_tokens,
        llm_output_tokens=llm_output_tokens,
        token_usage_note=token_usage_note,
        external_api_requests=external_requests,
        cache_lookups=cache_lookups,
        cache_hits=cache_hits,
        local_cache_lookup_time_ms=local_cache_lookup_time_ms,
        live_api_lookup_time_ms=live_api_lookup_time_ms,
        background_sync_time_ms=background_sync_time_ms,
        scenarios_attempted=attempted,
        scenarios_completed=completed,
        scenarios_failed=failed,
        api_related_failures=api_related_failures,
        llm_related_failures=llm_failures,
        notes=notes,
    )


def apply_ground_truth(
    case_results: list[CaseConfigResult],
    ground_truth: GroundTruthDataset | None,
) -> list[CaseConfigResult]:
    """Attach ground truth labels and outcomes to case results in-place."""
    if not ground_truth:
        return case_results

    label_map = ground_truth.label_map()
    for result in case_results:
        lbl = label_map.get(result.event_id)
        if lbl:
            result.ground_truth_label = lbl.label
            result.outcome = classify_case(result, lbl.label)
    return case_results


def results_to_csv_rows(
    case_results: list[CaseConfigResult],
) -> list[dict[str, Any]]:
    """Convert case results to flat dicts suitable for CSV export."""
    rows: list[dict[str, Any]] = []
    for r in case_results:
        rows.append(
            {
                "config_id": r.config_id.value,
                "event_id": r.event_id,
                "status": r.status,
                "alert_fired": r.alert_fired,
                "rule_ids": "|".join(r.rule_ids_fired),
                "risk_score": r.risk_score,
                "risk_level": r.risk_level,
                "risk_score_source": r.risk_score_source,
                "llm_status": r.llm_status,
                "llm_model": r.llm_model,
                "judge_status": r.judge_status,
                "judge_checks_passed": r.judge_checks_passed,
                "judge_checks_total": r.judge_checks_total,
                "evidence_coverage": r.evidence_coverage,
                "rag_hits": len(r.retrieved_evidence),
                "mitre_technique_id": r.mitre_technique_id,
                "ground_truth_label": r.ground_truth_label,
                "outcome": r.outcome.value,
                "latency_ms": r.latency_ms,
                "error": r.error,
            }
        )
    return rows

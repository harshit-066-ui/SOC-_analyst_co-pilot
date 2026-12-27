"""Evaluation Lab orchestrator.

Runs one or more configurations against the same normalized events and
records the results in an Experiment object.

Design constraints:
- Normalize events ONCE; pass the same normalized list to all configs.
- Never silently substitute a configuration if a component fails.
- Record failures honestly — a failed config doesn't abort the others.
- Risk scores from the deterministic engine are never modified.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
import uuid
from datetime import datetime
from typing import Any

from evaluation.models import (
    CONFIGURATION_REGISTRY,
    CaseConfigResult,
    CaseOutcome,
    ConfigMetrics,
    ConfigurationID,
    DatasetInfo,
    Experiment,
    ExperimentConfig,
    ExperimentStatus,
    GroundTruthDataset,
)
from evaluation.metrics import (
    apply_ground_truth,
    build_detection_content_metrics,
    build_section_c,
    compute_metrics,
)
from evaluation.persistence import load_ground_truth, save_experiment

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _fingerprint(events: list[dict[str, Any]]) -> str:
    canon = json.dumps(events, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canon.encode()).hexdigest()


def _ruleset_fingerprint() -> str:
    """Return a fingerprint of the currently loaded rules.json for reproducibility."""
    try:
        from pathlib import Path
        rules_path = (
            Path(__file__).resolve().parent.parent
            / "part2"
            / "rules_config"
            / "rules.json"
        )
        if rules_path.exists():
            content = rules_path.read_bytes()
            return hashlib.sha256(content).hexdigest()[:16]
        return "unavailable"
    except Exception:
        return "unavailable"


def _get_l3_config() -> tuple[str, str, str]:
    """Return (model_id, rag_collection, embedding_model) from config."""
    try:
        from l3.config import AI_PRIMARY_MODEL
        from vectorstore.config import QDRANT_COLLECTION
        from embeddings.config import EMBEDDING_MODEL
        return AI_PRIMARY_MODEL, QDRANT_COLLECTION, EMBEDDING_MODEL
    except Exception:
        return "unknown", "unknown", "unknown"


def _int_or_none(value: Any) -> int | None:
    """Return ``value`` only if it is a real ``int`` (mock-safe)."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _llm_client_snapshot(client: Any) -> dict[str, int | None]:
    """Snapshot cumulative counters from the shared evaluation LLM client.

    Read with ``getattr`` + strict int checks so test doubles (e.g.
    ``unittest.mock.MagicMock`` clients) yield ``None`` instead of
    breaking arithmetic — Section C then reports N/A honestly.
    """
    if client is None:
        return {}
    return {
        "request_count": _int_or_none(getattr(client, "request_count", None)),
        "usage_input_tokens_total": _int_or_none(
            getattr(client, "usage_input_tokens_total", None)
        ),
        "usage_output_tokens_total": _int_or_none(
            getattr(client, "usage_output_tokens_total", None)
        ),
        "usage_input_reported_count": _int_or_none(
            getattr(client, "usage_input_reported_count", None)
        ),
        "usage_output_reported_count": _int_or_none(
            getattr(client, "usage_output_reported_count", None)
        ),
    }


def _intel_snapshot() -> dict[str, Any] | None:
    """Snapshot intel operational counters, or None if unavailable."""
    # External intelligence has been removed; all counters are None.
    return None


def _intel_delta(
    before: dict[str, Any] | None, after: dict[str, Any] | None
) -> dict[str, Any] | None:
    """Per-key difference of two intel counter snapshots (this run only)."""
    if not before or not after:
        return None
    keys = (
        "requests_mitre_background",
        "requests_mitre_live",
        "requests_nvd_background",
        "requests_nvd_live",
        "requests_cisa_background",
        "requests_cisa_live",
        "cache_lookups",
        "cache_hits",
        "api_failures",
        "cache_lookup_time_ms",
        "live_lookup_time_ms",
        "sync_time_ms",
    )
    delta: dict[str, Any] = {}
    for key in keys:
        b, a = before.get(key), after.get(key)
        if isinstance(b, (int, float)) and isinstance(a, (int, float)):
            delta[key] = max(0, a - b)
    return delta


def _sigma_snapshot() -> dict[str, Any]:
    """Snapshot Sigma engine unsupported count + cumulative eval time."""
    try:
        from sigma_engine.engine import get_sigma_engine

        status = get_sigma_engine().status()
        stats = status.get("stats") or {}
        return {
            "unsupported": _int_or_none(status.get("rules_unsupported")),
            "evaluate_ms": stats.get("evaluate_time_total_ms"),
        }
    except Exception:
        return {}


def _section_c_llm_values(
    config_id: ConfigurationID,
    before: dict[str, int | None],
    after: dict[str, int | None],
) -> tuple[int | None, int | None, int | None, str]:
    """Derive (requests, input_tokens, output_tokens, note) for Section C.

    Non-LLM configurations report an actual 0.  LLM configurations use
    measured client-counter deltas; token values stay ``None`` (N/A)
    unless the provider actually reported usage during this run.
    """
    uses_llm = CONFIGURATION_REGISTRY[config_id].components.get("llm", False)
    if not uses_llm:
        return 0, 0, 0, "Configuration does not use an LLM; actual consumption is zero."

    def _delta(key: str) -> int | None:
        b, a = before.get(key), after.get(key)
        if isinstance(b, int) and isinstance(a, int):
            return max(0, a - b)
        return None

    requests = _delta("request_count")
    if requests is None:
        return None, None, None, (
            "LLM request counters unavailable from the client used for this run."
        )
    if requests == 0:
        return 0, 0, 0, "No LLM requests were issued for this configuration in this run."

    input_tokens = (
        _delta("usage_input_tokens_total")
        if (_delta("usage_input_reported_count") or 0) > 0
        else None
    )
    output_tokens = (
        _delta("usage_output_tokens_total")
        if (_delta("usage_output_reported_count") or 0) > 0
        else None
    )
    note = ""
    if input_tokens is None or output_tokens is None:
        note = "LLM provider did not report token usage for this run (reported as N/A)."
    return requests, input_tokens, output_tokens, note


def _make_case_result(
    config_id: ConfigurationID,
    event_id: str,
    raw: dict[str, Any],
    status: str = "completed",
) -> CaseConfigResult:
    """Map a raw result dict from a config runner into a CaseConfigResult."""
    retrieved_evidence = []
    for ev in raw.get("retrieved_evidence", []):
        from evaluation.models import RetrievedEvidence
        retrieved_evidence.append(
            RetrievedEvidence(
                doc_id=str(ev.get("doc_id", "")),
                title=str(ev.get("title", "")),
                source=str(ev.get("source", "")),
                score=float(ev.get("score", 0.0)),
                technique_id=str(ev.get("technique_id", "")),
                snippet=str(ev.get("snippet", ""))[:300],
            )
        )

    return CaseConfigResult(
        config_id=config_id,
        event_id=event_id,
        status=status,
        alert_fired=bool(raw.get("alert_fired", False)),
        rule_ids_fired=raw.get("rule_ids_fired", []),
        rule_names_fired=raw.get("rule_names_fired", []),
        risk_score=raw.get("risk_score"),
        risk_level=raw.get("risk_level"),
        risk_score_source=raw.get("risk_score_source", "none"),
        retrieved_evidence=retrieved_evidence,
        rag_available=bool(raw.get("rag_available", False)),
        llm_summary=raw.get("llm_summary"),
        llm_reasoning=raw.get("llm_reasoning"),
        llm_status=raw.get("llm_status", "not_run"),
        llm_model=raw.get("llm_model"),
        llm_recommendation=raw.get("llm_recommendation", []),
        judge_status=raw.get("judge_status"),
        judge_issues=raw.get("judge_issues", []),
        judge_checks_passed=raw.get("judge_checks_passed"),
        judge_checks_total=raw.get("judge_checks_total"),
        evidence_coverage=raw.get("evidence_coverage"),
        xai_why_alerted=raw.get("xai_why_alerted"),
        xai_why_risk=raw.get("xai_why_risk"),
        xai_uncertainty=raw.get("xai_uncertainty"),
        sigma_detections=raw.get("sigma_detections", []) or [],
        llm_invoked=(
            bool(raw.get("llm_invoked"))
            if raw.get("llm_invoked") is not None
            else (
                None
                if raw.get("llm_status", "not_run") == "not_run"
                else (
                    False
                    if raw.get("llm_status") == "skipped"
                    else True
                )
            )
        ),
        llm_routing_category=raw.get("llm_routing_category", "") or "",
        llm_routing_reason=raw.get("llm_routing_reason", "") or "",
        coverage_status=raw.get("coverage_status", "") or "",
        escalation_reason=raw.get("escalation_reason", "") or "",
        mitre_technique_id=raw.get("mitre_technique_id"),
        mitre_technique_name=raw.get("mitre_technique_name"),
        latency_ms=raw.get("latency_ms"),
        error=raw.get("error"),
        raw_output=raw.get("raw_output", {}),
    )


def _run_single_config(
    config_id: ConfigurationID,
    normalized_events: list[dict[str, Any]],
    timing=None,
    llm_client=None,
) -> tuple[list[CaseConfigResult], list[str]]:
    """Dispatch to the appropriate config runner module.

    ``timing`` is an optional ``performance.TimingCollector`` used by the
    full-framework configuration (which runs the production batched
    pipeline) to record component and batch execution times.

    ``llm_client`` is an ``AIClient`` instance shared across all LLM-based
    configurations in one experiment run.  Passing it explicitly ensures
    all configs use the same model identifier and base URL that was
    resolved when the experiment started, rather than relying on
    module-level singletons that may have been created with stale config.
    """
    case_results: list[CaseConfigResult] = []
    errors: list[str] = []

    try:
        if config_id == ConfigurationID.RULE_BASED_ONLY:
            from evaluation.configs.rule_based_only import run
            raw_results, run_errors = run(normalized_events)

        elif config_id == ConfigurationID.LLM_ONLY:
            from evaluation.configs.llm_only import run
            raw_results, run_errors = run(normalized_events, llm_client=llm_client)

        elif config_id == ConfigurationID.LLM_RAG:
            from evaluation.configs.llm_rag import run
            raw_results, run_errors = run(normalized_events, llm_client=llm_client)

        elif config_id == ConfigurationID.LLM_RULE_BASED:
            from evaluation.configs.llm_rule_based import run
            raw_results, run_errors = run(normalized_events, llm_client=llm_client)

        elif config_id == ConfigurationID.FULL_FRAMEWORK:
            from evaluation.configs.full_framework import run
            raw_results, run_errors = run(
                normalized_events, timing=timing, llm_client=llm_client
            )

        else:
            return [], [f"Unknown configuration: {config_id}"]

        errors.extend(run_errors)

        # Map raw results into typed CaseConfigResult objects
        for raw in raw_results:
            event_id = str(raw.get("event_id", ""))
            status = "failed" if (
                raw.get("status") == "failed"
                or (raw.get("error") and not raw.get("alert_fired") and raw.get("llm_status") not in ("available", "not_run"))
            ) else "completed"
            case_results.append(_make_case_result(config_id, event_id, raw, status))

        # Ensure every input event has a result (fill gaps from failed batches)
        result_ids = {r.event_id for r in case_results}
        for event in normalized_events:
            eid = str(event.get("event_id", ""))
            if eid not in result_ids:
                case_results.append(
                    CaseConfigResult(
                        config_id=config_id,
                        event_id=eid,
                        status="failed",
                        error="No result produced for this event.",
                    )
                )

    except Exception as exc:
        err = f"Configuration {config_id.value} raised an unexpected error: {exc}"
        logger.exception(err)
        errors.append(err)
        # Produce failed stubs for all events
        for event in normalized_events:
            eid = str(event.get("event_id", ""))
            case_results.append(
                CaseConfigResult(
                    config_id=config_id,
                    event_id=eid,
                    status="failed",
                    error=str(exc),
                )
            )

    return case_results, errors


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def run_experiment(
    normalized_events: list[dict[str, Any]],
    config: ExperimentConfig,
    dataset_info: DatasetInfo | None = None,
    ground_truth: GroundTruthDataset | None = None,
) -> Experiment:
    """Run the selected configurations and persist the result.

    Parameters
    ----------
    normalized_events:
        Already-normalized events (L1 output). Passed unchanged to all configs.
    config:
        Experiment configuration (which configs, batch size, model, etc.).
    dataset_info:
        Metadata about the input dataset for the experiment record.
    ground_truth:
        Optional labelled dataset. When supplied, classification metrics are computed.

    Returns
    -------
    Experiment
        The completed (or partial) experiment record.
    """
    experiment_id = uuid.uuid4().hex[:16]
    logger.info(
        "Starting experiment %s | configs=%s | events=%d",
        experiment_id,
        [c.value for c in config.selected_configurations],
        len(normalized_events),
    )

    # Resolve model/collection info from production config
    model_id, rag_collection, embedding_model = _get_l3_config()
    if not config.model_id:
        config.model_id = model_id
    if not config.rag_collection:
        config.rag_collection = rag_collection
    if not config.embedding_model:
        config.embedding_model = embedding_model
    if not config.rule_set_fingerprint:
        config.rule_set_fingerprint = _ruleset_fingerprint()

    # Load ground truth if referenced by ID
    if ground_truth is None and config.ground_truth_dataset_id:
        ground_truth = load_ground_truth(config.ground_truth_dataset_id)

    # Build dataset info
    if dataset_info is None:
        dataset_info = DatasetInfo(
            dataset_id=_fingerprint(normalized_events)[:12],
            name="uploaded_dataset",
            normalized_event_count=len(normalized_events),
        )
    dataset_info.fingerprint = _fingerprint(normalized_events)
    if ground_truth:
        dataset_info.ground_truth_available = True
        dataset_info.labelled_case_count = len(ground_truth.labels)

    experiment = Experiment(
        experiment_id=experiment_id,
        status=ExperimentStatus.RUNNING,
        dataset=dataset_info,
        config=config,
    )
    save_experiment(experiment)

    all_errors: list[str] = []
    config_success: list[bool] = []

    experiment_wall_start = time.perf_counter()

    # Create one shared AIClient for all LLM-based configurations in this
    # experiment.  Explicit construction here ensures the client uses the
    # model and base URL resolved at experiment-start time (from .env),
    # rather than relying on module-level singletons that may have been
    # instantiated before .env was loaded.
    # E1 (rule_based_only) does not receive it; it is ignored there.
    from l3.reasoning.ai_client import AIClient
    from l3.config import AI_PRIMARY_MODEL, AI_FALLBACK_MODEL, AI_BASE_URL

    _eval_llm_client = AIClient(
        primary_model=AI_PRIMARY_MODEL,
        fallback_model=AI_FALLBACK_MODEL,
        base_url=AI_BASE_URL,
    )
    logger.info(
        "Experiment %s: LLM client initialised | model=%s | base_url=%s",
        experiment_id,
        _eval_llm_client.primary_model,
        AI_BASE_URL,
    )

    for config_id in config.selected_configurations:
        logger.info(
            "Running configuration %s for experiment %s",
            config_id.value,
            experiment_id,
        )

        # Independent timing per evaluation run — never mixed across
        # configurations or experiments.
        from performance import TimingCollector

        config_timing = TimingCollector()
        config_wall_start = time.perf_counter()

        # Section C operational snapshots (before this configuration runs).
        llm_before = _llm_client_snapshot(_eval_llm_client)
        intel_before = _intel_snapshot()
        sigma_before = _sigma_snapshot()

        case_results, run_errors = _run_single_config(
            config_id, normalized_events, timing=config_timing,
            llm_client=_eval_llm_client,
        )

        config_wall = time.perf_counter() - config_wall_start

        # Accurate per-configuration component status.  The config runners
        # are intentionally untouched, so components that run inside them
        # are reported honestly as not_instrumented; components the
        # configuration disables are not_executed.  Nothing is fabricated.
        if config_id == ConfigurationID.FULL_FRAMEWORK:
            config_timing.set_overall("llm_execution_mode", "batch_aware")
            config_timing.mark_not_executed(
                "ingestion", "parsing", "normalization", "deduplication"
            )
        else:
            executed_not_instrumented: list[str] = [
                "enrichment",
                "entity_extraction",
                "result_assembly",
            ]
            not_executed = [
                "ingestion",
                "parsing",
                "normalization",
                "deduplication",
                "correlation",
                "serialization",
                "persistence",
            ]
            if config_id == ConfigurationID.RULE_BASED_ONLY:
                config_timing.set_overall("llm_execution_mode", "not_applicable")
                executed_not_instrumented.append("part2_rules_and_risk")
                not_executed += [
                    "rag_vector_retrieval",
                    "llm_processing",
                    "judge_validation",
                    "xai_generation",
                ]
            elif config_id == ConfigurationID.LLM_ONLY:
                config_timing.set_overall("llm_execution_mode", "individual_alert")
                executed_not_instrumented.append("llm_processing")
                not_executed += [
                    "part2_rules_and_risk",
                    "rag_vector_retrieval",
                    "judge_validation",
                    "xai_generation",
                ]
            elif config_id == ConfigurationID.LLM_RAG:
                config_timing.set_overall("llm_execution_mode", "individual_alert")
                executed_not_instrumented += [
                    "rag_vector_retrieval",
                    "llm_processing",
                ]
                not_executed += [
                    "part2_rules_and_risk",
                    "judge_validation",
                    "xai_generation",
                ]
            elif config_id == ConfigurationID.LLM_RULE_BASED:
                config_timing.set_overall("llm_execution_mode", "individual_alert")
                executed_not_instrumented += [
                    "part2_rules_and_risk",
                    "llm_processing",
                ]
                not_executed += [
                    "rag_vector_retrieval",
                    "judge_validation",
                    "xai_generation",
                ]
            config_timing.mark_not_instrumented(*executed_not_instrumented)
            config_timing.mark_not_executed(*not_executed)

        config_timing.set_overall(
            "configuration_run_wall_clock_seconds", round(config_wall, 6)
        )
        config_timing.set_overall("configuration", config_id.value)
        config_timing.set_overall("events_processed", len(normalized_events))
        experiment.performance_reports[config_id.value] = (
            config_timing.build_report()
        )
        all_errors.extend(run_errors)

        # Apply ground truth labels and classify outcomes
        if ground_truth:
            case_results = apply_ground_truth(case_results, ground_truth)

        # Compute aggregate metrics
        metrics = compute_metrics(config_id, case_results)

        # Benchmark Section C (additive): re-derive with this run's
        # measured wall clock and LLM/intelligence counter deltas.
        # Existing metrics above are untouched; compute_metrics'
        # fallback Section C is replaced by the measured values.
        _req, _tok_in, _tok_out, _tok_note = _section_c_llm_values(
            config_id, llm_before, _llm_client_snapshot(_eval_llm_client)
        )
        _intel_delta_run = _intel_delta(intel_before, _intel_snapshot())
        metrics.section_c = build_section_c(
            config_id,
            case_results,
            total_processing_time_ms=round(config_wall * 1000.0, 2),
            llm_request_count=_req,
            llm_input_tokens=_tok_in,
            llm_output_tokens=_tok_out,
            token_usage_note=_tok_note,
            intel_delta=_intel_delta_run,
        )

        # Detection-content metrics (additive): measured Sigma/intel
        # deltas for this configuration only.
        _sigma_after = _sigma_snapshot()
        _eval_before = sigma_before.get("evaluate_ms")
        _eval_after = _sigma_after.get("evaluate_ms")
        _sigma_eval_ms = (
            round(float(_eval_after) - float(_eval_before), 2)
            if isinstance(_eval_before, (int, float))
            and isinstance(_eval_after, (int, float))
            else None
        )
        metrics.detection_content = build_detection_content_metrics(
            case_results,
            config_id=config_id,
            intel_delta=_intel_delta_run,
            unsupported_rule_count=_sigma_after.get("unsupported"),
            sigma_evaluation_time_ms=_sigma_eval_ms,
            total_processing_time_ms=round(config_wall * 1000.0, 2),
        )

        # Persist into experiment record
        experiment.case_results[config_id.value] = [
            r.model_dump(mode="json") for r in case_results
        ]
        experiment.metrics[config_id.value] = metrics.model_dump(mode="json")

        failed_cases = sum(1 for r in case_results if r.status == "failed")
        config_success.append(failed_cases < len(case_results))

        if run_errors:
            experiment.warnings.append(
                f"{config_id.value}: {len(run_errors)} error(s) — "
                + "; ".join(run_errors[:3])
            )

        logger.info(
            "Config %s complete | cases=%d | failed=%d | alerts=%d",
            config_id.value,
            len(case_results),
            failed_cases,
            metrics.cases_completed,
        )

        # Save incremental progress
        save_experiment(experiment)

    # Experiment-level timing entry (independent of per-config reports).
    from performance.timings import add_component_to_report

    experiment_overall_timing = TimingCollector()
    experiment_overall_timing.set_overall(
        "experiment_wall_clock_seconds",
        round(time.perf_counter() - experiment_wall_start, 6),
    )
    experiment_overall_timing.set_overall(
        "configurations_run", len(config.selected_configurations)
    )
    experiment.performance_reports["experiment_overall"] = (
        experiment_overall_timing.build_report(
            extra_overall={
                "note": (
                    "Experiment-level wall clock; per-configuration reports are "
                    "keyed by config_id in this same performance_reports block."
                )
            }
        )
    )

    # Final status
    experiment.errors = all_errors
    experiment.completed_at = datetime.utcnow().isoformat() + "Z"

    if all(config_success):
        experiment.status = ExperimentStatus.COMPLETED
    elif any(config_success):
        experiment.status = ExperimentStatus.PARTIAL
    else:
        experiment.status = ExperimentStatus.FAILED

    save_experiment(experiment)

    # Persistence timing (final experiment write) — measured on a real
    # save, then patched into the experiment-level report.
    t_final = time.perf_counter()
    save_experiment(experiment)
    add_component_to_report(
        experiment.performance_reports["experiment_overall"],
        "persistence",
        time.perf_counter() - t_final,
        "completed",
    )
    save_experiment(experiment)

    logger.info(
        "Experiment %s finished | status=%s | configs=%d",
        experiment_id,
        experiment.status.value,
        len(config.selected_configurations),
    )
    return experiment

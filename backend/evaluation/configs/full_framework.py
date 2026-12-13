"""Configuration E — Proposed Complete Framework.

Uses the existing production pipeline unchanged:
  L2 enrichment → Part 2 rules + risk scoring → RAG (BGE-M3/Qdrant) →
  LLM interpretation → Judge validation → deterministic XAI

This configuration IS the production pipeline (run_pipeline).
The deterministic risk score is never modified.
"""

from __future__ import annotations

import logging
import time
from typing import Any

from pipeline.orchestrator import (
    DEFAULT_MAX_LLM_ALERTS,
    analyze_assessments,
    enrich_events,
    index_by_event_id,
)
from part2.api.assessment_routes import assess_events
from l3.models.schemas import FinalStatus
from performance import TimingCollector

logger = logging.getLogger(__name__)


def run(
    normalized_events: list[dict[str, Any]],
    max_llm_alerts: int = DEFAULT_MAX_LLM_ALERTS,
    timing: TimingCollector | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Run the complete production pipeline. Returns (results, errors).

    ``timing`` (optional) receives the component and batch execution
    times of this run — including the batched L3 analysis performed by
    ``analyze_assessments``.
    """
    timing = timing or TimingCollector()
    errors: list[str] = []
    results: list[dict[str, Any]] = []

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

    # Step 3: L3 (RAG + LLM + Judge + XAI) for triggered alerts
    enriched_index = index_by_event_id(enriched)
    final_assessments: list[dict[str, Any]] = []
    if assessments:
        try:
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
        # The L3 SecurityAssessment does NOT carry Part 2 event_ids, but it
        # DOES preserve alert_id — map finals by alert_id, then resolve
        # events through their Part 2 assessment.
        fa_by_alert_id: dict[str, dict[str, Any]] = {}
        for fa in final_assessments:
            aid = str(fa.get("security_assessment", {}).get("alert_id", ""))
            if aid and aid not in fa_by_alert_id:
                fa_by_alert_id[aid] = fa

        # Split assessments into the ones that actually reached L3 and the
        # ones skipped by the configured alert limit.  analyze_assessments
        # applies the same positional slice (assessments[:max_alerts]).
        selected_alert_ids = {
            str(a.alert.alert_id) for a in assessments[:max_llm_alerts]
        }

        # event_id -> ALL Part 2 assessments referencing it.  When multiple
        # alerts share an event the conflict is reported — never silently
        # overwritten or double-counted; the first assessment stays the
        # canonical Part 2 record for the event.
        event_assessments: dict[str, list[Any]] = {}
        for assessment in assessments:
            for eid in assessment.alert.event_ids:
                key = str(eid)
                if key in event_assessments:
                    errors.append(
                        f"[full_framework] event '{key}' is referenced by "
                        "multiple Part 2 alerts; kept the first assessment "
                        "deterministically."
                    )
                event_assessments.setdefault(key, []).append(assessment)

        per_event_ms = total_elapsed_ms / max(len(normalized_events), 1)

    for event in normalized_events:
        event_id = str(event.get("event_id", ""))
        covering = event_assessments.get(event_id, [])
        p2 = covering[0] if covering else None

        # Prefer a final assessment from ANY alert covering this event
        # (a shared event may belong to a skipped alert AND an analyzed one).
        fa = None
        for candidate_assessment in covering:
            candidate = fa_by_alert_id.get(
                str(candidate_assessment.alert.alert_id)
            )
            if candidate is not None:
                fa = candidate
                break

        if fa:
            sec = fa.get("security_assessment", {})
            alert = sec.get("alert", {})
            risk = sec.get("risk", {})
            validation = fa.get("validation", {})
            explanation = fa.get("explanation", {})
            llm_analysis = fa.get("llm_analysis")
            mitre = sec.get("mitre", {})
            llm_status = fa.get("llm_status", "unavailable")

            # Surface the LLM failure reason instead of hiding it.
            llm_error = None
            if llm_analysis is None:
                issues = validation.get("issues") or []
                llm_error = issues[0] if issues else None

            # Gather retrieved evidence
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
                    "status": (
                        # A response was received but could not be used —
                        # this is a failed analysis, not a completed one.
                        "failed" if llm_status == "partial" else "completed"
                    ),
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
                    "llm_status": llm_status,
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
                    "judge_notes": validation.get("notes", []),
                    "evidence_coverage": validation.get("evidence_coverage"),
                    "xai_why_alerted": explanation.get("why_alerted"),
                    "xai_why_risk": explanation.get("why_risk"),
                    "xai_uncertainty": explanation.get("uncertainty"),
                    "mitre_technique_id": mitre.get("technique_id"),
                    "mitre_technique_name": mitre.get("technique_name"),
                    "latency_ms": per_event_ms,
                    "error": llm_error,
                    "raw_output": fa,
                }
            )
            continue

        if p2 is not None and any(
            str(a.alert.alert_id) in selected_alert_ids for a in covering
        ):
            # The alert WAS selected for L3 but produced no final
            # assessment — an upstream failure, reported honestly.
            results.append(
                {
                    "event_id": event_id,
                    "status": "failed",
                    "alert_fired": True,
                    "rule_ids_fired": [p2.alert.rule_id],
                    "rule_names_fired": [p2.alert.rule_name],
                    "risk_score": p2.risk.score,
                    "risk_level": p2.risk.level,
                    "risk_score_source": "deterministic",
                    "llm_status": "error",
                    "judge_status": "skipped",
                    "judge_issues": [
                        "Alert was selected for L3 analysis but no final "
                        "assessment was produced."
                    ],
                    "mitre_technique_id": p2.mitre_attack.get("technique_id"),
                    "mitre_technique_name": p2.mitre_attack.get("technique_name"),
                    "latency_ms": per_event_ms,
                    "error": "L3 analysis missing for a selected alert.",
                    "raw_output": p2.model_dump(mode="json"),
                }
            )
        elif p2 is not None:
            # Alert fired but was skipped by the configured L3 alert limit.
            results.append(
                {
                    "event_id": event_id,
                    "status": "skipped",
                    "alert_fired": True,
                    "rule_ids_fired": [p2.alert.rule_id],
                    "rule_names_fired": [p2.alert.rule_name],
                    "risk_score": p2.risk.score,
                    "risk_level": p2.risk.level,
                    "risk_score_source": "deterministic",
                    "retrieved_evidence": [],
                    "rag_available": False,
                    "llm_status": "skipped_limit",
                    "judge_status": "skipped",
                    "judge_issues": [
                        f"Alert exceeded the configured L3 processing limit "
                        f"(max_llm_alerts={max_llm_alerts}); LLM reasoning, "
                        "RAG retrieval, Judge validation and XAI were not "
                        "run for this alert."
                    ],
                    "mitre_technique_id": p2.mitre_attack.get("technique_id"),
                    "mitre_technique_name": p2.mitre_attack.get("technique_name"),
                    "latency_ms": per_event_ms,
                    "raw_output": p2.model_dump(mode="json"),
                }
            )
        else:
            # No Part 2 rule fired — L3/Judge/RAG/XAI are not applicable.
            results.append(
                {
                    "event_id": event_id,
                    "status": "completed",
                    "alert_fired": False,
                    "rule_ids_fired": [],
                    "rule_names_fired": [],
                    "risk_score": None,
                    "risk_level": None,
                    "risk_score_source": "none",
                    "llm_status": "not_applicable",
                    "judge_status": None,
                    "latency_ms": per_event_ms,
                    "raw_output": {},
                }
            )

    return results, errors

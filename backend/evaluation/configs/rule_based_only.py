"""Configuration A — Rule-Based Only.

Pipeline:  L2 enrichment → Part 2 rule engine + risk scoring
Disabled:  LLM, RAG, Judge, XAI
"""

from __future__ import annotations

import logging
import time
from typing import Any

from evaluation.configs.common import llm_metrics_empty, rag_metrics
from integration.part2_to_l3 import to_l3_assessment
from l2.enricher import enrich_event
from l3.xai.explainer import Explainer
from part2.api.assessment_routes import assess_events
from part2.models.security_assessment import SecurityAssessment as Part2Assessment

logger = logging.getLogger(__name__)

# This configuration never invokes the LLM, RAG, or Judge.
_BASE_INSTRUMENTATION = {
    **llm_metrics_empty(invoked=False),
    **rag_metrics(0, 0),
    "judge_executed": False,
}


def run(
    normalized_events: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[str]]:
    """Run Rule-Based Only configuration.

    Returns
    -------
    (results, errors)
      results: list of per-event result dicts (one entry per normalized event)
      errors:  list of error strings
    """
    errors: list[str] = []
    results: list[dict[str, Any]] = []

    event_lookup: dict[str, dict[str, Any]] = {
        str(e.get("event_id", idx)): e
        for idx, e in enumerate(normalized_events)
    }

    try:
        enriched = [enrich_event(e) for e in normalized_events]
    except Exception as exc:
        err = f"[rule_based_only] L2 enrichment failed: {exc}"
        logger.exception(err)
        errors.append(err)
        return [], errors

    t0 = time.perf_counter()
    try:
        assessments = assess_events(enriched)
    except Exception as exc:
        err = f"[rule_based_only] Part2 assessment failed: {exc}"
        logger.exception(err)
        errors.append(err)
        assessments = []
    elapsed_total_ms = (time.perf_counter() - t0) * 1000

    alert_index: dict[str, list[Part2Assessment]] = {}
    for assessment in assessments:
        for eid in assessment.alert.event_ids:
            alert_index.setdefault(str(eid), []).append(assessment)

    enriched_index = {}
    for e in enriched:
        eid = e.event.get("event_id") if isinstance(e.event, dict) else None
        if eid is not None:
            enriched_index[str(eid)] = e

    explainer = Explainer()
    per_event_ms = elapsed_total_ms / max(len(normalized_events), 1)

    for event in normalized_events:
        event_id = str(event.get("event_id", ""))
        matched_assessments = alert_index.get(event_id, [])

        if matched_assessments:
            best = max(matched_assessments, key=lambda a: a.risk.score)
            l3_input = to_l3_assessment(best, enriched_index, retrieve_vector_cti=False)
            explanation = explainer.explain(l3_input)
            results.append(
                {
                    "event_id": event_id,
                    "alert_fired": True,
                    "rule_ids_fired": [a.alert.rule_id for a in matched_assessments],
                    "rule_names_fired": [a.alert.rule_name for a in matched_assessments],
                    "risk_score": best.risk.score,
                    "risk_level": best.risk.level,
                    "risk_score_source": "deterministic",
                    "mitre_technique_id": best.mitre_attack.get("technique_id", ""),
                    "mitre_technique_name": best.mitre_attack.get("technique_name", ""),
                    "xai_why_alerted": explanation.why_alerted,
                    "xai_why_risk": explanation.why_risk,
                    "xai_uncertainty": explanation.uncertainty,
                    "latency_ms": per_event_ms,
                    "raw_output": best.model_dump(mode="json"),
                    **_BASE_INSTRUMENTATION,
                }
            )
        else:
            enriched_event = enriched_index.get(event_id)
            if enriched_event is not None:
                from evaluation.configs.full_framework import _build_unmatched_l3

                l3_input = _build_unmatched_l3(enriched_event, event_id)
                explanation = explainer.explain(l3_input)
            else:
                explanation = None
            results.append(
                {
                    "event_id": event_id,
                    "alert_fired": False,
                    "rule_ids_fired": [],
                    "rule_names_fired": [],
                    "risk_score": None,
                    "risk_level": None,
                    "risk_score_source": "none",
                    "mitre_technique_id": None,
                    "mitre_technique_name": None,
                    "xai_why_alerted": explanation.why_alerted if explanation else None,
                    "xai_why_risk": explanation.why_risk if explanation else None,
                    "xai_uncertainty": explanation.uncertainty if explanation else None,
                    "latency_ms": per_event_ms,
                    "raw_output": {},
                    **_BASE_INSTRUMENTATION,
                }
            )

    return results, errors
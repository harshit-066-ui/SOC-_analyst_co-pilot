"""Configuration A — Rule-Based Only.

Pipeline:  L2 enrichment → Part 2 rule engine + risk scoring
Disabled:  LLM, RAG, Judge, XAI

Uses the baseline 4-rule set from rules_baseline.json so E1 provides
a minimal rule-based baseline, distinct from E5 which uses the full
production rule set (rules.json).
"""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Any

from evaluation.configs.common import sigma_detections_for
from l2.enricher import enrich_event
from l2.models import ContextEnrichedEvent
from part2.models.security_assessment import SecurityAssessment
from part2.risk.risk_engine import RiskEngine
from part2.rules.rule_engine import RuleEngine

_BASELINE_RULES_PATH = (
    Path(__file__).resolve().parent.parent.parent
    / "part2"
    / "rules_config"
    / "rules_baseline.json"
)

_baseline_engine = RuleEngine(rules_path=_BASELINE_RULES_PATH)
_baseline_risk_engine = RiskEngine()

logger = logging.getLogger(__name__)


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

    # Build a lookup: event_id -> normalized event for quick access
    event_lookup: dict[str, dict[str, Any]] = {
        str(e.get("event_id", idx)): e
        for idx, e in enumerate(normalized_events)
    }

    # Step 1: L2 enrichment
    try:
        enriched = [enrich_event(e) for e in normalized_events]
    except Exception as exc:
        err = f"[rule_based_only] L2 enrichment failed: {exc}"
        logger.exception(err)
        errors.append(err)
        return [], errors

    # Step 2: Part 2 rule engine + risk scoring (batch)
    # Uses the baseline 4-rule set from rules_baseline.json.
    t0 = time.perf_counter()
    try:
        baseline_alerts = _baseline_engine.evaluate_events(enriched)
        assessments = []
        for alert in baseline_alerts:
            assessments.append(
                SecurityAssessment(
                    alert=alert,
                    risk=_baseline_risk_engine.assess(alert),
                    evidence=alert.evidence,
                    mitre_attack=alert.mitre_attack,
                    recommended_next_stage="llm_reasoning",
                )
            )
    except Exception as exc:
        err = f"[rule_based_only] Part2 assessment failed: {exc}"
        logger.exception(err)
        errors.append(err)
        assessments = []
    elapsed_total_ms = (time.perf_counter() - t0) * 1000

    # Index alerts by event_ids they cover
    alert_index: dict[str, list[Any]] = {}
    for assessment in assessments:
        for eid in assessment.alert.event_ids:
            alert_index.setdefault(str(eid), []).append(assessment)

    per_event_ms = elapsed_total_ms / max(len(normalized_events), 1)

    # Build one result per normalized event
    for idx, event in enumerate(normalized_events):
        event_id = str(event.get("event_id", ""))
        matched_assessments = alert_index.get(event_id, [])

        if matched_assessments:
            # Use the highest-risk assessment for this event
            best = max(matched_assessments, key=lambda a: a.risk.score)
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
                    "sigma_detections": sigma_detections_for(matched_assessments),
                    "latency_ms": per_event_ms,
                    "raw_output": best.model_dump(mode="json"),
                }
            )
        else:
            # No deterministic alert — Sigma evidence is still recorded
            # (deterministic-only architecture: no LLM/RAG involvement).
            try:
                unmatched_sigma = evaluate_event_sigma(enriched[idx])
            except Exception:
                unmatched_sigma = []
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
                    "sigma_detections": unmatched_sigma,
                    "latency_ms": per_event_ms,
                    "raw_output": {},
                }
            )

    return results, errors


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

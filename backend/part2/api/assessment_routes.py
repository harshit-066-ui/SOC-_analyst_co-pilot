"""Part 2 — API Routes."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from l2.models import ContextEnrichedEvent
from part2.models.security_alert import SecurityAlert
from part2.models.security_assessment import SecurityAssessment
from part2.risk.risk_engine import RiskEngine
from part2.rules.rule_engine import RuleEngine


router = APIRouter(
    prefix="/api/part2",
    tags=["Part 2 - Assessment"],
)

rule_engine = RuleEngine()
risk_engine = RiskEngine()

logger = logging.getLogger(__name__)

NEXT_STAGE = "llm_reasoning"


class BatchAssessmentRequest(BaseModel):
    events: list[ContextEnrichedEvent] = Field(
        default_factory=list
    )


def _event_id_of(event: ContextEnrichedEvent) -> str:
    raw = getattr(event, "event", None)
    if isinstance(raw, dict) and raw.get("event_id") is not None:
        return str(raw["event_id"])
    return ""


def _attach_sigma_detections(
    assessments: list[SecurityAssessment],
    events_by_id: dict[str, ContextEnrichedEvent],
) -> None:
    """Attach independent Sigma evidence to existing assessments.

    Sigma runs alongside (never instead of) the deterministic rules:
    it is evaluated once per alerted event, then deduplicated by rule ID
    onto each assessment covering that event.  It never creates alerts,
    alters evidence/risk, or invokes LLM/RAG.  Any Sigma failure leaves
    assessments exactly as the deterministic engine produced them.
    This is the single integration point used by the main pipeline and
    by evaluation configurations E1, E4, and E5 (via ``assess_events``);
    E2 and E3 never reach this code.
    """
    if not assessments or not events_by_id:
        return
    try:
        from concurrent.futures import ThreadPoolExecutor

        from sigma_engine.engine import evaluate_event_sigma

        # Evaluate each distinct alerted event once.  Per-event Sigma
        # evaluations are independent and thread-safe (cached rules,
        # local resolver state, locked stats), so they run concurrently
        # with a bounded pool; attachment order remains deterministic.
        alerted_ids: list[str] = []
        seen_ids: set[str] = set()
        for assessment in assessments:
            for eid in assessment.alert.event_ids:
                key = str(eid)
                if key in events_by_id and key not in seen_ids:
                    seen_ids.add(key)
                    alerted_ids.append(key)

        cache: dict[str, list[dict[str, Any]]] = {}
        if len(alerted_ids) <= 1:
            for key in alerted_ids:
                try:
                    cache[key] = evaluate_event_sigma(events_by_id[key])
                except Exception as exc:  # engine should not raise
                    logger.warning("Sigma evaluation failed for event %s: %s", key, exc)
                    cache[key] = []
        else:
            def _evaluate(key: str) -> tuple[str, list[dict[str, Any]]]:
                try:
                    return key, evaluate_event_sigma(events_by_id[key])
                except Exception as exc:  # engine should not raise
                    logger.warning("Sigma evaluation failed for event %s: %s", key, exc)
                    return key, []

            with ThreadPoolExecutor(max_workers=4) as pool:
                for key, detections in pool.map(_evaluate, alerted_ids):
                    cache[key] = detections

        for assessment in assessments:
            merged: list[dict[str, Any]] = []
            seen: set[str] = set()
            for eid in assessment.alert.event_ids:
                key = str(eid)
                for detection in cache.get(key, []):
                    rule_id = str(detection.get("rule_id", ""))
                    if rule_id and rule_id not in seen:
                        seen.add(rule_id)
                        merged.append(detection)
            assessment.sigma_detections = merged
    except Exception as exc:
        logger.warning("Sigma attachment skipped (deterministic results preserved): %s", exc)


def _to_assessments(
    alerts: list[SecurityAlert],
    events_by_id: dict[str, ContextEnrichedEvent] | None = None,
) -> list[SecurityAssessment]:
    """SecurityAlert -> RiskEngine.assess() -> SecurityAssessment."""

    assessments: list[SecurityAssessment] = []

    for alert in alerts:
        assessments.append(
            SecurityAssessment(
                alert=alert,
                risk=risk_engine.assess(alert),
                evidence=alert.evidence,
                mitre_attack=alert.mitre_attack,
                recommended_next_stage=NEXT_STAGE,
            )
        )

    if events_by_id:
        _attach_sigma_detections(assessments, events_by_id)

    return assessments


def assess_event(
    event: ContextEnrichedEvent,
) -> list[SecurityAssessment]:
    """Single-event assessment. Threshold rules skipped."""
    events_by_id: dict[str, ContextEnrichedEvent] = {}
    eid = _event_id_of(event)
    if eid:
        events_by_id[eid] = event
    return _to_assessments(
        rule_engine.evaluate_event(event),
        events_by_id=events_by_id,
    )


def assess_events(
    events: list[ContextEnrichedEvent],
) -> list[SecurityAssessment]:
    """Batch assessment over the complete collection."""
    events_by_id: dict[str, ContextEnrichedEvent] = {}
    for event in events:
        eid = _event_id_of(event)
        if eid:
            events_by_id[eid] = event
    return _to_assessments(
        rule_engine.evaluate_events(events),
        events_by_id=events_by_id,
    )


@router.post(
    "/evaluate",
    response_model=list[SecurityAssessment],
)
def assess_single_event(
    event: ContextEnrichedEvent,
) -> list[SecurityAssessment]:
    try:
        return assess_event(event)
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Assessment failed: {exc}",
        ) from exc


@router.post(
    "/evaluate/batch",
    response_model=list[SecurityAssessment],
)
def assess_batch(
    request: BatchAssessmentRequest | list[ContextEnrichedEvent],
) -> list[SecurityAssessment]:
    events = (
        request
        if isinstance(request, list)
        else request.events
    )

    try:
        return assess_events(events)
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Batch assessment failed: {exc}",
        ) from exc

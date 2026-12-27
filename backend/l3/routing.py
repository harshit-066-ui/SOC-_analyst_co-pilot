"""Centralized hybrid LLM routing policy (single invocation decision).

Deterministic detection (Part 2 rules + local/external Sigma) is the
fast first layer; this module decides — in exactly one place, for both
single-event and batched flows — whether an analysis unit also receives
contextual LLM analysis.  Sigma matches are evidence, never a reason to
suppress analysis by themselves: deterministic-only completion requires
*all* configured skip criteria (existing rule + Sigma agreement,
sufficient evidence, low deterministic risk, no conflicting technique,
no external-intelligence correlation need).

Categories
----------
- ``deterministic_only`` — LLM skipped, reason recorded (Route 1).
- ``ai_contextual`` — LLM invoked for an alerted/Sigma-matched unit.
- ``unmatched_suspicious`` — no rule/Sigma match, but suspicious
  indicators meet the configured threshold (Route 3).
- ``novel_uncertain`` — thin context + at least one indicator (Route 4).

Every decision carries a machine-readable ``reason`` code.  AI-only
findings from unmatched/Sigma-only units are labelled through their
triggering rule (``SIGMA_ONLY`` / ``UNMATCHED_SUSPICIOUS``) and remain
subject to the deterministic Judge; they never alter deterministic
risk scores (units carry no deterministic risk: score 0 / "unknown").
"""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from l3.config import (
    AI_ROUTE_SKIP_MAX_RISK_SCORE,
    AI_ROUTE_SKIP_MIN_EVIDENCE,
    AI_ROUTE_SUSPICIOUS_EVENT_TYPES,
    AI_ROUTE_UNMATCHED_MIN_INDICATORS,
    AI_ROUTING_ENABLED,
)

logger = logging.getLogger(__name__)

_SIGMA_WORKERS = 4


@dataclass
class RoutingDecision:
    analyze: bool
    category: str
    reason: str
    details: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "analyze": self.analyze,
            "category": self.category,
            "reason": self.reason,
            "details": self.details,
        }


def _get(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _sigma_technique_ids(det: Any) -> set[str]:
    ids: set[str] = set()
    if isinstance(det, dict):
        for tech in ((det.get("attack") or {}).get("techniques") or []):
            if isinstance(tech, dict) and tech.get("id"):
                ids.add(str(tech["id"]))
    return ids


def decide_existing(assessment: Any) -> RoutingDecision:
    """Routing decision for a unit backed by a deterministic rule alert."""
    sigma = list(_get(assessment, "sigma_detections", []) or [])
    evidence_count = len(_get(assessment, "evidence", []) or [])
    risk = _get(assessment, "risk")
    risk_score = float(_get(risk, "score", 0.0) or 0.0)
    risk_level = str(_get(risk, "level", "") or "").lower()
    mitre = _get(assessment, "mitre")
    rule_technique = str(_get(mitre, "technique_id", "") or "")
    sigma_ids: set[str] = set()
    for det in sigma:
        sigma_ids |= _sigma_technique_ids(det)
    conflict = bool(
        rule_technique and sigma_ids and rule_technique not in sigma_ids
    )
    intel = _get(assessment, "external_intelligence", {}) or {}
    intel_present = bool(
        isinstance(intel, dict)
        and (intel.get("mitre") or intel.get("vulnerabilities") or intel.get("known_exploited"))
    )
    details = {
        "sigma_detections": len(sigma),
        "evidence_count": evidence_count,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "technique_conflict": conflict,
        "external_intelligence_present": intel_present,
    }

    if not AI_ROUTING_ENABLED:
        return RoutingDecision(True, "ai_contextual", "routing_disabled", details)

    if (
        sigma
        and evidence_count >= int(AI_ROUTE_SKIP_MIN_EVIDENCE)
        and risk_score <= float(AI_ROUTE_SKIP_MAX_RISK_SCORE)
        and risk_level == "low"
        and not conflict
        and not intel_present
    ):
        return RoutingDecision(
            False,
            "deterministic_only",
            "deterministic_coverage_sufficient",
            details,
        )

    if conflict:
        reason = "evidence_conflict"
    elif intel_present:
        reason = "external_intelligence_correlation"
    elif risk_level in ("high", "critical") or risk_score >= 50:
        reason = "high_impact_event"
    elif sigma:
        reason = "sigma_match_requires_context"
    else:
        reason = "existing_rule_match"
    return RoutingDecision(True, "ai_contextual", reason, details)


def missing_field_count(enriched: Any) -> int:
    event = _get(enriched, "event", {}) or {}
    if not isinstance(event, dict):
        event = {}
    missing = 0
    source = event.get("source") if isinstance(event.get("source"), dict) else {}
    destination = (
        event.get("destination") if isinstance(event.get("destination"), dict) else {}
    )
    user = event.get("user") if isinstance(event.get("user"), dict) else {}
    process = event.get("process") if isinstance(event.get("process"), dict) else {}
    for value in (
        source.get("ip"),
        destination.get("ip"),
        user.get("name"),
        process.get("name"),
    ):
        if not value:
            missing += 1
    return missing


def suspicious_indicators(enriched: Any) -> tuple[int, list[str]]:
    """Count suspicious indicators on an (enriched) event for routing."""
    reasons: list[str] = []
    event = _get(enriched, "event", {}) or {}
    if not isinstance(event, dict):
        event = {}

    intel = _get(enriched, "external_intelligence", {}) or {}
    if isinstance(intel, dict):
        for source_name in ("mitre", "vulnerabilities", "known_exploited"):
            if intel.get(source_name):
                reasons.append(f"external_intelligence:{source_name}")

    threat = _get(enriched, "threat_context")
    if threat is not None:
        if _get(threat, "ioc_matches", []):
            reasons.append("threat_ioc_match")
        if _get(threat, "threat_family"):
            reasons.append("threat_family")

    severity = str(event.get("severity") or "").lower()
    if severity in ("high", "critical"):
        reasons.append(f"event_severity:{severity}")

    event_type = str(event.get("event_type") or "").lower()
    suspicious_types = {
        part.strip().lower()
        for part in str(AI_ROUTE_SUSPICIOUS_EVENT_TYPES).split(",")
        if part.strip()
    }
    if event_type in suspicious_types:
        reasons.append(f"suspicious_event_type:{event_type}")
    elif any(
        marker in event_type
        for marker in ("malware", "c2", "intrusion", "exploit")
    ):
        reasons.append(f"suspicious_event_type:{event_type}")

    mitre_ctx = _get(enriched, "mitre_attack")
    if mitre_ctx is not None and _get(mitre_ctx, "techniques", []):
        reasons.append("mitre_mapping_present")

    return len(reasons), reasons


def decide_extra(
    kind: str, enriched: Any, sigma_detections: list[dict[str, Any]]
) -> RoutingDecision:
    """Routing decision for a unit with no deterministic rule alert."""
    count, reasons = suspicious_indicators(enriched)
    details = {
        "indicators": reasons,
        "indicator_count": count,
        "sigma_detections": len(sigma_detections),
        "missing_fields": missing_field_count(enriched),
    }
    if kind == "sigma_only":
        return RoutingDecision(True, "ai_contextual", "sigma_only_match", details)
    # For unmatched events (including full_framework), route to LLM only when
    # there are sufficient suspicious indicators. Unmatched ordinary events
    # are retained without LLM invocation -- they are not silently discarded.
    if count >= int(AI_ROUTE_UNMATCHED_MIN_INDICATORS):
        return RoutingDecision(True, "unmatched_suspicious", "unmatched_suspicious", details)
    if count >= 1 and details["missing_fields"] >= 2:
        return RoutingDecision(True, "novel_uncertain", "novel_uncertain_context", details)
    return RoutingDecision(False, "not_eligible", "unmatched_below_threshold", details)


def evaluate_sigma_for_events(
    enriched_events: list[Any],
) -> dict[str, list[dict[str, Any]]]:
    """Evaluate Sigma for events concurrently (bounded), keyed by event_id.

    Only used for events *not* covered by a deterministic alert; the
    per-alert path in Part 2 attachment uses the same bounded pattern.
    """
    keyed: list[tuple[str, Any]] = []
    for enriched in enriched_events:
        event = _get(enriched, "event", {}) or {}
        eid = str(event.get("event_id", "")) if isinstance(event, dict) else ""
        if eid:
            keyed.append((eid, enriched))
    if not keyed:
        return {}

    from sigma_engine.engine import evaluate_event_sigma

    def _one(item: tuple[str, Any]) -> tuple[str, list[dict[str, Any]]]:
        eid, enriched = item
        try:
            return eid, evaluate_event_sigma(enriched)
        except Exception as exc:  # engine should not raise
            logger.warning("Sigma evaluation failed for event %s: %s", eid, exc)
            return eid, []

    if len(keyed) <= 1:
        eid, dets = _one(keyed[0])
        return {eid: dets}
    with ThreadPoolExecutor(max_workers=_SIGMA_WORKERS) as pool:
        return dict(pool.map(_one, keyed))


def _event_context_for(enriched: Any, evidence: list[dict[str, Any]]):
    from integration.part2_to_l3 import _build_event_context

    event = _get(enriched, "event", {}) or {}
    if not isinstance(event, dict):
        event = {}
    asset_ctx = _get(enriched, "asset_context")
    user_ctx = _get(enriched, "user_context")
    asset_dict = asset_ctx.model_dump() if hasattr(asset_ctx, "model_dump") else {}
    user_dict = user_ctx.model_dump() if hasattr(user_ctx, "model_dump") else {}
    return _build_event_context(event, asset_dict, user_dict, evidence)


def _base_unit(enriched: Any, *, alert_id: str, alert, rule, mitre, evidence):
    from l3.models.schemas import RiskInfo, SecurityAssessment

    intel = _get(enriched, "external_intelligence", {}) or {}
    retrieved = []
    for item in _get(enriched, "retrieved_context", []) or []:
        if isinstance(item, dict):
            retrieved.append(item)
    return SecurityAssessment(
        alert_id=alert_id,
        alert=alert,
        triggering_rule=rule,
        evidence=evidence,
        event_context=_event_context_for(enriched, evidence),
        mitre=mitre,
        # No deterministic rule fired: there is no deterministic risk
        # score to preserve.  0/"unknown" is a labelled placeholder,
        # never presented as a computed score (see prompt/XAI handling).
        risk=RiskInfo(score=0.0, level="unknown"),
        retrieved_cti=retrieved[:3],
        timestamp=str((_get(enriched, "event", {}) or {}).get("timestamp") or ""),
        external_intelligence=intel if isinstance(intel, dict) else {},
    )


def build_sigma_only_unit(enriched: Any, detections: list[dict[str, Any]]):
    """L3 unit for an event matched only by Sigma (no deterministic rule)."""
    from integration.part2_to_l3 import _build_mitre
    from l3.models.schemas import AlertInfo, TriggeringRule

    event = _get(enriched, "event", {}) or {}
    eid = str(event.get("event_id", "") if isinstance(event, dict) else "") or "unknown"
    first = detections[0] if detections else {}
    techniques: list[dict[str, Any]] = []
    for det in detections:
        techniques.extend(_sigma_technique_ids(det) and [
            t for t in ((det.get("attack") or {}).get("techniques") or [])
            if isinstance(t, dict)
        ])
    first_tech = techniques[0] if techniques else {}
    mitre = _build_mitre(
        {
            "technique_id": first_tech.get("id") or "",
            "technique_name": first_tech.get("name") or "",
            "tactic": first_tech.get("tactic_name") or "",
        }
    )
    unit = _base_unit(
        enriched,
        alert_id=f"SIGMA-{eid}",
        alert=AlertInfo(
            rule_id=str(first.get("rule_id") or "SIGMA_ONLY"),
            rule_name=str(first.get("title") or "Sigma-only detection"),
            description=(
                "Sigma-only detection: no deterministic Part 2 rule fired "
                "for this event; routed to AI analysis by hybrid policy."
            ),
            severity=str(first.get("level") or "unknown"),
        ),
        rule=TriggeringRule(
            id="SIGMA_ONLY",
            name="Sigma-only detection (no deterministic rule match)",
            condition="; ".join(
                str(d.get("rule_id")) for d in detections if isinstance(d, dict)
            ),
        ),
        mitre=mitre,
        evidence=[{"sigma_detection": det} for det in detections],
    )
    unit.sigma_detections = list(detections)
    return unit


def build_unmatched_unit(enriched: Any, indicator_reasons: list[str]):
    """L3 unit for a suspicious event with no rule/Sigma match."""
    from integration.part2_to_l3 import _build_mitre
    from l3.models.schemas import AlertInfo, TriggeringRule

    event = _get(enriched, "event", {}) or {}
    if not isinstance(event, dict):
        event = {}
    eid = str(event.get("event_id") or "unknown")
    mitre_ctx = _get(enriched, "mitre_attack")
    mitre_dict: dict[str, Any] = {}
    if mitre_ctx is not None:
        techniques = _get(mitre_ctx, "techniques", []) or []
        tactics = _get(mitre_ctx, "tactics", []) or []
        first = str(techniques[0]) if techniques else ""
        mitre_dict = {
            "technique_id": first.split(" - ")[0].strip() if first else "",
            "technique_name": first.split(" - ", 1)[1].strip() if " - " in first else first,
            "tactic": str(tactics[0]) if tactics else "",
        }
    unit = _base_unit(
        enriched,
        alert_id=f"UNMATCHED-{eid}",
        alert=AlertInfo(
            rule_id="UNMATCHED",
            rule_name="Unmatched suspicious event (AI review)",
            description=(
                "No deterministic rule or Sigma rule matched; routed to AI "
                "analysis by the hybrid routing policy."
            ),
            severity=str(event.get("severity") or "unknown"),
        ),
        rule=TriggeringRule(
            id="UNMATCHED_SUSPICIOUS",
            name="Unmatched suspicious event (AI review)",
            condition="; ".join(indicator_reasons),
        ),
        mitre=_build_mitre(mitre_dict),
        evidence=[
            {
                "unmatched_suspicious": {
                    "event_id": eid,
                    "event_type": event.get("event_type"),
                    "indicators": indicator_reasons,
                }
            }
        ],
    )
    unit.sigma_detections = []
    return unit


def plan_units(
    part2_assessments: list[Any],
    enriched_index: dict[str, Any],
    max_units: int,
    convert: Any,
    *,
    full_framework: bool = False,
    full_investigation: bool = False,
) -> tuple[list[Any], list[Any], dict[str, RoutingDecision], list[Any]]:
    """Plan L3 analysis units: existing assessments + AI-routed extras.

    ``convert(part2_assessment) -> L3 assessment`` is caller-supplied so
    RAG timing stays with the caller.  Returns
    ``(existing_units, extra_units, decisions_by_alert_id, skipped_units)``
    where decisions cover every returned unit.  LLM-invoked units are
    capped at ``max_units`` (deterministic-only skips do not consume
    the budget); extras are added in event-id order after existing units.

    ``full_framework`` is accepted for backward compatibility; extra
    (Sigma-only / unmatched) units are always evaluated.

    ``full_investigation`` (Mode A — full application mode) disables the
    selective escalation policy: EVERY uncovered event becomes an LLM
    unit regardless of suspicious-indicator thresholds, so matched and
    unmatched events are equally eligible for investigation.
    """
    selected = list(part2_assessments[:max_units]) if max_units else []
    existing_units: list[Any] = []
    decisions: dict[str, RoutingDecision] = {}
    invoked = 0
    for assessment in selected:
        unit = convert(assessment)
        if full_investigation:
            decision = RoutingDecision(
                True, "ai_contextual", "full_investigation_mode",
                {"coverage": "full_application_mode"},
            )
        else:
            decision = decide_existing(unit)
        existing_units.append(unit)
        decisions[unit.alert_id] = decision
        if decision.analyze:
            invoked += 1

    covered: set[str] = set()
    for assessment in part2_assessments:
        for eid in _get(_get(assessment, "alert"), "event_ids", []) or []:
            covered.add(str(eid))

    uncovered = [
        enriched
        for eid, enriched in sorted(enriched_index.items())
        if eid not in covered
    ]
    sigma_map = evaluate_sigma_for_events(uncovered) if uncovered else {}

    extra_units: list[Any] = []
    for enriched in uncovered:
        if invoked >= max_units:
            break
        event = _get(enriched, "event", {}) or {}
        eid = str(event.get("event_id", "")) if isinstance(event, dict) else ""
        detections = sigma_map.get(eid, [])
        if detections:
            unit = build_sigma_only_unit(enriched, detections)
            if full_investigation:
                decision = RoutingDecision(
                    True, "ai_contextual", "full_investigation_mode",
                    {"sigma_detections": len(detections)},
                )
            else:
                decision = decide_extra("sigma_only", enriched, detections)
        else:
            count, reasons = suspicious_indicators(enriched)
            if full_investigation:
                decision = RoutingDecision(
                    True, "ai_contextual", "full_investigation_mode",
                    {"indicators": reasons, "indicator_count": count},
                )
            else:
                decision = decide_extra("unmatched", enriched, [])
            if not decision.analyze:
                continue
            unit = build_unmatched_unit(enriched, reasons)
        if not decision.analyze:
            continue
        extra_units.append(unit)
        decisions[unit.alert_id] = decision
        invoked += 1

    skipped = [
        u for u in existing_units if not decisions[u.alert_id].analyze
    ]
    return existing_units, extra_units, decisions, skipped

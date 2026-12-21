"""Deterministic multi-signal alert correlation.

Groups Part 2 alerts into scenarios (correlation groups) using ONLY the
fields already present on the L3 ``SecurityAssessment`` — no LLM, no
network, no hardcoded entities.

Policy (transparent, reproducible)
----------------------------------
A pair of alerts is correlated when:

1. Both carry an explicit scenario/incident ID and they are equal, OR
2. They share a strong identity signal (username OR hostname) AND their
   weighted signal score meets the configurable threshold.

Signal weights and the acceptance threshold are configurable.  Signals
that are *supporting only* (shared IP, rule ID, MITRE technique, temporal
proximity, platform, event type) can never trigger a match on their own.

Rejection rules (conservative — avoid false-positive correlation):
- If both alerts carry a username and the usernames differ, the pair is
  rejected (different actors) unless an explicit scenario ID matches.
- Unknown / missing entity fields never match and never raise.

Determinism: identical input and configuration always produce identical
grouping.  Alerts are processed in (timestamp, alert_id) order and merged
with a union-find structure, so the result does not depend on iteration
order of pairs.
"""

from __future__ import annotations

import dataclasses
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from l3.models.schemas import SecurityAssessment

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass
class CorrelationConfig:
    """Deterministic correlation parameters (all configurable)."""

    # Weighted signal scores.  Supporting-only signals are deliberately
    # too weak to trigger a match alone.
    weight_scenario_id: float = 1.0
    weight_username: float = 0.30
    weight_hostname: float = 0.30
    weight_source_ip: float = 0.15
    weight_destination_ip: float = 0.10
    weight_source_platform: float = 0.05
    weight_event_type: float = 0.05
    weight_rule_id: float = 0.05
    weight_mitre_technique: float = 0.05
    weight_temporal_proximity: float = 0.10

    # A pair is accepted only when score >= threshold AND an identity
    # signal (scenario / username / hostname) matched.
    score_threshold: float = 0.55

    # Maximum absolute time difference for the temporal-proximity signal.
    temporal_window_seconds: float = 1800.0  # 30 minutes

    # Extra field names that may carry an explicit scenario/incident ID.
    scenario_id_fields: tuple[str, ...] = ("scenario_id", "incident_id")


# ---------------------------------------------------------------------------
# Signal extraction
# ---------------------------------------------------------------------------


@dataclass
class AlertSignals:
    """Flat, comparable signal set extracted from one L3 assessment."""

    alert_id: str
    scenario_id: str | None = None
    username: str | None = None
    hostname: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    source_platform: str | None = None
    event_type: str | None = None
    rule_id: str | None = None
    mitre_technique_id: str | None = None
    timestamp_epoch: float | None = None
    timestamp_raw: str | None = None


def _clean(value: Any) -> str | None:
    """Normalize a signal value: None/empty/placeholder -> None."""
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in ("unknown", "n/a", "na", "null", "none", "not available"):
        return None
    return text


def _parse_timestamp(raw: str | None) -> float | None:
    if not raw:
        return None
    text = str(raw).strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def extract_signals(assessment: SecurityAssessment, config: CorrelationConfig | None = None) -> AlertSignals:
    """Extract the correlation signal set available on one assessment.

    Uses only fields that actually exist on the current L3 schema.  Missing
    fields never raise — they simply stay ``None`` and cannot match.
    """
    config = config or CorrelationConfig()
    ctx = assessment.event_context

    # Explicit scenario / incident ID — looked up in extra fields of the
    # assessment and of the event context (both use extra='allow').
    scenario_id: str | None = None
    sources: list[dict[str, Any]] = []
    extra = assessment.model_extra or {}
    if isinstance(extra, dict):
        sources.append(extra)
    ctx_extra = ctx.model_extra or {}
    if isinstance(ctx_extra, dict):
        sources.append(ctx_extra)
    raw_event = assessment.event_context.model_extra or {}
    for source in sources + [raw_event]:
        for field_name in config.scenario_id_fields:
            candidate = _clean(source.get(field_name))
            if candidate:
                scenario_id = candidate
                break
        if scenario_id:
            break

    rule_id = _clean(assessment.triggering_rule.id) or _clean(assessment.alert.rule_id)
    mitre_id = _clean(assessment.mitre.technique_id)

    return AlertSignals(
        alert_id=assessment.alert_id,
        scenario_id=scenario_id,
        username=_clean(ctx.username),
        hostname=_clean(ctx.hostname),
        source_ip=_clean(ctx.source_ip),
        destination_ip=_clean(ctx.destination_ip),
        source_platform=_clean(ctx.source_platform),
        event_type=_clean(ctx.event_type),
        rule_id=rule_id,
        mitre_technique_id=mitre_id,
        timestamp_epoch=_parse_timestamp(assessment.timestamp),
        timestamp_raw=assessment.timestamp,
    )


# ---------------------------------------------------------------------------
# Correlation result types
# ---------------------------------------------------------------------------


@dataclass
class CorrelationGroup:
    """One scenario group produced by the correlation engine."""

    group_id: str
    alert_ids: list[str]
    matched_signals: list[str]
    max_pair_score: float
    correlation_reason: str
    correlated: bool  # False for singleton "no reliable relationship" groups


@dataclass
class CorrelationResult:
    """Complete correlation outcome, traceable and reproducible."""

    groups: list[CorrelationGroup]
    signals: dict[str, AlertSignals] = field(default_factory=dict)
    pair_decisions: list[dict[str, Any]] = field(default_factory=list)
    config: CorrelationConfig = field(default_factory=CorrelationConfig)

    def group_of(self, alert_id: str) -> CorrelationGroup | None:
        for group in self.groups:
            if alert_id in group.alert_ids:
                return group
        return None


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------


class CorrelationEngine:
    """Deterministic multi-signal alert correlation.

    Parameters
    ----------
    config:
        Weights, thresholds and window.  Defaults are chosen so that a
        shared identity (user/host) plus at least one supporting signal
        is required; supporting signals alone never group alerts.
    """

    def __init__(self, config: CorrelationConfig | None = None) -> None:
        self.config = config or CorrelationConfig()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def correlate(
        self, assessments: list[SecurityAssessment]
    ) -> CorrelationResult:
        """Group assessments into scenarios.  Deterministic, never raises."""
        cfg = self.config

        signals = {
            a.alert_id: extract_signals(a, cfg) for a in assessments
        }

        # Deterministic processing order: (timestamp, alert_id).
        order = sorted(
            assessments,
            key=lambda a: (
                signals[a.alert_id].timestamp_epoch
                if signals[a.alert_id].timestamp_epoch is not None
                else float("inf"),
                a.alert_id,
            ),
        )
        ordered_ids = [a.alert_id for a in order]

        # Union-find over alert ids
        parent: dict[str, str] = {aid: aid for aid in ordered_ids}

        def find(x: str) -> str:
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def union(x: str, y: str) -> None:
            rx, ry = find(x), find(y)
            if rx != ry:
                # Deterministic tie-break: lexicographically smaller root.
                if rx < ry:
                    parent[ry] = rx
                else:
                    parent[rx] = ry

        pair_decisions: list[dict[str, Any]] = []

        for i in range(len(order)):
            for j in range(i + 1, len(order)):
                a_id, b_id = ordered_ids[i], ordered_ids[j]
                decision = self._evaluate_pair(signals[a_id], signals[b_id])
                pair_decisions.append(
                    {
                        "alert_id_a": a_id,
                        "alert_id_b": b_id,
                        "accepted": decision["accepted"],
                        "score": decision["score"],
                        "matched_signals": decision["matched_signals"],
                    }
                )
                if decision["accepted"]:
                    union(a_id, b_id)

        # Collect groups preserving deterministic order.
        clusters: dict[str, list[str]] = {}
        for aid in ordered_ids:
            clusters.setdefault(find(aid), []).append(aid)

        groups: list[CorrelationGroup] = []
        correlated_index = 0
        for root in sorted(clusters, key=lambda r: ordered_ids.index(clusters[r][0])):
            members = clusters[root]
            if len(members) > 1:
                correlated_index += 1
                group = self._build_group(
                    group_id=f"SG-{correlated_index:03d}",
                    members=members,
                    signals=signals,
                    pair_decisions=pair_decisions,
                    correlated=True,
                )
            else:
                aid = members[0]
                group = CorrelationGroup(
                    group_id=f"SOLO-{aid}",
                    alert_ids=[aid],
                    matched_signals=[],
                    max_pair_score=0.0,
                    correlation_reason=(
                        "No reliable correlation with any other alert — "
                        "processed independently."
                    ),
                    correlated=False,
                )
            groups.append(group)

        result = CorrelationResult(
            groups=groups,
            signals=signals,
            pair_decisions=pair_decisions,
            config=dataclasses.replace(cfg),
        )
        logger.info(
            "Correlation complete | alerts=%d | groups=%d | correlated_groups=%d",
            len(assessments),
            len(groups),
            correlated_index,
        )
        return result

    # ------------------------------------------------------------------
    # Pair evaluation
    # ------------------------------------------------------------------

    def _evaluate_pair(self, a: AlertSignals, b: AlertSignals) -> dict[str, Any]:
        cfg = self.config
        score = 0.0
        matched: list[str] = []
        rejected_reason: str | None = None

        # --- conflicting actors: both named, different -> reject ---------
        if (
            a.username is not None
            and b.username is not None
            and a.username != b.username
        ):
            rejected_reason = "conflicting usernames (different actors)"

        # --- explicit scenario/incident ID (strongest evidence) ----------
        if (
            a.scenario_id is not None
            and b.scenario_id is not None
            and a.scenario_id == b.scenario_id
        ):
            score += cfg.weight_scenario_id
            matched.append("scenario_id")

        # --- identity signals --------------------------------------------
        if a.username is not None and a.username == b.username:
            score += cfg.weight_username
            matched.append("username")
        if a.hostname is not None and a.hostname == b.hostname:
            score += cfg.weight_hostname
            matched.append("hostname")

        # --- supporting signals (never sufficient alone) ------------------
        if a.source_ip is not None and a.source_ip == b.source_ip:
            score += cfg.weight_source_ip
            matched.append("source_ip")
        if a.destination_ip is not None and a.destination_ip == b.destination_ip:
            score += cfg.weight_destination_ip
            matched.append("destination_ip")
        if a.source_platform is not None and a.source_platform == b.source_platform:
            score += cfg.weight_source_platform
            matched.append("source_platform")
        if a.event_type is not None and a.event_type == b.event_type:
            score += cfg.weight_event_type
            matched.append("event_type")
        if a.rule_id is not None and a.rule_id == b.rule_id:
            score += cfg.weight_rule_id
            matched.append("rule_id")
        if a.mitre_technique_id is not None and a.mitre_technique_id == b.mitre_technique_id:
            score += cfg.weight_mitre_technique
            matched.append("mitre_technique_id")
        if (
            a.timestamp_epoch is not None
            and b.timestamp_epoch is not None
            and abs(a.timestamp_epoch - b.timestamp_epoch)
            <= cfg.temporal_window_seconds
        ):
            score += cfg.weight_temporal_proximity
            matched.append("temporal_proximity")

        # --- acceptance policy --------------------------------------------
        scenario_match = "scenario_id" in matched
        identity_match = "username" in matched or "hostname" in matched

        if rejected_reason and not scenario_match:
            accepted = False
        elif scenario_match:
            accepted = True
        elif identity_match and score >= cfg.score_threshold:
            accepted = True
        else:
            accepted = False
            if not identity_match:
                rejected_reason = rejected_reason or (
                    "no identity signal (user/host/scenario) shared"
                )
            else:
                rejected_reason = rejected_reason or (
                    f"identity signal shared but score {score:.2f} below "
                    f"threshold {cfg.score_threshold:.2f}"
                )

        return {
            "accepted": accepted,
            "score": round(score, 4),
            "matched_signals": matched,
            "rejected_reason": rejected_reason,
        }

    # ------------------------------------------------------------------
    # Group construction
    # ------------------------------------------------------------------

    def _build_group(
        self,
        group_id: str,
        members: list[str],
        signals: dict[str, AlertSignals],
        pair_decisions: list[dict[str, Any]],
        correlated: bool,
    ) -> CorrelationGroup:
        member_set = set(members)
        relevant = [
            d
            for d in pair_decisions
            if d["alert_id_a"] in member_set and d["alert_id_b"] in member_set and d["accepted"]
        ]
        signal_counts: dict[str, int] = {}
        for d in relevant:
            for s in d["matched_signals"]:
                signal_counts[s] = signal_counts.get(s, 0) + 1
        matched_signals = sorted(signal_counts, key=lambda s: (-signal_counts[s], s))
        max_score = max((d["score"] for d in relevant), default=0.0)
        reason = (
            f"Grouped via {len(relevant)} accepted pair relationship(s); "
            f"signals: {', '.join(f'{s} (x{signal_counts[s]})' for s in matched_signals) or 'none'}; "
            f"max pair score {max_score:.2f} (threshold {self.config.score_threshold:.2f})."
        )
        return CorrelationGroup(
            group_id=group_id,
            alert_ids=list(members),
            matched_signals=matched_signals,
            max_pair_score=max_score,
            correlation_reason=reason,
            correlated=correlated,
        )

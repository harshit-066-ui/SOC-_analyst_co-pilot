"""Tests for the deterministic multi-signal correlation engine.

Covers: scenario IDs, identity signals, supporting-only signals,
conflicting entities, missing fields, unrelated alerts, deterministic
repeatability and configurable thresholds.
"""

from __future__ import annotations

from l3.batching.correlation import (
    CorrelationConfig,
    CorrelationEngine,
    extract_signals,
)
from l3.models.schemas import (
    AlertInfo,
    EventContext,
    MitreMapping,
    RiskInfo,
    SecurityAssessment,
    TriggeringRule,
)


def make_assessment(
    alert_id: str,
    username: str | None = None,
    hostname: str | None = None,
    source_ip: str | None = None,
    destination_ip: str | None = None,
    rule_id: str = "R1",
    technique_id: str = "",
    timestamp: str = "2023-10-27T10:00:00Z",
    scenario_id: str | None = None,
    event_type: str = "ssh_failed_login",
    source_platform: str = "wazuh",
    **extra,
) -> SecurityAssessment:
    kwargs = {"scenario_id": scenario_id} if scenario_id else {}
    kwargs.update(extra)
    return SecurityAssessment(
        alert_id=alert_id,
        alert=AlertInfo(rule_id=rule_id, rule_name=rule_id),
        triggering_rule=TriggeringRule(id=rule_id, name=rule_id),
        event_context=EventContext(
            source_platform=source_platform,
            event_type=event_type,
            source_ip=source_ip,
            destination_ip=destination_ip,
            hostname=hostname,
            username=username,
        ),
        mitre=MitreMapping(technique_id=technique_id),
        risk=RiskInfo(score=50.0, level="medium"),
        timestamp=timestamp,
        **kwargs,
    )


def group_sets(result):
    return [set(g.alert_ids) for g in result.groups if g.correlated]


# ---------------------------------------------------------------------------
# Identity + supporting context
# ---------------------------------------------------------------------------


def test_shared_user_host_ip_grouped():
    alerts = [
        make_assessment("A1", username="alice", hostname="PC-01", source_ip="10.0.0.5", rule_id="R1"),
        make_assessment("A2", username="alice", hostname="PC-01", source_ip="10.0.0.5", rule_id="R2"),
        make_assessment("A3", username="alice", hostname="PC-01", source_ip="10.0.0.5", rule_id="R3"),
        make_assessment("A4", username="bob", hostname="PC-02", source_ip="10.0.0.9", rule_id="R1"),
    ]
    result = CorrelationEngine().correlate(alerts)
    groups = group_sets(result)
    assert {"A1", "A2", "A3"} in groups
    assert not any("A4" in g for g in groups)
    # A4 must NOT be grouped with A1 just because both share rule R1.
    assert all("A4" not in g or "A1" not in g for g in groups)


def test_shared_user_with_ip_and_time_grouped():
    alerts = [
        make_assessment("A1", username="alice", source_ip="10.0.0.5", timestamp="2023-10-27T10:00:00Z"),
        make_assessment("A2", username="alice", source_ip="10.0.0.5", timestamp="2023-10-27T10:05:00Z"),
    ]
    result = CorrelationEngine().correlate(alerts)
    assert group_sets(result) == [{"A1", "A2"}]


# ---------------------------------------------------------------------------
# Supporting-only signals never group on their own
# ---------------------------------------------------------------------------


def test_shared_ip_and_time_only_stay_separate():
    alerts = [
        make_assessment("A1", source_ip="10.0.0.5", timestamp="2023-10-27T10:00:00Z"),
        make_assessment("A2", source_ip="10.0.0.5", timestamp="2023-10-27T10:01:00Z"),
    ]
    result = CorrelationEngine().correlate(alerts)
    assert group_sets(result) == []


def test_shared_rule_id_only_stay_separate():
    alerts = [
        make_assessment("A1", rule_id="R1", timestamp="2023-10-27T10:00:00Z"),
        make_assessment("A2", rule_id="R1", timestamp="2023-10-27T10:00:30Z"),
    ]
    result = CorrelationEngine().correlate(alerts)
    assert group_sets(result) == []


def test_shared_mitre_only_stay_separate():
    alerts = [
        make_assessment("A1", technique_id="T1110", timestamp="2023-10-27T10:00:00Z"),
        make_assessment("A2", technique_id="T1110", timestamp="2023-10-27T10:00:30Z"),
    ]
    result = CorrelationEngine().correlate(alerts)
    assert group_sets(result) == []


def test_temporal_proximity_only_stay_separate():
    alerts = [
        make_assessment("A1", timestamp="2023-10-27T10:00:00Z"),
        make_assessment("A2", timestamp="2023-10-27T10:10:00Z"),
    ]
    result = CorrelationEngine().correlate(alerts)
    assert group_sets(result) == []


def test_user_without_supporting_signals_below_threshold():
    # username alone scores 0.30 (+platform/etype if equal -> 0.40) < 0.55
    alerts = [
        make_assessment("A1", username="alice", event_type="a"),
        make_assessment("A2", username="alice", event_type="a"),
    ]
    result = CorrelationEngine().correlate(alerts)
    assert group_sets(result) == []


# ---------------------------------------------------------------------------
# Explicit scenario ID — strongest evidence
# ---------------------------------------------------------------------------


def test_explicit_scenario_id_groups_even_with_different_users():
    alerts = [
        make_assessment("A1", username="alice", scenario_id="INC-42"),
        make_assessment("A2", username="bob", scenario_id="INC-42"),
    ]
    result = CorrelationEngine().correlate(alerts)
    assert group_sets(result) == [{"A1", "A2"}]


def test_different_scenario_ids_do_not_group():
    alerts = [
        make_assessment("A1", scenario_id="INC-1"),
        make_assessment("A2", scenario_id="INC-2"),
    ]
    result = CorrelationEngine().correlate(alerts)
    assert group_sets(result) == []


# ---------------------------------------------------------------------------
# Conflicting entities / missing fields
# ---------------------------------------------------------------------------


def test_conflicting_usernames_reject_even_with_shared_host():
    alerts = [
        make_assessment("A1", username="alice", hostname="PC-01", timestamp="2023-10-27T10:00:00Z"),
        make_assessment("A2", username="bob", hostname="PC-01", timestamp="2023-10-27T10:01:00Z"),
    ]
    result = CorrelationEngine().correlate(alerts)
    assert group_sets(result) == []


def test_missing_entity_fields_never_raise_and_never_match():
    alerts = [
        make_assessment("A1"),
        make_assessment("A2"),
    ]
    result = CorrelationEngine().correlate(alerts)
    assert group_sets(result) == []
    assert len(result.groups) == 2
    assert all(not g.correlated for g in result.groups)


def test_unrelated_alerts_all_separate():
    alerts = [
        make_assessment("A1", username="alice", hostname="H1", source_ip="10.0.0.1", event_type="t1", rule_id="R1"),
        make_assessment("A2", username="bob", hostname="H2", source_ip="10.0.0.2", event_type="t2", rule_id="R2"),
        make_assessment("A3", username="carol", hostname="H3", source_ip="10.0.0.3", event_type="t3", rule_id="R3"),
    ]
    result = CorrelationEngine().correlate(alerts)
    assert group_sets(result) == []
    assert len(result.groups) == 3


# ---------------------------------------------------------------------------
# Determinism and thresholds
# ---------------------------------------------------------------------------


def test_deterministic_repeatability():
    alerts = [
        make_assessment("A1", username="alice", hostname="PC-01", source_ip="10.0.0.5", timestamp="2023-10-27T10:00:00Z"),
        make_assessment("A2", username="alice", hostname="PC-01", source_ip="10.0.0.5", timestamp="2023-10-27T10:02:00Z"),
        make_assessment("A3", username="bob", hostname="PC-02", source_ip="10.0.0.9", timestamp="2023-10-27T10:03:00Z"),
    ]
    r1 = CorrelationEngine().correlate(alerts)
    r2 = CorrelationEngine().correlate(alerts)
    assert [g.alert_ids for g in r1.groups] == [g.alert_ids for g in r2.groups]
    assert [g.group_id for g in r1.groups] == [g.group_id for g in r2.groups]


def test_higher_threshold_rejects_weak_matches():
    alerts = [
        make_assessment("A1", username="alice", hostname="PC-01", timestamp="2023-10-27T10:00:00Z"),
        make_assessment("A2", username="alice", hostname="PC-01", timestamp="2023-10-27T10:02:00Z"),
    ]
    strict = CorrelationEngine(
        CorrelationConfig(score_threshold=0.95)
    )
    result = strict.correlate(alerts)
    assert group_sets(result) == []


def test_no_forced_grouping_when_evidence_ambiguous():
    # Same source IP, same time, but different users and hosts: ambiguous
    alerts = [
        make_assessment("A1", username="alice", hostname="H1", source_ip="10.0.0.5", timestamp="2023-10-27T10:00:00Z"),
        make_assessment("A2", username="bob", hostname="H2", source_ip="10.0.0.5", timestamp="2023-10-27T10:00:10Z"),
    ]
    result = CorrelationEngine().correlate(alerts)
    assert group_sets(result) == []


def test_extract_signals_missing_fields_safe():
    a = make_assessment("A1")
    signals = extract_signals(a)
    assert signals.username is None
    assert signals.hostname is None
    assert signals.scenario_id is None
    assert signals.timestamp_epoch is not None  # default timestamp parses

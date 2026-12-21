"""Tests for three-alert batch formation from correlation groups."""

from __future__ import annotations

import pytest

from l3.batching.batcher import form_batches
from l3.batching.correlation import (
    CorrelationGroup,
    CorrelationResult,
)


def make_result(groups_spec: list[tuple[str, list[str], bool]]) -> CorrelationResult:
    groups = [
        CorrelationGroup(
            group_id=gid,
            alert_ids=list(ids),
            matched_signals=["username"] if correlated else [],
            max_pair_score=0.6 if correlated else 0.0,
            correlation_reason="test",
            correlated=correlated,
        )
        for gid, ids, correlated in groups_spec
    ]
    return CorrelationResult(groups=groups)


# ---------------------------------------------------------------------------
# Batch counts per scenario size
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "n_alerts, expected_batches",
    [(1, 1), (2, 1), (3, 1), (4, 2), (5, 2), (6, 2), (8, 3), (10, 4)],
)
def test_batch_counts_for_single_scenario(n_alerts, expected_batches):
    ids = [f"A{i}" for i in range(n_alerts)]
    correlation = make_result([("SG-001", ids, True)])
    batches = form_batches(correlation)
    assert len(batches) == expected_batches
    assert all(b.size <= 3 for b in batches)
    assert sorted(a for b in batches for a in b.alert_ids) == sorted(ids)


def test_batch_of_one_two_three_never_split():
    for n in (1, 2, 3):
        ids = [f"A{i}" for i in range(n)]
        correlation = make_result([("SG-001", ids, True)])
        batches = form_batches(correlation)
        assert len(batches) == 1
        assert batches[0].size == n


def test_large_scenario_split_preserves_group_association():
    ids = [f"A{i}" for i in range(7)]
    correlation = make_result([("SG-001", ids, True)])
    batches = form_batches(correlation)
    assert [b.group_id for b in batches] == ["SG-001"] * 3
    assert [b.size for b in batches] == [3, 3, 1]
    # Original ordering preserved inside the scenario
    flat = [a for b in batches for a in b.alert_ids]
    assert flat == ids


# ---------------------------------------------------------------------------
# Scenario separation
# ---------------------------------------------------------------------------


def test_different_scenarios_never_combined():
    correlation = make_result(
        [
            ("SG-001", ["A1", "A2"], True),
            ("SG-002", ["A3", "A4"], True),
        ]
    )
    batches = form_batches(correlation)
    # Two groups of 2 must yield two batches of 2 — NOT one batch of 3+1.
    assert len(batches) == 2
    assert {frozenset(b.alert_ids) for b in batches} == {
        frozenset(["A1", "A2"]),
        frozenset(["A3", "A4"]),
    }
    assert {b.group_id for b in batches} == {"SG-001", "SG-002"}


def test_uncorrelated_alerts_processed_independently():
    correlation = make_result(
        [
            ("SOLO-A1", ["A1"], False),
            ("SOLO-A2", ["A2"], False),
            ("SOLO-A3", ["A3"], False),
        ]
    )
    batches = form_batches(correlation)
    assert len(batches) == 3
    assert all(b.size == 1 for b in batches)


def test_mixed_correlated_and_solo():
    correlation = make_result(
        [
            ("SG-001", ["A1", "A2", "A3", "A4"], True),
            ("SOLO-B1", ["B1"], False),
        ]
    )
    batches = form_batches(correlation)
    assert len(batches) == 3
    assert batches[0].size == 3
    assert batches[1].size == 1  # split remainder of SG-001
    assert batches[1].group_id == "SG-001"
    assert batches[2].alert_ids == ["B1"]


# ---------------------------------------------------------------------------
# Completeness guarantees
# ---------------------------------------------------------------------------


def test_every_alert_assigned_exactly_once():
    correlation = make_result(
        [
            ("SG-001", [f"A{i}" for i in range(9)], True),
            ("SOLO-B1", ["B1"], False),
            ("SOLO-B2", ["B2"], False),
        ]
    )
    batches = form_batches(correlation)
    all_assigned = [a for b in batches for a in b.alert_ids]
    expected = [f"A{i}" for i in range(9)] + ["B1", "B2"]
    assert sorted(all_assigned) == sorted(expected)
    assert len(all_assigned) == len(set(all_assigned))  # no duplicates


def test_missing_alert_raises_internally():
    # Simulate a buggy correlation result: same alert in two groups.
    correlation = make_result(
        [
            ("SG-001", ["A1", "A2"], True),
            ("SG-002", ["A2", "A3"], True),
        ]
    )
    with pytest.raises(RuntimeError):
        form_batches(correlation)


def test_max_batch_size_cannot_be_below_one():
    correlation = make_result([("SG-001", ["A1"], True)])
    with pytest.raises(ValueError):
        form_batches(correlation, max_batch_size=0)

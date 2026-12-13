"""Tests for the three-alert batch-aware LLM engine (mocked client).

No live OpenRouter requests are ever made — the client is a fake.
"""

from __future__ import annotations

import json

import pytest

from l3.batching.batch_engine import BatchLLMEngine
from l3.batching.batcher import Batch
from l3.batching.correlation import CorrelationGroup, CorrelationResult
from l3.models.schemas import LLMStatus
from tests.test_correlation import make_assessment


class FakeClient:
    """Minimal stand-in for OpenRouterClient with the new counters."""

    def __init__(self, responses: list[str], retries_per_call: int = 0):
        self.responses = list(responses)
        self.model = "fake/test-model"
        self.request_count = 0
        self.retry_count = 0
        self.fallback_count = 0
        self.retries_per_call = retries_per_call
        self.default_max_tokens = 4096

    def complete(self, system_prompt, user_prompt, temperature=0.1,
                max_tokens=None, validator=None, max_retries_per_model=1):
        self.request_count += 1
        self.retry_count += self.retries_per_call
        if not self.responses:
            raise RuntimeError("LLM unavailable: no response left")
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def make_batch(alert_ids):
    return Batch(batch_id="B-001", group_id="SG-001", alert_ids=alert_ids)


def make_correlation(alert_ids):
    group = CorrelationGroup(
        group_id="SG-001",
        alert_ids=alert_ids,
        matched_signals=["username"],
        max_pair_score=0.6,
        correlation_reason="shared user and host",
        correlated=True,
    )
    return CorrelationResult(groups=[group])


def good_payload(aid, summary=None):
    return {
        "summary": summary or f"Summary for {aid}",
        "reasoning": f"Reasoning for {aid} grounded in [E-1].",
        "supporting_evidence": ["[E-1] evidence value"],
        "mitre_interpretation": [],
        "uncertainty": {"level": "medium", "reasons": ["limited data"]},
        "analyst_recommendation": ["investigate further"],
        "possible_interpretations": ["benign admin activity"],
    }


def alerts(n):
    return [
        make_assessment(
            f"A{i}",
            username="alice",
            hostname="PC-01",
            source_ip="10.0.0.5",
            timestamp=f"2023-10-27T10:0{i}:00Z",
        )
        for i in range(n)
    ]


# ---------------------------------------------------------------------------
# Structured batch response
# ---------------------------------------------------------------------------


def test_batch_response_mapped_by_alert_id():
    ids = ["A0", "A1", "A2"]
    response = json.dumps({"alerts": {aid: good_payload(aid) for aid in ids}})
    client = FakeClient([response])
    engine = BatchLLMEngine(client=client)

    result = engine.analyze_batch(alerts(3), make_batch(ids), make_correlation(ids))

    # One request for the whole batch — genuine batching.
    assert client.request_count == 1
    assert set(result.per_alert) == set(ids)
    for aid in ids:
        analysis, status, error = result.per_alert[aid]
        assert analysis is not None
        assert status == LLMStatus.AVAILABLE
        assert error is None
        assert analysis.alert_id == aid  # identity preserved
        assert analysis.summary == f"Summary for {aid}"
    assert result.successful_alerts == ids
    assert result.failed_alerts == []


def test_batch_response_as_list_with_alert_ids():
    ids = ["A0", "A1"]
    response = json.dumps(
        {"assessments": [{"alert_id": aid, **good_payload(aid)} for aid in ids]}
    )
    engine = BatchLLMEngine(client=FakeClient([response]))
    result = engine.analyze_batch(alerts(2), make_batch(ids), make_correlation(ids))
    assert all(result.per_alert[aid][0] is not None for aid in ids)


def test_unknown_alert_ids_discarded_not_guessed():
    ids = ["A0", "A1"]
    payload = {aid: good_payload(aid) for aid in ids}
    payload["GHOST"] = good_payload("GHOST")
    engine = BatchLLMEngine(client=FakeClient([json.dumps({"alerts": payload})]))
    result = engine.analyze_batch(alerts(2), make_batch(ids), make_correlation(ids))
    assert "GHOST" not in result.per_alert
    assert set(result.per_alert) == set(ids)


# ---------------------------------------------------------------------------
# Failures and fallback
# ---------------------------------------------------------------------------


def test_malformed_batch_response_falls_back_per_alert():
    ids = ["A0", "A1", "A2"]
    # Batch call fails, then each individual fallback succeeds.
    single_responses = [
        json.dumps(good_payload(aid, summary=f"fallback {aid}")) for aid in ids
    ]
    client = FakeClient(["not json at all"] + single_responses)
    engine = BatchLLMEngine(client=client)

    result = engine.analyze_batch(alerts(3), make_batch(ids), make_correlation(ids))

    # 1 batch attempt + 3 individual fallbacks, no unbounded retries.
    assert client.request_count == 4
    assert result.batch_response_valid is False
    assert result.batch_fallback_alerts == ids
    for aid in ids:
        analysis, status, _ = result.per_alert[aid]
        assert analysis is not None
        assert analysis.summary == f"fallback {aid}"
        assert status == LLMStatus.AVAILABLE


def test_missing_assessment_in_batch_triggers_individual_fallback():
    ids = ["A0", "A1", "A2"]
    partial = {"alerts": {aid: good_payload(aid) for aid in ids[:2]}}
    client = FakeClient(
        [json.dumps(partial), json.dumps(good_payload("A2", summary="fallback A2"))]
    )
    engine = BatchLLMEngine(client=client)

    result = engine.analyze_batch(alerts(3), make_batch(ids), make_correlation(ids))

    assert client.request_count == 2  # batch + one fallback
    assert result.per_alert["A0"][0] is not None
    assert result.per_alert["A1"][0] is not None
    assert result.per_alert["A2"][0].summary == "fallback A2"
    assert result.batch_fallback_alerts == ["A2"]


def test_partial_batch_failure_preserves_other_alerts():
    ids = ["A0", "A1"]
    partial = {"alerts": {"A0": good_payload("A0")}}
    # Fallback for A1 also fails (LLM unavailable).
    client = FakeClient(
        [
            json.dumps(partial),
            RuntimeError("LLM unavailable: no key"),
        ]
    )
    engine = BatchLLMEngine(client=client)

    result = engine.analyze_batch(alerts(2), make_batch(ids), make_correlation(ids))

    assert result.per_alert["A0"][0] is not None  # successful result kept
    analysis, status, error = result.per_alert["A1"]
    assert analysis is None
    assert status in (LLMStatus.UNAVAILABLE, LLMStatus.PARTIAL)
    assert error


def test_unavailable_client_degrades_every_alert_traceably():
    ids = ["A0", "A1"]
    client = FakeClient([RuntimeError("LLM unavailable: 500")])
    engine = BatchLLMEngine(client=client)
    result = engine.analyze_batch(alerts(2), make_batch(ids), make_correlation(ids))
    for aid in ids:
        analysis, status, _ = result.per_alert[aid]
        assert analysis is None
        assert status in (LLMStatus.UNAVAILABLE, LLMStatus.PARTIAL)
    assert result.failed_alerts == ids


def test_retry_counts_come_from_client_counters():
    ids = ["A0", "A1", "A2"]
    client = FakeClient(
        [json.dumps({"alerts": {aid: good_payload(aid) for aid in ids}})],
        retries_per_call=2,
    )
    engine = BatchLLMEngine(client=client)
    result = engine.analyze_batch(alerts(3), make_batch(ids), make_correlation(ids))
    assert result.retry_count == 2
    assert result.llm_request_count == 1


# ---------------------------------------------------------------------------
# Judge validation independence (via Part3Orchestrator.analyze_from_llm)
# ---------------------------------------------------------------------------


def test_individual_judge_validation_per_alert():
    from l3.orchestrator import Part3Orchestrator

    ids = ["A0", "A1", "A2"]
    response = json.dumps({"alerts": {aid: good_payload(aid) for aid in ids}})
    client = FakeClient([response])
    engine = BatchLLMEngine(client=client)
    batch_alerts = alerts(3)

    result = engine.analyze_batch(
        batch_alerts, make_batch(ids), make_correlation(ids)
    )

    part3 = Part3Orchestrator(llm_client=client)
    finals = []
    for assessment in batch_alerts:
        analysis, status, error = result.per_alert[assessment.alert_id]
        final = part3.analyze_from_llm(assessment, analysis, status, error)
        finals.append(final)
        # Individual validation result preserved
        assert final.validation.checks_total > 0
        # Individual risk score preserved
        assert final.security_assessment.risk.score == 50.0

    # Each alert kept its own identity
    assert [f.security_assessment.alert_id for f in finals] == ids
    # XAI present for every alert regardless of LLM
    assert all(f.explanation.why_alerted for f in finals)


def test_judge_skipped_when_llm_unavailable():
    from l3.orchestrator import Part3Orchestrator
    from l3.models.schemas import ValidationStatus

    ids = ["A0"]
    client = FakeClient([RuntimeError("LLM unavailable: timeout")])
    engine = BatchLLMEngine(client=client)
    result = engine.analyze_batch(alerts(1), make_batch(ids), make_correlation(ids))

    part3 = Part3Orchestrator(llm_client=client)
    assessment = alerts(1)[0]
    analysis, status, error = result.per_alert["A0"]
    final = part3.analyze_from_llm(assessment, analysis, status, error)
    assert final.validation.status == ValidationStatus.SKIPPED
    assert final.llm_status == LLMStatus.UNAVAILABLE


def test_unsupported_mitre_preserved_for_judge():
    """Unsupported technique IDs are preserved so the Judge can flag them —
    they must NOT be silently discarded during parsing."""
    ids = ["A0"]
    payload = good_payload("A0")
    payload["mitre_interpretation"] = [
        {
            "technique_id": "T9999",
            "technique_name": "Invented",
            "relevance": "made up",
            "evidence_basis": "none",
        }
    ]
    engine = BatchLLMEngine(client=FakeClient([json.dumps({"alerts": {"A0": payload}})]))
    result = engine.analyze_batch(alerts(1), make_batch(ids), make_correlation(ids))
    analysis = result.per_alert["A0"][0]
    assert analysis is not None
    assert len(analysis.mitre_interpretation) == 1
    assert analysis.mitre_interpretation[0].technique_id == "T9999"

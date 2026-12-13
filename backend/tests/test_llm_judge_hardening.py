"""Focused tests for LLM grounding, strict parsing, Judge validation, and
Full Framework result mapping.

All LLM and vector-store calls are mocked — no external API requests.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from l3.models.schemas import (
    AlertInfo,
    EventContext,
    FinalSecurityAssessment,
    FinalStatus,
    LLMAnalysis,
    LLMStatus,
    MitreMapping,
    ModelMetadata,
    RiskInfo,
    SecurityAssessment,
    TriggeringRule,
    UncertaintyBlock,
    UncertaintyLevel,
    ValidationResult,
    ValidationStatus,
    XAIExplanation,
)
from l3.reasoning.llm_engine import LLMEngine
from l3.reasoning.openrouter_client import LLMUnavailableError
from l3.validation.judge import Judge, build_skipped_validation
from part2.models.security_alert import SecurityAlert
from part2.models.security_assessment import (
    RiskAssessment,
    SecurityAssessment as Part2SecurityAssessment,
)


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------


def make_l3_assessment(**overrides: Any) -> SecurityAssessment:
    """Minimal L3 SecurityAssessment with one evidence item and one CTI hit."""
    kwargs: dict[str, Any] = {
        "alert_id": "ALT-001",
        "alert": AlertInfo(rule_id="AUTH-001", rule_name="Brute Force", severity="high"),
        "triggering_rule": TriggeringRule(id="AUTH-001", name="Brute Force"),
        "evidence": [
            {
                "event_type": "authentication_failure",
                "source_ip": "10.1.2.3",
                "message": "Failed password for admin",
            }
        ],
        "event_context": EventContext(
            source_platform="wazuh",
            event_type="authentication_failure",
            source_ip="10.1.2.3",
            destination_ip="10.0.0.5",
            username="admin",
        ),
        "mitre": MitreMapping(
            tactic="Credential Access",
            technique_id="T1110",
            technique_name="Brute Force",
        ),
        "risk": RiskInfo(score=72.5, level="high", factors=["severity: high"]),
        "retrieved_cti": [
            {
                "id": "cti-1",
                "title": "Brute force playbook",
                "content": "Repeated failed logins indicate brute force; block source.",
                "source": "vectorstore",
                "technique_id": "T1110",
            }
        ],
    }
    kwargs.update(overrides)
    return SecurityAssessment(**kwargs)


def make_llm_analysis(assessment: SecurityAssessment, **overrides: Any) -> LLMAnalysis:
    """A well-formed LLMAnalysis; override fields per test."""
    data: dict[str, Any] = {
        "alert_id": assessment.alert_id,
        "summary": "Repeated failed authentications from 10.1.2.3 [E-1].",
        "reasoning": (
            "The event shows failed logins for admin [E-1], consistent "
            "with brute force [CTI-1]."
        ),
        "supporting_evidence": [
            "source_ip 10.1.2.3 [E-1]",
            "Brute force playbook [CTI-1]",
        ],
        "mitre_interpretation": [],
        "uncertainty": UncertaintyBlock(
            level=UncertaintyLevel.MEDIUM, reasons=["limited window"]
        ),
        "analyst_recommendation": ["Investigate source host 10.1.2.3"],
        "possible_interpretations": ["Credential stuffing attempt"],
        "model_metadata": ModelMetadata(model="test-model", timestamp="2026-01-01T00:00:00Z"),
    }
    data.update(overrides)
    return LLMAnalysis(**data)


def make_client(response: str | Exception) -> MagicMock:
    client = MagicMock()
    client.model = "test/model"
    if isinstance(response, Exception):
        client.complete.side_effect = response
    else:
        client.complete.return_value = response
    return client


def valid_llm_json(**overrides: Any) -> str:
    payload: dict[str, Any] = {
        "summary": "Repeated failed authentications from 10.1.2.3 [E-1].",
        "reasoning": (
            "The event shows failed logins for admin [E-1], consistent "
            "with brute force [CTI-1]."
        ),
        "supporting_evidence": [
            "source_ip 10.1.2.3 [E-1]",
            "Brute force playbook [CTI-1]",
        ],
        "mitre_interpretation": [
            {
                "technique_id": "T1110",
                "technique_name": "Brute Force",
                "relevance": "Failed logins match the technique",
                "evidence_basis": "[E-1]",
            }
        ],
        "uncertainty": {"level": "medium", "reasons": ["limited window"]},
        "analyst_recommendation": ["Investigate source host 10.1.2.3"],
        "possible_interpretations": ["Credential stuffing attempt"],
    }
    payload.update(overrides)
    return json.dumps(payload)


# ---------------------------------------------------------------------------
# 1-4. LLM response parsing — strict validation
# ---------------------------------------------------------------------------


class TestLLMResponseParsing:
    def test_missing_summary_rejected(self):
        assessment = make_l3_assessment()
        engine = LLMEngine(client=make_client(valid_llm_json(summary="")))
        analysis, status, error = engine.analyze(assessment)
        assert analysis is None
        assert status == LLMStatus.PARTIAL
        assert "summary" in (error or "")

    def test_missing_summary_key_rejected(self):
        payload = json.loads(valid_llm_json())
        del payload["summary"]
        engine = LLMEngine(client=make_client(json.dumps(payload)))
        analysis, status, _ = engine.analyze(make_l3_assessment())
        assert analysis is None
        assert status == LLMStatus.PARTIAL

    def test_missing_reasoning_rejected(self):
        engine = LLMEngine(client=make_client(valid_llm_json(reasoning="   ")))
        analysis, status, error = engine.analyze(make_l3_assessment())
        assert analysis is None
        assert status == LLMStatus.PARTIAL
        assert "reasoning" in (error or "")

    def test_invalid_uncertainty_structure_rejected(self):
        # uncertainty as a bare string instead of an object
        engine = LLMEngine(client=make_client(valid_llm_json(uncertainty="high")))
        analysis, status, _ = engine.analyze(make_l3_assessment())
        assert analysis is None
        assert status == LLMStatus.PARTIAL

    def test_invalid_uncertainty_level_rejected(self):
        engine = LLMEngine(
            client=make_client(
                valid_llm_json(uncertainty={"level": "certain", "reasons": []})
            )
        )
        analysis, status, _ = engine.analyze(make_l3_assessment())
        assert analysis is None
        assert status == LLMStatus.PARTIAL

    def test_non_list_field_rejected(self):
        engine = LLMEngine(
            client=make_client(valid_llm_json(supporting_evidence="not-a-list"))
        )
        analysis, status, _ = engine.analyze(make_l3_assessment())
        assert analysis is None
        assert status == LLMStatus.PARTIAL

    def test_empty_recommendations_parse_but_judge_flags(self):
        """Empty recommendations are structurally valid JSON — the Judge,
        not the parser, is responsible for flagging them."""
        engine = LLMEngine(client=make_client(valid_llm_json(analyst_recommendation=[])))
        analysis, status, _ = engine.analyze(make_l3_assessment())
        assert analysis is not None
        assert status == LLMStatus.AVAILABLE
        assert analysis.analyst_recommendation == []

        judge = Judge()
        result = judge.validate(analysis, make_l3_assessment())
        assert result.status != ValidationStatus.PASSED
        assert any("RECOMMENDATION_PRESENT" in i for i in result.issues)

    def test_valid_response_accepted(self):
        engine = LLMEngine(client=make_client(valid_llm_json()))
        analysis, status, error = engine.analyze(make_l3_assessment())
        assert error is None
        assert status == LLMStatus.AVAILABLE
        assert analysis is not None
        assert analysis.summary.startswith("Repeated failed")
        assert analysis.schema_version == "1.0"

    def test_unsupported_mitre_preserved_not_discarded(self):
        payload = json.loads(valid_llm_json())
        payload["mitre_interpretation"] = [
            {
                "technique_id": "T1059",
                "technique_name": "Command and Scripting Interpreter",
                "relevance": "invented",
                "evidence_basis": "none",
            }
        ]
        engine = LLMEngine(client=make_client(json.dumps(payload)))
        analysis, status, _ = engine.analyze(make_l3_assessment())
        assert analysis is not None
        # Preserved for the Judge — NOT silently dropped.
        assert analysis.mitre_interpretation[0].technique_id == "T1059"

    def test_llm_unavailable_returns_unavailable(self):
        engine = LLMEngine(
            client=make_client(LLMUnavailableError("OPENROUTER_API_KEY is not set"))
        )
        analysis, status, error = engine.analyze(make_l3_assessment())
        assert analysis is None
        assert status == LLMStatus.UNAVAILABLE
        assert error

    def test_malformed_json_partial(self):
        engine = LLMEngine(client=make_client("this is not json"))
        analysis, status, _ = engine.analyze(make_l3_assessment())
        assert analysis is None
        assert status == LLMStatus.PARTIAL


# ---------------------------------------------------------------------------
# 5-10. Judge validation
# ---------------------------------------------------------------------------


class TestJudgeValidation:
    def test_supported_claim_with_valid_evidence_reference(self):
        assessment = make_l3_assessment()
        analysis = make_llm_analysis(assessment)
        result = Judge().validate(analysis, assessment)
        assert result.evidence_coverage == pytest.approx(1.0)
        assert result.status == ValidationStatus.PASSED

    def test_unsupported_ip_claim_flagged(self):
        assessment = make_l3_assessment()
        analysis = make_llm_analysis(
            assessment,
            reasoning="C2 callback observed from 203.0.113.99 [E-1].",
        )
        result = Judge().validate(analysis, assessment)
        assert result.status == ValidationStatus.FAILED
        assert any("203.0.113.99" in c for c in result.unsupported_claims)

    def test_supported_ip_not_flagged(self):
        assessment = make_l3_assessment()
        analysis = make_llm_analysis(
            assessment,
            reasoning="Failed logins originated from 10.1.2.3 [E-1].",
        )
        result = Judge().validate(analysis, assessment)
        assert not any("10.1.2.3" in c for c in result.unsupported_claims)

    def test_unsupported_domain_claim_flagged(self):
        assessment = make_l3_assessment()
        analysis = make_llm_analysis(
            assessment,
            reasoning="Beaconing to evil-c2.example.com was observed [E-1].",
        )
        result = Judge().validate(analysis, assessment)
        assert result.status == ValidationStatus.FAILED
        assert any("evil-c2.example.com" in c for c in result.unsupported_claims)

    def test_unsupported_cve_claim_flagged(self):
        assessment = make_l3_assessment()
        analysis = make_llm_analysis(
            assessment,
            reasoning="Exploitation of CVE-2024-12345 enabled access [E-1].",
        )
        result = Judge().validate(analysis, assessment)
        assert result.status == ValidationStatus.FAILED
        assert any("CVE-2024-12345" in c for c in result.unsupported_claims)

    def test_supplied_cve_not_flagged(self):
        assessment = make_l3_assessment(
            evidence=[
                {
                    "event_type": "vulnerability",
                    "cve": "CVE-2024-12345",
                    "message": "CVE-2024-12345 detected",
                }
            ]
        )
        analysis = make_llm_analysis(
            assessment,
            reasoning="Vulnerability CVE-2024-12345 was reported [E-1].",
            uncertainty=UncertaintyBlock(level=UncertaintyLevel.HIGH, reasons=[]),
        )
        result = Judge().validate(analysis, assessment)
        assert not any("CVE-2024-12345" in c for c in result.unsupported_claims)

    def test_unsupported_mitre_technique_flagged(self):
        assessment = make_l3_assessment()
        analysis = make_llm_analysis(
            assessment,
            mitre_interpretation=[
                {
                    "technique_id": "T1059",
                    "technique_name": "Command and Scripting Interpreter",
                    "relevance": "invented mapping",
                    "evidence_basis": "none",
                }
            ],
        )
        result = Judge().validate(analysis, assessment)
        assert result.status == ValidationStatus.FAILED
        assert any("MITRE_CONSISTENCY" in i for i in result.issues)

    def test_invalid_evidence_reference_flagged(self):
        assessment = make_l3_assessment()  # only 1 evidence item
        analysis = make_llm_analysis(
            assessment,
            supporting_evidence=["claimed fact [E-9]"],
        )
        result = Judge().validate(analysis, assessment)
        assert result.status == ValidationStatus.FAILED
        assert any("[E-9]" in c for c in result.unsupported_claims)

    def test_invalid_cti_reference_flagged(self):
        assessment = make_l3_assessment()  # only 1 CTI snippet
        analysis = make_llm_analysis(
            assessment,
            supporting_evidence=["intel claim [CTI-7]"],
        )
        result = Judge().validate(analysis, assessment)
        assert result.status == ValidationStatus.FAILED
        assert any("[CTI-7]" in c for c in result.unsupported_claims)

    def test_no_evidence_zero_coverage_not_full(self):
        assessment = make_l3_assessment(evidence=[], retrieved_cti=[])
        analysis = make_llm_analysis(
            assessment,
            supporting_evidence=[],
            reasoning="Only the alert metadata was supplied; no corroborating detail.",
            uncertainty=UncertaintyBlock(level=UncertaintyLevel.HIGH, reasons=["no evidence"]),
        )
        result = Judge().validate(analysis, assessment)
        assert result.evidence_coverage == 0.0
        assert any("no evidence" in n.lower() for n in result.notes)

    def test_placeholder_summary_fails_schema(self):
        assessment = make_l3_assessment()
        analysis = make_llm_analysis(assessment, summary="No summary provided.")
        result = Judge().validate(analysis, assessment)
        assert result.status == ValidationStatus.FAILED
        assert any("SCHEMA_COMPLETENESS" in i for i in result.issues)

    def test_placeholder_reasoning_fails_schema(self):
        assessment = make_l3_assessment()
        analysis = make_llm_analysis(assessment, reasoning="No reasoning provided.")
        result = Judge().validate(analysis, assessment)
        assert result.status == ValidationStatus.FAILED

    def test_conflicting_risk_score_flagged(self):
        assessment = make_l3_assessment()
        analysis = make_llm_analysis(
            assessment,
            reasoning="The risk score is 12.0 which seems low [E-1].",
        )
        result = Judge().validate(analysis, assessment)
        assert result.status == ValidationStatus.FAILED
        assert any("RISK_SCORE_UNCHANGED" in i for i in result.issues)

    def test_matching_risk_score_mention_allowed(self):
        assessment = make_l3_assessment()
        analysis = make_llm_analysis(
            assessment,
            reasoning="The deterministic risk score is 72.5 per Part 2 [E-1].",
        )
        result = Judge().validate(analysis, assessment)
        assert not any("RISK_SCORE_UNCHANGED" in i for i in result.issues)

    def test_low_uncertainty_with_no_evidence_flagged(self):
        assessment = make_l3_assessment(evidence=[], retrieved_cti=[])
        analysis = make_llm_analysis(
            assessment,
            supporting_evidence=[],
            uncertainty=UncertaintyBlock(level=UncertaintyLevel.LOW, reasons=[]),
        )
        result = Judge().validate(analysis, assessment)
        assert any("UNCERTAINTY_WARRANTED" in i for i in result.issues)

    def test_skipped_validation_explains_reason(self):
        result = build_skipped_validation("LLM unavailable: no API key")
        assert result.status == ValidationStatus.SKIPPED
        assert "no API key" in result.issues[0]
        assert result.notes


# ---------------------------------------------------------------------------
# 11-12. Orchestrator graceful degradation
# ---------------------------------------------------------------------------


class TestOrchestratorDegradation:
    def test_llm_unavailable_does_not_crash_pipeline(self):
        from l3.orchestrator import Part3Orchestrator

        client = make_client(LLMUnavailableError("no key"))
        orchestrator = Part3Orchestrator(llm_client=client)
        result = orchestrator.analyze(make_l3_assessment())

        assert result.llm_status == LLMStatus.UNAVAILABLE
        assert result.llm_analysis is None
        assert result.validation.status == ValidationStatus.SKIPPED
        assert result.final_status == FinalStatus.LLM_UNAVAILABLE
        # Deterministic parts still produced
        assert result.explanation.why_alerted
        assert result.security_assessment.risk.score == 72.5

    def test_invalid_llm_response_judge_skipped(self):
        from l3.orchestrator import Part3Orchestrator

        client = make_client("garbage, not json")
        orchestrator = Part3Orchestrator(llm_client=client)
        result = orchestrator.analyze(make_l3_assessment())

        assert result.llm_status == LLMStatus.PARTIAL
        assert result.llm_analysis is None
        assert result.validation.status == ValidationStatus.SKIPPED
        assert result.final_status == FinalStatus.REVIEW_REQUIRED

    def test_risk_score_preserved_end_to_end(self):
        from l3.orchestrator import Part3Orchestrator

        client = make_client(valid_llm_json())
        orchestrator = Part3Orchestrator(llm_client=client)
        result = orchestrator.analyze(make_l3_assessment())

        assert result.security_assessment.risk.score == 72.5
        assert result.final_status == FinalStatus.VALIDATED


# ---------------------------------------------------------------------------
# 13-18. Full Framework mapping
# ---------------------------------------------------------------------------


def _p2_assessment(
    alert_id: str,
    event_ids: list[str],
    score: float = 70.0,
) -> Part2SecurityAssessment:
    alert = SecurityAlert(
        alert_id=alert_id,
        event_ids=event_ids,
        rule_id="AUTH-001",
        rule_name="Brute Force",
        severity="high",
        confidence=0.9,
        mitre_attack={"technique_id": "T1110", "technique_name": "Brute Force"},
        asset_context={},
        user_context={},
        threat_context={},
        evidence=[{"source_ip": "10.1.2.3", "event_type": "authentication_failure"}],
        triggered_conditions=[],
        timestamp="2026-01-01T00:00:00Z",
    )
    return Part2SecurityAssessment(
        alert=alert,
        risk=RiskAssessment(score=score, level="high", factors=[]),
        evidence=alert.evidence,
        mitre_attack=alert.mitre_attack,
    )


def _final_dict(
    alert_id: str,
    *,
    llm_analysis: LLMAnalysis | None = None,
    llm_status: LLMStatus = LLMStatus.AVAILABLE,
    validation: ValidationResult | None = None,
    risk_score: float = 70.0,
) -> dict[str, Any]:
    l3_input = SecurityAssessment(
        alert_id=alert_id,
        alert=AlertInfo(rule_id="AUTH-001", rule_name="Brute Force"),
        triggering_rule=TriggeringRule(id="AUTH-001"),
        risk=RiskInfo(score=risk_score, level="high"),
        retrieved_cti=[{"id": "c1", "title": "T", "content": "x"}],
    )
    fa = FinalSecurityAssessment(
        security_assessment=l3_input,
        llm_analysis=llm_analysis,
        llm_status=llm_status,
        validation=validation or ValidationResult(
            status=ValidationStatus.PASSED,
            checks_run=["SCHEMA_COMPLETENESS"],
            checks_passed=1,
            checks_total=1,
            evidence_coverage=1.0,
        ),
        explanation=XAIExplanation(
            why_alerted="rule fired",
            why_risk="score 70",
            supporting_factors=["f"],
            context_influences=[],
            uncertainty="low",
            mitre_context="T1110",
            evidence_summary="evidence",
        ),
        final_status=FinalStatus.VALIDATED,
    )
    return fa.model_dump(mode="json")


def _run_ff(
    events: list[dict[str, Any]],
    assessments: list[Part2SecurityAssessment],
    finals: list[dict[str, Any]],
    max_llm_alerts: int = 20,
):
    """Run full_framework.run with all expensive stages mocked."""
    import evaluation.configs.full_framework as ff

    with patch.object(ff, "enrich_events", return_value=[]), patch.object(
        ff, "index_by_event_id", return_value={}
    ), patch.object(ff, "assess_events", return_value=assessments), patch.object(
        ff, "analyze_assessments", return_value=finals
    ) as mock_an:
        results, errors = ff.run(
            events, max_llm_alerts=max_llm_alerts
        )
    return results, errors, mock_an


class TestFullFrameworkMapping:
    def test_successful_l3_result_mapped(self):
        events = [{"event_id": "E1"}, {"event_id": "E2"}]
        p2 = _p2_assessment("ALT-1", ["E1"])
        l3 = make_l3_assessment(alert_id="ALT-1")
        analysis = make_llm_analysis(l3)
        finals = [_final_dict("ALT-1", llm_analysis=analysis)]

        results, errors, _ = _run_ff(events, [p2], finals)
        by_id = {r["event_id"]: r for r in results}

        e1 = by_id["E1"]
        assert e1["alert_fired"] is True
        assert e1["llm_status"] == "available"
        assert e1["llm_summary"]
        assert e1["judge_status"] == "passed"
        assert e1["evidence_coverage"] == 1.0
        assert e1["risk_score"] == 70.0
        assert e1["risk_score_source"] == "deterministic"
        assert e1["xai_why_alerted"]
        assert e1["status"] == "completed"

        e2 = by_id["E2"]
        assert e2["alert_fired"] is False
        assert e2["llm_status"] == "not_applicable"

    def test_multi_event_alert_maps_all_events(self):
        events = [{"event_id": "E1"}, {"event_id": "E2"}, {"event_id": "E3"}]
        p2 = _p2_assessment("ALT-1", ["E1", "E2"])
        l3 = make_l3_assessment(alert_id="ALT-1")
        finals = [_final_dict("ALT-1", llm_analysis=make_llm_analysis(l3))]

        results, errors, _ = _run_ff(events, [p2], finals)
        by_id = {r["event_id"]: r for r in results}
        for eid in ("E1", "E2"):
            assert by_id[eid]["llm_status"] == "available"
            assert by_id[eid]["alert_fired"] is True
        assert by_id["E3"]["alert_fired"] is False

    def test_shared_event_across_alerts_no_silent_overwrite(self):
        events = [{"event_id": "E1"}, {"event_id": "E2"}]
        p2a = _p2_assessment("ALT-A", ["E1"])
        p2b = _p2_assessment("ALT-B", ["E1", "E2"])
        finals = [
            _final_dict("ALT-A", llm_analysis=make_llm_analysis(make_l3_assessment(alert_id="ALT-A"))),
            _final_dict("ALT-B", llm_analysis=make_llm_analysis(make_l3_assessment(alert_id="ALT-B"))),
        ]

        results, errors, _ = _run_ff(events, [p2a, p2b], finals)
        by_id = {r["event_id"]: r for r in results}
        # First assessment wins deterministically; conflict is reported.
        assert by_id["E1"]["raw_output"]["security_assessment"]["alert_id"] == "ALT-A"
        assert any("multiple Part 2 alerts" in e for e in errors)

    def test_skipped_limit_identified(self):
        events = [{"event_id": "E1"}, {"event_id": "E2"}]
        p2a = _p2_assessment("ALT-A", ["E1"])
        p2b = _p2_assessment("ALT-B", ["E2"])
        # Only ALT-A reached L3 (limit = 1)
        finals = [_final_dict("ALT-A", llm_analysis=make_llm_analysis(make_l3_assessment(alert_id="ALT-A")))]

        results, errors, mock_an = _run_ff(
            events, [p2a, p2b], finals, max_llm_alerts=1
        )
        mock_an.assert_called_once()
        assert mock_an.call_args.kwargs.get("max_alerts") == 1 or (
            len(mock_an.call_args.args) > 2
            and mock_an.call_args.args[2] == 1
        )
        by_id = {r["event_id"]: r for r in results}
        assert by_id["E1"]["llm_status"] == "available"
        assert by_id["E2"]["llm_status"] == "skipped_limit"
        assert by_id["E2"]["status"] == "skipped"
        assert by_id["E2"]["judge_status"] == "skipped"
        assert by_id["E2"]["risk_score"] == 70.0  # deterministic score kept
        assert any("max_llm_alerts=1" in i for i in by_id["E2"]["judge_issues"])

    def test_llm_unavailable_mapped_honestly(self):
        events = [{"event_id": "E1"}]
        p2 = _p2_assessment("ALT-1", ["E1"])
        finals = [
            _final_dict(
                "ALT-1",
                llm_analysis=None,
                llm_status=LLMStatus.UNAVAILABLE,
                validation=build_skipped_validation("LLM unavailable: no key"),
            )
        ]
        results, _, _ = _run_ff(events, [p2], finals)
        r = results[0]
        assert r["llm_status"] == "unavailable"
        assert r["judge_status"] == "skipped"
        assert r["status"] == "completed"  # deterministic stages completed
        assert r["error"]  # failure reason surfaced

    def test_partial_llm_not_marked_completed(self):
        events = [{"event_id": "E1"}]
        p2 = _p2_assessment("ALT-1", ["E1"])
        finals = [
            _final_dict(
                "ALT-1",
                llm_analysis=None,
                llm_status=LLMStatus.PARTIAL,
                validation=build_skipped_validation("response could not be parsed"),
            )
        ]
        results, _, _ = _run_ff(events, [p2], finals)
        r = results[0]
        assert r["llm_status"] == "partial"
        assert r["status"] == "failed"  # NOT a successful completed analysis

    def test_deterministic_risk_score_unchanged(self):
        events = [{"event_id": "E1"}]
        p2 = _p2_assessment("ALT-1", ["E1"], score=83.25)
        finals = [_final_dict("ALT-1", llm_analysis=make_llm_analysis(make_l3_assessment(alert_id="ALT-1")), risk_score=83.25)]
        results, _, _ = _run_ff(events, [p2], finals)
        assert results[0]["risk_score"] == 83.25
        assert results[0]["risk_score_source"] == "deterministic"


# ---------------------------------------------------------------------------
# max_llm_alerts propagation through the evaluation orchestrator
# ---------------------------------------------------------------------------


class TestMaxAlertsPropagation:
    def test_config_value_reaches_full_framework_runner(self):
        from evaluation.orchestrator import _run_single_config
        from evaluation.models import ConfigurationID

        with patch(
            "evaluation.configs.full_framework.run", return_value=([], [])
        ) as mock_run:
            _run_single_config(
                ConfigurationID.FULL_FRAMEWORK,
                [{"event_id": "E1"}],
                max_llm_alerts=7,
            )
        assert mock_run.call_args.kwargs.get("max_llm_alerts") == 7

    def test_default_used_when_not_supplied(self):
        from evaluation.orchestrator import _run_single_config
        from evaluation.models import ConfigurationID
        from pipeline.orchestrator import DEFAULT_MAX_LLM_ALERTS

        with patch(
            "evaluation.configs.full_framework.run", return_value=([], [])
        ) as mock_run:
            _run_single_config(ConfigurationID.FULL_FRAMEWORK, [])
        assert mock_run.call_args.kwargs.get("max_llm_alerts") == DEFAULT_MAX_LLM_ALERTS


# ---------------------------------------------------------------------------
# Metrics — skipped stages are not counted as pass/fail
# ---------------------------------------------------------------------------


class TestMetricsHonesty:
    def _case(self, **kw) -> Any:
        from evaluation.models import CaseConfigResult, ConfigurationID

        return CaseConfigResult(
            config_id=ConfigurationID.FULL_FRAMEWORK, event_id="E1", **kw
        )

    def test_judge_skipped_not_counted_as_verdict(self):
        from evaluation.metrics import compute_metrics
        from evaluation.models import ConfigurationID

        cases = [
            self._case(judge_status="skipped"),
            self._case(judge_status="skipped"),
        ]
        m = compute_metrics(ConfigurationID.FULL_FRAMEWORK, cases)
        assert m.judge_passed_count is None
        assert m.judge_failed_count is None
        assert m.judge_pass_rate is None
        assert m.judge_skipped_count == 2
        assert "Judge validation" in m.metrics_note

    def test_llm_skipped_limit_counted_separately(self):
        from evaluation.metrics import compute_metrics
        from evaluation.models import ConfigurationID

        cases = [
            self._case(llm_status="skipped_limit", status="skipped"),
            self._case(llm_status="available"),
        ]
        m = compute_metrics(ConfigurationID.FULL_FRAMEWORK, cases)
        assert m.llm_skipped_count == 1
        assert m.llm_available_count == 1
        assert m.llm_unavailable_count == 0
        assert "max_llm_alerts" in m.metrics_note

    def test_partial_llm_counted_unavailable(self):
        from evaluation.metrics import compute_metrics
        from evaluation.models import ConfigurationID

        cases = [self._case(llm_status="partial", status="failed")]
        m = compute_metrics(ConfigurationID.FULL_FRAMEWORK, cases)
        assert m.llm_unavailable_count == 1
        assert m.cases_failed == 1

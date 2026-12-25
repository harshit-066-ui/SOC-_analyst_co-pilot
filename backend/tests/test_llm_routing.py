"""Hybrid LLM routing policy tests (l3/routing.py).

Pure decision-logic tests: no LLM, RAG, Sigma engine, or network access.
Written for the routing fix; executed only when the full suite is run.
"""

from types import SimpleNamespace

import l3.routing as routing
from l2.models import ContextEnrichedEvent


def _assessment(*, sigmaTechs=("T1110",), evidence_count=5, score=10.0,
                level="low", rule_tech="T1110", intel=None):
    sigma = [
        {
            "rule_id": "local-1",
            "attack": {
                "techniques": [
                    {"id": tid, "name": "Tech", "provenance": "mitre_cache"}
                    for tid in sigmaTechs
                ]
            },
        }
    ] if sigmaTechs else []
    return SimpleNamespace(
        sigma_detections=sigma,
        evidence=[{} for _ in range(evidence_count)],
        risk=SimpleNamespace(score=score, level=level),
        mitre=SimpleNamespace(technique_id=rule_tech),
        external_intelligence=intel or {},
    )


def test_deterministic_only_skip_requires_all_criteria():
    d = routing.decide_existing(_assessment())
    assert d.analyze is False
    assert d.category == "deterministic_only"
    assert d.reason == "deterministic_coverage_sufficient"


def test_sigma_match_alone_never_skips_llm():
    d = routing.decide_existing(_assessment(evidence_count=1))
    assert d.analyze is True
    assert d.reason == "sigma_match_requires_context"


def test_technique_conflict_forces_analysis():
    d = routing.decide_existing(_assessment(sigmaTechs=("T1071",)))
    assert d.analyze is True
    assert d.reason == "evidence_conflict"


def test_external_intelligence_forces_analysis():
    intel = {"known_exploited": [{"cve_id": "CVE-2021-44228"}]}
    d = routing.decide_existing(_assessment(intel=intel))
    assert d.analyze is True
    assert d.reason == "external_intelligence_correlation"


def test_high_risk_forces_analysis():
    d = routing.decide_existing(_assessment(score=80.0, level="critical"))
    assert d.analyze is True
    assert d.reason == "high_impact_event"


def test_routing_disabled_analyses_everything(monkeypatch):
    monkeypatch.setattr(routing, "AI_ROUTING_ENABLED", False)
    assert routing.decide_existing(_assessment()).analyze is True


def _enriched(*, event=None, ioc=None, intel=None, techniques=None):
    return SimpleNamespace(
        event=event or {},
        threat_context=SimpleNamespace(
            ioc_matches=ioc or [], threat_family=None
        ),
        external_intelligence=intel or {},
        mitre_attack=SimpleNamespace(techniques=techniques or []),
    )


def test_suspicious_indicators_count():
    enriched = _enriched(
        event={
            "event_type": "authentication_failure",
            "severity": "high",
            "source": {"ip": "10.0.0.1"},
            "destination": {"ip": "10.0.0.2"},
            "user": {"name": "alice"},
            "process": {"name": "sshd"},
        },
        ioc=["185.20.10.1"],
        intel={"known_exploited": [{"cve_id": "CVE-2021-44228"}]},
        techniques=["T1110 - Brute Force"],
    )
    count, reasons = routing.suspicious_indicators(enriched)
    assert count == 5
    assert "external_intelligence:known_exploited" in reasons


def test_unmatched_below_threshold_skips():
    enriched = _enriched(event={"event_type": "generic_event"})
    d = routing.decide_extra("unmatched", enriched, [])
    assert d.analyze is False
    assert d.reason == "unmatched_below_threshold"


def test_novel_uncertain_route():
    enriched = _enriched(
        event={"event_type": "generic_event"},
        techniques=["T1110 - Brute Force"],
    )
    d = routing.decide_extra("unmatched", enriched, [])
    assert d.analyze is True
    assert d.category == "novel_uncertain"


def test_sigma_only_decision_always_analyses():
    enriched = _enriched(event={"event_type": "authentication_failure"})
    d = routing.decide_extra("sigma_only", enriched, [{"rule_id": "r1"}])
    assert d.analyze is True
    assert d.reason == "sigma_only_match"


def test_build_sigma_only_unit_shape():
    enriched = ContextEnrichedEvent(
        event={
            "event_id": "EVT-1",
            "event_type": "authentication_failure",
            "source_platform": "wazuh",
            "message": "failed logon",
            "source": {"ip": "10.0.0.1"},
            "user": {"name": "alice"},
            "process": {"name": "sshd"},
        }
    )
    detections = [
        {
            "rule_id": "local-1",
            "title": "Failed Logon",
            "level": "medium",
            "rule_source": "sigma_local:windows/x.yml",
            "attack": {
                "techniques": [
                    {"id": "T1110", "name": "Brute Force",
                     "provenance": "mitre_cache", "tactic_name": "Credential Access"}
                ],
                "tactics": [],
            },
            "matched_evidence": [],
        }
    ]
    unit = routing.build_sigma_only_unit(enriched, detections)
    assert unit.alert_id == "SIGMA-EVT-1"
    assert unit.triggering_rule.id == "SIGMA_ONLY"
    assert unit.risk.score == 0.0
    assert unit.risk.level == "unknown"
    assert unit.sigma_detections == detections
    assert unit.mitre.technique_id == "T1110"


def test_build_unmatched_unit_shape():
    enriched = ContextEnrichedEvent(
        event={
            "event_id": "EVT-9",
            "event_type": "custom_event",
            "source_platform": "generic",
            "severity": "high",
        }
    )
    unit = routing.build_unmatched_unit(enriched, ["event_severity:high"])
    assert unit.alert_id == "UNMATCHED-EVT-9"
    assert unit.triggering_rule.id == "UNMATCHED_SUSPICIOUS"
    assert unit.alert.severity == "high"
    assert unit.risk.level == "unknown"

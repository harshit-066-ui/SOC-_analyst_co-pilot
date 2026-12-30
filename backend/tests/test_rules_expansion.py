"""Tests for rule expansion, Sigma conversion, dataset loading,
E4/E5 evaluation behavior, and research instrumentation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parent.parent
RULES_PATH = BACKEND / "part2" / "rules_config" / "rules.json"
SIGMA_PATH = BACKEND / "part2" / "rules_config" / "sigma_converted.json"
MITRE_PATH = BACKEND / "part2" / "rules_config" / "mitre_techniques.json"
REPORT_PATH = BACKEND / "part2" / "rules_config" / "sigma_conversion_report.json"
TEST_DATA = BACKEND.parent / "test_data"


# ---------------------------------------------------------------------------
# Rule expansion
# ---------------------------------------------------------------------------


class TestRulesJson:
    @pytest.fixture(scope="class")
    def rules(self):
        return json.loads(RULES_PATH.read_text())

    @pytest.fixture(scope="class")
    def mitre_map(self):
        return json.loads(MITRE_PATH.read_text())

    def test_at_least_600_active_rules(self, rules):
        assert len(rules) >= 600

    def test_rule_ids_unique(self, rules):
        ids = [r["rule_id"] for r in rules]
        assert len(ids) == len(set(ids))

    def test_all_rules_validate_schema(self, rules):
        from part2.rules.rule_schema import RuleDefinition

        for rule in rules:
            RuleDefinition.model_validate(rule)

    def test_no_duplicate_detection_logic(self, rules):
        sigs = [json.dumps(r["conditions"], sort_keys=True) for r in rules]
        assert len(sigs) == len(set(sigs))

    def test_every_rule_has_detection_predicate(self, rules):
        for rule in rules:
            assert rule["conditions"], rule["rule_id"]
            for cond in rule["conditions"]:
                assert cond["operator"] in {
                    "equals", "contains", "greater_than", "less_than", "in"
                }
                assert cond["field"]

    def test_mitre_ids_genuine(self, rules, mitre_map):
        for rule in rules:
            ma = rule.get("mitre_attack") or {}
            tid = ma.get("technique_id")
            if not tid:
                continue
            assert tid in mitre_map, f"{rule['rule_id']} -> {tid} not in ATT&CK"
            info = mitre_map[tid]
            assert ma.get("technique_name") == info["name"] or not ma.get(
                "technique_name"
            )

    def test_no_placeholder_mappings(self, rules):
        for rule in rules:
            ma = rule.get("mitre_attack") or {}
            for key in ("technique_id", "technique_name", "tactic_id"):
                value = ma.get(key)
                assert value not in ("N/A", "n/a", "TBD", "unknown", ""), (
                    f"{rule['rule_id']} has placeholder {key}={value!r}"
                )

    def test_provenance_present(self, rules):
        for rule in rules:
            prov = rule.get("provenance") or {}
            assert prov.get("source") in {"custom", "sigma_external"}
            if prov["source"] == "sigma_external":
                for key in (
                    "sigma_rule_id",
                    "sigma_title",
                    "sigma_source_repository",
                    "sigma_source_path",
                    "sigma_author",
                    "sigma_license",
                    "sigma_logsource",
                    "sigma_tags",
                ):
                    assert key in prov, f"{rule['rule_id']} missing {key}"
            else:
                assert prov.get("source_type") == "project_authored"

    def test_sigma_rules_have_uuid_provenance(self, rules):
        sigma_rules = [r for r in rules if (r.get("provenance") or {}).get("source") == "sigma_external"]
        assert sigma_rules, "expected Sigma-derived rules in rules.json"
        for r in sigma_rules:
            assert r["provenance"]["sigma_rule_id"]

    def test_original_custom_rules_preserved(self, rules):
        ids = {r["rule_id"] for r in rules}
        assert {"AUTH-001", "ASSET-001", "PRIV-001"} <= ids

    def test_tactic_coverage(self, rules):
        tactics = {
            (r.get("mitre_attack") or {}).get("tactic_id")
            for r in rules
            if (r.get("mitre_attack") or {}).get("tactic_id")
        }
        # Enterprise ATT&CK has 14 tactics; require broad coverage.
        assert len(tactics) >= 10


class TestSigmaConvertedFile:
    @pytest.fixture(scope="class")
    def rules(self):
        return json.loads(SIGMA_PATH.read_text())

    def test_nonempty(self, rules):
        assert len(rules) > 0

    def test_report_documents_rejections(self):
        report = json.loads(REPORT_PATH.read_text())
        assert report["statistics"]["rejected_candidates"] >= 0
        assert "candidate_state_note" in report


# ---------------------------------------------------------------------------
# Sigma converter unit tests
# ---------------------------------------------------------------------------


class TestSigmaConverter:
    def _sigma(self, detection, **extra):
        rule = {
            "title": "Test Rule",
            "id": "12345678-1234-1234-1234-123456789abc",
            "status": "stable",
            "description": "desc",
            "author": "tester",
            "date": "2024-01-01",
            "references": ["https://example.com"],
            "logsource": {"product": "windows", "category": "process_creation"},
            "detection": detection,
            "falsepositives": ["admin"],
            "level": "high",
            "tags": ["attack.t1059", "attack.tactic-execution"],
        }
        rule.update(extra)
        return rule

    def test_simple_equals_converts(self):
        from part2.rules.sigma_converter import convert_sigma_rule

        rule = self._sigma(
            {
                "selection": {"Image|endswith": "cmd.exe"},
                "condition": "selection",
            }
        )
        # endswith is unsupported -> rejected
        rules, reject = convert_sigma_rule(rule, "test.yml")
        assert rules == [] and reject is not None

    def test_equals_and_contains_convert(self):
        from part2.rules.sigma_converter import convert_sigma_rule

        rule = self._sigma(
            {
                "sel_img": {"Image": "cmd.exe"},
                "sel_cmd": {"CommandLine|contains": "whoami"},
                "condition": "sel_img and sel_cmd",
            }
        )
        rules, reject = convert_sigma_rule(rule, "test.yml")
        assert reject is None
        assert len(rules) == 1
        conds = rules[0]["conditions"]
        assert any(c["operator"] == "equals" for c in conds)
        assert any(c["operator"] == "contains" for c in conds)
        prov = rules[0]["provenance"]
        assert prov["source"] == "sigma_external"
        assert prov["sigma_rule_id"] == "12345678-1234-1234-1234-123456789abc"

    def test_or_condition_rejected(self):
        from part2.rules.sigma_converter import convert_sigma_rule

        rule = self._sigma(
            {
                "a": {"Image": "a.exe"},
                "b": {"Image": "b.exe"},
                "condition": "a or b",
            }
        )
        rules, reject = convert_sigma_rule(rule, "test.yml")
        assert rules == [] and reject is not None
        assert "or" in reject["reason"].lower() or "unsupported" in reject[
            "reason"
        ].lower()

    def test_not_condition_rejected(self):
        from part2.rules.sigma_converter import convert_sigma_rule

        rule = self._sigma(
            {
                "a": {"Image": "a.exe"},
                "condition": "a and not filter",
            }
        )
        rules, reject = convert_sigma_rule(rule, "test.yml")
        assert rules == [] and reject is not None

    def test_unknown_field_rejected(self):
        from part2.rules.sigma_converter import convert_sigma_rule

        rule = self._sigma(
            {
                "a": {"TotallyMadeUpField": "x"},
                "condition": "a",
            }
        )
        rules, reject = convert_sigma_rule(rule, "test.yml")
        assert rules == [] and reject is not None

    def test_or_of_equals_merges_to_in(self):
        from part2.rules.sigma_converter import convert_sigma_rule

        rule = self._sigma(
            {
                "img_1": {"Image": "a.exe"},
                "img_2": {"Image": "b.exe"},
                "condition": "1 of img_*",
            }
        )
        rules, reject = convert_sigma_rule(rule, "test.yml")
        assert reject is None
        conds = rules[0]["conditions"]
        in_conds = [c for c in conds if c["operator"] == "in"]
        assert in_conds and set(in_conds[0]["value"]) == {"a.exe", "b.exe"}

    def test_mitre_tags_resolved(self):
        from part2.rules.sigma_converter import convert_sigma_rule

        mitre = json.loads(MITRE_PATH.read_text())
        rule = self._sigma(
            {"a": {"Image": "x"}, "condition": "a"},
            tags=["attack.t1059.001", "attack.tactic-execution"],
        )
        rules, _ = convert_sigma_rule(rule, "t.yml", mitre_map=mitre)
        assert rules[0]["mitre_attack"]["technique_id"] == "T1059.001"
        assert rules[0]["mitre_attack"]["technique_name"] == "PowerShell"


# ---------------------------------------------------------------------------
# Dataset loading
# ---------------------------------------------------------------------------


class TestDatasetLoader:
    def test_discover_finds_bundled_datasets(self):
        from evaluation.datasets import discover_datasets

        found = {d["dataset_id"] for d in discover_datasets(TEST_DATA)}
        assert "reduced_eval_v1" in found
        assert "research_synthetic_v1" in found

    def test_ground_truth_ids_match_normalized_events(self):
        from evaluation.datasets import load_dataset, normalize_events

        bundle = load_dataset(TEST_DATA / "reduced_dataset")
        assert bundle.ground_truth is not None
        events, errors, stats = normalize_events(bundle)
        assert stats["failed_events"] == 0
        event_ids = {e["event_id"] for e in events}
        gt_ids = {l.event_id for l in bundle.ground_truth.labels}
        assert gt_ids <= event_ids

    def test_ground_truth_labels_preserved(self):
        from evaluation.datasets import load_dataset

        bundle = load_dataset(TEST_DATA / "reduced_dataset")
        labels = {l.event_id: l for l in bundle.ground_truth.labels}
        assert labels["6b31f334aaf83950"].label == "malicious"

    def test_apply_ground_truth_classifies(self):
        from evaluation.datasets import load_dataset
        from evaluation.metrics import apply_ground_truth, classify_case
        from evaluation.models import CaseConfigResult, CaseOutcome, ConfigurationID

        bundle = load_dataset(TEST_DATA / "reduced_dataset")
        gt = bundle.ground_truth
        results = [
            CaseConfigResult(
                config_id=ConfigurationID.RULE_BASED_ONLY,
                event_id=l.event_id,
                alert_fired=(l.label == "malicious"),
            )
            for l in gt.labels
        ]
        apply_ground_truth(results, gt)
        outcomes = {r.outcome for r in results}
        assert CaseOutcome.TRUE_POSITIVE in outcomes
        assert CaseOutcome.TRUE_NEGATIVE in outcomes


# ---------------------------------------------------------------------------
# E4 query construction
# ---------------------------------------------------------------------------


class TestE4QueryConstruction:
    def test_query_includes_event_context(self):
        from evaluation.configs.llm_rag import _build_retrieval_query
        from l2.models import ContextEnrichedEvent

        event = {
            "event_type": "authentication_failure",
            "message": "Failed password for admin",
            "source": {"ip": "10.0.0.1"},
            "destination": {"ip": "10.0.0.5"},
            "process": {"name": "sshd"},
            "user": {"name": "admin"},
        }
        enriched = ContextEnrichedEvent(event=event)
        query = _build_retrieval_query(event, enriched)
        for token in ("authentication_failure", "Failed password", "10.0.0.1",
                      "sshd", "admin"):
            assert token in query

    def test_query_dedupes(self):
        from evaluation.configs.llm_rag import _build_retrieval_query
        from l2.models import ContextEnrichedEvent

        event = {"event_type": "x", "user": {"name": "admin"}}
        enriched = ContextEnrichedEvent(event=event)
        q1 = _build_retrieval_query(event, enriched)
        assert q1.count("admin") == 1 or "admin" not in q1.split("x")[0]


# ---------------------------------------------------------------------------
# E5 coverage classification
# ---------------------------------------------------------------------------


def _assessment_with_conditions(results):
    """Build a minimal Part2SecurityAssessment-like object."""
    from part2.models.security_alert import SecurityAlert
    from part2.models.security_assessment import (
        RiskAssessment,
        SecurityAssessment,
    )

    alert = SecurityAlert(
        alert_id="ALT-TEST",
        event_ids=["e1"],
        rule_id="R1",
        rule_name="Test",
        severity="high",
        confidence=0.9,
        mitre_attack={"technique_id": "T1110"},
        triggered_conditions=[{"type": "condition", "results": results}],
        timestamp="2024-01-01T00:00:00Z",
    )
    return SecurityAssessment(
        alert=alert,
        risk=RiskAssessment(score=80.0, level="high"),
        evidence=[{"type": "event", "event_id": "e1"}],
        mitre_attack={"technique_id": "T1110"},
    )


class TestE5Coverage:
    def test_covered_when_fully_grounded(self):
        from evaluation.configs.full_framework import _coverage_for
        from l2.models import ContextEnrichedEvent

        a = _assessment_with_conditions(
            [{"field": "event.event_type", "operator": "equals",
              "expected": "authentication_failure", "actual": "authentication_failure",
              "matched": True}]
        )
        cov, best = _coverage_for([a], ContextEnrichedEvent(event={}))
        assert cov == "covered" and best is a

    def test_partial_when_actual_missing(self):
        from evaluation.configs.full_framework import _coverage_for
        from l2.models import ContextEnrichedEvent

        a = _assessment_with_conditions(
            [{"field": "event.foo", "operator": "equals",
              "expected": "x", "actual": None, "matched": False}]
        )
        cov, _ = _coverage_for([a], ContextEnrichedEvent(event={}))
        assert cov == "partially_covered"

    def test_partial_when_unverifiable(self):
        from evaluation.configs.full_framework import _coverage_for
        from l2.models import ContextEnrichedEvent

        a = _assessment_with_conditions([])
        cov, _ = _coverage_for([a], ContextEnrichedEvent(event={}))
        assert cov == "partially_covered"

    def test_uncovered_suspicious(self):
        from evaluation.configs.full_framework import _coverage_for
        from l2.models import ContextEnrichedEvent

        enriched = ContextEnrichedEvent(
            event={"event_type": "authentication_failure", "severity": "low"}
        )
        cov, best = _coverage_for([], enriched)
        assert cov == "uncovered_suspicious" and best is None

    def test_unclassified_insufficient(self):
        from evaluation.configs.full_framework import _coverage_for
        from l2.models import ContextEnrichedEvent

        enriched = ContextEnrichedEvent(
            event={"event_type": "heartbeat", "severity": "low"}
        )
        cov, _ = _coverage_for([], enriched)
        assert cov == "unclassified_insufficient"


# ---------------------------------------------------------------------------
# Instrumentation / metrics
# ---------------------------------------------------------------------------


class TestInstrumentation:
    def test_llm_metrics_delta_counts(self):
        from evaluation.configs.common import (
            llm_metrics_delta,
            llm_metrics_snapshot,
        )

        class FakeClient:
            request_count = 0
            http_attempt_count = 0
            retry_count = 0
            fallback_count = 0
            cumulative_input_tokens = 0
            cumulative_output_tokens = 0
            cumulative_total_tokens = 0
            last_usage = {}

        c = FakeClient()
        before = llm_metrics_snapshot(c)
        c.http_attempt_count = 2
        c.retry_count = 1
        c.cumulative_input_tokens = 100
        c.cumulative_output_tokens = 50
        c.cumulative_total_tokens = 150
        c.last_usage = {"prompt_tokens": 100, "completion_tokens": 50,
                        "total_tokens": 150}
        after = llm_metrics_snapshot(c)
        m = llm_metrics_delta(before, after, succeeded=True)
        assert m["llm_http_attempts"] == 2
        assert m["llm_retry_count"] == 1
        assert m["llm_input_tokens"] == 100
        assert m["llm_total_tokens"] == 150
        assert m["provider_usage_reported"] is True

    def test_llm_metrics_no_usage_not_fabricated(self):
        from evaluation.configs.common import (
            llm_metrics_delta,
            llm_metrics_snapshot,
        )

        class FakeClient:
            request_count = 0
            http_attempt_count = 0
            retry_count = 0
            fallback_count = 0
            last_usage = {}

        c = FakeClient()
        before = llm_metrics_snapshot(c)
        c.http_attempt_count = 1
        after = llm_metrics_snapshot(c)
        m = llm_metrics_delta(before, after, succeeded=False)
        assert m["llm_failed"] is True
        assert m["llm_total_tokens"] is None
        assert m["provider_usage_reported"] is False

    def test_compute_metrics_aggregates_instrumentation(self):
        from evaluation.metrics import compute_metrics
        from evaluation.models import (
            CaseConfigResult,
            ConfigurationID,
        )

        results = [
            CaseConfigResult(
                config_id=ConfigurationID.FULL_FRAMEWORK,
                event_id="e1",
                status="completed",
                alert_fired=True,
                llm_invoked=True,
                llm_http_attempts=1,
                llm_request_count=1,
                llm_input_tokens=10,
                llm_output_tokens=5,
                llm_total_tokens=15,
                provider_usage_reported=True,
                rag_retrieval_count=1,
                rag_success_count=1,
                judge_executed=True,
                judge_status="passed",
                coverage_classification="covered",
            ),
            CaseConfigResult(
                config_id=ConfigurationID.FULL_FRAMEWORK,
                event_id="e2",
                status="completed",
                alert_fired=False,
                llm_invoked=True,
                llm_http_attempts=2,
                llm_retry_count=1,
                llm_request_count=2,
                provider_usage_reported=False,
                rag_retrieval_count=0,
                judge_executed=False,
                judge_status="skipped",
                coverage_classification="uncovered_suspicious",
            ),
        ]
        m = compute_metrics(
            ConfigurationID.FULL_FRAMEWORK, results, wall_clock_seconds=2.5
        )
        assert m.llm_invoked_count == 2
        assert m.llm_http_attempt_count == 3
        assert m.llm_retry_count == 1
        assert m.llm_input_tokens == 10
        assert m.llm_total_tokens == 15
        assert m.provider_usage_reported_count == 1
        assert m.rag_retrieval_count == 1
        assert m.judge_executed_count == 1
        assert m.judge_skipped_count == 1
        assert m.covered_count == 1
        assert m.uncovered_suspicious_count == 1
        assert m.total_execution_time_seconds == 2.5
        assert m.avg_execution_time_per_case_ms == 1250.0

    def test_csv_rows_include_instrumentation(self):
        from evaluation.metrics import results_to_csv_rows
        from evaluation.models import (
            CaseConfigResult,
            ConfigurationID,
        )

        r = CaseConfigResult(
            config_id=ConfigurationID.LLM_ONLY,
            event_id="e1",
            llm_invoked=True,
            llm_total_tokens=42,
            rag_retrieval_count=1,
            judge_executed=False,
        )
        rows = results_to_csv_rows([r])
        assert rows[0]["llm_total_tokens"] == 42
        assert rows[0]["rag_retrieval_count"] == 1
        assert rows[0]["judge_executed"] is False

    def test_wall_clock_used_for_totals(self):
        from evaluation.metrics import compute_metrics
        from evaluation.models import (
            CaseConfigResult,
            ConfigurationID,
        )

        results = [
            CaseConfigResult(
                config_id=ConfigurationID.RULE_BASED_ONLY,
                event_id=f"e{i}",
                latency_ms=100.0,
            )
            for i in range(4)
        ]
        m = compute_metrics(
            ConfigurationID.RULE_BASED_ONLY, results, wall_clock_seconds=1.0
        )
        # Wall clock (1.0s) is authoritative; NOT the sum of latencies (0.4s).
        assert m.total_execution_time_seconds == 1.0
        assert m.avg_execution_time_per_case_ms == 250.0

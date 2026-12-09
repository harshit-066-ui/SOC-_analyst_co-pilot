"""Tests for component/batch timing measurement and append-only reporting."""

from __future__ import annotations

import json
import time

from performance import TimingCollector
from performance.timings import (
    COMPONENT_ORDER,
    REPORT_HEADING,
    add_component_to_report,
)


def test_component_timings_measured_and_serializable():
    t = TimingCollector()
    with t.measure("normalization"):
        time.sleep(0.001)
    t.record("deduplication", 0.002)
    t.accumulate("llm_processing", 0.5)
    t.accumulate("llm_processing", 0.25)

    report = t.build_report()
    assert report["heading"] == REPORT_HEADING
    by_name = {c["component"]: c for c in report["components"]}
    assert by_name["normalization"]["execution_time_seconds"] >= 0.001
    assert by_name["normalization"]["status"] == "completed"
    assert by_name["llm_processing"]["execution_time_seconds"] == 0.75
    assert by_name["llm_processing"].get("execution_count") == 2

    # Serializable as-is (timing serialization)
    json.dumps(report)


def test_failed_component_keeps_measured_time_and_status():
    t = TimingCollector()
    try:
        with t.measure("enrichment"):
            time.sleep(0.001)
            raise ValueError("boom")
    except ValueError:
        pass
    report = t.build_report()
    by_name = {c["component"]: c for c in report["components"]}
    assert by_name["enrichment"]["status"] == "failed"
    assert by_name["enrichment"]["execution_time_seconds"] >= 0.001
    assert "boom" in by_name["enrichment"]["error"]


def test_unexecuted_component_status():
    t = TimingCollector()
    t.mark_not_executed("ingestion", "parsing")
    report = t.build_report()
    by_name = {c["component"]: c for c in report["components"]}
    assert by_name["ingestion"]["status"] == "not_executed"
    assert by_name["ingestion"]["execution_time_seconds"] is None
    # Components never mentioned default to not_executed
    assert by_name["judge_validation"]["status"] == "not_executed"


def test_not_instrumented_status():
    t = TimingCollector()
    t.mark_not_instrumented("llm_processing")
    report = t.build_report()
    by_name = {c["component"]: c for c in report["components"]}
    assert by_name["llm_processing"]["status"] == "not_instrumented"


def test_total_wall_clock_independent_of_component_sum():
    t = TimingCollector()
    t.record("llm_processing", 10.0)
    wall = t.overall_wall_clock()
    assert wall < 10.0  # clearly not the sum of components
    report = t.build_report(
        extra_overall={"total_pipeline_execution_seconds": round(wall, 6)}
    )
    assert report["overall"]["total_pipeline_execution_seconds"] == round(wall, 6)
    assert "not the sum" in report["wall_clock_note"]


def test_batch_records_included_in_report():
    t = TimingCollector()
    t.add_batch_record(
        {
            "batch_id": "B-001",
            "correlation_group_id": "SG-001",
            "alert_ids": ["A1", "A2", "A3"],
            "alert_count": 3,
            "elapsed_seconds": 1.25,
            "llm_request_count": 1,
            "retry_count": 0,
            "rag_execution_time_seconds": 0.1,
            "successful_alert_count": 3,
            "failed_alert_count": 0,
        }
    )
    report = t.build_report()
    assert len(report["batches"]) == 1
    assert report["batches"][0]["alert_ids"] == ["A1", "A2", "A3"]
    assert any("average batch" in o for o in report["observations"])


def test_observations_are_objective_only():
    t = TimingCollector()
    t.record("llm_processing", 0.8)
    t.record("xai_generation", 0.2)
    t.record("judge_validation", 0.2)
    report = t.build_report()
    for obs in report["observations"]:
        # No fabricated percentage improvements or speedup claims
        assert "faster" not in obs.lower()
        assert "improvement" not in obs.lower()
        assert "%" in obs or "batch" in obs.lower() or "component" in obs.lower()


def test_report_appended_at_end_preserves_existing_output():
    # Simulate the append-only contract of the main pipeline output.
    existing = {
        "stages": {"l1": {"normalized_events": 3}},
        "enriched_events": [],
        "assessments": [],
        "final_assessments": [],
    }
    t = TimingCollector()
    t.record("enrichment", 0.01)
    existing_keys_before = list(existing.keys())

    existing["performance_report"] = t.build_report()

    assert list(existing.keys())[: len(existing_keys_before)] == existing_keys_before
    assert list(existing.keys())[-1] == "performance_report"
    # All original fields intact
    assert existing["stages"] == {"l1": {"normalized_events": 3}}


def test_add_component_to_report_updates_without_reordering():
    t = TimingCollector()
    t.record("llm_processing", 1.0)
    report = t.build_report()
    order_before = [c["component"] for c in report["components"]]

    add_component_to_report(report, "serialization", 0.01)
    add_component_to_report(report, "persistence", 0.02)

    order_after = [c["component"] for c in report["components"]]
    assert order_after[: len(order_before)] == order_before
    by_name = {c["component"]: c for c in report["components"]}
    assert by_name["serialization"]["execution_time_seconds"] == 0.01
    assert by_name["persistence"]["execution_time_seconds"] == 0.02


def test_all_required_components_present():
    report = TimingCollector().build_report()
    names = {c["component"] for c in report["components"]}
    for expected in COMPONENT_ORDER:
        assert expected in names


def test_separate_collectors_keep_timings_independent():
    t1 = TimingCollector()
    t2 = TimingCollector()
    t1.record("llm_processing", 5.0)
    r1, r2 = t1.build_report(), t2.build_report()
    n1 = {c["component"]: c for c in r1["components"]}["llm_processing"]
    n2 = {c["component"]: c for c in r2["components"]}["llm_processing"]
    assert n1["execution_time_seconds"] == 5.0
    assert n2["execution_time_seconds"] is None  # independent per run

"""Test: run full_framework (with LLM) to verify Section C metrics."""
import httpx
import json

BASE = "http://127.0.0.1:8000"

print("=== Upload + full_framework ===")
file_handles = []
files = []
try:
    for name in ["wazuh", "suricata", "firewall"]:
        path = f"../test_data/reduced_dataset/events/reduced_{name}.json"
        fh = open(path, "rb")
        file_handles.append(fh)
        files.append(("files", (f"{name}.json", fh, "application/json")))

    r = httpx.post(f"{BASE}/api/eval/run/upload", files=files, data={
        "configurations": "full_framework",
        "max_llm_alerts": "20",
        "notes": "Full framework test for Section C metrics"
    }, timeout=300)

    print(f"Upload status: {r.status_code}")
    if r.status_code != 200:
        print(f"Error: {r.text[:500]}")
        exit(1)

    exp = r.json()
    exp_id = exp.get("experiment_id")
    print(f"Experiment ID: {exp_id}")
    print(f"Status: {exp.get('status')}")

    if exp.get("errors"):
        print(f"Errors: {exp.get('errors')}")

    metrics = exp.get("metrics", {})
    print(f"\nConfigs: {list(metrics.keys())}")
    for cfg_id, m in metrics.items():
        sc = m.get("section_c", {})
        dc = m.get("detection_content", {})
        print(f"\nConfig: {cfg_id}")
        print(f"  Section C total_processing_time_ms: {sc.get('total_processing_time_ms')}")
        print(f"  Detection Content local_sigma_detections: {dc.get('local_sigma_detections')}")
        print(f"  Detection Content external_sigma_detections: {dc.get('external_sigma_detections')}")
        print(f"  Detection Content unique_sigma_matched_events: {dc.get('unique_sigma_matched_events')}")
        print(f"  Detection Content llm_eligible_events: {dc.get('llm_eligible_events')}")
        print(f"  Detection Content llm_invoked_events: {dc.get('llm_invoked_events')}")
        print(f"  Detection Content llm_skipped_events: {dc.get('llm_skipped_events')}")
        print(f"  Detection Content llm_skip_reasons: {dc.get('llm_skip_reasons')}")
        print(f"  Detection Content llm_success_count: {dc.get('llm_success_count')}")
        print(f"  Detection Content llm_failure_count: {dc.get('llm_failure_count')}")
        print(f"  Detection Content rag_retrievals: {dc.get('rag_retrievals')}")
        print(f"  Detection Content rag_documents_passed_to_llm: {dc.get('rag_documents_passed_to_llm')}")
        print(f"  Detection Content judge_passed_count: {dc.get('judge_passed_count')}")
        print(f"  Detection Content judge_failed_count: {dc.get('judge_failed_count')}")
        print(f"  Detection Content judge_review_count: {dc.get('judge_review_count')}")
        print(f"  Detection Content judge_skipped_count: {dc.get('judge_skipped_count')}")
        print(f"  Detection Content ai_only_findings: {dc.get('ai_only_findings')}")

        cases = exp.get("case_results", {}).get(cfg_id, [])
        if cases:
            print(f"\n  Case results (first 3):")
            for i, c in enumerate(cases[:3]):
                print(f"    Case {i}: event_id={c.get('event_id')}")
                print(f"      llm_invoked={c.get('llm_invoked')}")
                print(f"      llm_routing_category={c.get('llm_routing_category')}")
                print(f"      llm_routing_reason={c.get('llm_routing_reason')}")
                print(f"      llm_status={c.get('llm_status')}")
                print(f"      alert_fired={c.get('alert_fired')}")
finally:
    for fh in file_handles:
        fh.close()

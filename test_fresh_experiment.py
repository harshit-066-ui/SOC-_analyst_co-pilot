"""Test fresh experiment with Section C metrics."""
import httpx
import json
import time

BASE = "http://127.0.0.1:8000"

# Step 1: Upload files
print("=== Step 1: Upload files ===")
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
        "notes": "Fresh experiment test for Section C metrics"
    }, timeout=60)
    
    print(f"Upload status: {r.status_code}")
    if r.status_code != 200:
        print(f"Error: {r.text[:500]}")
        exit(1)
    
    exp = r.json()
    exp_id = exp.get("experiment_id")
    print(f"Experiment ID: {exp_id}")
    print(f"Initial status: {exp.get('status')}")
    
finally:
    for fh in file_handles:
        fh.close()

# Step 2: Wait for completion
print("\n=== Step 2: Wait for experiment completion ===")
for i in range(60):
    time.sleep(2)
    r = httpx.get(f"{BASE}/api/eval/experiments/{exp_id}", timeout=10)
    if r.status_code != 200:
        print(f"Error fetching experiment: {r.status_code}")
        break
    exp = r.json()
    status = exp.get("status")
    if i % 5 == 0 or status in ("completed", "failed", "partial"):
        print(f"  Status: {status} (poll {i+1})")
    if status in ("completed", "failed", "partial"):
        break

# Step 3: Analyze Section C metrics
print("\n=== Step 3: Section C Metrics Analysis ===")
if exp.get("status") == "completed":
    metrics = exp.get("metrics", {})
    print(f"Configs: {list(metrics.keys())}")
    
    for cfg_id, m in metrics.items():
        print(f"\n  Config: {cfg_id}")
        sc = m.get("section_c", {})
        dc = m.get("detection_content", {})
        
        print(f"    Section C:")
        print(f"      total_processing_time_ms: {sc.get('total_processing_time_ms')}")
        print(f"      average_processing_time_ms: {sc.get('average_processing_time_ms')}")
        print(f"      llm_request_count: {sc.get('llm_request_count')}")
        print(f"      llm_input_tokens: {sc.get('llm_input_tokens')}")
        print(f"      llm_output_tokens: {sc.get('llm_output_tokens')}")
        print(f"      external_api_requests: {sc.get('external_api_requests')}")
        print(f"      scenarios_attempted: {sc.get('scenarios_attempted')}")
        print(f"      scenarios_completed: {sc.get('scenarios_completed')}")
        print(f"      scenarios_failed: {sc.get('scenarios_failed')}")
        print(f"      llm_related_failures: {sc.get('llm_related_failures')}")
        
        print(f"    Detection Content:")
        print(f"      local_sigma_detections: {dc.get('local_sigma_detections')}")
        print(f"      external_sigma_detections: {dc.get('external_sigma_detections')}")
        print(f"      unique_sigma_matched_events: {dc.get('unique_sigma_matched_events')}")
        print(f"      overlap_existing_external: {dc.get('overlap_existing_external')}")
        print(f"      additional_evidence_items: {dc.get('additional_evidence_items')}")
        print(f"      llm_eligible_events: {dc.get('llm_eligible_events')}")
        print(f"      llm_invoked_events: {dc.get('llm_invoked_events')}")
        print(f"      llm_skipped_events: {dc.get('llm_skipped_events')}")
        print(f"      llm_skip_reasons: {dc.get('llm_skip_reasons')}")
        print(f"      llm_success_count: {dc.get('llm_success_count')}")
        print(f"      llm_failure_count: {dc.get('llm_failure_count')}")
        print(f"      rag_retrievals: {dc.get('rag_retrievals')}")
        print(f"      rag_documents_passed_to_llm: {dc.get('rag_documents_passed_to_llm')}")
        print(f"      ai_only_findings: {dc.get('ai_only_findings')}")
        
        # Check case results for routing fields
        cases = exp.get("case_results", {}).get(cfg_id, [])
        if cases:
            print(f"\n  Case results (first 3):")
            for i, c in enumerate(cases[:3]):
                print(f"    Case {i}: event_id={c.get('event_id')}")
                print(f"      llm_invoked={c.get('llm_invoked')}")
                print(f"      llm_routing_category={c.get('llm_routing_category')}")
                print(f"      llm_routing_reason={c.get('llm_routing_reason')}")
                print(f"      llm_status={c.get('llm_status')}")
else:
    print(f"Experiment did not complete. Status: {exp.get('status')}")
    if exp.get("errors"):
        print(f"Errors: {exp.get('errors')}")
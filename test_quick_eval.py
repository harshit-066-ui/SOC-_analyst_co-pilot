"""Quick test: run rule_based_only (no LLM) to verify pipeline works."""
import httpx
import json

BASE = "http://127.0.0.1:8000"

# Step 1: Upload files with rule_based_only (no LLM)
print("=== Step 1: Upload + rule_based_only ===")
file_handles = []
files = []
try:
    for name in ["wazuh", "suricata", "firewall"]:
        path = f"../test_data/reduced_dataset/events/reduced_{name}.json"
        fh = open(path, "rb")
        file_handles.append(fh)
        files.append(("files", (f"{name}.json", fh, "application/json")))

    r = httpx.post(f"{BASE}/api/eval/run/upload", files=files, data={
        "configurations": "rule_based_only",
        "max_llm_alerts": "20",
        "notes": "Quick test - rule_based_only (no LLM)"
    }, timeout=120)

    print(f"Upload status: {r.status_code}")
    if r.status_code != 200:
        print(f"Error: {r.text[:500]}")
        exit(1)

    exp = r.json()
    exp_id = exp.get("experiment_id")
    print(f"Experiment ID: {exp_id}")
    print(f"Status: {exp.get('status')}")

    # Check metrics
    metrics = exp.get("metrics", {})
    for cfg_id, m in metrics.items():
        dc = m.get("detection_content", {})
        print(f"\nConfig: {cfg_id}")
        print(f"  local_sigma_detections: {dc.get('local_sigma_detections')}")
        print(f"  external_sigma_detections: {dc.get('external_sigma_detections')}")
        print(f"  llm_eligible_events: {dc.get('llm_eligible_events')}")
        print(f"  llm_invoked_events: {dc.get('llm_invoked_events')}")
        print(f"  llm_skipped_events: {dc.get('llm_skipped_events')}")

finally:
    for fh in file_handles:
        fh.close()

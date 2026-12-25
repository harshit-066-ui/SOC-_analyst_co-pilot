"""Diagnose why LLM requests are not being made."""
import httpx, json, time

BASE = "http://127.0.0.1:8000"

# Step 1: Upload reduced dataset files
file_handles = []
files = []
try:
    files = []
    for name in ["wazuh", "suricata", "firewall"]:
        path = f"../test_data/reduced_dataset/events/reduced_{name}.json"
        fh = open(path, "rb")
        file_handles.append(fh)
        files.append(("files", (f"{name}.json", fh, "application/json")))

    print("=== Step 1: Upload files for L1 normalization ===")
    r = httpx.post(f"{BASE}/api/eval/run/upload", files=files, data={
        "configurations": "full_framework",
        "max_llm_alerts": "20",
        "notes": "Diagnostic run for LLM investigation"
    }, timeout=60)

    if r.status_code != 200:
        print(f"Upload failed: {r.status_code} {r.text[:500]}")
        exit(1)

    exp = r.json()
    exp_id = exp.get("experiment_id")
    print(f"Experiment ID: {exp_id}")
    print(f"Status: {exp.get('status')}")
    print(f"Configs: {exp.get('config', {}).get('selected_configurations', [])}")

    # Wait for completion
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

    # Analyze results
    print("\n=== Results ===")
    for cfg_id, m in exp.get("metrics", {}).items():
        print(f"\nConfig: {cfg_id}")
        print(f"  cases_total={m.get('cases_total')}, completed={m.get('cases_completed')}, failed={m.get('cases_failed')}")
        print(f"    llm_available={m.get('llm_available_count')}, llm_unavailable={m.get('llm_unavailable_count')}")
        print(f"    judge_passed={m.get('judge_passed_count')}, judge_failed={m.get('judge_failed_count')}")
        print(f"    section_c={m.get('section_c')}")
        
        cases = exp.get("case_results", {}).get(cfg_id, [])
        llm_invoked_true = sum(1 for c in cases if c.get("llm_invoked") is True)
        llm_invoked_false = sum(1 for c in cases if c.get("llm_invoked") is False)
        llm_invoked_none = sum(1 for c in cases if c.get("llm_invoked") is None)
        llm_avail = sum(1 for c in cases if c.get("llm_status") == "available")
        llm_unavail = sum(1 for c in cases if c.get("llm_status") == "unavailable")
        llm_not_run = sum(1 for c in cases if c.get("llm_status") == "not_run")
        llm_skipped = sum(1 for c in cases if c.get("llm_status") == "skipped")
        print(f"    llm_invoked: True={llm_invoked_true}, False={llm_invoked_false}, None={llm_invoked_none}")
        print(f"    llm_status: available={llm_avail}, unavailable={llm_unavail}, not_run={llm_not_run}, skipped={llm_skipped}")
        
        # Show first case detail
        if cases:
            c = cases[0]
            print(f"\n    First case: event_id={c.get('event_id')}")
            print(f"      alert_fired={c.get('alert_fired')}, risk_score={c.get('risk_score')}, risk_level={c.get('risk_level')}")
            print(f"      llm_status={c.get('llm_status')}, llm_invoked={c.get('llm_invoked')}")
            print(f"      llm_routing: {c.get('llm_routing_category')}/{c.get('llm_routing_reason')}")
            print(f"      rule_ids_fired={c.get('rule_ids_fired')}")
            print(f"      sigma_detections count={len(c.get('sigma_detections', []))}")
finally:
    for fh in file_handles:
        fh.close()
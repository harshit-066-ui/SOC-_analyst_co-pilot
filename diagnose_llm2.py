"""Diagnose LLM request failure - step by step."""
import httpx, json, time

BASE = "http://127.0.0.1:8000"

# Step 1: Check health
print("=== Step 1: Health checks ===")
r = httpx.get(f"{BASE}/health", timeout=5)
print(f"  /health: {r.status_code}")
r = httpx.get(f"{BASE}/api/l3/health", timeout=5)
print(f"  /api/l3/health: {r.status_code} {r.text[:200]}")
r = httpx.get(f"{BASE}/api/eval/configurations", timeout=5)
print(f"  /api/eval/configurations: {r.status_code}")

# Step 2: Try L1 upload only (no evaluation)
print("\n=== Step 2: L1 Upload only ===")
file_handles = []
files = []
try:
    for name in ["wazuh", "suricata", "firewall"]:
        path = f"../test_data/reduced_dataset/events/reduced_{name}.json"
        fh = open(path, "rb")
        file_handles.append(fh)
        files.append(("files", (f"{name}.json", fh, "application/json")))
    
    r = httpx.post(f"{BASE}/api/l1/upload", files=files, timeout=30)
    print(f"  L1 upload status: {r.status_code}")
    if r.status_code == 200:
        data = r.json()
        print(f"  Session ID: {data.get('session_id')}")
        print(f"  Normalized events: {data.get('events', [])[:2]}...")
        session_id = data.get("session_id")
    else:
        print(f"  Error: {r.text[:300]}")
        session_id = None
finally:
    for fh in file_handles:
        fh.close()

# Step 3: If we have a session, run pipeline analysis
if session_id:
    print("\n=== Step 3: Run pipeline analysis ===")
    r = httpx.post(f"{BASE}/api/pipeline/analyze/{session_id}", params={"run_llm": "true", "max_alerts": "20"}, timeout=120)
    print(f"  Pipeline analyze status: {r.status_code}")
    if r.status_code == 200:
        result = r.json()
        print(f"  Stages: {result.get('stages')}")
        finals = result.get('final_assessments', [])
        print(f"  Final assessments count: {len(finals)}")
        for fa in finals[:3]:
            sec = fa.get('security_assessment', {})
            print(f"    Event {sec.get('alert_id')}: LLM status={fa.get('llm_status')}, "
                  f"llm_invoked={fa.get('llm_invoked')}, "
                  f"routing={fa.get('llm_routing', {})}")
    else:
        print(f"  Error: {r.text[:500]}")
else:
    print("\nSkipping pipeline - no session ID")
"""Diagnose LLM request failure - step by step component testing."""
import httpx, json, time, os, sys

BASE = "http://127.0.0.1:8000"

print("=" * 60)
print("STEP 1: Basic health checks")
print("=" * 60)
for url in [f"{BASE}/health", f"{BASE}/api/l3/health", f"{BASE}/api/eval/configurations"]:
    try:
        r = httpx.get(url, timeout=5)
        print(f"  {url}: {r.status_code}")
    except Exception as e:
        print(f"  {url}: ERROR {type(e).__name__}: {str(e)[:80]}")

# Step 2: Upload files and get session
print("\n=== Step 2: L1 Upload ===")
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
        session_id = data.get("session_id")
        print(f"  Session ID: {session_id}")
        print(f"  Normalized events: {len(data.get('events', []))}")
    else:
        print(f"  Error: {r.text[:300]}")
        session_id = None
finally:
    for fh in file_handles:
        fh.close()

# Step 3: Test pipeline WITHOUT LLM first
if session_id:
    print("\n=== Step 3: Pipeline WITHOUT LLM ===")
    try:
        r = httpx.post(f"{BASE}/api/pipeline/analyze/{session_id}", 
                       params={"run_llm": "false", "max_alerts": "20"}, 
                       timeout=30)
        print(f"  Pipeline (no LLM) status: {r.status_code}")
        if r.status_code == 200:
            result = r.json()
            print(f"  Stages: {result.get('stages')}")
            print(f"  Final assessments: {len(result.get('final_assessments', []))}")
            perf = result.get('performance_report', {})
            if perf:
                overall = perf.get('overall', {})
                print(f"  Graph construction time: {overall.get('graph_construction')}")
                print(f"  Graph node count: {overall.get('graph_node_count')}")
                print(f"  Graph relationship count: {overall.get('graph_relationship_count')}")
    except Exception as e:
        print(f"  Pipeline (no LLM) error: {type(e).__name__}: {str(e)[:100]}")
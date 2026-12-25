"""Diagnose LLM request failure - test pipeline WITH LLM."""
import httpx, json, time

BASE = "http://127.0.0.1:8000"

print("=" * 60)
print("STEP 1: Upload files and get session")
print("=" * 60)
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

# Step 2: Run pipeline WITH LLM - but just ONE event first
if session_id:
    print("\n=== Step 3: Pipeline WITH LLM (single event) ===")
    try:
        r = httpx.post(f"{BASE}/api/pipeline/analyze/{session_id}", 
                       params={"run_llm": "true", "max_alerts": "1"}, 
                       timeout=30)
        print(f"  Pipeline (with LLM, 1 alert) status: {r.status_code}")
        if r.status_code == 200:
            result = r.json()
            print(f"  Stages: {result.get('stages')}")
            finals = result.get('final_assessments', [])
            print(f"  Final assessments: {len(finals)}")
            for fa in finals:
                sec = fa.get('security_assessment', {})
                print(f"    Event {sec.get('alert_id')}:")
                print(f"      LLM status: {fa.get('llm_status')}")
                print(f"      llm_invoked: {fa.get('llm_invoked')}")
                print(f"      llm_routing: {fa.get('llm_routing', {})}")
                print(f"      LLM analysis: {fa.get('llm_analysis', {})}")
                print(f"      Validation: {fa.get('validation', {})}")
        else:
            print(f"  Error: {r.status_code} {r.text[:500]}")
    except Exception as e:
        print(f"  Error: {type(e).__name__}: {str(e)[:200]}")
import httpx, json

base = "http://127.0.0.1:8000"

# Check experiment fc8ede7d1ef34d63
exp_id = "fc8ede7d1ef34d63"
r = httpx.get(f"{base}/api/eval/experiments/{exp_id}", timeout=10)
if r.status_code == 200:
    data = r.json()
    print("Experiment ID:", data.get("experiment_id"))
    print("Status:", data.get("status"))
    print("Configs:", list(data.get('config',{}).get('selected_configurations',[])))
    for cfg_id, m in data.get('metrics',{}).items():
        print(f"  {cfg_id}:")
        print(f"    cases_total={m.get('cases_total')}, cases_completed={m.get('cases_completed')}, cases_failed={m.get('cases_failed')}")
        print(f"    llm_available={m.get('llm_available_count')}, llm_unavailable={m.get('llm_unavailable_count')}")
        print(f"    judge_passed={m.get('judge_passed_count')}, judge_failed={m.get('judge_failed_count')}")
        print(f"    section_c={m.get('section_c')}")
        cases = data.get('case_results',{}).get(cfg_id,[])
        llm_invoked_true = sum(1 for c in cases if c.get('llm_invoked') == True)
        llm_invoked_false = sum(1 for c in cases if c.get('llm_invoked') == False)
        llm_invoked_none = sum(1 for c in cases if c.get('llm_invoked') is None)
        print(f"    llm_invoked=True={llm_invoked_true}, False={llm_invoked_false}, None={llm_invoked_none}")
        llm_avail = sum(1 for c in cases if c.get('llm_status') == 'available')
        llm_unavail = sum(1 for c in cases if c.get('llm_status') == 'unavailable')
        print(f"    llm_status=available={llm_avail}, unavailable={llm_unavail}")
else:
    print("Error:", r.status_code, r.text[:200])
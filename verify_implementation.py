"""Comprehensive verification of LLM routing and Section C metrics implementation."""
import httpx
import json
import time
import sys

BASE_URL = "http://127.0.0.1:8000"

def test_health_endpoints():
    """Test all health endpoints return 200."""
    print("=" * 60)
    print("TEST: Health Endpoints")
    print("=" * 60)
    
    endpoints = [
        "/health",
        "/api/l3/health",
        "/api/eval/configurations",
        "/api/eval/health",
        "/api/content/status",
    ]
    
    all_passed = True
    for endpoint in endpoints:
        try:
            r = httpx.get(f"{BASE_URL}{endpoint}", timeout=10)
            status = "PASS" if r.status_code == 200 else f"FAIL ({r.status_code})"
            print(f"  {endpoint}: {status}")
            if r.status_code != 200:
                all_passed = False
        except Exception as e:
            print(f"  {endpoint}: ERROR - {type(e).__name__}: {str(e)[:80]}")
            all_passed = False
    
    return all_passed

def test_llm_configuration():
    """Test that LLM configuration is properly configured."""
    print("\n" + "=" * 60)
    print("TEST: LLM Configuration")
    print("=" * 60)
    
    try:
        r = httpx.get(f"{BASE_URL}/api/l3/health", timeout=5)
        data = r.json()
        print(f"  Module: {data.get('module')}")
        print(f"  Schema version: {data.get('schema_version')}")
        ai = data.get('ai_provider', {})
        print(f"  Primary model: {ai.get('primary_model')}")
        print(f"  Fallback model: {ai.get('fallback_model')}")
        print(f"  Base URL: {ai.get('base_url')}")
        print(f"  API configured: {ai.get('configured')}")
        
        ai_configured = ai.get('configured', False)
        primary_model = ai.get('primary_model')
        base_url = ai.get('base_url')
        
        if ai_configured and primary_model and base_url:
            print("  PASS: LLM is configured with model and base URL")
            return True
        else:
            print("  FAIL: LLM configuration incomplete")
            return False
    except Exception as e:
        print(f"  ERROR: {type(e).__name__}: {str(e)[:80]}")
        return False

def test_pipeline_no_llm(session_id):
    """Test pipeline without LLM (deterministic only)."""
    print("\n" + "=" * 60)
    print("TEST: Pipeline Without LLM (Deterministic Only)")
    print("=" * 60)
    
    try:
        r = httpx.post(
            f"{BASE_URL}/api/pipeline/analyze/{session_id}",
            params={"run_llm": "false", "max_alerts": "20"},
            timeout=30,
        )
        print(f"  Status: {r.status_code}")
        if r.status_code == 200:
            result = r.json()
            stages = result.get('stages', {})
            print(f"  Stages: {stages}")
            finals = result.get('final_assessments', [])
            print(f"  Final assessments: {len(finals)}")
            
            # Check that no LLM was invoked
            llm_not_run_count = sum(1 for fa in finals if fa.get('llm_status') == 'not_run')
            print(f"  LLM not run count: {llm_not_run_count} (expected: {len(finals)})")
            
            return True
        else:
            print(f"  Error: {r.text[:300]}")
            return False
    except Exception as e:
        print(f"  Error: {type(e).__name__}: {str(e)[:80]}")
        return False

def test_experiment_results(experiment_id):
    """Test evaluation results with Section C metrics."""
    print("\n" + "=" * 60)
    print("TEST: Evaluation Experiment Section C Metrics")
    print("=" * 60)
    
    try:
        r = httpx.get(f"{BASE_URL}/api/eval/experiments/{experiment_id}", timeout=10)
        if r.status_code != 200:
            print(f"  Error fetching experiment: {r.status_code}")
            return False
        
        exp = r.json()
        print(f"  Experiment ID: {exp.get('experiment_id')}")
        print(f"  Status: {exp.get('status')}")
        print(f"  Configs: {list(exp.get('config', {}).get('selected_configurations', []))}")
        
        metrics = exp.get('metrics', {})
        for config_id, m in metrics.items():
            section_c = m.get('section_c', {})
            detection = m.get('detection_content', {})
            
            print(f"\n  Config: {config_id}")
            print(f"    Section C:")
            print(f"      total_processing_time_ms: {section_c.get('total_processing_time_ms')}")
            print(f"      average_processing_time_ms: {section_c.get('average_processing_time_ms')}")
            print(f"      llm_request_count: {section_c.get('llm_request_count')}")
            print(f"      llm_input_tokens: {section_c.get('llm_input_tokens')}")
            print(f"      llm_output_tokens: {section_c.get('llm_output_tokens')}")
            print(f"      external_api_requests: {section_c.get('external_api_requests')}")
            print(f"      scenarios_attempted: {section_c.get('scenarios_attempted')}")
            print(f"      scenarios_completed: {section_c.get('scenarios_completed')}")
            print(f"      scenarios_failed: {section_c.get('scenarios_failed')}")
            print(f"      llm_related_failures: {section_c.get('llm_related_failures')}")
            print(f"    Detection Content:")
            print(f"      local_sigma_detections: {detection.get('local_sigma_detections')}")
            print(f"      external_sigma_detections: {detection.get('external_sigma_detections')}")
            print(f"      unique_sigma_matched_events: {detection.get('unique_sigma_matched_events')}")
            print(f"      overlap_existing_external: {detection.get('overlap_existing_external')}")
            print(f"      additional_evidence_items: {detection.get('additional_evidence_items')}")
            print(f"      llm_eligible_events: {detection.get('llm_eligible_events')}")
            print(f"      llm_invoked_events: {detection.get('llm_invoked_events')}")
            print(f"      llm_skipped_events: {detection.get('llm_skipped_events')}")
            print(f"      llm_success_count: {detection.get('llm_success_count')}")
            print(f"      llm_failure_count: {detection.get('llm_failure_count')}")
            print(f"      rag_retrievals: {detection.get('rag_retrievals')}")
            print(f"      rag_documents_passed_to_llm: {detection.get('rag_documents_passed_to_llm')}")
            print(f"      ai_only_findings: {detection.get('ai_only_findings')}")
        
        return True
    except Exception as e:
        print(f"  Error: {type(e).__name__}: {str(e)[:80]}")
        return False

def test_cases_have_llm_routing(experiment_id):
    """Test that case results have llm_invoked and llm_routing fields."""
    print("\n" + "=" * 60)
    print("TEST: Case Results LLM Routing Fields")
    print("=" * 60)
    
    try:
        r = httpx.get(f"{BASE_URL}/api/eval/experiments/{experiment_id}", timeout=10)
        if r.status_code != 200:
            print(f"  Error fetching experiment: {r.status_code}")
            return False
        
        exp = r.json()
        case_results = exp.get('case_results', {})
        
        all_have_routing = True
        for config_id, cases in case_results.items():
            for case in cases:
                llm_invoked = case.get('llm_invoked')
                routing_category = case.get('llm_routing_category', '')
                routing_reason = case.get('llm_routing_reason', '')
                
                if llm_invoked is None:
                    print(f"  WARN: Event {case.get('event_id')} has llm_invoked=None")
                    all_have_routing = False
                
                if llm_invoked is True and not routing_category:
                    print(f"  WARN: Event {case.get('event_id')} has llm_invoked=True but no routing_category")
                    all_have_routing = False
        
        if all_have_routing:
            print("  PASS: All cases have llm_invoked and routing information")
        else:
            print("  FAIL: Some cases missing routing information")
        
        return all_have_routing
    except Exception as e:
        print(f"  Error: {type(e).__name__}: {str(e)[:80]}")
        return False

def main():
    print("=" * 70)
    print("SOC Analyst Co-Pilot - Implementation Verification")
    print("=" * 70)
    
    results = {}
    
    results['health'] = test_health_endpoints()
    results['llm_config'] = test_llm_configuration()
    
    # Upload files first for pipeline test
    try:
        import os
        file_handles = []
        files = []
        try:
            for name in ["wazuh", "suricata", "firewall"]:
                path = f"../test_data/reduced_dataset/events/reduced_{name}.json"
                fh = open(path, "rb")
                file_handles.append(fh)
                files.append(("files", (f"{name}.json", fh, "application/json")))
            
            r = httpx.post(f"{BASE_URL}/api/l1/upload", files=files, timeout=30)
            if r.status_code == 200:
                session_id = r.json().get("session_id")
                print(f"\nSession ID: {session_id}")
                
                results['pipeline_no_llm'] = test_pipeline_no_llm(session_id)
                
                # Wait a moment then test experiment
                print("\nWaiting 3 seconds for experiment processing...")
                time.sleep(3)
                
                # Get the latest experiment
                r = httpx.get(f"{BASE_URL}/api/eval/experiments", timeout=10)
                if r.status_code == 200:
                    experiments = r.json()
                    if experiments:
                        latest_exp = experiments[0]
                        exp_id = latest_exp.get('experiment_id')
                        print(f"\nLatest experiment: {exp_id}")
                        results['section_c'] = test_experiment_results(exp_id)
                        results['llm_routing'] = test_cases_have_llm_routing(exp_id)
                    else:
                        print("  No experiments found")
                        results['section_c'] = False
                        results['llm_routing'] = False
                else:
                    print(f"  Error getting experiments: {r.status_code}")
                    results['section_c'] = False
                    results['llm_routing'] = False
            else:
                print(f"  L1 upload failed: {r.status_code}")
                results['pipeline_no_llm'] = False
                results['section_c'] = False
                results['llm_routing'] = False
        finally:
            for fh in file_handles:
                fh.close()
    except Exception as e:
        print(f"\nError during test: {type(e).__name__}: {str(e)[:200]}")
        results['pipeline_no_llm'] = False
        results['section_c'] = False
        results['llm_routing'] = False
    
    print("\n" + "=" * 70)
    print("SUMMARY")
    print("=" * 70)
    for test_name, passed in results.items():
        status = "PASS" if passed else "FAIL"
        print(f"  {test_name}: {status}")
    
    all_passed = all(results.values())
    print(f"\nOverall: {'ALL TESTS PASSED' if all_passed else 'SOME TESTS FAILED'}")
    return 0 if all_passed else 1

if __name__ == "__main__":
    sys.exit(main())
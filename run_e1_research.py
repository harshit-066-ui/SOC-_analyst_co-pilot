import sys
import os
import json
import time

sys.path.insert(0, 'C:/Users/Naman/Desktop/projects/SOC-_analyst_co-pilot/backend')

from l1.pipeline import L1Pipeline
from l1.config import OUTPUT_DIR
from evaluation.orchestrator import run_experiment
from evaluation.models import ExperimentConfig, GroundTruthDataset, GroundTruthLabel

DATASET = 'C:/Users/Naman/Desktop/projects/SOC-_analyst_co-pilot/test_data/research_dataset'

print("=" * 70)
print("RUNNING: Rule-Based Only (E1) on research_dataset")
print("=" * 70)

# Step 1: L1 Normalization
print("\n[Step 1] L1 Normalization...")
pipeline = L1Pipeline(output_dir=OUTPUT_DIR)

file_tuples = []
for name in ["wazuh", "suricata", "firewall", "generic"]:
    path = f"{DATASET}/events/{name}_scenarios.json"
    if os.path.exists(path):
        content = open(path, "rb").read()
        file_tuples.append((content, f"{name}.json"))

t0 = time.time()
l1_result = pipeline.process_files(file_tuples)
t1 = time.time()

events = l1_result["events"]
session_id = l1_result["session_id"]
print(f"  Session ID: {session_id}")
print(f"  Normalized {len(events)} events in {t1-t0:.1f}s")

# Step 1b: Load ground truth
print("\n[Step 1b] Loading ground truth...")
gt_path = f"{DATASET}/ground_truth/research_ground_truth.json"
with open(gt_path) as f:
    gt_data = json.load(f)

gt_labels = [
    GroundTruthLabel(
        event_id=lbl["event_id"],
        label=lbl["label"],
        expected_rule_ids=lbl.get("expected_rule_ids", []),
        expected_risk_level=lbl.get("expected_risk_level"),
        notes=lbl.get("notes", ""),
        is_synthetic=lbl.get("is_synthetic", False),
    )
    for lbl in gt_data["labels"]
]
ground_truth = GroundTruthDataset(
    dataset_id=gt_data.get("dataset_id", "research_synthetic_v1"),
    name=gt_data.get("name", "Research Synthetic v1"),
    description=gt_data.get("description", ""),
    labels=gt_labels,
    is_synthetic=gt_data.get("is_synthetic", False),
)
print(f"  Loaded {len(gt_labels)} ground truth labels")

# Step 2: Run E1
print("\n[Step 2] Running E1 (Rule-Based Only)...")

config = ExperimentConfig(
    selected_configurations=["rule_based_only"],
    max_llm_alerts=20,
    ground_truth_dataset_id="",
    notes="E1 test on research_dataset",
)

t0 = time.time()
experiment = run_experiment(
    normalized_events=events,
    config=config,
    dataset_info=None,
    ground_truth=ground_truth,
)
t1 = time.time()

print(f"  Experiment status: {experiment.status}")
print(f"  Experiment ID: {experiment.experiment_id}")
print(f"  Duration: {t1-t0:.1f}s")

# Step 3: Print results
print("\n" + "=" * 70)
print("RESULTS: Rule-Based Only (E1) on research_dataset")
print("=" * 70)

for cfg_id, m in experiment.metrics.items():
    print(f"\nConfig: {cfg_id}")
    dc = m.get("detection_content", {})
    if dc:
        print(f"  Local Sigma detections: {dc.get('local_sigma_detections', 'N/A')}")
        print(f"  External Sigma detections: {dc.get('external_sigma_detections', 'N/A')}")
        print(f"  Unique sigma-matched events: {dc.get('unique_sigma_matched_events', 'N/A')}")
        print(f"  LLM eligible events: {dc.get('llm_eligible_events', 'N/A')}")
        print(f"  LLM invoked events: {dc.get('llm_invoked_events', 'N/A')}")
        print(f"  LLM skipped events: {dc.get('llm_skipped_events', 'N/A')}")
        print(f"  LLM success count: {dc.get('llm_success_count', 'N/A')}")
        print(f"  LLM failure count: {dc.get('llm_failure_count', 'N/A')}")
        print(f"  ai_only_findings: {dc.get('ai_only_findings', 'N/A')}")

    cases = experiment.case_results.get(cfg_id, [])
    if cases:
        alerted = sum(1 for c in cases if c.get("alert_fired"))
        total = len(cases)
        print(f"\n  Cases: {total} total, {alerted} alerted ({alerted/total*100:.1f}%)")

        tp = fp = tn = fn = unknown = 0
        for c in cases:
            gt = c.get("ground_truth_label")
            if gt == "malicious":
                if c.get("alert_fired"):
                    tp += 1
                else:
                    fn += 1
            elif gt == "benign":
                if c.get("alert_fired"):
                    fp += 1
                else:
                    tn += 1
            else:
                unknown += 1

        if tp + fn > 0:
            recall = tp / (tp + fn)
            print(f"  Recall: {recall:.3f} ({tp}/{tp+fn})")
        if tp + fp > 0:
            precision = tp / (tp + fp)
            print(f"  Precision: {precision:.3f} ({tp}/{tp+fp})")
        print(f"  TP={tp}, FP={fp}, TN={tn}, FN={fn}, Unknown={unknown}")

        print("\n  First 10 cases:")
        for i, c in enumerate(cases[:10]):
            print(f"    [{i}] event_id={c.get('event_id', '')[:12]}... alert={c.get('alert_fired')} risk={c.get('risk_score')} gt={c.get('ground_truth_label')} outcome={c.get('outcome')}")

print("\n" + "=" * 70)
print("E1 TEST COMPLETE")
print("=" * 70)

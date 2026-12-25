import hashlib
import json
from pathlib import Path

def generate_event_id(event, line_number=None):
    parts = [
        str(event.get("id", "")),
        str(event.get("timestamp", "")),
        str(event.get("@timestamp", "")),
        str(line_number or ""),
    ]
    content = "|".join(parts)
    return hashlib.sha256(content.encode()).hexdigest()[:16]

# Check eval_ground_truth: synthetic_events.json vs synthetic_smoke_test.json
base = Path("test_data/eval_ground_truth")

with open(base / "synthetic_events.json") as f:
    events = json.load(f)
with open(base / "synthetic_smoke_test.json") as f:
    gt = json.load(f)

print("=== eval_ground_truth: synthetic_events.json vs synthetic_smoke_test.json ===\n")
print(f"Events: {len(events)}, GT labels: {len(gt['labels'])}\n")

for i, ev in enumerate(events):
    ev_id = ev.get("event_id", "N/A")
    computed = generate_event_id(ev, i)
    print(f"  Event[{i}]: event_id={ev_id} | computed={computed}")

print()
for i, lbl in enumerate(gt["labels"]):
    gt_eid = lbl.get("event_id")
    lbl_label = lbl.get("label")
    print(f"  GT[{i}]: event_id={gt_eid} label={lbl_label}")

# Check matching
matches = 0
for i, lbl in enumerate(gt["labels"]):
    gt_eid = lbl["event_id"]
    for j, ev in enumerate(events):
        if ev.get("event_id") == gt_eid:
            matches += 1
            break
        computed = generate_event_id(ev, j)
        if computed == gt_eid:
            matches += 1
            break

print(f"\nMatching: {matches}/{len(gt['labels'])}")

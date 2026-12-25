import json
from pathlib import Path

# Check reduced_dataset - compare event ids vs GT event_ids
base = Path("test_data/reduced_dataset")

print("=== REDUCED DATASET ===")
for ef in sorted((base / "events").glob("*.json")):
    with open(ef) as f:
        events = json.load(f)
    event_ids = [ev.get("id") for ev in events]
    print(f"\n{ef.name}: {len(events)} events")
    print(f"  Event IDs: {event_ids}")

with open(base / "ground_truth" / "reduced_ground_truth.json") as f:
    gt = json.load(f)
gt_ids = [lbl["event_id"] for lbl in gt["labels"]]
print(f"\nGT IDs: {gt_ids}")
print(f"  GT labels: {[(l['event_id'], l['label']) for l in gt['labels']]}")

# Check if any GT id matches any event id
matches = set(gt_ids) & set([eid for ef in (base/"events").glob("*.json") for eid in [ev.get("id") for ev in json.load(open(ef))]])
print(f"\n  Direct ID matches: {matches}")

# Check research_dataset
print("\n\n=== RESEARCH DATASET ===")
base = Path("test_data/research_dataset")
all_event_ids = []
for ef in sorted((base / "events").glob("*.json")):
    with open(ef) as f:
        events = json.load(f)
    eids = [ev.get("id") for ev in events]
    all_event_ids.extend(eids)
    print(f"{ef.name}: {len(events)} events, IDs: {eids}")

with open(base / "ground_truth" / "research_ground_truth.json") as f:
    gt = json.load(f)
gt_ids = [lbl["event_id"] for lbl in gt["labels"]]
print(f"\nGT IDs ({len(gt_ids)}): {gt_ids[:10]}...")
matches = set(gt_ids) & set(all_event_ids)
print(f"  Direct ID matches: {len(matches)}")

# Check seed_aligned_dataset
print("\n\n=== SEED ALIGNED DATASET ===")
base = Path("test_data/seed_aligned_dataset")
all_event_ids = []
for ef in sorted((base / "events").glob("*.json")):
    with open(ef) as f:
        events = json.load(f)
    eids = [ev.get("id") for ev in events]
    all_event_ids.extend(eids)
    print(f"{ef.name}: {len(events)} events, IDs: {eids}")
    # Show full events for suricata (no id field)
    if "suricata" in ef.name:
        print(f"  Full first event: {json.dumps(events[0], indent=2)[:500]}")

with open(base / "ground_truth" / "seed_aligned_ground_truth.json") as f:
    gt = json.load(f)
gt_ids = [lbl["event_id"] for lbl in gt["labels"]]
print(f"\nGT IDs ({len(gt_ids)}): {gt_ids}")
print(f"  GT labels: {[(l['event_id'], l['label']) for l in gt['labels']]}")
matches = set(gt_ids) & set(all_event_ids)
print(f"  Direct ID matches: {matches}")

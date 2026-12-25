import hashlib
import json
from pathlib import Path

def sha16(s):
    return hashlib.sha256(s.encode()).hexdigest()[:16]

# Check reduced_dataset
base = Path("test_data/reduced_dataset")
with open(base / "ground_truth" / "reduced_ground_truth.json") as f:
    gt = json.load(f)
gt_ids = [lbl["event_id"] for lbl in gt["labels"]]

print("=== REDUCED DATASET: Trying hash patterns ===")
print(f"GT IDs: {gt_ids}\n")

for ef in sorted((base / "events").glob("*.json")):
    with open(ef) as f:
        events = json.load(f)
    print(f"\n{ef.name}:")
    for i, ev in enumerate(events):
        eid = ev.get("id", "")
        ts = ev.get("timestamp", "")
        # Try various hash combinations
        h1 = sha16(eid)
        h2 = sha16(ts)
        h3 = sha16(eid + ts)
        h4 = sha16(eid + "|" + ts)
        h5 = sha16(str(i))
        print(f"  Event[{i}] id={eid} ts={ts}")
        print(f"    sha16(id)={h1} sha16(ts)={h2} sha16(id+ts)={h3} sha16(id|ts)={h4} sha16(idx)={h5}")
        # Check if any match GT
        for h in [h1, h2, h3, h4, h5]:
            if h in gt_ids:
                print(f"    *** MATCHES GT: {h} ***")

# Check seed_aligned - suricata has no id field
print("\n\n=== SEED ALIGNED: Suricata event (no id field) ===")
base = Path("test_data/seed_aligned_dataset")
with open(base / "events" / "seed_aligned_suricata.json") as f:
    events = json.load(f)
for i, ev in enumerate(events):
    print(f"  Event[{i}] keys: {list(ev.keys())}")
    print(f"  Full event: {json.dumps(ev, indent=2)[:800]}")
    ts = ev.get("timestamp", "")
    print(f"  sha16(ts)={sha16(ts)}")

with open(base / "ground_truth" / "seed_aligned_ground_truth.json") as f:
    gt = json.load(f)
gt_ids = [lbl["event_id"] for lbl in gt["labels"]]
print(f"\nGT IDs: {gt_ids}")
for h in gt_ids:
    print(f"  Looking for {h}...")

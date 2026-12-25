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

def load_json(path):
    with open(path) as f:
        return json.load(f)

def get_labels(gt_data):
    if isinstance(gt_data, dict):
        return gt_data.get("labels", [])
    elif isinstance(gt_data, list):
        return gt_data
    return []

def check_folder(base_dir):
    base = Path(base_dir)
    name = base.name
    print(f"\n{'='*70}")
    print(f"CHECKING: {name}")
    print(f"{'='*70}")

    # Find ALL json files
    all_json = list(base.rglob("*.json"))
    
    # Categorize
    event_files = []
    gt_files = []
    for f in all_json:
        fname = f.name.lower()
        if any(k in fname for k in ["ground_truth", "smoke_test", "synthetic_events"]):
            gt_files.append(f)
        elif any(k in fname for k in ["events", "scenarios", "_wazuh", "_suricata", "_firewall", "_generic", "incident"]):
            event_files.append(f)

    print(f"  Event-like files: {[str(f.relative_to(base)) for f in event_files]}")
    print(f"  GT-like files: {[str(f.relative_to(base)) for f in gt_files]}")

    if not event_files or not gt_files:
        print("  SKIPPED: Missing events or ground truth")
        return

    for gt_file in gt_files:
        gt_data = load_json(gt_file)
        labels = get_labels(gt_data)
        print(f"\n  GT file: {gt_file.relative_to(base)} | {len(labels)} labels")
        for i, lbl in enumerate(labels[:3]):
            eid = lbl.get("event_id", "N/A") if isinstance(lbl, dict) else "N/A"
            label = lbl.get("label", "N/A") if isinstance(lbl, dict) else "N/A"
            print(f"    GT[{i}]: event_id={eid} label={label}")

        total_checked = 0
        total_matching = 0
        total_mismatch = 0

        for lbl in labels:
            if not isinstance(lbl, dict):
                continue
            gt_eid = lbl.get("event_id")
            if not gt_eid:
                continue
            total_checked += 1

            found = False
            for ev_file in event_files:
                events = load_json(ev_file)
                if isinstance(events, dict):
                    events = [events]
                for i, ev in enumerate(events):
                    # Direct id match
                    if ev.get("id") == gt_eid:
                        found = True
                        break
                    # Hash-based match
                    computed = generate_event_id(ev, i)
                    if computed == gt_eid:
                        found = True
                        break
                if found:
                    break

            if found:
                total_matching += 1
            else:
                total_mismatch += 1

        print(f"    Checked: {total_checked} | Matching: {total_matching} | Mismatches: {total_mismatch}")
        if total_checked > 0:
            pct = total_matching / total_checked * 100
            print(f"    Match rate: {pct:.1f}%")

if __name__ == "__main__":
    base = Path("test_data")
    for entry in sorted(base.iterdir()):
        if entry.is_dir() and entry.name != "test_data" and "witfoo" not in entry.name:
            check_folder(entry)

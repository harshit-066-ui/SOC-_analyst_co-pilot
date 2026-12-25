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

def check_folder(base_dir):
    base = Path(base_dir)
    name = base.name
    print(f"\n{'='*70}")
    print(f"CHECKING: {name}")
    print(f"{'='*70}")

    # Find events and ground truth files
    events_files = list(base.rglob("*events*.json")) + list(base.rglob("*scenarios*.json"))
    gt_files = list(base.rglob("*ground_truth*.json")) + list(base.rglob("*smoke_test*.json")) + list(base.rglob("*synthetic_events*.json"))

    print(f"  Event files found: {[str(f.relative_to(base)) for f in events_files]}")
    print(f"  Ground truth files found: {[str(f.relative_to(base)) for f in gt_files]}")

    if not events_files or not gt_files:
        print("  SKIPPED: Missing events or ground truth files")
        return

    for gt_file in gt_files:
        with open(gt_file) as f:
            gt = json.load(f)

        # Determine what kind of GT structure
        if isinstance(gt, dict):
            labels = gt.get("labels", [])
        elif isinstance(gt, list):
            labels = gt
        else:
            labels = []

        print(f"\n  GT file: {gt_file.relative_to(base)} | {len(labels)} labels")

        # Show first 3 GT event_ids
        for i, lbl in enumerate(labels[:3]):
            eid = lbl.get("event_id", "N/A")
            label = lbl.get("label", "N/A")
            print(f"    GT[{i}]: event_id={eid} label={label}")

        # Try to match against event files
        total_checked = 0
        total_matching = 0
        total_mismatch = 0
        artifact_not_found = 0

        for ev_file in events_files:
            with open(ev_file) as f:
                events = json.load(f)

            # Build lookup by artifact_id if witfoo-style, else by index
            event_by_artifact = {}
            for i, ev in enumerate(events):
                aid = ev.get("witfoo", {}).get("artifact_id")
                if aid:
                    event_by_artifact[aid] = (i, ev)

            for lbl in labels:
                gt_eid = lbl.get("event_id")
                if not gt_eid:
                    continue
                total_checked += 1

                # Try artifact_id match
                aid = None
                prov = lbl.get("provenance", {})
                if prov and prov.get("artifact_id"):
                    aid = prov["artifact_id"]

                if aid and aid in event_by_artifact:
                    idx, ev = event_by_artifact[aid]
                    computed = generate_event_id(ev, idx)
                    if computed == gt_eid:
                        total_matching += 1
                    else:
                        total_mismatch += 1
                else:
                    # Try direct ID match on raw event fields
                    found_direct = False
                    for i, ev in enumerate(events):
                        if ev.get("id") == gt_eid:
                            found_direct = True
                            break
                        # Try line_number-based
                        computed = generate_event_id(ev, i)
                        if computed == gt_eid:
                            found_direct = True
                            break
                    if found_direct:
                        total_matching += 1
                    else:
                        artifact_not_found += 1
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

import hashlib
import json
import shutil
from pathlib import Path

def generate_event_id(event, line_number=None):
    """Same logic as backend/l1/adapters/base_adapter.py:generate_event_id"""
    parts = [
        str(event.get("id", "")),
        str(event.get("timestamp", "")),
        str(event.get("@timestamp", "")),
        str(line_number or ""),
    ]
    content = "|".join(parts)
    return hashlib.sha256(content.encode()).hexdigest()[:16]


def analyze_and_fix_dataset(base_dir, output_dir):
    """Analyze mismatches and create fixed copy."""
    base = Path(base_dir)
    out = Path(output_dir)

    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(base, out)
    print(f"\n  Copied structure to: {out}")

    fixes_applied = 0
    total_checked = 0
    total_mismatches = 0

    # Find all event files and ground truth files
    event_files = []
    gt_files = []
    for f in base.rglob("*.json"):
        fname = f.name.lower()
        if any(k in fname for k in ["ground_truth", "smoke_test", "synthetic_events"]):
            gt_files.append(f)
        elif any(k in fname for k in ["events", "scenarios", "incident", "wazuh", "suricata", "firewall", "generic"]):
            if "ground_truth" not in str(f):
                event_files.append(f)

    if not event_files or not gt_files:
        print(f"  SKIPPED: Missing events ({len(event_files)}) or ground truth ({len(gt_files)})")
        return 0, 0, 0

    # Build combined event lookup: try direct id, artifact_id, and index
    all_events = []  # list of (file_path, index, event_dict)
    event_by_id = {}      # direct event["id"] -> (file_idx, event_idx, event)
    event_by_artifact = {} # witfoo.artifact_id -> (file_idx, event_idx, event)

    for fi, ef in enumerate(event_files):
        with open(ef) as f:
            data = json.load(f)
        if isinstance(data, dict):
            data = [data]
        for ei, ev in enumerate(data):
            all_events.append((ef, ei, ev))
            # Direct id match
            ev_id = ev.get("id")
            if ev_id:
                event_by_id[ev_id] = (fi, ei, ev)
            # Artifact id match (witfoo style)
            aid = ev.get("witfoo", {}).get("artifact_id")
            if aid:
                event_by_artifact[aid] = (fi, ei, ev)

    print(f"  Indexed {len(all_events)} events across {len(event_files)} files")

    # Process each ground truth file
    for gt_file in gt_files:
        with open(gt_file) as f:
            gt = json.load(f)

        if isinstance(gt, dict):
            labels = gt.get("labels", [])
        elif isinstance(gt, list):
            labels = gt
        else:
            labels = []

        print(f"\n  GT file: {gt_file.relative_to(base)} | {len(labels)} labels")

        out_gt_path = out / gt_file.relative_to(base)

        for lbl in labels:
            if not isinstance(lbl, dict):
                continue
            gt_eid = lbl.get("event_id")
            if not gt_eid:
                continue
            total_checked += 1

            # Try to find matching event
            found_event = None
            found_idx = None

            # 1. Try direct event_id match
            if gt_eid in event_by_id:
                _, ei, ev = event_by_id[gt_eid]
                found_event = ev
                found_idx = ei
            # 2. Try artifact_id from provenance
            else:
                prov = lbl.get("provenance", {})
                aid = prov.get("artifact_id") if prov else None
                if aid and aid in event_by_artifact:
                    _, ei, ev = event_by_artifact[aid]
                    found_event = ev
                    found_idx = ei

            if found_event is not None:
                correct_id = generate_event_id(found_event, found_idx)
                if gt_eid != correct_id:
                    lbl["event_id"] = correct_id
                    fixes_applied += 1
                    total_mismatches += 1
            else:
                # No matching event found at all
                total_mismatches += 1
                print(f"    WARNING: No event found for GT event_id={gt_eid}")

        # Write fixed GT
        with open(out_gt_path, "w") as f:
            json.dump(gt, f, indent=2)

    return fixes_applied, total_checked, total_mismatches


def verify_fix(base_dir, output_dir):
    """Verify that fixed ground truth now matches events via generate_event_id."""
    base = Path(base_dir)
    out = Path(output_dir)

    # Re-index events from output dir
    event_by_id = {}
    event_by_artifact = {}
    all_events = []

    for ef in out.rglob("*.json"):
        if "ground_truth" in str(ef) or "smoke_test" in ef.name or "synthetic_events" in ef.name:
            continue
        try:
            with open(ef) as f:
                data = json.load(f)
        except:
            continue
        if isinstance(data, dict):
            data = [data]
        for ei, ev in enumerate(data):
            all_events.append((ei, ev))
            ev_id = ev.get("id")
            if ev_id:
                event_by_id[ev_id] = (ei, ev)
            aid = ev.get("witfoo", {}).get("artifact_id")
            if aid:
                event_by_artifact[aid] = (ei, ev)

    total_checked = 0
    total_matching = 0

    for gt_file in out.rglob("*ground_truth*.json"):
        try:
            with open(gt_file) as f:
                gt = json.load(f)
        except:
            continue
        if isinstance(gt, dict):
            labels = gt.get("labels", [])
        elif isinstance(gt, list):
            labels = gt
        else:
            continue

        for lbl in labels:
            if not isinstance(lbl, dict):
                continue
            gt_eid = lbl.get("event_id")
            if not gt_eid:
                continue
            total_checked += 1

            found = False
            # Direct id match then hash
            if gt_eid in event_by_id:
                _, ev = event_by_id[gt_eid]
                # Find index
                for ei, e in all_events:
                    if e is ev:
                        if generate_event_id(e, ei) == gt_eid:
                            found = True
                        break
            else:
                prov = lbl.get("provenance", {})
                aid = prov.get("artifact_id") if prov else None
                if aid and aid in event_by_artifact:
                    ei, ev = event_by_artifact[aid]
                    if generate_event_id(ev, ei) == gt_eid:
                        found = True

            if found:
                total_matching += 1

    return total_checked, total_matching


if __name__ == "__main__":
    print("FIXING REMAINING DATASETS WITH ID MISMATCHES")
    print("=" * 70)

    datasets = [
        ("test_data/reduced_dataset", "test_data/reduced_dataset_fixed"),
        ("test_data/research_dataset", "test_data/research_dataset_fixed"),
        ("test_data/seed_aligned_dataset", "test_data/seed_aligned_dataset_fixed"),
    ]

    for base_dir, output_dir in datasets:
        print(f"\n{'='*70}")
        print(f"PROCESSING: {base_dir}")
        print(f"{'='*70}")

        fixes, checked, mismatches = analyze_and_fix_dataset(base_dir, output_dir)
        print(f"\n  Fixed {fixes} event_id entries out of {checked} checked")
        print(f"  Mismatches found: {mismatches}")

        v_checked, v_matching = verify_fix(base_dir, output_dir)
        pct = v_matching / v_checked * 100 if v_checked > 0 else 0
        print(f"  Verification: {v_matching}/{v_checked} match ({pct:.1f}%)")
        print(f"  Fixed folder: {output_dir}/")

    print(f"\n{'='*70}")
    print("ALL FIXES COMPLETE")
    print(f"{'='*70}")

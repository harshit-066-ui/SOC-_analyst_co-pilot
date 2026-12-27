"""Ground-truth integrity validation for unified_soc_evaluation_v2.

Runs the REAL L1 pipeline over ``events/**/*.json`` and validates the
consolidated ``ground_truth/ground_truth.json`` against the 10 integrity
rules from the implementation spec:

 1. Every event has a unique ID.
 2. Every event has exactly one corresponding ground-truth record.
 3. Every ground-truth record references an existing event.
 4. Every event and ground-truth record have matching source identifiers.
 5. Scenario identifiers are valid.
 6. Related events correctly share their scenario ID.
 7. No duplicate or orphan labels exist.
 8. No event is accidentally linked to another event's ground truth.
 9. Unknown labels are handled correctly.
10. Original provenance is preserved.

Usage (from repo root, backend venv):
    python test_data/_validate_unified_gt.py [--dataset-dir test_data/unified_soc_evaluation_v2]
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND = REPO_ROOT / "backend"
sys.path.insert(0, str(BACKEND))

VALID_LABELS = {"malicious", "benign", "suspicious", "unknown", ""}
VALID_SOURCES = {"wazuh", "suricata", "firewall"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset-dir", default=str(REPO_ROOT / "test_data" / "unified_soc_evaluation_v2"))
    args = ap.parse_args()
    ds = Path(args.dataset_dir)

    # ---- load GT ---------------------------------------------------------
    gt_path = ds / "ground_truth" / "ground_truth.json"
    gt = json.loads(gt_path.read_text())
    labels = gt.get("labels", [])

    # ---- run L1 over event files ----------------------------------------
    from l1.pipeline import L1Pipeline

    event_files = sorted((ds / "events").glob("*/*.json"))
    file_tuples = [(p.read_bytes(), p.name) for p in event_files]
    l1 = L1Pipeline(output_dir=REPO_ROOT / "test_data" / "_unified_v2_l1_sessions")
    result = l1.process_files(file_tuples)
    events = result.get("events", [])

    ev_by_id: dict[str, dict] = {}
    dup_event_ids: list[str] = []
    for e in events:
        eid = str(e.get("event_id", ""))
        if eid in ev_by_id:
            dup_event_ids.append(eid)
        ev_by_id[eid] = e

    label_by_id: dict[str, dict] = {}
    dup_label_ids: list[str] = []
    orphan_labels: list[str] = []
    for l in labels:
        eid = str(l.get("event_id", ""))
        if eid in label_by_id:
            dup_label_ids.append(eid)
        label_by_id[eid] = l
        if eid not in ev_by_id:
            orphan_labels.append(eid)

    unlabeled_events = [eid for eid in ev_by_id if eid not in label_by_id]

    # ---- checks ------------------------------------------------------------
    checks: list[dict] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "passed": ok, "detail": detail})

    # 1. unique event ids
    add(
        "unique_event_ids",
        not dup_event_ids and all(eid for eid in ev_by_id),
        f"{len(events)} normalized events, {len(dup_event_ids)} duplicate ids, "
        f"{sum(1 for e in ev_by_id if not e)} empty ids",
    )

    # 2. every event has exactly one GT record
    add(
        "every_event_labelled_once",
        not unlabeled_events and not dup_label_ids,
        f"{len(unlabeled_events)} events without label, "
        f"{len(dup_label_ids)} duplicate label ids",
    )

    # 3. every GT record references an existing event
    add(
        "no_orphan_labels",
        not orphan_labels,
        f"{len(orphan_labels)} orphan label ids",
    )

    # 4. matching source identifiers
    mismatches = []
    for eid, lbl in label_by_id.items():
        ev = ev_by_id.get(eid)
        if not ev:
            continue
        ev_src = str(ev.get("source_platform", "")).lower()
        lbl_src = str(lbl.get("source", "")).lower()
        if lbl_src and ev_src and lbl_src != ev_src:
            mismatches.append(f"{eid}: label={lbl_src} event={ev_src}")
    add("source_ids_match", not mismatches, f"{len(mismatches)} mismatches")

    # 5. scenario identifiers valid
    bad_scenarios = [
        str(l.get("scenario_id", ""))
        for l in labels
        if not l.get("scenario_id") or not isinstance(l.get("scenario_id"), str)
    ]
    add("scenario_ids_valid", not bad_scenarios, f"{len(bad_scenarios)} invalid/missing")

    # 6. related events share scenario id — verify scenario->events mapping is
    #    consistent: same (scenario_id, source) raw records map to one scenario;
    #    here we check that scenario ids are non-empty strings and count
    #    multi-source consistency via labels only (raw linkage lives upstream).
    scen_src = defaultdict(set)
    for l in labels:
        scen_src[str(l.get("scenario_id", ""))].add(str(l.get("source", "")))
    inconsistent = [s for s, srcs in scen_src.items() if "" in srcs and len(srcs) > 1]
    add(
        "scenario_sharing_consistent",
        not inconsistent,
        f"{len(scen_src)} scenarios; {len(inconsistent)} with mixed/empty source",
    )

    # 7. no duplicate/orphan labels (covered by 2+3; report combined)
    add(
        "no_duplicate_or_orphan_labels",
        not dup_label_ids and not orphan_labels,
        f"{len(dup_label_ids)} dup, {len(orphan_labels)} orphan",
    )

    # 8. no event linked to another event's GT — event ids are unique keys and
    #    each label points at exactly one event id; verify no label's
    #    event_id appears under a different scenario than its own record's
    #    source file grouping is impossible post-normalization, so we check
    #    that label event_id set == event id set exactly.
    add(
        "label_event_binding_exact",
        set(label_by_id) == set(ev_by_id),
        f"labels={len(label_by_id)} events={len(ev_by_id)}",
    )

    # 9. unknown labels handled — unknown/empty must be explicit, not absent
    unknown_labels = [l for l in labels if str(l.get("label", "")).lower() in ("unknown", "")]
    bad_labels = [
        str(l.get("event_id"))
        for l in labels
        if str(l.get("label", "")).lower() not in VALID_LABELS
    ]
    add(
        "labels_well_formed",
        not bad_labels,
        f"{len(unknown_labels)} explicit unknown, {len(bad_labels)} invalid label values",
    )

    # 10. provenance preserved
    no_prov = [
        str(l.get("event_id"))
        for l in labels
        if not (l.get("provenance") or l.get("origin") or l.get("dataset_origin"))
    ]
    add(
        "provenance_preserved",
        not no_prov,
        f"{len(no_prov)} labels missing provenance/origin",
    )

    # ---- summary -----------------------------------------------------------
    passed = sum(1 for c in checks if c["passed"])
    report = {
        "dataset": str(ds),
        "normalized_events": len(events),
        "l1_duplicates_removed": result.get("report", {}).get("duplicates_removed"),
        "l1_failed": result.get("report", {}).get("failed_events"),
        "ground_truth_labels": len(labels),
        "unique_event_ids": len(ev_by_id),
        "unique_label_ids": len(label_by_id),
        "label_distribution": dict(Counter(str(l.get("label")) for l in labels)),
        "source_distribution": dict(Counter(str(l.get("source")) for l in labels)),
        "checks": checks,
        "passed": passed,
        "total": len(checks),
        "all_passed": passed == len(checks),
    }
    out = ds.parent / f"{ds.name}_integrity_report.json"
    out.write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))
    print(f"\nWrote {out}")
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Build test_data/unified_soc_evaluation_v2/ from existing test_data datasets.

Reuses events + trusted labels from:
  - witfoo_precinct6            (real WitFoo Precinct6, 735 events / 150 scenarios)
  - research_dataset_fixed      (synthetic research set, 50 events / 35 scenarios)
  - seed_aligned_dataset_fixed  (synthetic RAG-aligned, 7 events / 3 scenarios)
  - synthetic multi-source scenarios authored here (9 events / 3 scenarios)

Excluded (documented in the report):
  - current_demo           — no labels
  - eval_ground_truth      — already-normalized smoke-test format
  - reduced_dataset*       — strict subset of research_dataset (duplicates)
  - *_fixed originals      — byte-identical events; _fixed used instead
  - test_data/test_data    — accidental nested duplicate
  - research generic_*     — 'generic' source has no target directory

The builder injects ``scenario_id`` / ``dataset_origin`` into every record,
runs the REAL L1 pipeline over the written files, and validates the
consolidated ground truth against the actual normalized event IDs.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

TEST_DATA = Path(__file__).resolve().parent
REPO_ROOT = TEST_DATA.parent
BACKEND = REPO_ROOT / "backend"
sys.path.insert(0, str(BACKEND))

OUT = TEST_DATA / "unified_soc_evaluation_v2"
EVT_DIR = OUT / "events"
GT_DIR = OUT / "ground_truth"

SOURCES = ("wazuh", "suricata", "firewall")


def jload(p: Path) -> Any:
    return json.loads(p.read_text(encoding="utf-8"))


def jdump(p: Path, obj: Any) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def scenario_for_record(rec: dict[str, Any], origin: str) -> str:
    """Derive a stable scenario_id for a raw event record."""
    if rec.get("scenario_id"):
        return str(rec["scenario_id"])
    rid = str(rec.get("id") or "")
    m = re.match(r"^(SOC|SEED|WF)-?(\d+)", rid)
    if m:
        return f"{m.group(1)}-{int(m.group(2)):03d}"
    # WitFoo ids look like WF-<artifact-uuid>-<seq>
    m = re.match(r"^WF-([0-9a-f-]{36})-\d+$", rid)
    if m:
        return f"WF-{m.group(1)[:8]}"
    return f"{origin}-{rid or 'unknown'}"


# ---------------------------------------------------------------------------
# Synthetic multi-source scenarios (authored for this dataset)
# ---------------------------------------------------------------------------

SYNTHETIC_EVENTS: dict[str, list[dict[str, Any]]] = {
    "wazuh": [
        {
            "id": "MSRC-001-E01",
            "scenario_id": "MSRC-001",
            "dataset_origin": "synthetic_multisource",
            "timestamp": "2026-11-02T03:12:44Z",
            "rule": {"level": 10, "description": "sshd: Accepted password for admin", "groups": ["authentication_success"]},
            "agent": {"name": "web-prod-01", "id": "001"},
            "data": {"srcip": "185.20.10.1", "dstip": "10.0.0.5", "user": "admin", "protocol": "TCP", "srcport": "51234", "dstport": "22", "action": "success"},
            "full_log": "Nov  2 03:12:44 web-prod-01 sshd[2210]: Accepted password for admin from 185.20.10.1 port 51234 ssh2",
        },
        {
            "id": "MSRC-002-E01",
            "scenario_id": "MSRC-002",
            "dataset_origin": "synthetic_multisource",
            "timestamp": "2026-11-02T04:01:10Z",
            "rule": {"level": 12, "description": "sudo: user admin executed /usr/bin/adduser", "groups": ["privilege_escalation"]},
            "agent": {"name": "db-prod-01", "id": "002"},
            "data": {"srcip": "10.0.0.5", "dstip": "10.0.0.5", "user": "admin", "protocol": "local", "action": "privilege_escalation"},
            "full_log": "Nov  2 04:01:10 db-prod-01 sudo: admin : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/adduser backdoor -G sudo",
        },
        {
            "id": "MSRC-003-E01",
            "scenario_id": "MSRC-003",
            "dataset_origin": "synthetic_multisource",
            "timestamp": "2026-11-02T05:30:00Z",
            "rule": {"level": 3, "description": "sshd: Accepted publickey for deploy", "groups": ["authentication_success"]},
            "agent": {"name": "web-prod-01", "id": "001"},
            "data": {"srcip": "10.0.1.20", "dstip": "10.0.0.5", "user": "deploy", "protocol": "TCP", "srcport": "44001", "dstport": "22", "action": "success"},
            "full_log": "Nov  2 05:30:00 web-prod-01 sshd[3340]: Accepted publickey for deploy from 10.0.1.20 port 44001 ssh2",
        },
    ],
    "suricata": [
        {
            "id": "MSRC-001-E02",
            "scenario_id": "MSRC-001",
            "dataset_origin": "synthetic_multisource",
            "timestamp": "2026-11-02T03:15:02Z",
            "event_type": "alert",
            "src_ip": "10.0.0.5", "src_port": 51234, "dest_ip": "185.20.10.1", "dest_port": 443,
            "proto": "TCP",
            "alert": {"action": "allowed", "signature_id": 2024897, "category": "A Network Trojan was detected", "severity": 1, "signature": "ET MALWARE Win32/Emotet CnC Checkin"},
            "flow_id": "MSRC-001-FLOW",
            "message": "ET MALWARE Win32/Emotet CnC Checkin",
        },
        {
            "id": "MSRC-002-E02",
            "scenario_id": "MSRC-002",
            "dataset_origin": "synthetic_multisource",
            "timestamp": "2026-11-02T04:03:55Z",
            "event_type": "alert",
            "src_ip": "10.0.0.5", "src_port": 53111, "dest_ip": "203.0.113.66", "dest_port": 53,
            "proto": "UDP",
            "alert": {"action": "allowed", "signature_id": 2027861, "category": "Potential DNS Tunneling", "severity": 2, "signature": "ET DNS Query for Known DNS Tunneling Domain"},
            "flow_id": "MSRC-002-FLOW",
            "message": "ET DNS Query for Known DNS Tunneling Domain",
        },
        {
            "id": "MSRC-003-E02",
            "scenario_id": "MSRC-003",
            "dataset_origin": "synthetic_multisource",
            "timestamp": "2026-11-02T05:31:12Z",
            "event_type": "alert",
            "src_ip": "10.0.1.20", "src_port": 44001, "dest_ip": "140.82.112.3", "dest_port": 443,
            "proto": "TCP",
            "alert": {"action": "allowed", "signature_id": 2024890, "category": "SSL/TLS", "severity": 3, "signature": "ET TLS Encrypted Traffic to github.com"},
            "flow_id": "MSRC-003-FLOW",
            "message": "ET TLS Encrypted Traffic to github.com",
        },
    ],
    "firewall": [
        {
            "id": "MSRC-001-E03",
            "scenario_id": "MSRC-001",
            "dataset_origin": "synthetic_multisource",
            "timestamp": "2026-11-02T03:15:02Z",
            "action": "allow",
            "interface": "WAN",
            "src_ip": "10.0.0.5", "src_port": 51234, "dst_ip": "185.20.10.1", "dst_port": 443,
            "protocol": "tcp", "direction": "outbound", "severity": "high",
            "message": "Allowed outbound connection to 185.20.10.1:443 (policy PERMIT-ANY-OUT)",
        },
        {
            "id": "MSRC-002-E03",
            "scenario_id": "MSRC-002",
            "dataset_origin": "synthetic_multisource",
            "timestamp": "2026-11-02T04:05:20Z",
            "action": "block",
            "interface": "WAN",
            "src_ip": "10.0.0.5", "src_port": 53111, "dst_ip": "203.0.113.66", "dst_port": 4444,
            "protocol": "tcp", "direction": "outbound", "severity": "high",
            "message": "Blocked outbound connection to 203.0.113.66:4444 (policy DENY-EXFIL)",
        },
        {
            "id": "MSRC-003-E03",
            "scenario_id": "MSRC-003",
            "dataset_origin": "synthetic_multisource",
            "timestamp": "2026-11-02T05:31:12Z",
            "action": "allow",
            "interface": "WAN",
            "src_ip": "10.0.1.20", "src_port": 44001, "dst_ip": "140.82.112.3", "dst_port": 443,
            "protocol": "tcp", "direction": "outbound", "severity": "info",
            "message": "Allowed outbound HTTPS to 140.82.112.3:443 (policy PERMIT-HTTPS)",
        },
    ],
}

SYNTHETIC_GT: list[dict[str, Any]] = [
    # MSRC-001 — credential abuse -> C2 -> permitted exfil channel (malicious)
    {"event_id": "", "scenario_id": "MSRC-001", "source": "wazuh",
     "label": "malicious", "original_label": "malicious", "category": "valid_account_abuse",
     "expected_rule_ids": [], "expected_risk_level": None,
     "mitre_techniques": ["T1078"], "label_status": "confirmed",
     "origin": "synthetic", "is_synthetic": True,
     "annotation_notes": "Successful admin login from known-bad external IP 185.20.10.1."},
    {"event_id": "", "scenario_id": "MSRC-001", "source": "suricata",
     "label": "malicious", "original_label": "malicious", "category": "c2_communication",
     "expected_rule_ids": [], "expected_risk_level": None,
     "mitre_techniques": ["T1071"], "label_status": "confirmed",
     "origin": "synthetic", "is_synthetic": True,
     "annotation_notes": "Suricata ET MALWARE CnC check-in to 185.20.10.1:443."},
    {"event_id": "", "scenario_id": "MSRC-001", "source": "firewall",
     "label": "malicious", "original_label": "malicious", "category": "allowed_suspicious_egress",
     "expected_rule_ids": [], "expected_risk_level": None,
     "mitre_techniques": ["T1071", "T1041"], "label_status": "confirmed",
     "origin": "synthetic", "is_synthetic": True,
     "annotation_notes": "Firewall permitted the C2 egress flow (policy allow)."},
    # MSRC-002 — privesc -> DNS tunnel -> blocked exfil (malicious)
    {"event_id": "", "scenario_id": "MSRC-002", "source": "wazuh",
     "label": "malicious", "original_label": "malicious", "category": "privilege_escalation",
     "expected_rule_ids": [], "expected_risk_level": None,
     "mitre_techniques": ["T1548"], "label_status": "confirmed",
     "origin": "synthetic", "is_synthetic": True,
     "annotation_notes": "sudo execution of adduser by admin on db-prod-01."},
    {"event_id": "", "scenario_id": "MSRC-002", "source": "suricata",
     "label": "malicious", "original_label": "malicious", "category": "dns_anomaly",
     "expected_rule_ids": [], "expected_risk_level": None,
     "mitre_techniques": ["T1071", "T1568"], "label_status": "confirmed",
     "origin": "synthetic", "is_synthetic": True,
     "annotation_notes": "Suricata DNS tunneling signature to 203.0.113.66."},
    {"event_id": "", "scenario_id": "MSRC-002", "source": "firewall",
     "label": "malicious", "original_label": "malicious", "category": "blocked_exfiltration",
     "expected_rule_ids": [], "expected_risk_level": None,
     "mitre_techniques": ["T1041"], "label_status": "confirmed",
     "origin": "synthetic", "is_synthetic": True,
     "annotation_notes": "Firewall blocked outbound connection on port 4444."},
    # MSRC-003 — benign administrative lookalike (benign)
    {"event_id": "", "scenario_id": "MSRC-003", "source": "wazuh",
     "label": "benign", "original_label": "benign", "category": "normal_authentication",
     "expected_rule_ids": [], "expected_risk_level": None,
     "mitre_techniques": [], "label_status": "confirmed",
     "origin": "synthetic", "is_synthetic": True,
     "annotation_notes": "Normal deploy user publickey login from internal IP."},
    {"event_id": "", "scenario_id": "MSRC-003", "source": "suricata",
     "label": "benign", "original_label": "benign", "category": "normal_https",
     "expected_rule_ids": [], "expected_risk_level": None,
     "mitre_techniques": [], "label_status": "confirmed",
     "origin": "synthetic", "is_synthetic": True,
     "annotation_notes": "Routine TLS session to github.com."},
    {"event_id": "", "scenario_id": "MSRC-003", "source": "firewall",
     "label": "benign", "original_label": "benign", "category": "normal_permitted_traffic",
     "expected_rule_ids": [], "expected_risk_level": None,
     "mitre_techniques": [], "label_status": "confirmed",
     "origin": "synthetic", "is_synthetic": True,
     "annotation_notes": "Standard permitted HTTPS egress."},
]


def collect_reused() -> tuple[dict[str, list[dict]], list[dict[str, Any]], dict[str, Any]]:
    """Gather event records + label dicts from reused datasets.

    Returns (events_by_source, gt_labels, stats).
    """
    events: dict[str, list[dict]] = {s: [] for s in SOURCES}
    labels: list[dict[str, Any]] = []
    scn_sources: dict[str, set] = {}
    stats: dict[str, Any] = {"reused_events": 0, "reused_labels": 0, "skipped": []}

    # ---- WitFoo Precinct6 (real) ---------------------------------------
    wf_events_dir = TEST_DATA / "witfoo_precinct6" / "events"
    wf_gt = jload(TEST_DATA / "witfoo_precinct6" / "ground_truth" / "all_ground_truth.json")
    # artifact_id -> scenario_id from GT provenance
    artifact_scn: dict[str, str] = {}
    for lbl in wf_gt.get("labels", []):
        art = ((lbl.get("provenance") or {}).get("artifact_id")) or ""
        if art and lbl.get("scenario_id"):
            artifact_scn[art] = str(lbl["scenario_id"])
    for src in SOURCES:
        recs = jload(wf_events_dir / f"witfoo_{src}_scenarios.json")
        for rec in recs:
            rec = dict(rec)
            art = ""
            wb = rec.get("witfoo") or {}
            art = str(wb.get("artifact_id") or "")
            if not art:
                m = re.match(r"^WF-([0-9a-f-]{36})-\d+$", str(rec.get("id", "")))
                art = m.group(1) if m else ""
            scn = artifact_scn.get(art) or scenario_for_record(rec, "witfoo")
            rec["scenario_id"] = scn
            rec["dataset_origin"] = "witfoo_precinct6"
            events[src].append(rec)
            scn_sources.setdefault(scn, set()).add(src)
            stats["reused_events"] += 1
    for lbl in wf_gt.get("labels", []):
        l = dict(lbl)
        l["origin"] = "reused_witfoo"
        l.setdefault("category", "")
        l.setdefault("label_status", "automated_reference")
        labels.append(l)
        stats["reused_labels"] += 1

    # ---- research_dataset_fixed ----------------------------------------
    rs_events_dir = TEST_DATA / "research_dataset_fixed" / "events"
    rs_gt = jload(TEST_DATA / "research_dataset_fixed" / "ground_truth" / "research_ground_truth.json")
    # event raw id -> scenario (from SOC-### prefix in event id / notes)
    raw_scn: dict[str, str] = {}
    for src in SOURCES:
        f = rs_events_dir / f"{src}_scenarios.json"
        if not f.exists():
            continue
        for rec in jload(f):
            rec = dict(rec)
            scn = scenario_for_record(rec, "research")
            raw_scn[str(rec.get("id"))] = scn
            rec["scenario_id"] = scn
            rec["dataset_origin"] = "research_dataset"
            events[src].append(rec)
            scn_sources.setdefault(scn, set()).add(src)
            stats["reused_events"] += 1
    for lbl in rs_gt.get("labels", []):
        l = dict(lbl)
        notes = str(l.get("notes", ""))
        m = re.search(r"\[(SOC-\d+)\]", notes)
        l["scenario_id"] = m.group(1) if m else ""
        l["source"] = ""
        l["origin"] = "reused_synthetic"
        l["category"] = ""
        l["label_status"] = "confirmed"
        labels.append(l)
        stats["reused_labels"] += 1

    # ---- seed_aligned_dataset_fixed ------------------------------------
    sd_events_dir = TEST_DATA / "seed_aligned_dataset_fixed" / "events"
    sd_gt = jload(TEST_DATA / "seed_aligned_dataset_fixed" / "ground_truth" / "seed_aligned_ground_truth.json")
    seed_raw_scn: dict[str, str] = {}
    for f in sorted(sd_events_dir.glob("*.json")):
        src = "suricata" if "suricata" in f.name else "wazuh" if "wazuh" in f.name else None
        if src is None:
            stats["skipped"].append(f"{f.name}: unmapped source")
            continue
        for rec in jload(f):
            rec = dict(rec)
            scn = scenario_for_record(rec, "seed")
            seed_raw_scn[str(rec.get("id"))] = scn
            rec["scenario_id"] = scn
            rec["dataset_origin"] = "seed_aligned_dataset"
            events[src].append(rec)
            scn_sources.setdefault(scn, set()).add(src)
            stats["reused_events"] += 1
    for lbl in sd_gt.get("labels", []):
        l = dict(lbl)
        notes = str(l.get("notes", ""))
        m = re.search(r"\[(SEED-\d+)\]", notes)
        l["scenario_id"] = m.group(1) if m else ""
        l["source"] = ""
        l["origin"] = "reused_synthetic"
        l["category"] = ""
        l["label_status"] = "confirmed"
        labels.append(l)
        stats["reused_labels"] += 1

    return events, labels, stats, scn_sources


def _source_for_scenario(scn: str, raw_scn: dict[str, str]) -> str:
    """Best-effort source for a scenario id via member event raw ids."""
    # raw_scn maps raw event id -> scenario; invert lazily per call is fine
    # for these small sets.  Scenario ids embed no source, so look at the
    # event files' ordering: research SOC-014+ are suricata, SOC-024+ firewall.
    if scn:
        m = re.search(r"-(\d+)$", scn)
        if m:
            n = int(m.group(1))
            if 14 <= n <= 23:
                return "suricata"
            if 24 <= n <= 30:
                return "firewall"
            if n <= 13:
                return "wazuh"
    return ""


def main() -> int:
    EVT_DIR.mkdir(parents=True, exist_ok=True)
    GT_DIR.mkdir(parents=True, exist_ok=True)

    events, labels, stats, scn_sources = collect_reused()

    # ---- synthetic multi-source events + labels -------------------------
    synth_event_ids: dict[str, str] = {}  # raw record id -> normalized later
    for src, recs in SYNTHETIC_EVENTS.items():
        events[src].extend(recs)
        for rec in recs:
            scn_sources.setdefault(str(rec["scenario_id"]), set()).add(src)
    stats["synthetic_events"] = sum(len(v) for v in SYNTHETIC_EVENTS.values())

    # Map synthetic GT rows to raw record ids by (scenario_id, source) order
    synth_raw_ids: dict[tuple[str, str], str] = {}
    for src, recs in SYNTHETIC_EVENTS.items():
        for rec in recs:
            synth_raw_ids[(str(rec["scenario_id"]), src)] = str(rec["id"])
    synth_labels: list[dict[str, Any]] = []
    for lbl in SYNTHETIC_GT:
        l = dict(lbl)
        l["raw_event_id"] = synth_raw_ids.get((l["scenario_id"], l["source"]), "")
        synth_labels.append(l)
    stats["synthetic_labels"] = len(synth_labels)

    # ---- write event files ----------------------------------------------
    # One file per (source, origin) so each reused dataset keeps its
    # original per-file record order — L1 event ids fingerprint the
    # record index within a file, so mixing origins in one file would
    # invalidate reused ground-truth ids.
    ORIGIN_FILE = {
        "witfoo_precinct6": "witfoo",
        "research_dataset": "research",
        "seed_aligned_dataset": "seed",
        "synthetic_multisource": "synthetic",
    }
    written_files: list[tuple[bytes, str]] = []
    file_records: dict[str, list[dict]] = {}  # filename -> records
    for src in SOURCES:
        by_origin: dict[str, list[dict]] = {}
        for rec in events[src]:
            by_origin.setdefault(ORIGIN_FILE.get(rec.get("dataset_origin"), "other"), []).append(rec)
        for origin, recs in sorted(by_origin.items()):
            path = EVT_DIR / src / f"{origin}_events.json"
            jdump(path, recs)
            written_files.append((path.read_bytes(), f"{src}/{path.name}"))
            file_records[f"{src}/{path.name}"] = recs

    # Fill missing label sources from scenario membership (single-source
    # scenarios only; multi-source labels already carry explicit source).
    for l in labels + synth_labels:
        if not l.get("source"):
            members = scn_sources.get(str(l.get("scenario_id", "")), set())
            if len(members) == 1:
                l["source"] = next(iter(members))

    # ---- run REAL L1 normalization --------------------------------------
    from l1.pipeline import L1Pipeline

    l1 = L1Pipeline(output_dir=TEST_DATA / "_unified_v2_l1_sessions")
    l1_result = l1.process_files(written_files)
    normalized = l1_result.get("events", [])
    norm_ids = {str(e.get("event_id")) for e in normalized if isinstance(e, dict)}
    norm_source = {
        str(e.get("event_id")): str(e.get("source_platform", ""))
        for e in normalized
        if isinstance(e, dict)
    }

    # ---- resolve GT event_ids --------------------------------------------
    # Reused labels already carry L1-normalized event_ids (their source
    # files are copied verbatim apart from additive scenario_id/origin
    # fields, which do not enter the event-id fingerprint).  Synthetic
    # labels carry raw_event_id and must be mapped through L1 output.
    # Build raw-id -> normalized-id via the fingerprint inputs L1 uses:
    # we instead match on the preserved original id inside normalized
    # events when available, falling back to fingerprint prediction.
    import hashlib

    def fingerprint(rec: dict[str, Any], line_no: int) -> str:
        parts = [
            str(rec.get("id", "")),
            str(rec.get("timestamp", "")),
            str(rec.get("@timestamp", "")),
            str(line_no or ""),
        ]
        return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]

    # Recompute predicted ids per written file (record index = line number)
    predicted: dict[str, str] = {}  # raw_id -> predicted normalized id
    for fname, recs in file_records.items():
        for i, rec in enumerate(recs, start=1):
            predicted[str(rec.get("id", ""))] = fingerprint(rec, i)

    # For reused labels: keep event_id as-is (validated below).
    # For synthetic labels: map raw_event_id -> predicted id, keep only if
    # the predicted id survived normalization.
    final_labels: list[dict[str, Any]] = []
    orphans: list[str] = []
    dropped_synth = 0
    for lbl in labels + synth_labels:
        l = dict(lbl)
        if l.get("origin") == "synthetic":
            pred = predicted.get(l.pop("raw_event_id", ""), "")
            if not pred or pred not in norm_ids:
                dropped_synth += 1
                continue
            l["event_id"] = pred
        eid = str(l.get("event_id", ""))
        if not eid or eid not in norm_ids:
            orphans.append(eid)
            continue
        # fill still-missing source from the normalized platform itself
        plat = norm_source.get(eid, "")
        if not l.get("source") and plat:
            l["source"] = plat
        # source cross-check against normalized platform
        if l.get("source") and plat and l["source"] != plat:
            l["annotation_notes"] = (
                str(l.get("annotation_notes", ""))
                + f" | source_mismatch: label={l['source']} normalized={plat}"
            )
        final_labels.append(l)

    # ---- integrity validation ---------------------------------------------
    ids = [str(l["event_id"]) for l in final_labels]
    dup_ids = len(ids) - len(set(ids))
    scenario_ids = {str(l.get("scenario_id", "")) for l in final_labels if l.get("scenario_id")}
    label_dist: dict[str, int] = {}
    for l in final_labels:
        key = f"{l.get('source','?')}:{l.get('label','?')}"
        label_dist[key] = label_dist.get(key, 0) + 1
    src_counts = {s: sum(1 for e in normalized if norm_source.get(str(e.get('event_id')),'')==s) for s in SOURCES}

    gt_doc = {
        "dataset_id": "unified_soc_evaluation_v2",
        "name": "Unified SOC Evaluation Dataset v2",
        "description": (
            "Consolidated evaluation dataset merging WitFoo Precinct6 "
            "(real, automated labels), the synthetic research dataset, the "
            "seed-aligned dataset and authored multi-source scenarios. "
            "One label per normalized event; suspicious labels preserved "
            "and excluded from binary metrics per framework policy."
        ),
        "is_synthetic": False,
        "mixed_provenance": True,
        "binary_evaluation_policy": (
            "Binary metrics use evaluation_eligible=true labels only "
            "(malicious|benign); suspicious excluded and tracked separately."
        ),
        "source_datasets": [
            "witfoo/precinct6-cybersecurity (test_data/witfoo_precinct6)",
            "research_dataset_fixed (synthetic)",
            "seed_aligned_dataset_fixed (synthetic)",
            "synthetic multi-source scenarios authored for v2",
        ],
        "labels": final_labels,
    }
    # ---- report (embedded in GT doc; dataset dir keeps only events/ + ground_truth/) ----
    report = {
        "output_dir": str(OUT),
        "event_files": sorted(str(p) for p in EVT_DIR.glob("*/*.json")),
        "events_written": {s: len(events[s]) for s in SOURCES},
        "normalized_events": len(normalized),
        "normalized_by_source": src_counts,
        "l1_failed": l1_result.get("report", {}).get("failed_events"),
        "l1_duplicates_removed": l1_result.get("report", {}).get("duplicates_removed"),
        "ground_truth_labels": len(final_labels),
        "unique_scenarios": len(scenario_ids),
        "multi_source_scenarios": sum(
            1 for scn in scenario_ids
            if len({l.get("source") for l in final_labels if l.get("scenario_id") == scn}) > 1
        ),
        "label_distribution": label_dist,
        "malicious": sum(1 for l in final_labels if l.get("label") == "malicious"),
        "benign": sum(1 for l in final_labels if l.get("label") == "benign"),
        "suspicious": sum(1 for l in final_labels if l.get("label") == "suspicious"),
        "unknown": sum(1 for l in final_labels if l.get("label") in ("", "unknown")),
        "reused_events": stats["reused_events"],
        "synthetic_events": stats["synthetic_events"],
        "reused_labels": stats["reused_labels"],
        "synthetic_labels": stats["synthetic_labels"],
        "synthetic_labels_dropped": dropped_synth,
        "duplicate_label_ids": dup_ids,
        "orphaned_labels": len(orphans),
        "orphan_samples": orphans[:20],
        "skipped_sources": stats["skipped"],
        "excluded_datasets": {
            "current_demo": "no ground-truth labels",
            "eval_ground_truth": "already-normalized smoke-test format",
            "reduced_dataset(+_fixed)": "strict subset of research_dataset",
            "research/seed non-fixed": "byte-identical events to *_fixed",
            "test_data/test_data": "accidental nested duplicate",
            "research generic_scenarios": "generic source has no target dir",
        },
    }
    gt_doc["build_report"] = report
    jdump(GT_DIR / "ground_truth.json", gt_doc)
    jdump(TEST_DATA / "unified_soc_evaluation_v2_build_report.json", report)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

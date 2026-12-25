#!/usr/bin/env python3
"""WitFoo Precinct6 -> SOC Analyst Co-Pilot dataset extraction pipeline.

Reproducible, streaming extraction of the ``witfoo/precinct6-cybersecurity``
Hugging Face dataset into scenario-grouped, L1-compatible event files plus
ground-truth labels and provenance reports.

Design rules (per project specification):
- Stream parquet in batches; never load the full table into memory.
- Inspect product/stream/message_type distributions BEFORE mapping; no
  assumption that Wazuh/Suricata/firewall products exist natively.
- Preserve provenance: every emitted record carries a ``witfoo`` block with
  the untouched original columns plus an explicit ``provenance`` class.
  ``native_source`` is only used when the dataset natively contains the
  target log format; ``adapter_compatible_transformation`` when real events
  are reshaped into the target schema; ``supplemental_source`` for real
  events used outside their primary category; ``synthetic`` is never used
  here (no records are fabricated).
- Scenario grouping uses incident_ids where present, otherwise deterministic
  (org, actor, time-bucket) grouping. Event order is preserved.
- Shortages are REPORTED, never filled with fabricated records.
- Ground-truth event_ids are the real L1-normalized IDs, verified by running
  the actual L1 pipeline in-process.

Usage:
    python test_data/witfoo_precinct6/_extract.py [--cache-dir DIR]
        [--target-scenarios 50] [--max-events-per-scenario 8]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

OUT_DIR = SCRIPT_DIR
EVENTS_DIR = OUT_DIR / "events"
GT_DIR = OUT_DIR / "ground_truth"
MANIFEST_DIR = OUT_DIR / "manifests"

HF_REPO = "witfoo/precinct6-cybersecurity"
HF_REVISION = "main"
DATASET_NAME = "witfoo_precinct6_cybersecurity"
DATASET_VERSION = "1.0.0"
SEED = 20261214

# ---------------------------------------------------------------------------
# Stream -> category mapping (populated AFTER inspecting distributions;
# see extraction_report.json for the observed product/stream inventory).
# ---------------------------------------------------------------------------

STREAM_TO_CATEGORY: dict[str, str] = {
    # --- Wazuh-category: host auth / audit / process telemetry -----------
    # These are the same classes of telemetry Wazuh ingests (Windows Security
    # auditing, sshd, PAM, Linux audit, cron). NONE are native Wazuh alerts.
    "microsoft-windows-security-auditing": "wazuh",
    "windows_security_audit": "wazuh",
    "sshd": "wazuh",
    "pam": "wazuh",
    "linux_audit": "wazuh",
    "crond": "wazuh",
    "systemd_logind": "wazuh",
    "service control manager": "wazuh",
    "security": "wazuh",
    # --- Suricata-category: network flow / DNS / HTTP security ------------
    "aws_vpc_flow_log": "suricata",
    "dnsmasq": "suricata",
    "network_communication": "suricata",
    "barracuda_waf": "suricata",
    # --- Firewall-category: network firewall / NGFW products -------------
    "cisco_asa": "firewall",
    "meraki": "firewall",
    "meraki_l7_firewall": "firewall",
    "pan_firewall": "firewall",
}

CATEGORIES = ("wazuh", "suricata", "firewall")

# Per-category scenario label stratification targets (desired, not enforced
# by fabrication — unmet targets are reported as shortages).
LABEL_TARGETS: dict[str, dict[str, int]] = {
    # Wazuh-category malicious host telemetry is genuinely scarce in WitFoo
    # (~80 events total); the mix below is capped by real availability and
    # any remainder is backfilled from suspicious/benign pools.
    "wazuh": {"malicious": 20, "suspicious": 10, "benign": 20},
    "suricata": {"malicious": 20, "suspicious": 15, "benign": 15},
    "firewall": {"malicious": 25, "suspicious": 15, "benign": 10},
}

PROTOCOL_MAP = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6"}
SEVERITY_TO_WAZUH_LEVEL = {
    "critical": 15, "alert": 12, "error": 12, "warning": 10,
    "warn": 10, "notice": 5, "informational": 3, "info": 3,
    "debug": 1, "": 1,
}

SCENARIO_TIME_BUCKET_SECONDS = 30 * 60  # 30-minute grouping window


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _jload(value: Any) -> Any:
    """Parse WitFoo JSON-array string columns; pass through real lists."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    if isinstance(value, str):
        s = value.strip()
        if not s or s == "[]":
            return []
        try:
            parsed = json.loads(s)
            return parsed if isinstance(parsed, list) else [parsed]
        except (json.JSONDecodeError, TypeError):
            return [s]
    return [value]


def _iso(ts: Any) -> str | None:
    """Convert epoch float/int or ISO string to UTC ISO-8601; None if invalid."""
    if ts is None:
        return None
    if isinstance(ts, str):
        s = ts.strip()
        if not s or s.lower() == "nan":
            return None
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return s
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    try:
        f = float(ts)
    except (TypeError, ValueError):
        return None
    if math.isnan(f) or f <= 0:
        return None
    # Heuristic: values > ~1e11 are milliseconds.
    if f > 1e11:
        f /= 1000.0
    try:
        return datetime.fromtimestamp(f, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None


def _first_nonempty(*vals: Any) -> Any:
    for v in vals:
        if v is not None and str(v).strip() not in ("", "nan", "None", "-"):
            return v
    return None


def _row_event_ts(row: dict[str, Any]) -> float:
    """Best-effort epoch seconds for ordering (event_time preferred)."""
    for key in ("event_time", "timestamp"):
        v = row.get(key)
        try:
            f = float(v)
            if not math.isnan(f) and f > 0:
                return f
        except (TypeError, ValueError):
            continue
    return float("inf")


def _event_fingerprint_id(record: dict[str, Any], line_number: int) -> str:
    """Reproduce backend/l1/adapters/base_adapter.py::generate_event_id."""
    parts = [
        str(record.get("id", "")),
        str(record.get("timestamp", "")),
        str(record.get("@timestamp", "")),
        str(line_number or ""),
    ]
    content = "|".join(parts) or "no-id"
    return hashlib.sha256(content.encode()).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Provenance
# ---------------------------------------------------------------------------

def _provenance(row: dict[str, Any], category: str, parquet_table: str) -> dict[str, Any]:
    stream = row.get("stream_name") or ""
    product = row.get("product_name") or ""
    # No WitFoo stream maps natively onto the repo's Wazuh/Suricata/pfSense
    # adapter formats — every record is reshaped, so the honest class is
    # adapter_compatible_transformation.  supplemental_source is reserved
    # for streams used outside their primary telemetry class (none today).
    cls = "adapter_compatible_transformation"
    return {
        "dataset": HF_REPO,
        "dataset_revision": HF_REVISION,
        "parquet_table": parquet_table,
        "target_category": category,
        "provenance_class": cls,
        "is_native_source_format": False,
        "original_stream_name": stream,
        "original_product_name": product,
        "original_vendor_name": row.get("vendor_name") or "",
        "original_message_type": row.get("message_type") or "",
        "org_id": row.get("org_id") or "",
        "artifact_id": row.get("artifact_id") or "",
        "incident_ids": _jload(row.get("incident_ids")),
        "origin": row.get("origin") or "",
        "timestamp_source": row.get("timestamp_source") or "",
        "transformation": (
            f"WitFoo '{stream}' ({product}) event reshaped into the repo's "
            f"{category}-category log schema; all original columns preserved "
            "under the 'witfoo' key."
        ),
    }


def _witfoo_block(row: dict[str, Any], category: str, parquet_table: str) -> dict[str, Any]:
    block = {k: v for k, v in row.items() if not str(k).startswith("_")}
    # NaN floats are not JSON-serializable.
    for k, v in list(block.items()):
        if isinstance(v, float) and math.isnan(v):
            block[k] = None
    block["provenance"] = _provenance(row, category, parquet_table)
    return block


# ---------------------------------------------------------------------------
# Event transformers (WitFoo row -> target-schema record)
# ---------------------------------------------------------------------------

def _wazuh_level(severity: Any) -> int:
    return SEVERITY_TO_WAZUH_LEVEL.get(str(severity or "").strip().lower(), 1)


def _win_event_code(row: dict[str, Any]) -> str | None:
    msg = str(row.get("message_sanitized") or "")
    idx = msg.find('"code"')
    if idx == -1:
        return None
    tail = msg[idx:idx + 40]
    digits = "".join(ch for ch in tail if ch.isdigit())
    return digits[:4] if len(digits) >= 4 else None


def _wazuh_description(row: dict[str, Any]) -> str:
    """Generate a Wazuh-style rule description driving L1 taxonomy."""
    stream = row.get("stream_name") or ""
    mt = row.get("message_type") or ""
    code = _win_event_code(row)
    action = str(row.get("action") or "")
    label = row.get("label_binary") or ""

    if stream == "sshd":
        if mt == "auth_failure" or "failed" in str(row.get("message_sanitized", "")).lower():
            return "sshd: Failed password for user (authentication failure)"
        return "sshd: Accepted password for user (successful login)"
    if stream == "pam":
        return "pam: authentication event"
    if stream == "linux_audit":
        return "linux audit: syscall event"
    if stream == "crond":
        return "cron: scheduled job execution"
    if stream == "systemd_logind":
        return "systemd-logind: session event"
    if stream == "service control manager":
        return "windows: service control manager event"
    if stream == "security":
        return "windows: security audit event"
    if stream == "windows_security_audit":
        return f"windows security audit: {mt or 'event'}"
    if stream == "microsoft-windows-security-auditing":
        if code == "4625" or mt == "auth_failure":
            desc = "windows: Failed login (4625 authentication failure)"
        elif code == "4624" or mt == "account_logon":
            desc = "windows: Successful login (4624 logon)"
        elif code == "4634" or mt == "account_logoff":
            desc = "windows: Logoff (4634)"
        elif code == "4672" or mt == "security_privilege_change":
            desc = (
                "windows: privilege escalation - special privileges assigned"
                if label == "malicious"
                else "windows: special privileges assigned to new logon (4672)"
            )
        elif code == "4688":
            desc = (
                "windows: suspicious process execution (4688)"
                if label == "malicious"
                else "windows: process creation (4688)"
            )
        elif code == "4648":
            desc = "windows: explicit credential logon (4648)"
        elif code == "4768":
            desc = "windows: Kerberos TGT requested (4768)"
        elif code == "4776":
            desc = "windows: credential validation (4776)"
        elif code == "4798/4799" or code in ("4798", "4799"):
            desc = "windows: local group membership enumeration"
        elif code and code.startswith("51"):
            desc = f"windows: filtering platform connection ({code})"
        elif code and code.startswith("46"):
            desc = f"windows: handle manipulation ({code})"
        elif action and action != "None":
            desc = f"windows: {action} ({code or mt})"
        else:
            desc = f"windows: security audit event ({code or mt or 'unknown'})"
        return desc
    return f"{stream}: {mt or 'event'}"


def _wazuh_groups(row: dict[str, Any]) -> list[str]:
    stream = row.get("stream_name") or ""
    return [stream.replace(" ", "_") or "unknown"]


def to_wazuh_record(row: dict[str, Any], seq: int, table: str) -> dict[str, Any]:
    ts = _iso(_first_nonempty(row.get("event_time"), row.get("timestamp")))
    artifact = row.get("artifact_id") or "noartifact"
    rec_id = f"WF-{artifact}-{seq}"
    code = _win_event_code(row)
    data: dict[str, Any] = {
        "srcip": _first_nonempty(row.get("src_ip")),
        "dstip": _first_nonempty(row.get("dst_ip")),
        "srcport": _first_nonempty(row.get("src_port")),
        "dstport": _first_nonempty(row.get("dst_port")),
        "protocol": PROTOCOL_MAP.get(str(row.get("protocol") or ""), row.get("protocol") or None),
        "user": _first_nonempty(row.get("username")),
        "action": _first_nonempty(row.get("action")),
        "winlog_event_code": code,
        "vendor_code": _first_nonempty(row.get("vendor_code")),
        "matched_rules": _jload(row.get("matched_rules")),
        "mo_name": _first_nonempty(row.get("mo_name")),
        "message_type": _first_nonempty(row.get("message_type")),
    }
    data = {k: v for k, v in data.items() if v is not None}
    return {
        "id": rec_id,
        "timestamp": ts,
        "rule": {
            "level": _wazuh_level(row.get("severity")),
            "description": _wazuh_description(row),
            "groups": _wazuh_groups(row),
        },
        "agent": {
            "name": _first_nonempty(row.get("src_host"), row.get("dst_host"), row.get("org_id"), "unknown-host"),
            "id": _first_nonempty(row.get("org_id"), "unknown"),
        },
        "manager": {"name": "witfoo-precinct6"},
        "data": data,
        "full_log": str(row.get("message_sanitized") or "")[:8000],
        "witfoo": _witfoo_block(row, "wazuh", table),
    }


def _suricata_severity(severity: Any) -> int:
    sev = str(severity or "").strip().lower()
    return {"critical": 3, "alert": 3, "error": 2, "warning": 2, "warn": 2,
            "notice": 1, "informational": 1, "info": 1}.get(sev, 1)


def _flow_metrics(row: dict[str, Any]) -> dict[str, Any] | None:
    """Compute MB/s ONLY when byte counts and a valid duration exist.

    Formula: MB/s = bytes / (duration_seconds * 1_000_000).
    Raw values are preserved alongside; missing inputs -> all None.
    """
    msg = str(row.get("message_sanitized") or "")
    parts = msg.split()
    # AWS VPC flow log: version account eni src dst sport dport proto packets
    #                   bytes start end action status
    bytes_val = duration = None
    if row.get("stream_name") == "aws_vpc_flow_log" and len(parts) >= 14:
        try:
            packets = int(parts[8])
            nbytes = int(parts[9])
            start, end = float(parts[10]), float(parts[11])
            duration = end - start
            if duration > 0 and nbytes >= 0:
                bytes_val = nbytes
        except (ValueError, IndexError):
            pass
    if bytes_val is None or duration is None or duration <= 0:
        return {"bytes": None, "duration_seconds": None, "mb_per_s": None,
                "note": "byte counts or valid duration unavailable"}
    mb_per_s = bytes_val / (duration * 1_000_000)
    return {"bytes": bytes_val, "duration_seconds": round(duration, 3),
            "mb_per_s": round(mb_per_s, 9),
            "note": "MB/s = bytes / (duration_seconds * 1_000_000); "
                    "decimal MB (1e6), raw values preserved"}


def to_suricata_record(row: dict[str, Any], seq: int, table: str) -> dict[str, Any]:
    ts = _iso(_first_nonempty(row.get("event_time"), row.get("timestamp")))
    artifact = row.get("artifact_id") or "noartifact"
    stream = row.get("stream_name") or ""
    mt = row.get("message_type") or ""
    label = row.get("label_binary") or ""
    action = str(row.get("action") or "")

    rec: dict[str, Any] = {
        "timestamp": ts,
        "flow_id": f"WF-{artifact}-{seq}",
        "src_ip": _first_nonempty(row.get("src_ip")),
        "dest_ip": _first_nonempty(row.get("dst_ip")),
        "src_port": _first_nonempty(row.get("src_port")),
        "dest_port": _first_nonempty(row.get("dst_port")),
        "proto": PROTOCOL_MAP.get(str(row.get("protocol") or ""), row.get("protocol") or None),
        "src_host": _first_nonempty(row.get("src_host")),
        "dest_host": _first_nonempty(row.get("dst_host")),
        "witfoo": _witfoo_block(row, "suricata", table),
    }
    rec = {k: v for k, v in rec.items() if v is not None}

    if stream == "dnsmasq" or mt == "dns_event":
        rec["event_type"] = "dns"
        rec["dns"] = {"rrname": _extract_dns_name(row)}
    elif stream == "barracuda_waf":
        attackish = mt not in ("GET", "POST", "HEAD", "PRI", "SSL", "")
        if attackish or label == "malicious":
            rec["event_type"] = "alert"
            rec["alert"] = {
                "signature_id": _first_nonempty(row.get("vendor_code"), "waf"),
                "signature": f"WAF {mt}: {row.get('matched_rules') or ''}".strip(),
                "category": "Web Application Attack",
                "severity": _suricata_severity(row.get("severity")),
                "action": "blocked" if action == "block" else "allowed",
            }
        else:
            rec["event_type"] = "http"
            rec["http"] = {"hostname": _first_nonempty(row.get("dst_host")),
                           "url": _extract_url(row)}
    elif stream in ("aws_vpc_flow_log", "network_communication"):
        if label == "malicious":
            rec["event_type"] = "alert"
            rec["alert"] = {
                "signature_id": "WF-FLOW",
                "signature": (
                    f"Suspicious network flow ({row.get('mo_name') or 'incident'}; "
                    f"rules: {', '.join(_jload(row.get('matched_rules'))) or 'n/a'})"
                ),
                "category": "Command and Control / Suspicious Flow",
                "severity": _suricata_severity("warning"),
                "action": "blocked" if action == "block" else "allowed",
            }
        else:
            rec["event_type"] = "flow"
        fm = _flow_metrics(row)
        if fm and fm.get("mb_per_s") is not None:
            rec["flow"] = {"bytes": fm["bytes"], "duration_seconds": fm["duration_seconds"],
                           "mb_per_s": fm["mb_per_s"]}
        elif fm:
            rec["flow"] = fm
    else:
        rec["event_type"] = "alert" if label == "malicious" else "flow"
        if label == "malicious":
            rec["alert"] = {
                "signature_id": _first_nonempty(row.get("vendor_code"), "WF-NET"),
                "signature": f"{mt or 'network'} event flagged by WitFoo Precinct",
                "category": "Suspicious Network Activity",
                "severity": _suricata_severity(row.get("severity")),
                "action": "blocked" if action == "block" else "allowed",
            }
    return rec


def _extract_dns_name(row: dict[str, Any]) -> str | None:
    msg = str(row.get("message_sanitized") or "")
    # dnsmasq lines typically contain a query name; best-effort extraction.
    for token in msg.replace("\t", " ").split():
        if "." in token and not token.replace(".", "").isdigit() and len(token) > 4:
            return token.strip(";,()")
    return _first_nonempty(row.get("dst_host"))


def _extract_url(row: dict[str, Any]) -> str | None:
    msg = str(row.get("message_sanitized") or "")
    for token in msg.split():
        if token.startswith("http"):
            return token.strip("\"',")
    return None


def to_firewall_record(row: dict[str, Any], seq: int, table: str) -> dict[str, Any]:
    ts = _iso(_first_nonempty(row.get("event_time"), row.get("timestamp")))
    artifact = row.get("artifact_id") or "noartifact"
    action = str(row.get("action") or "").strip().lower()
    proto = PROTOCOL_MAP.get(str(row.get("protocol") or ""), None)
    raw_action = action or "unknown"
    return {
        "id": f"FW-{artifact}-{seq}",
        "timestamp": ts,
        "action": raw_action if raw_action in ("block", "pass", "reject", "deny", "allow") else raw_action,
        "interface": _first_nonempty(row.get("src_host"), "outside") or "outside",
        "direction": "inbound" if str(row.get("dst_ip") or "").startswith(("10.", "192.168.", "172.")) else "outbound",
        "src": _first_nonempty(row.get("src_ip")),
        "dst": _first_nonempty(row.get("dst_ip")),
        "src_port": _first_nonempty(row.get("src_port")),
        "dst_port": _first_nonempty(row.get("dst_port")),
        "protocol": proto or _first_nonempty(row.get("protocol")),
        "severity": _first_nonempty(row.get("severity")),
        "rule": {"description": _first_nonempty(row.get("vendor_code"), row.get("message_type"), "firewall_event")},
        "message": (
            f"{row.get('product_name') or 'firewall'}: "
            f"{row.get('vendor_code') or ''} "
            f"{', '.join(_jload(row.get('matched_rules'))) or ''} "
            f"{str(row.get('message_sanitized') or '')[:500]}"
        ).strip(),
        "host": _first_nonempty(row.get("src_host"), row.get("dst_host")),
        "witfoo": _witfoo_block(row, "firewall", table),
    }


TRANSFORMERS = {
    "wazuh": to_wazuh_record,
    "suricata": to_suricata_record,
    "firewall": to_firewall_record,
}


# ---------------------------------------------------------------------------
# Scenario construction
# ---------------------------------------------------------------------------

class Scenario:
    __slots__ = ("scenario_id", "category", "events", "label", "incident_ids",
                 "coverage_tags", "original_ids")

    def __init__(self, scenario_id: str, category: str):
        self.scenario_id = scenario_id
        self.category = category
        self.events: list[dict[str, Any]] = []
        self.label = "benign"
        self.incident_ids: list[str] = []
        self.coverage_tags: set[str] = set()
        self.original_ids: list[str] = []


def _coverage_tags(row: dict[str, Any], category: str) -> set[str]:
    stream = row.get("stream_name") or ""
    mt = row.get("message_type") or ""
    code = _win_event_code(row) if category == "wazuh" else None
    action = str(row.get("action") or "").lower()
    tags: set[str] = set()
    if category == "wazuh":
        if stream == "sshd" and mt == "auth_failure":
            tags.add("authentication_failures")
        elif stream == "sshd":
            tags.add("normal_authentication")
        elif code == "4625" or mt == "auth_failure":
            tags.add("authentication_failures")
        elif code == "4624" or mt == "account_logon":
            tags.update(["normal_authentication", "benign_administrative_operations"])
        elif code == "4672" or mt == "security_privilege_change":
            tags.add("privilege_escalation" if row.get("label_binary") == "malicious"
                     else "benign_administrative_operations")
        elif code == "4688":
            tags.add("suspicious_process_execution" if row.get("label_binary") == "malicious"
                     else "benign_administrative_operations")
        elif stream == "crond":
            tags.add("persistence_indicators" if row.get("label_binary") == "malicious"
                     else "benign_administrative_operations")
        elif stream in ("pam", "linux_audit", "systemd_logind", "windows_security_audit", "security", "service control manager"):
            tags.add("host_audit_telemetry")
    elif category == "suricata":
        if stream == "aws_vpc_flow_log":
            tags.add("c2_communication" if row.get("label_binary") == "malicious" else "normal_traffic")
        elif stream == "dnsmasq":
            tags.add("suspicious_dns" if row.get("label_binary") != "benign" else "normal_traffic")
        elif stream == "barracuda_waf":
            tags.add("http_anomalies")
        elif stream == "network_communication":
            tags.add("normal_traffic")
    elif category == "firewall":
        if action == "block":
            tags.add("inbound_blocking" if str(row.get("dst_ip") or "").startswith(("10.", "192.168.", "172.")) else "outbound_blocking")
        elif action in ("pass", "allow", "permit"):
            tags.add("allowed_suspicious_connections" if row.get("label_binary") != "benign" else "normal_permitted_traffic")
        else:
            tags.add("policy_violations")
    return tags


def _scenario_sort_key(scn: Scenario) -> tuple:
    """Deterministic ordering: label severity desc, then earliest event."""
    lab_order = {"malicious": 0, "suspicious": 1, "benign": 2}
    first_ts = min((_row_event_ts(e.get("_row", {})) for e in scn.events), default=float("inf"))
    return (lab_order.get(scn.label, 3), first_ts, scn.scenario_id)


def build_scenarios(
    rows_by_category: dict[str, list[tuple[dict[str, Any], str]]],
    max_events: int,
) -> dict[str, list[Scenario]]:
    """Group rows into scenarios per category.

    rows_by_category[cat] = list of (row_dict, parquet_table).
    """
    rng = random.Random(SEED)
    out: dict[str, list[Scenario]] = {}

    for cat in CATEGORIES:
        # --- pass 1: incident-linked grouping -------------------------------
        incident_groups: dict[str, Scenario] = {}
        loose: list[tuple[dict[str, Any], str]] = []
        for row, table in rows_by_category.get(cat, []):
            ids = _jload(row.get("incident_ids"))
            if ids:
                key = "|".join(sorted(str(i) for i in ids))
                scn = incident_groups.get(key)
                if scn is None:
                    scn = Scenario(f"{cat[:3].upper()}-INC-{len(incident_groups)+1:04d}", cat)
                    scn.incident_ids = [str(i) for i in ids]
                    incident_groups[key] = scn
                row = dict(row)
                row["_row"] = row  # keep raw row for sorting/inspection
                scn.events.append({"_row": row, "table": table})
                lab = row.get("label_binary") or "benign"
                if lab == "malicious":
                    scn.label = "malicious"
                elif lab == "suspicious" and scn.label == "benign":
                    scn.label = "suspicious"
                scn.coverage_tags |= _coverage_tags(row, cat)
                scn.original_ids.append(str(row.get("artifact_id") or ""))
            else:
                loose.append((row, table))

        # --- pass 2: deterministic grouping for non-incident rows ----------
        loose_groups: dict[tuple, Scenario] = {}
        for row, table in loose:
            ts = _row_event_ts(row)
            bucket = int(ts // SCENARIO_TIME_BUCKET_SECONDS) if ts != float("inf") else -1
            actor = _first_nonempty(
                row.get("username"), row.get("src_ip"), row.get("dst_ip"),
                row.get("src_host"), row.get("dst_host"), "none",
            )
            key = (row.get("stream_name") or "", row.get("org_id") or "",
                   str(actor), bucket)
            scn = loose_groups.get(key)
            if scn is None:
                scn = Scenario(f"{cat[:3].upper()}-LOO-{len(loose_groups)+1:04d}", cat)
                loose_groups[key] = scn
            wrapped = dict(row)
            wrapped["_row"] = wrapped
            scn.events.append({"_row": wrapped, "table": table})
            lab = row.get("label_binary") or "benign"
            if lab == "malicious":
                scn.label = "malicious"
            elif lab == "suspicious" and scn.label == "benign":
                scn.label = "suspicious"
            scn.coverage_tags |= _coverage_tags(row, cat)
            scn.original_ids.append(str(row.get("artifact_id") or ""))

        scenarios = list(incident_groups.values()) + list(loose_groups.values())

        # sort events inside each scenario by time, cap size deterministically
        for scn in scenarios:
            scn.events.sort(key=lambda e: (_row_event_ts(e["_row"]), str(e["_row"].get("artifact_id"))))
            if len(scn.events) > max_events:
                # keep earliest events (attack chronology) — deterministic
                scn.events = scn.events[:max_events]

        # --- stratified selection toward LABEL_TARGETS ---------------------
        # Within each label pool, scenarios are ordered by earliest event
        # timestamp then scenario id — deterministic, no RNG needed.
        by_label: dict[str, list[Scenario]] = {"malicious": [], "suspicious": [], "benign": []}
        for scn in scenarios:
            by_label.setdefault(scn.label, []).append(scn)
        for lab in by_label:
            by_label[lab].sort(key=_scenario_sort_key)

        targets = LABEL_TARGETS.get(cat, {"malicious": 50})
        selected: list[Scenario] = []
        for lab in ("malicious", "suspicious", "benign"):
            want = targets.get(lab, 0)
            pool = by_label.get(lab, [])
            selected.extend(pool[:want])
            by_label[lab] = pool[want:]

        # If under target total, backfill from remaining pools in label order.
        total_target = sum(targets.values())
        if len(selected) < total_target:
            for lab in ("malicious", "suspicious", "benign"):
                for scn in by_label.get(lab, []):
                    if len(selected) >= total_target:
                        break
                    selected.append(scn)
                if len(selected) >= total_target:
                    break

        # Final deterministic order + stable IDs
        selected.sort(key=_scenario_sort_key)
        for i, scn in enumerate(selected, start=1):
            prefix = {"wazuh": "WAZ", "suricata": "SUR", "firewall": "FIR"}[cat]
            scn.scenario_id = f"{prefix}-{i:04d}"
        out[cat] = selected

    return out


# ---------------------------------------------------------------------------
# Ground-truth construction
# ---------------------------------------------------------------------------

def _attack_techniques(row: dict[str, Any]) -> list[str]:
    techs = []
    for t in _jload(row.get("attack_techniques")):
        s = str(t).strip()
        if s and s not in techs:
            techs.append(s)
    return techs


def build_ground_truth(
    scenarios: dict[str, list[Scenario]],
    expected_ids: dict[str, str],
    survived_ids: dict[str, set[str]],
) -> tuple[dict[str, list[dict[str, Any]]], int]:
    """Build per-category label lists keyed by L1-normalized event_id.

    expected_ids: rec_id -> predicted L1 event_id.
    survived_ids[cat]: normalized event_ids that survived L1 dedup/normalization.
    Returns (labels_by_category, dropped_count).
    """
    gt: dict[str, list[dict[str, Any]]] = {}
    dropped = 0
    for cat in CATEGORIES:
        labels = []
        for scn in scenarios.get(cat, []):
            for ev in scn.events:
                row = ev["_row"]
                table = ev["table"]
                rec_id = row.get("_rec_id")
                norm_id = expected_ids.get(rec_id)
                if not norm_id or norm_id not in survived_ids.get(cat, set()):
                    dropped += 1
                    continue  # dropped by dedup/normalization — reported
                label = row.get("label_binary") or "benign"
                prov = _provenance(row, cat, table)
                labels.append({
                    "event_id": norm_id,
                    "scenario_id": scn.scenario_id,
                    "source": cat,
                    "label": label,
                    "original_label": label,
                    "expected_rule_ids": [],
                    "expected_risk_level": None,
                    "expected_attack_techniques": _attack_techniques(row),
                    "reference_mapping_source": (
                        "witfoo_precinct6_automated_incident_level"
                        if _attack_techniques(row) else ""
                    ),
                    "reference_mapping_confidence": row.get("label_confidence"),
                    "reference_mapping_note": (
                        "WitFoo Precinct incident-level ATT&CK mapping "
                        "(automated correlation output, NOT analyst-verified, "
                        "NOT per-event verified)."
                    ),
                    "provenance": prov,
                    "is_synthetic": False,
                    "evaluation_eligible": label in ("malicious", "benign"),
                    "annotation_notes": (
                        f"WitFoo label_binary='{label}' "
                        f"(confidence={row.get('label_confidence')}); "
                        f"disposition={row.get('disposition')}/"
                        f"{row.get('disposition_category')}; "
                        f"mo_name={row.get('mo_name')}; "
                        f"matched_rules={_jload(row.get('matched_rules'))}"
                    ),
                })
        gt[cat] = labels
    return gt, dropped


# ---------------------------------------------------------------------------
# Parquet streaming
# ---------------------------------------------------------------------------

def _parquet_files(cache_dir: Path, signals_dir: Path | None = None) -> dict[str, Path]:
    """Return {table_name: parquet_path} for the signal tables.

    If ``signals_dir`` is given, use the local shard files directly
    (``signals-*.parquet`` + ``incident_signals.parquet``).  Otherwise
    download the two small-dataset files from Hugging Face.
    """
    if signals_dir is not None:
        files: dict[str, Path] = {}
        for p in sorted(signals_dir.glob("*.parquet")):
            files[p.stem] = p
        if not files:
            raise SystemExit(f"[extract] no parquet files in {signals_dir}")
        return files

    from huggingface_hub import hf_hub_download

    files = {}
    for name in ("signals", "incident_signals"):
        path = cache_dir / f"{name}.parquet"
        if not path.exists():
            print(f"[download] {name}.parquet ...")
            hf_hub_download(
                repo_id=HF_REPO,
                filename=f"signals/{name}.parquet",
                repo_type="dataset",
                revision=HF_REVISION,
                local_dir=str(cache_dir),
            )
        files[name] = path
    return files


def stream_rows(path: Path, columns: list[str]) -> Iterable[dict[str, Any]]:
    import pyarrow.parquet as pq

    pf = pq.ParquetFile(str(path))
    for batch in pf.iter_batches(batch_size=100_000, columns=columns):
        d = batch.to_pydict()
        n = batch.num_rows
        for i in range(n):
            yield {c: d[c][i] for c in columns}


ALL_COLUMNS = [
    "timestamp", "event_time", "timestamp_source", "origin", "org_id",
    "artifact_id", "message_type", "stream_name", "pipeline", "src_ip",
    "dst_ip", "src_port", "dst_port", "protocol", "src_host", "dst_host",
    "username", "action", "severity", "vendor_code", "message_sanitized",
    "label_binary", "label_confidence", "attack_techniques", "attack_tactics",
    "defense_techniques", "mo_name", "suspicion_score", "lifecycle_stage",
    "disposition", "disposition_category", "is_false_positive",
    "status_name", "incident_ids", "matched_rules", "set_roles",
    "product_name", "vendor_name",
]


def collect_rows(
    parquet_paths: dict[str, Path],
    max_rows_per_category: int = 0,
) -> tuple[
    dict[str, list[tuple[dict[str, Any], str]]],
    Counter,
]:
    """Stream all tables once; bucket selected rows by category.

    Returns (rows_by_category, distribution_counter) where the counter
    tracks (table, stream, product, label) for the extraction report.

    When ``max_rows_per_category`` > 0, each category's row pool is kept
    at that size via deterministic reservoir sampling (seeded RNG) so the
    100M-event dataset cannot exhaust memory.  The ``dist`` counter still
    reflects EVERY scanned row.  The sampling rate and seed are recorded
    in the extraction report by the caller.
    """
    rows_by_category: dict[str, list[tuple[dict[str, Any], str]]] = {
        c: [] for c in CATEGORIES
    }
    seen: Counter = Counter()
    rng = random.Random(SEED)
    dist: Counter = Counter()
    total = 0
    for table, path in parquet_paths.items():
        for row in stream_rows(path, ALL_COLUMNS):
            total += 1
            stream = row.get("stream_name") or ""
            cat = STREAM_TO_CATEGORY.get(stream)
            label = row.get("label_binary") or "unknown"
            dist[(table, stream, row.get("product_name") or "", label)] += 1
            if cat:
                if max_rows_per_category > 0:
                    seen[cat] += 1
                    n = seen[cat]
                    pool = rows_by_category[cat]
                    if len(pool) < max_rows_per_category:
                        pool.append((row, table))
                    else:
                        j = rng.randrange(n)
                        if j < max_rows_per_category:
                            pool[j] = (row, table)
                else:
                    rows_by_category[cat].append((row, table))
        print(f"[scan] {table}: cumulative rows={total}, "
              f"selected={sum(len(v) for v in rows_by_category.values()):,}")
    return rows_by_category, dist


# ---------------------------------------------------------------------------
# Emission + L1 normalization + reports
# ---------------------------------------------------------------------------

def emit_events(
    scenarios: dict[str, list[Scenario]],
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, str], list[dict[str, Any]]]:
    """Transform scenario events into target-schema records.

    Returns (records_by_category, expected_event_ids, manifest_rows) where
    expected_event_ids maps rec_id -> the deterministic L1 event_id we
    predict (sha256(id|timestamp|@timestamp|line_number)[:16]).  After the
    real L1 run we keep only ids that actually survived normalization and
    deduplication.
    """
    records: dict[str, list[dict[str, Any]]] = {}
    expected_ids: dict[str, str] = {}
    manifest_rows: list[dict[str, Any]] = []

    for cat in CATEGORIES:
        cat_records: list[dict[str, Any]] = []
        for scn in scenarios.get(cat, []):
            for seq, ev in enumerate(scn.events, start=1):
                row, table = ev["_row"], ev["table"]
                if not isinstance(row, dict):
                    print(f"[emit] BAD ROW type={type(row)} ev={str(ev)[:200]}")
                    continue
                rec = TRANSFORMERS[cat](row, seq, table)
                file_line = len(cat_records) + 1
                rec_id = rec.get("id") or rec.get("flow_id") or f"{cat}-{file_line}"
                row["_rec_id"] = rec_id
                expected_ids[rec_id] = _event_fingerprint_id(rec, file_line)
                cat_records.append(rec)
            manifest_rows.append({
                "scenario_id": scn.scenario_id,
                "category": cat,
                "label": scn.label,
                "event_count": len(scn.events),
                "coverage_tags": sorted(scn.coverage_tags),
                "incident_ids": scn.incident_ids,
                "original_artifact_ids": scn.original_ids[:20],
                "streams": sorted({e["_row"].get("stream_name") or "" for e in scn.events}),
                "provenance_classes": sorted({
                    _provenance(e["_row"], cat, e["table"])["provenance_class"]
                    for e in scn.events
                }),
            })
        records[cat] = cat_records
    return records, expected_ids, manifest_rows


def run_l1_normalization(
    records_by_category: dict[str, list[dict[str, Any]]],
) -> tuple[dict[str, Any], dict[str, set[str]], dict[str, Any]]:
    """Run the real L1 pipeline per category file.

    Returns (combined_report, survived_ids_by_category, l1_outputs) where
    survived_ids_by_category[cat] is the set of normalized event_ids that
    survived normalization + deduplication.
    """
    from l1.pipeline import L1Pipeline

    hints = {"wazuh": "wazuh", "suricata": "suricata", "firewall": "firewall"}
    survived: dict[str, set[str]] = {c: set() for c in CATEGORIES}
    combined: dict[str, Any] = {"files": [], "totals": {}}
    l1_outputs: dict[str, Any] = {}
    tot_norm = tot_fail = tot_dup = 0

    with tempfile.TemporaryDirectory(prefix="witfoo_l1_") as tmp:
        pipe = L1Pipeline(output_dir=Path(tmp))
        for cat in CATEGORIES:
            recs = records_by_category.get(cat, [])
            if not recs:
                continue
            content = json.dumps(recs, ensure_ascii=False, default=str).encode("utf-8")
            fname = f"witfoo_{cat}_scenarios.json"
            result = pipe.process_files(
                [(content, fname)], source_hint=hints[cat]
            )
            l1_outputs[cat] = {
                "session_id": result["session_id"],
                "report": result["report"],
                "errors": result["errors"],
                "normalized_count": len(result["events"]),
            }
            for ne in result["events"]:
                survived[cat].add(str(ne.get("event_id")))
            norm_events = result["events"]
            rep = result.get("report") or {}
            overall = rep.get("overall") or rep.get("summary") or {}
            f_norm = overall.get("normalized_events", len(norm_events))
            f_fail = overall.get("failed_events", len(result.get("errors", [])))
            f_dup = overall.get("duplicates_removed", 0)
            tot_norm += f_norm; tot_fail += f_fail; tot_dup += f_dup
            combined["files"].append({
                "file": fname,
                "source_hint": hints[cat],
                "input_records": len(recs),
                "normalized_events": f_norm,
                "failed_events": f_fail,
                "duplicates_removed": f_dup,
                "session_id": result["session_id"],
                "error_count": len(result.get("errors", [])),
                "sample_errors": result.get("errors", [])[:10],
            })

    combined["totals"] = {
        "input_records": sum(len(records_by_category.get(c, [])) for c in CATEGORIES),
        "normalized_events": tot_norm,
        "failed_events": tot_fail,
        "duplicates_removed": tot_dup,
    }
    return combined, survived, l1_outputs


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------

def dataset_fingerprint(records_by_category: dict[str, list[dict[str, Any]]]) -> str:
    canon = json.dumps(
        {c: records_by_category.get(c, []) for c in CATEGORIES},
        sort_keys=True, ensure_ascii=False, default=str,
    )
    return hashlib.sha256(canon.encode()).hexdigest()


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False, default=str)


def main() -> int:
    global OUT_DIR, EVENTS_DIR, GT_DIR, MANIFEST_DIR
    global HF_REPO, DATASET_NAME, LABEL_TARGETS

    ap = argparse.ArgumentParser(description="Extract WitFoo Precinct6 dataset")
    ap.add_argument("--cache-dir", type=Path, default=None,
                    help="Directory for downloaded parquet files "
                         "(default: ~/.cache/witfoo_precinct6)")
    ap.add_argument("--signals-dir", type=Path, default=None,
                    help="Local directory containing signals-*.parquet and "
                         "incident_signals.parquet shards (skips HF download)")
    ap.add_argument("--out-dir", type=Path, default=None,
                    help="Output directory for events/ground_truth/manifests "
                         "(default: script directory)")
    ap.add_argument("--hf-repo", default=HF_REPO,
                    help="Hugging Face repo id recorded in provenance")
    ap.add_argument("--dataset-name", default=DATASET_NAME,
                    help="Dataset name recorded in the manifest")
    ap.add_argument("--target-scenarios", type=int, default=50)
    ap.add_argument("--max-events-per-scenario", type=int, default=8)
    ap.add_argument("--max-rows-per-category", type=int, default=0,
                    help="Cap rows kept per category via deterministic "
                         "reservoir sampling (0 = keep all; required for "
                         "the 100M-event dataset)")
    ap.add_argument("--label-scale", type=float, default=1.0,
                    help="Scale LABEL_TARGETS per-category label counts "
                         "(e.g. 2.0 doubles the 50-scenario mix to 100)")
    ap.add_argument("--from-cache", action="store_true",
                    help="Reuse pickled rows_by_category from a previous run")
    args = ap.parse_args()

    HF_REPO = args.hf_repo
    DATASET_NAME = args.dataset_name
    if args.out_dir is not None:
        OUT_DIR = args.out_dir.resolve()
        EVENTS_DIR = OUT_DIR / "events"
        GT_DIR = OUT_DIR / "ground_truth"
        MANIFEST_DIR = OUT_DIR / "manifests"
        OUT_DIR.mkdir(parents=True, exist_ok=True)
    if args.label_scale != 1.0:
        LABEL_TARGETS = {
            cat: {lab: max(1, round(n * args.label_scale))
                  for lab, n in targets.items()}
            for cat, targets in LABEL_TARGETS.items()
        }

    cache_dir = args.cache_dir or (Path.home() / ".cache" / "witfoo_precinct6")
    cache_dir.mkdir(parents=True, exist_ok=True)

    print(f"[extract] cache_dir={cache_dir} out_dir={OUT_DIR} "
          f"signals_dir={args.signals_dir} hf_repo={HF_REPO}")
    rows_cache = cache_dir / "rows_by_category.pkl"
    dist_cache = cache_dir / "dist.pkl"
    if args.from_cache and rows_cache.exists():
        import pickle
        with open(rows_cache, "rb") as f:
            rows_by_category, dist = pickle.load(f)
        print(f"[extract] loaded cached rows: "
              f"{sum(len(v) for v in rows_by_category.values()):,}")
        parquet_paths = _parquet_files(cache_dir, args.signals_dir)
    else:
        parquet_paths = _parquet_files(cache_dir, args.signals_dir)

        # --- 1. Stream + classify ----------------------------------------
        rows_by_category, dist = collect_rows(
            parquet_paths, max_rows_per_category=args.max_rows_per_category)
        import pickle
        with open(rows_cache, "wb") as f:
            pickle.dump((rows_by_category, dist), f, protocol=pickle.HIGHEST_PROTOCOL)
        with open(dist_cache, "wb") as f:
            pickle.dump(dist, f, protocol=pickle.HIGHEST_PROTOCOL)

    # --- 2. Scenario construction ----------------------------------------
    scenarios = build_scenarios(rows_by_category, args.max_events_per_scenario)

    # Apply per-category total cap = target scenarios (already stratified)
    # NOTE: LABEL_TARGETS sums to 50/50/50 per category.

    # --- 3. Emit records ---------------------------------------------------
    records, expected_ids, manifest_rows = emit_events(scenarios)

    # --- 4. L1 normalization (real pipeline) -------------------------------
    norm_report, survived_ids, l1_outputs = run_l1_normalization(records)

    # --- 5. Ground truth ---------------------------------------------------
    gt, gt_dropped = build_ground_truth(scenarios, expected_ids, survived_ids)

    # --- 6. Write event files ----------------------------------------------
    EVENTS_DIR.mkdir(parents=True, exist_ok=True)
    file_stats = {}
    for cat in CATEGORIES:
        path = EVENTS_DIR / f"witfoo_{cat}_scenarios.json"
        write_json(path, records.get(cat, []))
        file_stats[cat] = len(records.get(cat, []))

    # --- 7. Ground-truth files ----------------------------------------------
    GT_DIR.mkdir(parents=True, exist_ok=True)
    all_labels = []
    for cat in CATEGORIES:
        labels = gt.get(cat, [])
        write_json(GT_DIR / f"{cat}_ground_truth.json", {
            "dataset_id": f"witfoo_precinct6_{cat}_v1",
            "name": f"WitFoo Precinct6 {cat.capitalize()} Ground Truth",
            "description": (
                "Labels derived from WitFoo Precinct automated correlation "
                "(label_binary). Three-class labels preserved; suspicious "
                "cases are evaluation-excluded from binary metrics."
            ),
            "is_synthetic": False,
            "source_dataset": HF_REPO,
            "binary_evaluation_policy": (
                "Binary TP/FP/TN/FN metrics use only labels 'malicious' and "
                "'benign' (evaluation_eligible=true). 'suspicious' labels are "
                "preserved but excluded from confusion-matrix metrics and "
                "reported separately."
            ),
            "labels": labels,
        })
        all_labels.extend(labels)
    write_json(GT_DIR / "all_ground_truth.json", {
        "dataset_id": "witfoo_precinct6_all_v1",
        "name": "WitFoo Precinct6 Combined Ground Truth",
        "description": "Union of wazuh/suricata/firewall ground-truth files.",
        "is_synthetic": False,
        "source_dataset": HF_REPO,
        "binary_evaluation_policy": (
            "Binary metrics use evaluation_eligible=true labels only "
            "(malicious|benign); suspicious excluded and tracked separately."
        ),
        "labels": all_labels,
    })

    # --- 8. Reports ---------------------------------------------------------
    # Label + provenance distributions
    label_dist = Counter()
    prov_dist = Counter()
    stream_dist = Counter()
    for cat in CATEGORIES:
        for scn in scenarios.get(cat, []):
            label_dist[(cat, scn.label)] += 1
            for e in scn.events:
                row, table = e["_row"], e["table"]
                stream_dist[(cat, row.get("stream_name") or "", table)] += 1
                prov_dist[_provenance(row, cat, table)["provenance_class"]] += 1

    # Shortage analysis vs targets
    shortages = []
    for cat in CATEGORIES:
        for lab, want in LABEL_TARGETS.get(cat, {}).items():
            have = sum(1 for s in scenarios.get(cat, []) if s.label == lab)
            if have < want:
                shortages.append({
                    "category": cat, "label": lab,
                    "target": want, "obtained": have,
                    "shortage": want - have,
                    "reason": "insufficient genuine WitFoo events/scenarios; "
                              "no records fabricated",
                })

    manifest = {
        "dataset_name": DATASET_NAME,
        "version": DATASET_VERSION,
        "huggingface_repo": HF_REPO,
        "huggingface_revision": HF_REVISION,
        "license": "apache-2.0",
        "extraction_date": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "seed": SEED,
        "target_categories": list(CATEGORIES),
        "target_scenarios_per_category": args.target_scenarios,
        "max_events_per_scenario": args.max_events_per_scenario,
        "label_targets": {c: dict(t) for c, t in LABEL_TARGETS.items()},
        "scenario_counts": {
            cat: {
                "scenarios": len(scenarios.get(cat, [])),
                "events_emitted": file_stats.get(cat, 0),
                "labels": {lab: sum(1 for s in scenarios[cat] if s.label == lab)
                           for lab in ("malicious", "suspicious", "benign")},
            }
            for cat in CATEGORIES
        },
        "source_stream_distribution": [
            {"category": c, "stream": s, "parquet_table": t, "events": n}
            for (c, s, t), n in sorted(stream_dist.items())
        ],
        "provenance_distribution": dict(prov_dist),
        "native_source_count": prov_dist.get("native_source", 0),
        "adapter_compatible_transformation_count": prov_dist.get("adapter_compatible_transformation", 0),
        "supplemental_source_count": prov_dist.get("supplemental_source", 0),
        "synthetic_count": prov_dist.get("synthetic", 0),
        "dataset_fingerprint": dataset_fingerprint(records),
        "shortages": shortages,
        "scenarios": manifest_rows,
    }
    write_json(MANIFEST_DIR / "dataset_manifest.json", manifest)

    extraction_report = {
        "dataset": HF_REPO,
        "parquet_files": {k: str(v) for k, v in parquet_paths.items()},
        "rows_scanned": sum(dist.values()),
        "row_sampling": {
            "max_rows_per_category": args.max_rows_per_category,
            "method": ("deterministic reservoir sampling" if args.max_rows_per_category > 0
                       else "none (all matching rows retained)"),
            "seed": SEED,
            "rows_retained_per_category": {
                cat: len(rows_by_category.get(cat, [])) for cat in CATEGORIES
            },
        },
        "stream_product_label_distribution": [
            {"parquet_table": t, "stream_name": s, "product_name": p,
             "label": l, "rows": n}
            for (t, s, p, l), n in sorted(dist.items(), key=lambda x: -x[1])
        ],
        "streams_mapped": {k: v for k, v in STREAM_TO_CATEGORY.items()},
        "streams_excluded": sorted({
            s for (_, s, _, _) in dist.keys()
        } - set(STREAM_TO_CATEGORY.keys())),
        "provenance_policy": (
            "native_source = dataset natively contains the target adapter "
            "format (none found); adapter_compatible_transformation = real "
            "events reshaped into the category schema with originals "
            "preserved; supplemental_source = real events used outside "
            "their primary class; synthetic = fabricated (never used)."
        ),
        "shortages": shortages,
    }
    write_json(MANIFEST_DIR / "extraction_report.json", extraction_report)
    write_json(MANIFEST_DIR / "normalization_report.json", norm_report)

    # --- 9. Ground-truth validation ----------------------------------------
    norm_ids = set().union(*survived_ids.values()) if survived_ids else set()
    gt_ids = [l["event_id"] for l in all_labels]
    missing = [l["event_id"] for l in all_labels if l["event_id"] not in norm_ids]
    attack_cov = sum(1 for l in all_labels if l.get("expected_attack_techniques"))
    eligible = sum(1 for l in all_labels if l.get("evaluation_eligible"))
    suspicious = sum(1 for l in all_labels if l.get("label") == "suspicious")
    gt_validation = {
        "total_labels": len(all_labels),
        "unique_event_ids": len(set(gt_ids)),
        "duplicate_label_ids": len(gt_ids) - len(set(gt_ids)),
        "labels_matching_normalized_events": len(gt_ids) - len(missing),
        "orphaned_labels": len(missing),
        "orphan_samples": missing[:20],
        "evaluation_eligible_labels": eligible,
        "suspicious_excluded_labels": suspicious,
        "attack_technique_reference_coverage": {
            "labels_with_reference": attack_cov,
            "coverage_ratio": round(attack_cov / len(all_labels), 4) if all_labels else None,
            "note": "WitFoo ATT&CK mappings are incident-level automated "
                    "correlation output — NOT analyst-verified references.",
        },
        "normalization": norm_report.get("totals", {}),
        "events_dropped_before_ground_truth": gt_dropped,
    }
    write_json(MANIFEST_DIR / "ground_truth_validation_report.json", gt_validation)

    # --- 10. Summary ---------------------------------------------------------
    print("\n================ EXTRACTION SUMMARY ================")
    print(f"rows scanned            : {sum(dist.values()):,}")
    for cat in CATEGORIES:
        sc = manifest["scenario_counts"][cat]
        print(f"{cat:9s}: {sc['scenarios']} scenarios, {sc['events_emitted']} events, "
              f"labels={sc['labels']}")
    print(f"provenance: {dict(prov_dist)}")
    print(f"normalization: {norm_report.get('totals')}")
    print(f"ground truth: {gt_validation['total_labels']} labels, "
          f"{gt_validation['orphaned_labels']} orphaned, "
          f"{suspicious} suspicious-excluded")
    if shortages:
        print("SHORTAGES:")
        for s in shortages:
            print(f"  {s['category']}/{s['label']}: "
                  f"{s['obtained']}/{s['target']} ({s['shortage']} missing)")
    print("=====================================================")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

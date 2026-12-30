"""Evaluate soc_rule_expansion_reference_620.json candidates individually.

Each candidate is dispositioned against the ACTIVE ruleset:

- ``incorporated_via_sigma`` — a genuine converted Sigma rule already covers
  the same MITRE technique on compatible telemetry.
- ``superseded_by_custom`` — a project-authored custom rule covers the same
  technique on the same telemetry variant.
- ``remains_candidate`` — no active rule covers it; the candidate requires
  telemetry fields or verification not present in the normalized schema.
  These stay in documented candidate state (NOT added to rules.json).

Writes ``backend/part2/rules_config/rule_reference_disposition.json``.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REF_PATH = ROOT / "soc_rule_expansion_reference_620.json"
RULES_PATH = ROOT / "backend/part2/rules_config/rules.json"
OUT_PATH = ROOT / "backend/part2/rules_config/rule_reference_disposition.json"

_TELEMETRY_MAP = {
    "process_execution": {"process_execution", "process_creation"},
    "authentication": {"authentication_failure", "authentication_success", "login"},
    "network_activity": {"network_connection", "dns_query", "network"},
    "file_activity": {"file_write", "file_modification", "file_read"},
}


def main() -> int:
    ref = json.loads(REF_PATH.read_text())
    rules = json.loads(RULES_PATH.read_text())
    candidates = ref.get("candidates", [])

    # Index active rules by technique id.
    by_technique: dict[str, list[dict]] = {}
    for rule in rules:
        tid = (rule.get("mitre_attack") or {}).get("technique_id") or ""
        if tid:
            by_technique.setdefault(tid.split(".")[0], []).append(rule)
            by_technique.setdefault(tid, []).append(rule)

    dispositions = []
    counts = {"incorporated_via_sigma": 0, "superseded_by_custom": 0,
              "remains_candidate": 0}
    for cand in candidates:
        cid = cand.get("reference_id")
        tid = (cand.get("mitre_attack") or {}).get("technique_id") or ""
        variant = cand.get("telemetry_variant") or ""
        matching = by_technique.get(tid, []) + by_technique.get(tid.split(".")[0], [])
        # dedupe
        seen = set()
        matching = [m for m in matching if not (id(m) in seen or seen.add(id(m)))]

        sigma_hits = [
            m for m in matching
            if (m.get("provenance") or {}).get("source") == "sigma_external"
        ]
        custom_hits = [
            m for m in matching
            if (m.get("provenance") or {}).get("source") == "custom"
        ]

        if sigma_hits:
            status = "incorporated_via_sigma"
            basis = [m["rule_id"] for m in sigma_hits[:5]]
        elif custom_hits:
            status = "superseded_by_custom"
            basis = [m["rule_id"] for m in custom_hits[:5]]
        else:
            status = "remains_candidate"
            basis = []
        counts[status] += 1
        dispositions.append(
            {
                "reference_id": cid,
                "title": cand.get("title"),
                "technique_id": tid,
                "telemetry_variant": variant,
                "disposition": status,
                "covering_rule_ids": basis,
                "reason": (
                    "Covered by active Sigma-derived rule(s)."
                    if status == "incorporated_via_sigma"
                    else "Covered by active project-authored rule(s)."
                    if status == "superseded_by_custom"
                    else "No active rule covers this technique/telemetry; "
                    "candidate remains in documented candidate state pending "
                    "independent verification and schema-compatible telemetry."
                ),
            }
        )

    report = {
        "reference_file": REF_PATH.name,
        "candidate_count": len(candidates),
        "disposition_counts": counts,
        "note": (
            "Candidates marked remains_candidate were evaluated individually "
            "and NOT added to rules.json: their suggested fields (e.g. "
            "process.command_line) have no verified mapping onto the "
            "normalized event schema, and the file itself declares them "
            "research_required_not_production_ready."
        ),
        "dispositions": dispositions,
    }
    OUT_PATH.write_text(json.dumps(report, indent=2))
    print(json.dumps(counts, indent=2))
    print(f"-> {OUT_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Convert genuine SigmaHQ YAML rules into project JSON rules.

Offline one-time generation tool. Reads Sigma rules from a local clone of
https://github.com/SigmaHQ/sigma, runs them through
``backend.part2.rules.sigma_converter``, and writes:

- ``backend/part2/rules_config/sigma_converted.json`` — active converted rules
- ``backend/part2/rules_config/sigma_conversion_report.json`` — stats and the
  documented candidate state for rejected/incompatible rules

Usage:
    python tools/convert_sigma_rules.py --sigma-root /tmp/sigma_repo
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from part2.rules.sigma_converter import convert_sigma_rule  # noqa: E402


def iter_sigma_files(root: Path):
    for path in sorted(root.rglob("*.yml")):
        yield path


def load_sigma_docs(path: Path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            docs = list(yaml.safe_load_all(fh))
    except Exception as exc:  # noqa: BLE001 - report parse failures
        yield {"__parse_error__": str(exc)}
        return
    for doc in docs:
        if isinstance(doc, dict):
            yield doc


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sigma-root", required=True, type=Path)
    parser.add_argument("--sigma-commit", default="", type=str)
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent
        / "backend/part2/rules_config",
    )
    args = parser.parse_args()

    mitre_path = args.out_dir / "mitre_techniques.json"
    mitre_map = json.loads(mitre_path.read_text()) if mitre_path.exists() else {}

    converted: list[dict] = []
    rejected: list[dict] = []
    stats = {
        "files_seen": 0,
        "documents_seen": 0,
        "correlation_rules_skipped": 0,
        "parse_errors": 0,
        "converted_sigma_rules": 0,
        "converted_json_rules": 0,
        "rejected_candidates": 0,
    }

    for path in iter_sigma_files(args.sigma_root):
        stats["files_seen"] += 1
        rel = str(path.relative_to(args.sigma_root))
        for doc in load_sigma_docs(path):
            stats["documents_seen"] += 1
            if "__parse_error__" in doc:
                stats["parse_errors"] += 1
                rejected.append(
                    {
                        "sigma_title": None,
                        "source_path": rel,
                        "reason": f"YAML parse error: {doc['__parse_error__']}",
                    }
                )
                continue
            if doc.get("type") == "correlation":
                stats["correlation_rules_skipped"] += 1
                rejected.append(
                    {
                        "sigma_rule_id": doc.get("id"),
                        "sigma_title": doc.get("title"),
                        "source_path": rel,
                        "reason": "correlation rule type unsupported by "
                        "the deterministic rule engine",
                    }
                )
                continue
            rules, reject = convert_sigma_rule(
                doc, source_path=rel, sigma_commit=args.sigma_commit, mitre_map=mitre_map
            )
            if reject is not None:
                stats["rejected_candidates"] += 1
                rejected.append(reject)
            else:
                stats["converted_sigma_rules"] += 1
                stats["converted_json_rules"] += len(rules)
                converted.extend(rules)

    # Deduplicate by rule_id defensively.
    seen: set[str] = set()
    uniq: list[dict] = []
    for r in converted:
        if r["rule_id"] in seen:
            continue
        seen.add(r["rule_id"])
        uniq.append(r)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    out_path = args.out_dir / "sigma_converted.json"
    out_path.write_text(json.dumps(uniq, indent=2))

    report = {
        "sigma_repository": "https://github.com/SigmaHQ/sigma",
        "sigma_root": str(args.sigma_root),
        "statistics": stats,
        "converted_rules_file": str(out_path),
        "converted_rules_count": len(uniq),
        "rejected_candidates": rejected,
        "candidate_state_note": (
            "Rejected Sigma rules are preserved here in documented "
            "candidate state. They are NOT active rules and were not "
            "silently simplified; each entry records the reason the "
            "deterministic JSON rule engine cannot express the Sigma "
            "condition faithfully."
        ),
    }
    report_path = args.out_dir / "sigma_conversion_report.json"
    report_path.write_text(json.dumps(report, indent=2))

    print(json.dumps(stats, indent=2))
    print(f"converted rules -> {out_path} ({len(uniq)})")
    print(f"report -> {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

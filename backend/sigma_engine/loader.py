"""Sigma YAML rule loader: discovery, parsing, validation, indexing.

Rules are parsed **once** (at startup warm-up, first use, or an explicit
reload) and cached in memory with an index by log-source product, so
event processing never re-reads or re-parses YAML.  A rule file that
fails to parse or validate is recorded in ``errors`` and skipped —
other rules still load, and the application is unaffected.

PyYAML is used when available (it is already present in the project
virtual environments as a transitive dependency).  If it is missing,
loading degrades to "no rules" with an explicit status instead of
crashing; nothing is installed by this code.

Supported-subset note: this loader deliberately does **not** claim full
Sigma specification support.  Rules using unsupported features
(correlations, condition pipes, ``near``, base64/utf16/windash-style
modifiers, ...) are loaded with ``supported=False`` and a recorded
reason, and are never treated as matches.
"""

from __future__ import annotations

import hashlib
import logging
import re
from pathlib import Path
from typing import Any

from sigma_engine import conditions as cond
from sigma_engine.config import SIGMA_RULES_DIR

logger = logging.getLogger(__name__)

SUPPORTED_MODIFIERS = {
    "contains",
    "startswith",
    "endswith",
    "gt",
    "gte",
    "lt",
    "lte",
    "re",
    "exists",
    "all",
}

_LEVELS = {"informational", "low", "medium", "high", "critical"}

# logsource product -> normalized event source_platform values it applies to.
PRODUCT_ALIASES: dict[str, set[str]] = {
    "windows": {"windows", "wazuh"},
    "linux": {"linux", "unix", "wazuh"},
    "macos": {"macos", "wazuh"},
    "network": {"network", "suricata", "firewall"},
    "cloud": {"cloud", "aws", "azure", "gcp"},
}

try:
    import yaml  # type: ignore[import-not-found]

    YAML_AVAILABLE = True
except Exception:  # pragma: no cover - depends on environment
    yaml = None  # type: ignore[assignment]
    YAML_AVAILABLE = False


def _generated_id(rel_path: str, title: str) -> str:
    digest = hashlib.sha256(f"{rel_path}:{title}".encode()).hexdigest()
    return (
        f"{digest[:8]}-{digest[8:12]}-{digest[12:16]}-"
        f"{digest[16:20]}-{digest[20:32]}"
    )


def _as_str_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value]
    if value is None:
        return []
    return [str(value)]


def _scan_modifiers(selection: Any, unsupported: list[str]) -> None:
    if isinstance(selection, dict):
        for field_spec, expected in selection.items():
            parts = str(field_spec).split("|")
            for modifier in parts[1:]:
                name = modifier.strip().lower()
                if name and name not in SUPPORTED_MODIFIERS:
                    reason = f"unsupported modifier '{name}' on field '{parts[0]}'"
                    if reason not in unsupported:
                        unsupported.append(reason)
            _scan_modifiers(expected, unsupported)
    elif isinstance(selection, list):
        for item in selection:
            _scan_modifiers(item, unsupported)


def _parse_rule(path: Path, rel_path: str) -> tuple[dict[str, Any] | None, str | None]:
    """Parse one YAML file. Returns (rule, None) or (None, error)."""
    if not YAML_AVAILABLE or yaml is None:
        return None, "PyYAML is not available in this environment"

    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except Exception as exc:
        return None, f"YAML parse error: {exc}"

    return parse_rule_data(data, rel_path)


def parse_rule_data(
    data: Any, rel_path: str
) -> tuple[dict[str, Any] | None, str | None]:
    """Validate/build a rule record from already-parsed YAML data.

    Shared by file loading and by the external content manager (which
    parses downloaded SigmaHQ rule bytes in memory).  Returns
    ``(rule, None)`` or ``(None, error)``; unsupported-but-parseable
    rules are returned with ``supported=False`` and reasons.
    """
    if not isinstance(data, dict):
        return None, "rule document is not a mapping"

    title = data.get("title")
    if not isinstance(title, str) or not title.strip():
        return None, "missing required 'title'"

    detection = data.get("detection")
    if not isinstance(detection, dict):
        return None, "missing required 'detection' mapping"

    condition_raw = detection.get("condition")
    if not isinstance(condition_raw, str) or not condition_raw.strip():
        return None, "missing required detection.condition"

    selections = {
        str(name): value
        for name, value in detection.items()
        if name != "condition"
    }
    if not selections:
        return None, "detection defines no selections"

    unsupported: list[str] = []
    if "correlation" in data:
        unsupported.append("correlation rules are not supported")

    try:
        ast = cond.parse_condition(condition_raw)
    except cond.UnsupportedCondition as exc:
        return None, f"unsupported condition: {exc}"

    problems = cond.validate_references(ast, list(selections.keys()))
    if problems:
        return None, "; ".join(problems)

    for selection in selections.values():
        _scan_modifiers(selection, unsupported)

    logsource = data.get("logsource") if isinstance(data.get("logsource"), dict) else {}
    level = str(data.get("level", "")).strip().lower()
    if level not in _LEVELS:
        level = level or "unknown"

    rule_id = data.get("id")
    id_source = "rule"
    if not isinstance(rule_id, str) or not rule_id.strip():
        rule_id = _generated_id(rel_path, title)
        id_source = "generated"

    # Sound event-type pre-filter: only when the condition is exactly the
    # single selection (positive reference), so the filter can never
    # exclude a rule that could match.  All other shapes stay unfiltered.
    event_types: list[str] | None = None
    if len(selections) == 1 and ast == ("name", next(iter(selections))):
        only_selection = next(iter(selections.values()))
        if isinstance(only_selection, dict):
            for field_spec, expected in only_selection.items():
                normalized = re.sub(r"[^a-z0-9]", "", str(field_spec).lower())
                if normalized == "eventtype" and "|" not in str(field_spec):
                    values = expected if isinstance(expected, list) else [expected]
                    event_types = sorted({str(v).lower() for v in values})
                    break

    rule = {
        "id": str(rule_id).strip(),
        "id_source": id_source,
        "title": title.strip(),
        "description": data.get("description") if isinstance(data.get("description"), str) else None,
        "author": data.get("author") if isinstance(data.get("author"), str) else None,
        "references": _as_str_list(data.get("references")),
        "level": level,
        "tags": _as_str_list(data.get("tags")),
        "falsepositives": _as_str_list(data.get("falsepositives")),
        "status": data.get("status") if isinstance(data.get("status"), str) else None,
        "logsource": {
            "product": str(logsource.get("product", "")).strip().lower() or None,
            "category": logsource.get("category") if isinstance(logsource.get("category"), str) else None,
            "service": logsource.get("service") if isinstance(logsource.get("service"), str) else None,
        },
        "selections": selections,
        "event_types": event_types,
        "condition": condition_raw.strip(),
        "ast": ast,
        "source_path": rel_path,
        "supported": not unsupported,
        "unsupported_reasons": unsupported,
    }
    return rule, None


def discover_rule_files(rules_dir: Path) -> list[Path]:
    if not rules_dir.exists():
        return []
    files: list[Path] = []
    for pattern in ("*.yml", "*.yaml"):
        files.extend(rules_dir.rglob(pattern))
    return sorted(files)


def load_rules(
    rules_dir: Path | None = None, source_kind: str = "local"
) -> dict[str, Any]:
    """Load and index all rules under ``rules_dir``.

    ``source_kind`` (``local`` / ``external``) is stamped onto each rule
    so detections keep their provenance.  Returns a store dict:
    ``rules`` (all parsed rules, in path order), ``index`` (product ->
    rules, plus ``always``), ``errors`` (per-file failures).
    """
    directory = rules_dir or SIGMA_RULES_DIR
    store: dict[str, Any] = {
        "rules_dir": str(directory),
        "rules": [],
        "index": {"always": []},
        "errors": [],
        "yaml_available": YAML_AVAILABLE,
    }
    if not YAML_AVAILABLE:
        store["errors"].append(
            {"path": str(directory), "error": "PyYAML is not available; Sigma rules not loaded"}
        )
        return store

    for path in discover_rule_files(directory):
        try:
            rel_path = str(path.relative_to(directory))
        except ValueError:
            rel_path = path.name
        rule, error = _parse_rule(path, rel_path)
        if error is not None or rule is None:
            store["errors"].append(
                {"path": f"{source_kind}:{rel_path}", "error": error or "unknown parse error"}
            )
            logger.warning("Sigma rule %s skipped: %s", rel_path, error)
            continue
        rule["source_kind"] = source_kind
        store["rules"].append(rule)
        product = rule["logsource"].get("product")
        if product and product in PRODUCT_ALIASES:
            store["index"].setdefault(product, []).append(rule)
        else:
            # No logsource / unknown product: always evaluated (never
            # silently skipped because of an unrecognised product name).
            store["index"]["always"].append(rule)

    logger.info(
        "Sigma rules loaded | dir=%s rules=%d errors=%d unsupported=%d",
        directory,
        len(store["rules"]),
        len(store["errors"]),
        sum(1 for r in store["rules"] if not r["supported"]),
    )
    return store


def candidate_rules(
    store: dict[str, Any],
    source_platform: str | None,
    event_type: str | None = None,
) -> list[dict[str, Any]]:
    """Rules to evaluate for an event (product + event-type indexed).

    Rules carrying a sound ``event_types`` pre-filter (see
    ``parse_rule_data``) are skipped for other event types; all other
    rules are always candidates for their product bucket.
    """
    index: dict[str, list[dict[str, Any]]] = store.get("index", {})
    selected: list[dict[str, Any]] = list(index.get("always", []))
    platform = (source_platform or "").strip().lower()

    if platform in ("", "generic", "unknown"):
        # Unknown provenance: evaluate everything rather than miss detections.
        for product_rules in index.values():
            selected.extend(product_rules)
    else:
        for product, platforms in PRODUCT_ALIASES.items():
            if platform in platforms:
                selected.extend(index.get(product, []))

    # Deduplicate while preserving load order, then apply the
    # event-type pre-filter where a rule declares one.
    seen: set[int] = set()
    unique: list[dict[str, Any]] = []
    wanted_type = (event_type or "").strip().lower()
    for rule in selected:
        marker = id(rule)
        if marker in seen:
            continue
        seen.add(marker)
        rule_types = rule.get("event_types")
        if wanted_type and rule_types and wanted_type not in rule_types:
            continue
        unique.append(rule)
    return unique

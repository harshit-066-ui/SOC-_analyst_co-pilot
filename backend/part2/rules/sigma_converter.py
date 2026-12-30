"""Sigma YAML -> project JSON rule converter.

Converts *genuine* Sigma detection rules (https://github.com/SigmaHQ/sigma)
into the rule-engine schema used by ``backend/part2/rules_config/rules.json``.

Design rules
------------
- Only semantics that map exactly onto the deterministic rule engine are
  converted: ``equals``, ``contains``, ``greater_than``, ``less_than`` and
  ``in`` over the normalized event schema.
- Sigma OR-semantics that cannot be expressed (``or``, ``not``, mixed
  conditions, ``1 of them`` over heterogeneous selections) cause the rule to
  be REJECTED into the documented candidate state — never silently
  approximated.
- ``1 of <pattern>`` groups whose selections are all single-condition,
  same-field, same-operator are merged faithfully: ``equals`` lists become
  ``in``; ``contains`` lists are expanded into one rule variant per value
  (each variant is an independent, semantically identical alert rule).
- Sigma provenance (UUID, title, author, references, logsource, tags,
  license, source path) is preserved verbatim inside ``provenance``.
- MITRE ATT&CK technique/tactic IDs embedded in ``attack.*`` tags are
  resolved against genuine MITRE STIX data (see ``mitre_techniques.json``).
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Sigma field -> normalized event field mapping
# ---------------------------------------------------------------------------
# Only fields with a genuine semantic correspondence are mapped.  Fields that
# carry command lines, file paths, registry keys, script blocks, DNS names and
# similar free-text telemetry are mapped to ``event.message`` because the L1
# adapters preserve the raw log content there (e.g. Wazuh ``full_log``).
# This mapping is documented and conservative: anything not listed is
# unsupported and rejects the rule.

_MESSAGE_FIELDS = {
    "commandline", "parentcommandline", "scriptblocktext", "details",
    "parentimage", "parentprocessname", "originalfilename", "company",
    "product", "fileversion", "productversion", "description", "signature",
    "signaturestatus", "signer", "publisher", "loadedmodule", "targetfilename",
    "filename", "imagepath", "servicefilename", "registrykey", "targetobject",
    "registryvaluename", "regkey", "regvalue", "taskname", "queryname",
    "queryresults", "domain", "pipe_name", "pipe", "mutant", "currentdirectory",
    "ntpath", "eventdata", "payload", "data", "contents", "content",
    "grantedaccess", "calltrace", "service", "servicename", "displayname",
    "installsource", "installpath", "uninstallstring", "targetfilename",
    "creationutc", "previouscreationutc", "sha256", "sha1", "md5",
    "imphash", "authenticodehashsha256", "ssdeep", "tlsh",
}

_HASH_FIELDS = {"md5", "sha1", "sha256", "imphash", "authenticodehashsha256"}

_FIELD_MAP: dict[str, str] = {
    # Network
    "sourceip": "event.source.ip",
    "src_ip": "event.source.ip",
    "srcip": "event.source.ip",
    "sourceaddress": "event.source.ip",
    "srcaddr": "event.source.ip",
    "destinationip": "event.destination.ip",
    "dest_ip": "event.destination.ip",
    "dstip": "event.destination.ip",
    "destip": "event.destination.ip",
    "destinationaddress": "event.destination.ip",
    "dstaddr": "event.destination.ip",
    "sourceport": "event.source.port",
    "src_port": "event.source.port",
    "srcport": "event.source.port",
    "source_port": "event.source.port",
    "destinationport": "event.destination.port",
    "dest_port": "event.destination.port",
    "dstport": "event.destination.port",
    "destport": "event.destination.port",
    "destination_port": "event.destination.port",
    "sourcehostname": "event.source.hostname",
    "source_host": "event.source.hostname",
    "srchost": "event.source.hostname",
    "destinationhostname": "event.destination.hostname",
    "dest_host": "event.destination.hostname",
    "dsthost": "event.destination.hostname",
    "destination_host": "event.destination.hostname",
    "protocol": "event.network.protocol",
    "proto": "event.network.protocol",
    # Identity
    "user": "event.user.name",
    "username": "event.user.name",
    "targetusername": "event.user.name",
    "subjectusername": "event.user.name",
    "accountname": "event.user.name",
    "target_user_name": "event.user.name",
    "subject_user_name": "event.user.name",
    "account_name": "event.user.name",
    "src_user": "event.user.name",
    "user_id": "event.user.id",
    "userid": "event.user.id",
    "subjectuserid": "event.user.id",
    "targetuserid": "event.user.id",
    "target_user_id": "event.user.id",
    # Process
    "image": "event.process.name",
    "processname": "event.process.name",
    "process_name": "event.process.name",
    "imagename": "event.process.name",
    "newprocessname": "event.process.name",
    "processid": "event.process.pid",
    "parentprocessid": "event.process.pid",
    "pid": "event.process.pid",
    # URLs / entities
    "url": "entities.urls",
    "destinationurl": "entities.urls",
    "dest_url": "entities.urls",
    "host": "entities.domains",
    "dnsname": "entities.domains",
    # Event context
    "severity": "event.severity",
    "level": "event.severity",
    "action": "event.action",
    "eventtype": "event.event_type",
    "event_type": "event.event_type",
    "sourceplatform": "event.source_platform",
    "source_platform": "event.source_platform",
}

# Sigma modifier -> rule operator.  Anything absent is unsupported.
_SUPPORTED_MODIFIERS = {"", "equals", "contains", "all", "gt", "lt"}

# Sigma condition keywords that cannot be expressed -> reject.
_REJECT_CONDITION_TOKENS = {"not", "1 of them", "all of them"}

_CONDITION_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_OF_RE = re.compile(r"^(\d+|all)\s+of\s+(.+)$")
_AND_RE = re.compile(r"\s+and\s+", re.IGNORECASE)

# ATT&CK tag pattern inside Sigma tags.
_ATTACK_TAG_RE = re.compile(r"^attack\.t(\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
_TACTIC_TAG_RE = re.compile(r"^attack\.tactic-([a-z0-9\-]+)$", re.IGNORECASE)


class SigmaConversionError(ValueError):
    """Raised when a Sigma rule cannot be faithfully converted."""


class RejectedCandidate(dict):
    """A Sigma rule that was evaluated but placed in candidate state."""


def _norm_field(field: str) -> str:
    return field.strip().lower().replace("-", "_")


def _split_modifiers(field_expr: str) -> tuple[str, list[str]]:
    """Split ``FieldName|mod1|mod2`` into (field, [modifiers])."""
    parts = field_expr.split("|")
    return parts[0].strip(), [m.strip().lower() for m in parts[1:]]


def _map_field(field: str) -> str | None:
    key = _norm_field(field)
    if key in _FIELD_MAP:
        return _FIELD_MAP[key]
    if key in _MESSAGE_FIELDS:
        return "event.message"
    if key in _HASH_FIELDS:
        return "entities.hashes"
    return None


def _scalar_to_str(value: Any) -> str:
    """Render a Sigma scalar the way normalized event fields are compared."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _selection_to_conditions(
    selection_name: str,
    selection: dict[str, Any],
) -> tuple[list[dict[str, Any]], str | None]:
    """Translate one Sigma selection dict into rule conditions.

    Returns (conditions, expand_key).  ``expand_key`` is set when the
    selection contains an OR-of-contains that must be expanded into
    multiple rule variants.
    """
    conditions: list[dict[str, Any]] = []
    expand_values: list[Any] | None = None

    for field_expr, raw_value in selection.items():
        field_name, modifiers = _split_modifiers(str(field_expr))
        unknown = [m for m in modifiers if m not in _SUPPORTED_MODIFIERS]
        if unknown:
            raise SigmaConversionError(
                f"selection '{selection_name}': unsupported modifier(s) "
                f"{unknown} on field '{field_name}'"
            )

        target = _map_field(field_name)
        if target is None:
            raise SigmaConversionError(
                f"selection '{selection_name}': field '{field_name}' has no "
                "mapping onto the normalized event schema"
            )

        values = raw_value if isinstance(raw_value, list) else [raw_value]
        if any(v is None for v in values):
            raise SigmaConversionError(
                f"selection '{selection_name}': null values are unsupported"
            )
        if any(isinstance(v, (dict, list)) for v in values):
            raise SigmaConversionError(
                f"selection '{selection_name}': nested values unsupported"
            )

        has_all = "all" in modifiers
        has_contains = "contains" in modifiers
        has_gt = "gt" in modifiers
        has_lt = "lt" in modifiers
        has_equals = "equals" in modifiers or not modifiers

        if has_gt and has_lt:
            raise SigmaConversionError(
                f"selection '{selection_name}': gt+lt combination unsupported"
            )
        if (has_gt or has_lt) and (has_contains or has_all or len(values) > 1):
            raise SigmaConversionError(
                f"selection '{selection_name}': range modifiers require a "
                "single scalar value"
            )

        if has_gt or has_lt:
            if len(values) != 1:
                raise SigmaConversionError(
                    f"selection '{selection_name}': gt/lt need one value"
                )
            conditions.append(
                {
                    "field": target,
                    "operator": "greater_than" if has_gt else "less_than",
                    "value": values[0],
                }
            )
            continue

        if has_contains:
            if has_all:
                # AND semantics: every listed value must be contained.
                for v in values:
                    conditions.append(
                        {
                            "field": target,
                            "operator": "contains",
                            "value": _scalar_to_str(v),
                        }
                    )
            elif len(values) == 1:
                conditions.append(
                    {
                        "field": target,
                        "operator": "contains",
                        "value": _scalar_to_str(values[0]),
                    }
                )
            else:
                # OR-of-contains: cannot be expressed as AND conditions.
                # Mark for variant expansion (one rule per value).
                if expand_values is not None:
                    raise SigmaConversionError(
                        f"selection '{selection_name}': multiple OR groups "
                        "in one selection are unsupported"
                    )
                expand_values = list(values)
                conditions.append(
                    {
                        "field": target,
                        "operator": "__expand_contains__",
                        "value": None,
                        "_expand_field": target,
                    }
                )
            continue

        # equals semantics
        if has_all and len(values) > 1:
            # AND of equals on one field is only satisfiable when all
            # values are identical; otherwise the rule could never fire.
            distinct = {_scalar_to_str(v).lower() for v in values}
            if len(distinct) > 1:
                raise SigmaConversionError(
                    f"selection '{selection_name}': contradictory equals|all "
                    "values on one field"
                )
            values = [values[0]]

        if len(values) == 1:
            conditions.append(
                {
                    "field": target,
                    "operator": "equals",
                    "value": _scalar_to_str(values[0]),
                }
            )
        else:
            # OR of exact matches -> `in` operator (exact semantics).
            conditions.append(
                {
                    "field": target,
                    "operator": "in",
                    "value": [_scalar_to_str(v) for v in values],
                }
            )

    return conditions, expand_values


def _conditions_signature(conditions: list[dict[str, Any]]) -> str:
    import hashlib

    canon = json.dumps(conditions, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canon.encode()).hexdigest()[:16]


def _merge_same_field_or(
    group_selections: list[tuple[str, dict[str, Any]]],
) -> tuple[dict[str, Any], list[str]] | None:
    """Try to merge an OR group into a single condition.

    Only succeeds when every selection reduces to exactly one condition on
    the same field with the same operator:
      - equals  -> ``in`` with all values
      - contains -> signal that variant expansion is required
    Returns (condition, reasons) or None.
    """
    flat: list[tuple[str, str, Any]] = []
    for name, sel in group_selections:
        conds, expand = _selection_to_conditions(name, sel)
        if expand is not None:
            return None
        real = [c for c in conds if c["operator"] != "__expand_contains__"]
        if len(real) != 1:
            return None
        flat.append((real[0]["field"], real[0]["operator"], real[0]["value"]))

    if not flat:
        return None
    fields = {f for f, _, _ in flat}
    ops = {o for _, o, _ in flat}
    if len(fields) != 1 or len(ops) != 1:
        return None
    field, op, _ = flat[0]
    if op == "equals":
        values = []
        for v in [item[2] for item in flat]:
            if isinstance(v, list):
                values.extend(v)
            else:
                values.append(v)
        # dedupe preserving order
        seen: set[str] = set()
        uniq = []
        for v in values:
            s = str(v)
            if s not in seen:
                seen.add(s)
                uniq.append(v)
        if len(uniq) == 1:
            return {"field": field, "operator": "equals", "value": uniq[0]}, []
        return {"field": field, "operator": "in", "value": uniq}, []
    return None


def _expand_contains_variants(
    conditions: list[dict[str, Any]],
    expand_field: str,
    expand_values: list[Any],
) -> list[list[dict[str, Any]]]:
    """Produce one condition-list per OR-of-contains value."""
    base = [c for c in conditions if c["field"] != expand_field or c["operator"] != "__expand_contains__"]
    variants: list[list[dict[str, Any]]] = []
    for v in expand_values:
        variants.append(
            base
            + [
                {
                    "field": expand_field,
                    "operator": "contains",
                    "value": _scalar_to_str(v),
                }
            ]
        )
    return variants


def _parse_condition(
    condition: str,
    selections: dict[str, dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[tuple[str, list[Any]]] | None]:
    """Parse a Sigma condition string.

    Returns (base_conditions, or_groups).  ``or_groups`` lists
    (field, values) pairs that require per-value rule variants; when
    present the caller must expand the Cartesian product (bounded).
    Raises SigmaConversionError for unsupported constructs.
    """
    cond = condition.strip()

    if not cond:
        raise SigmaConversionError("empty condition")

    # Parentheses and boolean 'or'/'not' outside supported patterns are
    # not expressible in the AND-only rule schema.
    if "(" in cond or ")" in cond:
        raise SigmaConversionError("parenthesised conditions unsupported")
    if re.search(r"\bor\b", cond, re.IGNORECASE):
        raise SigmaConversionError("'or' conditions unsupported")
    if re.search(r"\bnot\b", cond, re.IGNORECASE):
        raise SigmaConversionError("'not' conditions unsupported")

    tokens = [t.strip() for t in _AND_RE.split(cond) if t.strip()]
    if not tokens:
        raise SigmaConversionError("unparseable condition")

    merged: list[dict[str, Any]] = []
    or_groups: list[tuple[str, list[Any]]] = []

    selection_keys = set(selections.keys())

    def resolve_names(pattern: str) -> list[str]:
        """Resolve a selection name, 'them', or glob to detection keys."""
        if pattern == "them":
            return sorted(selection_keys)
        if pattern in selection_keys:
            return [pattern]
        if pattern.endswith("*"):
            prefix = pattern[:-1]
            return sorted(k for k in selection_keys if k.startswith(prefix))
        return []

    for token in tokens:
        of_match = _OF_RE.match(token)
        if of_match:
            quantifier, pattern = of_match.group(1), of_match.group(2).strip()
            names = resolve_names(pattern)
            if not names:
                raise SigmaConversionError(
                    f"condition references unknown selection '{pattern}'"
                )
            sels = [(n, selections[n]) for n in names]
            if quantifier.lower() == "all":
                # AND of all matched selections.
                for n, sel in sels:
                    conds, expand = _selection_to_conditions(n, sel)
                    _handle_expand(conds, expand, or_groups)
                    merged.extend(conds)
                continue
            # quantifier == "1": OR group — must merge to one condition.
            merged_cond = _merge_same_field_or(sels)
            if merged_cond is None:
                # Try single-selection-per-value contains expansion.
                expanded = _try_expand_or_group(sels, or_groups)
                if not expanded:
                    raise SigmaConversionError(
                        f"OR group '{token}' cannot be expressed: selections "
                        "differ in field/operator or contain multiple conditions"
                    )
                continue
            cond_dict, reasons = merged_cond
            if reasons:
                raise SigmaConversionError(
                    f"OR group '{token}' unsupported: {'; '.join(reasons)}"
                )
            merged.append(cond_dict)
            continue

        if not _CONDITION_NAME_RE.match(token):
            raise SigmaConversionError(f"unparseable condition token '{token}'")
        names = resolve_names(token)
        if not names:
            raise SigmaConversionError(
                f"condition references unknown selection '{token}'"
            )
        for n in names:
            conds, expand = _selection_to_conditions(n, selections[n])
            _handle_expand(conds, expand, or_groups)
            merged.extend(c for c in conds if c["operator"] != "__expand_contains__")

    # Drop placeholder expand markers; real expansion happens later.
    merged = [c for c in merged if c["operator"] != "__expand_contains__"]

    if not merged and not or_groups:
        raise SigmaConversionError("condition produced no usable conditions")

    return merged, or_groups


def _handle_expand(
    conds: list[dict[str, Any]],
    expand: list[Any] | None,
    or_groups: list[tuple[str, list[Any]]],
) -> None:
    if expand is None:
        return
    marker = next(
        (c for c in conds if c["operator"] == "__expand_contains__"), None
    )
    if marker is None:
        return
    field = marker.get("_expand_field") or marker.get("field")
    if field:
        or_groups.append((str(field), expand))


def _try_expand_or_group(
    sels: list[tuple[str, dict[str, Any]]],
    or_groups: list[tuple[str, list[Any]]],
) -> bool:
    """Handle '1 of X_*' where every selection is a contains-list on the
    same field: emit one OR group (field, all values)."""
    field: str | None = None
    values: list[Any] = []
    for name, sel in sels:
        conds, expand = _selection_to_conditions(name, sel)
        real = [c for c in conds if c["operator"] != "__expand_contains__"]
        markers = [c for c in conds if c["operator"] == "__expand_contains__"]
        if real or len(markers) != 1 or expand is None:
            return False
        # marker doesn't carry the field — recover it: the expand path in
        # _selection_to_conditions is only reached for contains modifiers,
        # so the field is the single mapped field of the selection.
        sel_fields = set()
        for fexpr in sel.keys():
            fn, _mods = _split_modifiers(str(fexpr))
            mapped = _map_field(fn)
            if mapped is None:
                return False
            sel_fields.add(mapped)
        if len(sel_fields) != 1:
            return False
        f = next(iter(sel_fields))
        if field is None:
            field = f
        elif field != f:
            return False
        values.extend(expand)
    if field is None:
        return False
    or_groups.append((field, values))
    return True


def _extract_attack_techniques(tags: list[str]) -> list[str]:
    ids: list[str] = []
    for tag in tags:
        m = _ATTACK_TAG_RE.match(str(tag).strip())
        if m:
            ids.append("T" + m.group(1))
    # dedupe preserving order
    seen: set[str] = set()
    out = []
    for t in ids:
        if t not in seen:
            seen.add(t)
            out.append(t)
    return out


def _extract_attack_tactics(tags: list[str]) -> list[str]:
    out = []
    for tag in tags:
        m = _TACTIC_TAG_RE.match(str(tag).strip())
        if m:
            out.append(m.group(1).replace("-", " ").title())
    return list(dict.fromkeys(out))


_SEVERITY_MAP = {
    "informational": "low",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}

_STATUS_CONFIDENCE = {
    "stable": 0.8,
    "test": 0.7,
    "experimental": 0.6,
    "deprecated": 0.4,
}


def convert_sigma_rule(
    rule: dict[str, Any],
    source_path: str,
    sigma_commit: str = "",
    mitre_map: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Convert one parsed Sigma rule.

    Returns (rules, None) on success — ``rules`` may contain multiple
    entries when an OR-of-contains had to be expanded — or ([], reject_info)
    when the rule is incompatible and must be placed in candidate state.
    """
    title = str(rule.get("title", "")).strip()
    sigma_id = str(rule.get("id", "")).strip()
    if not title or not sigma_id:
        return [], {
            "sigma_rule_id": sigma_id or None,
            "sigma_title": title or None,
            "source_path": source_path,
            "reason": "missing title or id",
        }

    detection = rule.get("detection")
    if not isinstance(detection, dict):
        return [], {
            "sigma_rule_id": sigma_id,
            "sigma_title": title,
            "source_path": source_path,
            "reason": "missing or invalid detection section",
        }

    condition = detection.get("condition")
    if not isinstance(condition, str):
        return [], {
            "sigma_rule_id": sigma_id,
            "sigma_title": title,
            "source_path": source_path,
            "reason": "missing or invalid condition",
        }
    # Correlation conditions (count/timeframe) are unsupported.
    if "|" in condition or "count(" in condition.lower():
        return [], {
            "sigma_rule_id": sigma_id,
            "sigma_title": title,
            "source_path": source_path,
            "reason": "correlation/timeframe conditions unsupported",
        }

    selections = {
        k: v
        for k, v in detection.items()
        if k != "condition" and isinstance(v, dict)
    }
    non_dict = [k for k, v in detection.items() if k != "condition" and not isinstance(v, dict)]
    if non_dict:
        return [], {
            "sigma_rule_id": sigma_id,
            "sigma_title": title,
            "source_path": source_path,
            "reason": f"non-map selection(s): {non_dict}",
        }

    try:
        base_conditions, or_groups = _parse_condition(condition, selections)
    except SigmaConversionError as exc:
        return [], {
            "sigma_rule_id": sigma_id,
            "sigma_title": title,
            "source_path": source_path,
            "reason": str(exc),
        }

    # Expand OR groups into condition-list variants (bounded).
    variants: list[list[dict[str, Any]]] = [list(base_conditions)]
    for field, values in or_groups:
        # Remove any placeholder marker for this field.
        new_variants: list[list[dict[str, Any]]] = []
        for variant in variants:
            kept = [
                c
                for c in variant
                if not (c["field"] == field and c["operator"] == "__expand_contains__")
            ]
            for v in values:
                new_variants.append(
                    kept
                    + [
                        {
                            "field": field,
                            "operator": "contains",
                            "value": _scalar_to_str(v),
                        }
                    ]
                )
        variants = new_variants
        if len(variants) > 16:
            return [], {
                "sigma_rule_id": sigma_id,
                "sigma_title": title,
                "source_path": source_path,
                "reason": "OR expansion exceeds 16 variants",
            }

    # Final cleanup: drop leftover expand markers.
    variants = [
        [c for c in v if c["operator"] != "__expand_contains__"] for v in variants
    ]
    variants = [v for v in variants if v]
    if not variants:
        return [], {
            "sigma_rule_id": sigma_id,
            "sigma_title": title,
            "source_path": source_path,
            "reason": "conversion produced no conditions",
        }

    tags = [str(t) for t in rule.get("tags", []) if isinstance(t, str)]
    techniques = _extract_attack_techniques(tags)
    tactic_tags = _extract_attack_tactics(tags)

    mitre_attack: dict[str, Any] = {}
    primary_tech = techniques[0] if techniques else ""
    if primary_tech and mitre_map:
        info = mitre_map.get(primary_tech)
        if info:
            mitre_attack["technique_id"] = primary_tech
            if info.get("name"):
                mitre_attack["technique_name"] = info["name"]
            if info.get("tactic_ids"):
                mitre_attack["tactic_id"] = info["tactic_ids"][0]
            if info.get("tactic_names"):
                mitre_attack["tactic_name"] = info["tactic_names"][0]
    elif primary_tech:
        mitre_attack["technique_id"] = primary_tech
    if tactic_tags and "tactic_name" not in mitre_attack:
        mitre_attack["tactic_name"] = tactic_tags[0]

    level = str(rule.get("level", "medium")).lower()
    severity = _SEVERITY_MAP.get(level, "medium")
    status = str(rule.get("status", "test")).lower()
    confidence = _STATUS_CONFIDENCE.get(status, 0.7)

    logsource = rule.get("logsource") or {}
    author = rule.get("author", "")
    if isinstance(author, list):
        author = ", ".join(str(a) for a in author)
    references = rule.get("references") or []
    if isinstance(references, str):
        references = [references]
    false_positives = rule.get("falsepositives") or []
    if isinstance(false_positives, str):
        false_positives = [false_positives]

    base_id = f"sigma-{sigma_id[:8]}"
    rules_out: list[dict[str, Any]] = []
    for idx, conds in enumerate(variants):
        suffix = f"-{idx + 1}" if len(variants) > 1 else ""
        # Stable signature to keep variant ids deterministic.
        sig = _conditions_signature(conds)[:6] if suffix else ""
        rule_id = f"{base_id}{suffix}" + (f"-{sig}" if suffix else "")
        provenance = {
            "source": "sigma_external",
            "source_type": "sigmahq-sigma",
            "sigma_rule_id": sigma_id,
            "sigma_title": title,
            "sigma_source_repository": "https://github.com/SigmaHQ/sigma",
            "sigma_source_path": source_path,
            "sigma_source_commit": sigma_commit,
            "sigma_author": str(author),
            "sigma_references": [str(r) for r in references],
            "sigma_license": str(rule.get("license", "") or ""),
            "sigma_logsource": logsource,
            "sigma_tags": tags,
            "sigma_status": status,
            "sigma_level": level,
            "sigma_variant_index": idx + 1 if len(variants) > 1 else None,
            "sigma_variant_count": len(variants) if len(variants) > 1 else None,
        }
        rules_out.append(
            {
                "rule_id": rule_id,
                "rule_name": title,
                "description": str(rule.get("description", "") or "")[:1000],
                "conditions": conds,
                "severity": severity,
                "confidence": confidence,
                "mitre_attack": mitre_attack,
                "enabled": True,
                "action": "generate_alert",
                "false_positive_notes": [str(fp) for fp in false_positives],
                "supported_platforms": rule.get("logsource", {}).get("product")
                or rule.get("logsource", {}).get("category")
                or "",
                "provenance": provenance,
            }
        )

    return rules_out, None

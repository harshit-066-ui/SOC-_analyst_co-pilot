"""Sigma matching engine: cached rules, per-event evaluation, evidence.

Rules are loaded once and reused (see ``loader``); evaluating an event
performs no I/O, no YAML parsing, and no network access.  Unsupported
rules/features never count as matches.  Every failure is contained:
``evaluate_event`` returns matches found so far and never raises into
the existing pipeline.
"""

from __future__ import annotations

import fnmatch
import logging
import re
import threading
import time
from typing import Any

from sigma_engine import conditions as cond
from sigma_engine import loader
from sigma_engine.config import SIGMA_ENABLED, SIGMA_EXTERNAL_RULES_DIR, SIGMA_RULES_DIR
from sigma_engine.field_mapper import FieldResolver, build_event_fields
from sigma_engine.mitre import resolve_attack_tags

logger = logging.getLogger(__name__)

_MAX_EVIDENCE_VALUE_CHARS = 200


def _truncate(value: Any) -> str:
    text = "" if value is None else str(value)
    return text[:_MAX_EVIDENCE_VALUE_CHARS]


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _numeric(value: Any) -> float | None:
    if _is_number(value):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def _glob_match(expected: str, actual: str) -> bool:
    return fnmatch.fnmatchcase(actual.lower(), expected.lower())


def _values_equal(expected: Any, actual: Any) -> bool:
    """Sigma equality: numeric when both sides are numeric, otherwise
    case-insensitive string equality with ``*``/``?`` wildcard support."""
    if _is_number(expected) or _is_number(actual):
        exp_num, act_num = _numeric(expected), _numeric(actual)
        if exp_num is not None and act_num is not None:
            return exp_num == act_num
    if isinstance(expected, str) and isinstance(actual, str):
        if "*" in expected or "?" in expected:
            return _glob_match(expected, actual)
        return expected.lower() == actual.lower()
    return expected == actual


def _compare(modifiers: list[str], expected: Any, actual: Any) -> bool:
    op_mods = [m for m in modifiers if m not in ("all", "exists")]
    if "exists" in modifiers:
        want = expected
        if isinstance(want, str):
            want = want.strip().lower() not in ("false", "0", "no")
        return bool(actual is not None) if want else actual is None

    if not op_mods:
        return _values_equal(expected, actual)

    actual_str = "" if actual is None else str(actual)
    expected_str = str(expected)
    for modifier in op_mods:
        if modifier == "contains":
            if expected_str.lower() not in actual_str.lower():
                return False
        elif modifier == "startswith":
            if not actual_str.lower().startswith(expected_str.lower()):
                return False
        elif modifier == "endswith":
            if not actual_str.lower().endswith(expected_str.lower()):
                return False
        elif modifier in ("gt", "gte", "lt", "lte"):
            exp_num, act_num = _numeric(expected), _numeric(actual)
            if exp_num is None or act_num is None:
                return False
            if modifier == "gt" and not act_num > exp_num:
                return False
            if modifier == "gte" and not act_num >= exp_num:
                return False
            if modifier == "lt" and not act_num < exp_num:
                return False
            if modifier == "lte" and not act_num <= exp_num:
                return False
        elif modifier == "re":
            try:
                if re.search(expected_str, actual_str) is None:
                    return False
            except re.error:
                return False
        else:  # unsupported modifier — loader flags these; never match
            return False
    return True


def _match_expected(
    modifiers: list[str], expected: Any, actual_values: list[Any]
) -> bool:
    if "exists" in modifiers:
        return _compare(modifiers, expected, actual_values[0] if actual_values else None)

    expected_values = expected if isinstance(expected, list) else [expected]
    if "all" in modifiers:
        # Every expected value must match at least one actual value.
        return all(
            any(_compare(modifiers, exp, act) for act in actual_values)
            for exp in expected_values
        )
    return any(
        _compare(modifiers, exp, act)
        for exp in expected_values
        for act in actual_values
    )


def _actual_values(found: bool, value: Any) -> list[Any]:
    if not found:
        return []
    if isinstance(value, list):
        return list(value)
    return [value]


def _eval_dict_selection(
    selection_name: str,
    selection: dict[str, Any],
    resolver: FieldResolver,
    evidence: list[dict[str, Any]],
) -> bool:
    """AND of all field conditions in one selection mapping."""
    overall = True
    for field_spec, expected in selection.items():
        parts = str(field_spec).split("|")
        field_name = parts[0].strip()
        modifiers = [p.strip().lower() for p in parts[1:] if p.strip()]

        if field_name.lower() == "keywords":
            found, actual, canonical = resolver.resolve("message")
            keywords = expected if isinstance(expected, list) else [expected]
            matched = bool(
                found
                and any(
                    str(kw).lower() in str(actual).lower() for kw in keywords
                )
            )
            if matched:
                evidence.append(
                    {
                        "selection": selection_name,
                        "field": canonical,
                        "operator": "keywords",
                        "expected": _truncate(keywords),
                        "actual": _truncate(actual),
                    }
                )
            overall = overall and matched
            continue

        found, value, canonical = resolver.resolve(field_name)
        actual_values = _actual_values(found, value)
        matched = _match_expected(modifiers, expected, actual_values)
        if matched:
            evidence.append(
                {
                    "selection": selection_name,
                    "field": canonical,
                    "operator": "|".join(modifiers) if modifiers else "equals",
                    "expected": _truncate(expected),
                    "actual": _truncate(value if found else None),
                }
            )
        overall = overall and matched
    return overall


def _eval_selection(
    selection_name: str,
    selection: Any,
    resolver: FieldResolver,
    evidence: list[dict[str, Any]],
) -> bool:
    if isinstance(selection, dict):
        return _eval_dict_selection(selection_name, selection, resolver, evidence)
    if isinstance(selection, list):
        if selection and all(not isinstance(item, (dict, list)) for item in selection):
            # Bare keyword list selection.
            return _eval_dict_selection(
                selection_name, {"keywords": selection}, resolver, evidence
            )
        # List of mappings: OR semantics.
        return any(
            _eval_selection(selection_name, item, resolver, evidence)
            if isinstance(item, dict)
            else False
            for item in selection
        )
    return False


class SigmaEngine:
    """Cached Sigma rule store + matcher.  Thread-safe lazy load/reload."""

    def __init__(self, rules_dir=None) -> None:
        self._rules_dir = rules_dir or SIGMA_RULES_DIR
        self._store: dict[str, Any] | None = None
        self._lock = threading.RLock()
        self._stats = {
            "evaluated_events": 0,
            "matched_rules": 0,
            "rule_errors": 0,
            "evaluate_time_total_ms": 0.0,
            "last_evaluate_ms": 0.0,
        }
        self.loaded_at: str | None = None

    # -- lifecycle -------------------------------------------------------

    def _load_all(self) -> dict[str, Any]:
        """Load local rules plus approved/active external rules (merged).

        External rules come only from the content manager's active
        directory (validated + analyst-activated); local project rules
        are never overwritten by external content.
        """
        local = loader.load_rules(self._rules_dir, source_kind="local")
        external_dir = SIGMA_EXTERNAL_RULES_DIR
        if external_dir.exists():
            external = loader.load_rules(external_dir, source_kind="external")
        else:
            external = {
                "rules_dir": str(external_dir),
                "rules": [],
                "index": {"always": []},
                "errors": [],
                "yaml_available": local.get("yaml_available", False),
            }
        index: dict[str, list[dict[str, Any]]] = {"always": []}
        for source in (local, external):
            for key, rules in (source.get("index") or {}).items():
                index.setdefault(key, []).extend(rules)
        return {
            "rules_dir": local.get("rules_dir", str(self._rules_dir)),
            "external_rules_dir": str(external_dir),
            "rules": list(local.get("rules", [])) + list(external.get("rules", [])),
            "index": index,
            "errors": list(local.get("errors", [])) + list(external.get("errors", [])),
            "yaml_available": local.get("yaml_available", False),
        }

    def ensure_loaded(self) -> dict[str, Any]:
        with self._lock:
            if self._store is None:
                self._store = self._load_all()
                import local_intel_cache as intel_cache

                self.loaded_at = intel_cache.now_iso()
            return self._store

    def reload(self) -> dict[str, Any]:
        with self._lock:
            self._store = self._load_all()
            import local_intel_cache as intel_cache

            self.loaded_at = intel_cache.now_iso()
            return self._store

    def status(self) -> dict[str, Any]:
        store = self.ensure_loaded()
        rules = store.get("rules", [])
        return {
            "enabled": SIGMA_ENABLED,
            "yaml_available": store.get("yaml_available", False),
            "rules_dir": store.get("rules_dir", str(self._rules_dir)),
            "rules_loaded": len(rules),
            "rules_local": sum(1 for r in rules if r.get("source_kind") == "local"),
            "rules_external_active": sum(
                1 for r in rules if r.get("source_kind") == "external"
            ),
            "rules_supported": sum(1 for r in rules if r.get("supported")),
            "rules_unsupported": sum(1 for r in rules if not r.get("supported")),
            "load_errors": store.get("errors", []),
            "loaded_at": self.loaded_at,
            "stats": dict(self._stats),
        }

    # -- matching --------------------------------------------------------

    def evaluate_event(self, enriched: Any) -> list[dict[str, Any]]:
        """Return Sigma detections (matches only) for one enriched event.

        Matches are independent evidence only: they never create alerts,
        change risk, or override deterministic decisions (attachment to
        existing assessments is handled by the Part 2 integration).
        Never raises.
        """
        if not SIGMA_ENABLED:
            return []
        eval_started = time.perf_counter()
        try:
            store = self.ensure_loaded()
            if not store.get("rules"):
                return []

            fields = build_event_fields(enriched)
            resolver = FieldResolver(fields)
            found_platform, platform_value, _ = resolver.resolve("source_platform")
            source_platform = (
                str(platform_value).lower() if found_platform and platform_value else None
            )
            found_type, type_value, _ = resolver.resolve("event_type")
            event_type = (
                str(type_value).lower() if found_type and type_value else None
            )

            detections: list[dict[str, Any]] = []
            with self._lock:
                self._stats["evaluated_events"] += 1

            for rule in loader.candidate_rules(store, source_platform, event_type):
                if not rule.get("supported", True):
                    continue
                try:
                    detection = self._evaluate_rule(rule, resolver)
                except Exception as exc:  # one bad rule must not stop others
                    with self._lock:
                        self._stats["rule_errors"] += 1
                    logger.warning(
                        "Sigma rule %s evaluation failed: %s", rule.get("id"), exc
                    )
                    continue
                if detection is not None:
                    detections.append(detection)
                    with self._lock:
                        self._stats["matched_rules"] += 1
            elapsed_ms = (time.perf_counter() - eval_started) * 1000.0
            with self._lock:
                self._stats["evaluate_time_total_ms"] += elapsed_ms
                self._stats["last_evaluate_ms"] = elapsed_ms
            return detections
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - eval_started) * 1000.0
            with self._lock:
                self._stats["evaluate_time_total_ms"] += elapsed_ms
                self._stats["last_evaluate_ms"] = elapsed_ms
            logger.warning("Sigma evaluation unavailable for event: %s", exc)
            return []

    def _evaluate_rule(
        self, rule: dict[str, Any], resolver: FieldResolver
    ) -> dict[str, Any] | None:
        selections: dict[str, Any] = rule.get("selections", {})
        evidence: list[dict[str, Any]] = []
        results: dict[str, bool] = {}
        for name, selection in selections.items():
            # Evaluate against a scratch evidence list per selection so
            # evidence can be attributed to positively-referenced ones.
            scratch: list[dict[str, Any]] = []
            results[name] = _eval_selection(name, selection, resolver, scratch)
            if results[name]:
                evidence.extend(scratch)

        ast = rule.get("ast")
        if ast is None:
            return None
        if not cond.evaluate(ast, results, list(selections.keys())):
            return None

        # Keep evidence only from selections referenced outside `not`.
        positive = cond.collect_positive_names(ast)
        if "them" not in positive:
            evidence = [
                item for item in evidence if item.get("selection") in positive
            ]

        attack = resolve_attack_tags(rule.get("tags") or [])
        return {
            "rule_id": rule.get("id"),
            "title": rule.get("title"),
            "level": rule.get("level"),
            "description": rule.get("description"),
            "author": rule.get("author"),
            "status": "matched",
            "rule_source": (
                f"sigma_{rule.get('source_kind', 'local')}:"
                f"{rule.get('source_path', '')}"
            ),
            "tags": rule.get("tags", []),
            "references": rule.get("references", []),
            "falsepositives": rule.get("falsepositives", []),
            "attack": attack,
            "matched_evidence": evidence[:10],
            "unsupported_features": rule.get("unsupported_reasons", []),
        }


_ENGINE: SigmaEngine | None = None
_ENGINE_LOCK = threading.Lock()


def get_sigma_engine() -> SigmaEngine:
    """Process-wide engine singleton (rules loaded once, reused)."""
    global _ENGINE
    if _ENGINE is None:
        with _ENGINE_LOCK:
            if _ENGINE is None:
                _ENGINE = SigmaEngine()
    return _ENGINE


def evaluate_event_sigma(enriched: Any) -> list[dict[str, Any]]:
    """Convenience wrapper used by the Part 2 integration point."""
    return get_sigma_engine().evaluate_event(enriched)

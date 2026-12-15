"""Sigma ``condition`` expression parser (supported subset only).

Supported grammar (Sigma semantics preserved):
- selection names, ``and`` / ``or`` / ``not``, parentheses
  (precedence: ``not`` > ``and`` > ``or``)
- ``1 of <pattern|them>`` and ``all of <pattern|them>`` where a pattern
  ending in ``*`` matches selection names by prefix
- ``them`` alone (= all selections must match)

Explicitly unsupported (raise :class:`UnsupportedCondition`, rule is
skipped at load — never silently treated as a match): pipes/transforms
(``| count() by ...``), ``near``, and anything outside the grammar.
"""

from __future__ import annotations

import re
from typing import Any

_TOKEN_RE = re.compile(r"\(|\)|[A-Za-z0-9_*]+")


class UnsupportedCondition(ValueError):
    """The condition uses a Sigma feature outside the supported subset."""


def tokenize(expression: str) -> list[str]:
    if "|" in expression:
        raise UnsupportedCondition("condition pipes (| ...) are not supported")
    tokens = _TOKEN_RE.findall(expression)
    rebuilt = " ".join(tokens)
    # Reject characters outside the supported grammar (e.g. comparison
    # operators belonging to aggregation pipes).
    if re.search(r"[^A-Za-z0-9_*\s()]", expression):
        raise UnsupportedCondition(f"unsupported characters in condition: {expression!r}")
    if not tokens:
        raise UnsupportedCondition("empty condition")
    _ = rebuilt
    return tokens


class _Parser:
    def __init__(self, tokens: list[str]) -> None:
        self._tokens = tokens
        self._pos = 0

    def _peek(self) -> str | None:
        return self._tokens[self._pos] if self._pos < len(self._tokens) else None

    def _next(self) -> str | None:
        token = self._peek()
        self._pos += 1
        return token

    def parse(self) -> tuple:
        node = self._parse_or()
        if self._pos != len(self._tokens):
            raise UnsupportedCondition(
                f"unexpected trailing token {self._peek()!r} in condition"
            )
        return node

    def _parse_or(self) -> tuple:
        node = self._parse_and()
        while (self._peek() or "").lower() == "or":
            self._next()
            node = ("or", node, self._parse_and())
        return node

    def _parse_and(self) -> tuple:
        node = self._parse_unary()
        while (self._peek() or "").lower() == "and":
            self._next()
            node = ("and", node, self._parse_unary())
        return node

    def _parse_unary(self) -> tuple:
        token = self._peek()
        if token is None:
            raise UnsupportedCondition("unexpected end of condition")
        lowered = token.lower()

        if lowered == "not":
            self._next()
            return ("not", self._parse_unary())

        if token == "(":
            self._next()
            node = self._parse_or()
            if self._next() != ")":
                raise UnsupportedCondition("missing closing parenthesis in condition")
            return node

        if lowered in ("1", "all"):
            quantifier = lowered
            self._next()
            of_token = self._next()
            if of_token is None or of_token.lower() != "of":
                raise UnsupportedCondition(f"expected 'of' after '{quantifier}' in condition")
            target = self._next()
            if target is None:
                raise UnsupportedCondition(f"expected selection pattern after '{quantifier} of'")
            if target.lower() == "them":
                return ("all_of_them",) if quantifier == "all" else ("one_of_them",)
            return ("all_of", target) if quantifier == "all" else ("one_of", target)

        if lowered == "them":
            self._next()
            return ("all_of_them",)

        if lowered in ("and", "or", "of", "near"):
            raise UnsupportedCondition(f"unsupported or misplaced keyword {token!r} in condition")

        self._next()
        return ("name", token)

    # ``near`` anywhere (outside names) is unsupported.
    def ensure_no_near(self) -> None:
        for token in self._tokens:
            if token.lower() == "near":
                raise UnsupportedCondition("'near' conditions are not supported")


def parse_condition(expression: str) -> tuple:
    """Parse a Sigma condition string into an AST tuple tree."""
    tokens = tokenize(expression)
    parser = _Parser(tokens)
    parser.ensure_no_near()
    return parser.parse()


def _matching_names(pattern: str, selection_names: list[str]) -> list[str]:
    if pattern.endswith("*"):
        prefix = pattern[:-1]
        return [name for name in selection_names if name.startswith(prefix)]
    return [pattern] if pattern in selection_names else []


def validate_references(
    ast: tuple, selection_names: list[str]
) -> list[str]:
    """Return a list of validation problems (empty when the AST is sound)."""
    problems: list[str] = []

    def walk(node: tuple) -> None:
        kind = node[0]
        if kind == "name":
            if node[1] not in selection_names:
                problems.append(f"condition references unknown selection {node[1]!r}")
        elif kind in ("one_of", "all_of"):
            if not _matching_names(node[1], selection_names):
                problems.append(
                    f"condition pattern {node[1]!r} matches no selection"
                )
        elif kind in ("and", "or"):
            walk(node[1])
            walk(node[2])
        elif kind == "not":
            walk(node[1])
        elif kind in ("one_of_them", "all_of_them"):
            if not selection_names:
                problems.append("condition uses 'them' but the rule defines no selections")

    walk(ast)
    return problems


def collect_positive_names(ast: tuple, negated: bool = False) -> set[str]:
    """Selection names referenced outside ``not`` (for evidence reporting)."""
    kind = ast[0]
    if kind == "name":
        return set() if negated else {ast[1]}
    if kind in ("one_of", "all_of"):
        return set() if negated else {ast[1]}
    if kind in ("one_of_them", "all_of_them"):
        return set() if negated else {"them"}
    if kind == "not":
        return collect_positive_names(ast[1], negated=True)
    if kind in ("and", "or"):
        return collect_positive_names(ast[1], negated) | collect_positive_names(ast[2], negated)
    return set()


def evaluate(ast: tuple, results: dict[str, bool], selection_names: list[str]) -> bool:
    kind = ast[0]
    if kind == "name":
        return bool(results.get(ast[1], False))
    if kind == "not":
        return not evaluate(ast[1], results, selection_names)
    if kind == "and":
        return evaluate(ast[1], results, selection_names) and evaluate(
            ast[2], results, selection_names
        )
    if kind == "or":
        return evaluate(ast[1], results, selection_names) or evaluate(
            ast[2], results, selection_names
        )
    if kind == "one_of":
        return any(results.get(name, False) for name in _matching_names(ast[1], selection_names))
    if kind == "all_of":
        names = _matching_names(ast[1], selection_names)
        return bool(names) and all(results.get(name, False) for name in names)
    if kind == "one_of_them":
        return any(results.get(name, False) for name in selection_names)
    if kind == "all_of_them":
        return bool(selection_names) and all(
            results.get(name, False) for name in selection_names
        )
    return False

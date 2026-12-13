"""PART 3 Validation / Judge layer.

The Judge is the authoritative layer over LLM output.  It runs ONLY
deterministic, rule-based checks — no LLM calls.

Checks performed
----------------
1.  SCHEMA_COMPLETENESS   — required LLMAnalysis fields are present, typed,
                            non-empty and not placeholder text
2.  RISK_SCORE_UNCHANGED  — LLM did not embed an altered risk score
3.  MITRE_CONSISTENCY     — referenced technique IDs match the supplied mapping
4.  EVIDENCE_COVERAGE     — supporting_evidence claims trace to supplied
                            evidence values or valid [E-n]/[CTI-n] references
5.  UNCERTAINTY_WARRANTED — uncertainty.level is "high" when evidence is sparse
6.  RECOMMENDATION_PRESENT— at least one meaningful analyst recommendation
7.  SCHEMA_VERSION        — output schema_version matches expected "1.0"
8.  NO_UNSUPPORTED_CLAIMS — heuristic scan for invented facts and invalid
                            evidence references

Validation result
-----------------
  passed  — all checks passed; LLM output can be presented to the analyst
  review  — some checks flagged issues; present with warning banner
  failed  — critical checks failed; do not present LLM output as authoritative
  skipped — LLM was unavailable; nothing to validate

Limitations
-----------
The unsupported-claim scan is a HEURISTIC.  It can detect invented
structured entities (IP addresses, domains/URLs, CVE IDs, MITRE technique
IDs, known threat-actor names, explicit port claims) by comparing them
against the supplied assessment corpus, but it CANNOT prove that every
natural-language statement is factually correct.  A "passed" verdict means
no deterministic check found a problem — not that the analysis is proven
true.
"""

from __future__ import annotations

import re
from typing import Any

from l3.config import MAX_CTI_SNIPPETS, SCHEMA_VERSION
from l3.models.schemas import (
    LLMAnalysis,
    SecurityAssessment,
    UncertaintyLevel,
    ValidationResult,
    ValidationStatus,
)


# ---------------------------------------------------------------------------
# Sentinel patterns that indicate an LLM may have invented facts
# ---------------------------------------------------------------------------

# Known threat-actor / intrusion-set names.  A match is only flagged when
# the name does NOT appear anywhere in the supplied assessment corpus
# (evidence, event context, MITRE mapping, or retrieved CTI).
_THREAT_ACTOR_PATTERN = re.compile(
    r"\bAPT\d{1,3}\b"
    r"|\bLazarus\b|\bCozy Bear\b|\bFancy Bear\b"
    r"|\bWizard Spider\b|\bSandworm\b|\bVolt Typhoon\b"
    r"|\bFIN\d{1,2}\b|\bBlackCat\b|\bALPHV\b"
    r"|\bREvil\b|\bConti\b|\bTrickBot\b"
    r"|\bshodan\b|\bshodan\.io\b",
    re.IGNORECASE,
)

# Structured entity patterns extracted from LLM output and checked for
# presence in the supplied assessment corpus.
_ENTITY_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("IP address", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    (
        "domain/URL",
        re.compile(
            r"\b(?:https?://|www\.)[^\s\"'<>]+"
            r"|\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
            r"(?:com|net|org|io|ai|info|biz|ru|cn|top|xyz|live|site|online|club)\b",
            re.IGNORECASE,
        ),
    ),
    ("CVE identifier", re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)),
    ("MITRE technique ID", re.compile(r"\bT\d{4}(?:\.\d{3})?\b")),
]

# "port N" phrasing — checked against ports present in the supplied data.
_PORT_PATTERN = re.compile(r"\bports?\s+(\d{1,5})\b", re.IGNORECASE)

# Evidence / CTI reference labels emitted by the prompt contract.
_EVIDENCE_REF = re.compile(r"\[E-(\d+)\]")
_CTI_REF = re.compile(r"\[CTI-(\d+)\]")

# Placeholder strings that must never count as real analysis content.
_PLACEHOLDER_VALUES = {
    "",
    "n/a",
    "na",
    "none",
    "unknown",
    "no summary provided.",
    "no reasoning provided.",
    "evidence unavailable for this assessment.",
    "not provided",
    "tbd",
}


def _is_placeholder(text: str) -> bool:
    return text.strip().lower() in _PLACEHOLDER_VALUES


# Checks whose failure means the analysis is demonstrably invalid rather than
# merely imperfect — these cannot be marked "passed" or downgraded to "review".
_CRITICAL_CHECKS = {
    "SCHEMA_COMPLETENESS",
    "SCHEMA_VERSION",
    "RISK_SCORE_UNCHANGED",
    "NO_UNSUPPORTED_CLAIMS",
}


class Judge:
    """Deterministic validation layer for LLMAnalysis output."""

    def validate(
        self,
        llm_analysis: LLMAnalysis,
        assessment: SecurityAssessment,
    ) -> ValidationResult:
        """Run all deterministic checks and return a ValidationResult.

        Parameters
        ----------
        llm_analysis:
            The output produced by LLMEngine.
        assessment:
            The original SecurityAssessment from PART 2 (reference ground truth).
        """
        issues: list[str] = []
        unsupported_claims: list[str] = []
        notes: list[str] = []
        checks_run: list[str] = []
        checks_passed = 0
        failed_checks: set[str] = set()

        def run_check(
            name: str,
            result: bool | tuple[bool, str],
            default_msg: str = "",
        ) -> None:
            nonlocal checks_passed
            checks_run.append(name)
            if result is True:
                checks_passed += 1
                return
            if result is False:
                ok, msg = False, default_msg
            else:
                ok, msg = result
            if ok:
                checks_passed += 1
            else:
                failed_checks.add(name)
                issues.append(f"[{name}] {msg or default_msg}")

        # ------------------------------------------------------------------
        # 1. Schema completeness — content and types, not just presence
        # ------------------------------------------------------------------
        schema_problems = self._schema_problems(llm_analysis)
        run_check(
            "SCHEMA_COMPLETENESS",
            (not schema_problems, "; ".join(schema_problems))
            if schema_problems
            else True,
            "One or more required output fields are missing, empty, or "
            "contain placeholder text.",
        )

        # ------------------------------------------------------------------
        # 2. Schema version
        # ------------------------------------------------------------------
        run_check(
            "SCHEMA_VERSION",
            llm_analysis.schema_version == SCHEMA_VERSION,
            f"schema_version mismatch: got '{llm_analysis.schema_version}', "
            f"expected '{SCHEMA_VERSION}'.",
        )

        # ------------------------------------------------------------------
        # 3. Risk score unchanged — scan ALL analyst-facing text fields
        # ------------------------------------------------------------------
        run_check(
            "RISK_SCORE_UNCHANGED",
            self._check_risk_score_not_mentioned(
                llm_analysis, assessment.risk.score
            ),
            "LLM output contains a risk score that conflicts with the "
            "deterministic assessment.",
        )

        # ------------------------------------------------------------------
        # 4. MITRE consistency
        # ------------------------------------------------------------------
        mitre_ok, mitre_msg = self._check_mitre_consistency(
            llm_analysis, assessment
        )
        run_check("MITRE_CONSISTENCY", (mitre_ok, mitre_msg), mitre_msg or "MITRE inconsistency.")

        # ------------------------------------------------------------------
        # 5. Evidence coverage — grounded claims / supplied evidence refs
        # ------------------------------------------------------------------
        coverage, coverage_notes, invalid_refs = self._compute_evidence_coverage(
            llm_analysis, assessment
        )
        notes.extend(coverage_notes)
        unsupported_claims.extend(invalid_refs)

        if not assessment.evidence:
            # Nothing was supplied — coverage is defined as 0.0 and the
            # check is vacuous (there is nothing to be ungrounded against).
            run_check("EVIDENCE_COVERAGE", True, "")
        elif not llm_analysis.supporting_evidence:
            run_check(
                "EVIDENCE_COVERAGE",
                (
                    False,
                    "Evidence was supplied but the LLM returned no "
                    "supporting_evidence claims to verify.",
                ),
            )
        else:
            run_check(
                "EVIDENCE_COVERAGE",
                (
                    coverage > 0.0,
                    f"None of the {len(llm_analysis.supporting_evidence)} "
                    "supporting_evidence claim(s) could be traced to the "
                    "supplied evidence values or [E-n]/[CTI-n] references.",
                ),
            )

        # ------------------------------------------------------------------
        # 6. Uncertainty warranted
        # ------------------------------------------------------------------
        run_check(
            "UNCERTAINTY_WARRANTED",
            self._check_uncertainty_warranted(llm_analysis, assessment),
            "Uncertainty level should be 'high' when evidence is sparse, "
            "but the LLM returned 'low' or 'medium'.",
        )

        # ------------------------------------------------------------------
        # 7. Recommendation present and meaningful
        # ------------------------------------------------------------------
        rec_ok, rec_msg = self._check_recommendations(llm_analysis)
        run_check("RECOMMENDATION_PRESENT", (rec_ok, rec_msg), rec_msg)

        # ------------------------------------------------------------------
        # 8. Unsupported claim scan — structured entities vs supplied corpus
        # ------------------------------------------------------------------
        entity_claims = self._scan_unsupported_claims(llm_analysis, assessment)
        # Merge with invalid evidence references found during coverage
        unsupported_claims.extend(c for c in entity_claims if c not in unsupported_claims)
        run_check(
            "NO_UNSUPPORTED_CLAIMS",
            (len(unsupported_claims) == 0, ""),
            f"LLM may have invented {len(unsupported_claims)} unsupported "
            "claim(s) or referenced non-existent evidence.",
        )

        # ------------------------------------------------------------------
        # Determine final status
        # ------------------------------------------------------------------
        checks_total = len(checks_run)
        failed_critical = bool(failed_checks & _CRITICAL_CHECKS)
        status = self._derive_status(
            issues=issues,
            failed_critical=failed_critical,
            unsupported_count=len(unsupported_claims),
        )

        return ValidationResult(
            status=status,
            issues=issues,
            unsupported_claims=unsupported_claims,
            evidence_coverage=round(coverage, 3),
            checks_run=checks_run,
            checks_passed=checks_passed,
            checks_total=checks_total,
            notes=notes,
        )

    # ------------------------------------------------------------------
    # Individual check implementations
    # ------------------------------------------------------------------

    @staticmethod
    def _schema_problems(analysis: LLMAnalysis) -> list[str]:
        """Return a list of schema/content problems (empty means valid)."""
        problems: list[str] = []

        if not analysis.summary.strip() or _is_placeholder(analysis.summary):
            problems.append("summary is missing, empty, or placeholder text")
        if not analysis.reasoning.strip() or _is_placeholder(analysis.reasoning):
            problems.append("reasoning is missing, empty, or placeholder text")

        if not isinstance(analysis.supporting_evidence, list) or any(
            not isinstance(item, str) or not item.strip()
            for item in analysis.supporting_evidence
        ):
            problems.append("supporting_evidence must be a list of non-empty strings")

        unc = analysis.uncertainty
        if unc is None or not isinstance(unc.level, UncertaintyLevel):
            problems.append("uncertainty block is missing or has an invalid level")
        elif not isinstance(unc.reasons, list):
            problems.append("uncertainty.reasons must be a list")

        if not isinstance(analysis.analyst_recommendation, list):
            problems.append("analyst_recommendation must be a list")

        if not analysis.schema_version or not str(analysis.schema_version).strip():
            problems.append("schema_version is missing")

        return problems

    @staticmethod
    def _llm_text_fields(analysis: LLMAnalysis) -> str:
        """All analyst-facing free-text produced by the LLM."""
        parts = [
            analysis.summary,
            analysis.reasoning,
            " ".join(analysis.supporting_evidence),
            " ".join(analysis.analyst_recommendation),
            " ".join(analysis.possible_interpretations),
        ]
        for interp in analysis.mitre_interpretation:
            parts.extend(
                [interp.technique_id, interp.technique_name, interp.relevance,
                 interp.evidence_basis]
            )
        return " ".join(p for p in parts if p)

    @staticmethod
    def _check_risk_score_not_mentioned(
        analysis: LLMAnalysis, authoritative_score: float
    ) -> bool:
        """Check that the LLM's text does not quote a different risk score."""
        combined_text = Judge._llm_text_fields(analysis).lower()

        # Look for numbers that look like a risk score quoted by the LLM.
        # Allows short connectives between "risk score" and the number
        # ("risk score is 12.0", "risk score of 72.5", "risk score: 80").
        score_pattern = re.compile(
            r"\brisk\s+score\b[^.\n]{0,30}?(\d+(?:\.\d+)?)"
        )
        for match in score_pattern.finditer(combined_text):
            try:
                found_score = float(match.group(1))
                # Allow ±0.5 tolerance for floating-point representation
                if abs(found_score - authoritative_score) > 0.5:
                    return False
            except ValueError:
                pass
        return True

    @staticmethod
    def _check_mitre_consistency(
        analysis: LLMAnalysis, assessment: SecurityAssessment
    ) -> tuple[bool, str]:
        """All referenced technique IDs must be in the supplied mapping."""
        if not analysis.mitre_interpretation:
            return True, ""

        allowed = {assessment.mitre.technique_id} - {""}
        bad = [
            interp.technique_id
            for interp in analysis.mitre_interpretation
            if interp.technique_id and interp.technique_id not in allowed
        ]
        if bad:
            return (
                False,
                f"LLM referenced technique(s) {bad} which are not in the "
                f"supplied MITRE mapping ({sorted(allowed) or 'none'}).",
            )
        return True, ""

    # ------------------------------------------------------------------
    # Evidence coverage
    # ------------------------------------------------------------------

    @staticmethod
    def _compute_evidence_coverage(
        analysis: LLMAnalysis, assessment: SecurityAssessment
    ) -> tuple[float, list[str], list[str]]:
        """Compute evidence grounding coverage.

        Returns ``(coverage, notes, invalid_references)`` where:

        - ``coverage`` is the fraction of ``supporting_evidence`` claims that
          are grounded — i.e. they contain a valid ``[E-n]``/``[CTI-n]``
          reference OR quote a specific value that appears verbatim in the
          supplied assessment material.
        - ``notes`` explains edge cases (e.g. no evidence supplied).
        - ``invalid_references`` lists ``[E-n]``/``[CTI-n]`` citations that
          point outside the supplied evidence/CTI ranges.
        """
        notes: list[str] = []
        invalid_refs: list[str] = []

        evidence_count = len(assessment.evidence)
        cti_count = min(len(assessment.retrieved_cti), MAX_CTI_SNIPPETS)

        # Validate every evidence/CTI reference the LLM emitted.
        llm_text = Judge._llm_text_fields(analysis)
        for match in _EVIDENCE_REF.finditer(llm_text):
            idx = int(match.group(1))
            if idx < 1 or idx > evidence_count:
                invalid_refs.append(
                    f"[{match.group(0)}] references evidence item {idx} but "
                    f"only {evidence_count} evidence item(s) were supplied."
                )
        for match in _CTI_REF.finditer(llm_text):
            idx = int(match.group(1))
            if idx < 1 or idx > cti_count:
                invalid_refs.append(
                    f"[{match.group(0)}] references CTI item {idx} but "
                    f"only {cti_count} CTI snippet(s) were supplied."
                )

        if evidence_count == 0:
            notes.append(
                "No evidence was supplied for this alert; evidence_coverage "
                "is defined as 0.0 (there is nothing to ground claims "
                "against)."
            )
            return 0.0, notes, invalid_refs

        claims = analysis.supporting_evidence or []
        if not claims:
            notes.append(
                "LLM returned no supporting_evidence claims; coverage is 0.0."
            )
            return 0.0, notes, invalid_refs

        # Groundable values: specific leaf strings from ALL supplied
        # material (evidence items, event context, retrieved CTI).
        groundable = _collect_groundable_values(assessment)

        grounded = 0
        for claim in claims:
            if _has_valid_reference(claim, evidence_count, cti_count):
                grounded += 1
                continue
            claim_lower = claim.lower()
            if any(value in claim_lower for value in groundable):
                grounded += 1

        return grounded / len(claims), notes, invalid_refs

    # ------------------------------------------------------------------
    # Uncertainty / recommendations
    # ------------------------------------------------------------------

    @staticmethod
    def _check_uncertainty_warranted(
        analysis: LLMAnalysis, assessment: SecurityAssessment
    ) -> bool:
        """If evidence is sparse, uncertainty MUST be high."""
        evidence_count = len(assessment.evidence)
        if evidence_count == 0:
            return analysis.uncertainty.level == UncertaintyLevel.HIGH
        if evidence_count < 3:
            # Very sparse evidence — medium is tolerated, low is not.
            return analysis.uncertainty.level in (
                UncertaintyLevel.HIGH,
                UncertaintyLevel.MEDIUM,
            )
        return True  # Sufficient evidence — any level is acceptable

    @staticmethod
    def _check_recommendations(analysis: LLMAnalysis) -> tuple[bool, str]:
        recs = [r for r in analysis.analyst_recommendation if r.strip()]
        if not recs:
            return False, "No analyst recommendations were provided."
        meaningful = [r for r in recs if not _is_placeholder(r)]
        if not meaningful:
            return (
                False,
                "All analyst recommendations are placeholder text.",
            )
        return True, ""

    # ------------------------------------------------------------------
    # Unsupported claim scan
    # ------------------------------------------------------------------

    @classmethod
    def _scan_unsupported_claims(
        cls, analysis: LLMAnalysis, assessment: SecurityAssessment
    ) -> list[str]:
        """Heuristically detect invented structured facts.

        Extracts candidate entities (IPs, domains/URLs, CVE IDs, MITRE
        technique IDs, known threat-actor names, explicit port claims) from
        the LLM's text and flags any that do NOT appear in the flattened
        supplied-assessment corpus.  This cannot prove every natural-language
        statement is correct — see the module docstring.
        """
        corpus = _flatten_to_text(assessment.model_dump()).lower()
        llm_text = cls._llm_text_fields(analysis)

        found: list[str] = []

        # 1. Structured entities must appear verbatim in supplied material.
        for label, pattern in _ENTITY_PATTERNS:
            for match in pattern.finditer(llm_text):
                value = match.group(0)
                if value.lower() not in corpus:
                    found.append(f"{label} '{value}' not present in supplied data")

        # 2. Known threat-actor / intrusion-set names.
        for match in _THREAT_ACTOR_PATTERN.finditer(llm_text):
            value = match.group(0)
            if value.lower() not in corpus:
                found.append(f"threat actor / group '{value}' not present in supplied data")

        # 3. Explicit "port N" claims must reference a supplied port/value.
        supplied_ports = _collect_supplied_ports(assessment)
        for match in _PORT_PATTERN.finditer(llm_text):
            port = match.group(1)
            if port not in supplied_ports and not re.search(
                rf"\b{re.escape(port)}\b", corpus
            ):
                found.append(f"port {port} not present in supplied data")

        # Deduplicate, preserve order.
        return list(dict.fromkeys(found))

    # ------------------------------------------------------------------
    # Status derivation
    # ------------------------------------------------------------------

    @staticmethod
    def _derive_status(
        issues: list[str],
        failed_critical: bool,
        unsupported_count: int,
    ) -> ValidationStatus:
        if not issues:
            return ValidationStatus.PASSED
        if failed_critical or unsupported_count > 0:
            return ValidationStatus.FAILED
        return ValidationStatus.REVIEW


# ---------------------------------------------------------------------------
# Skipped-validation helper (used when LLM was unavailable)
# ---------------------------------------------------------------------------


def build_skipped_validation(reason: str | None = None) -> ValidationResult:
    """Return a ValidationResult indicating no validation was performed."""
    return ValidationResult(
        status=ValidationStatus.SKIPPED,
        issues=[
            reason
            or "LLM was unavailable — no output to validate."
        ],
        unsupported_claims=[],
        evidence_coverage=0.0,
        checks_run=[],
        checks_passed=0,
        checks_total=0,
        notes=[
            "Judge validation did not run because there was no LLM "
            "analysis to validate."
        ],
    )


# ---------------------------------------------------------------------------
# Utility functions
# ---------------------------------------------------------------------------


def _has_valid_reference(claim: str, evidence_count: int, cti_count: int) -> bool:
    """True when the claim cites an in-range [E-n] or [CTI-n] label."""
    for match in _EVIDENCE_REF.finditer(claim):
        idx = int(match.group(1))
        if 1 <= idx <= evidence_count:
            return True
    for match in _CTI_REF.finditer(claim):
        idx = int(match.group(1))
        if 1 <= idx <= cti_count:
            return True
    return False


def _is_specific_value(text: str) -> bool:
    """Heuristic: a leaf value specific enough to ground a claim.

    Requires length >= 5 AND either length >= 10 or containing a
    non-alphabetic character (digit, '.', ':', '-', '_', '@', '/').
    This excludes common words while keeping IPs, IDs, filenames, paths,
    usernames-with-digits, etc.
    """
    if len(text) < 5:
        return False
    if len(text) >= 10:
        return True
    return any(not ch.isalpha() for ch in text)


def _collect_groundable_values(assessment: SecurityAssessment) -> set[str]:
    """Collect specific supplied values that can ground an evidence claim."""
    values: set[str] = set()

    def collect(obj: Any) -> None:
        if isinstance(obj, dict):
            for v in obj.values():
                collect(v)
        elif isinstance(obj, (list, tuple, set)):
            for item in obj:
                collect(item)
        elif isinstance(obj, str):
            stripped = obj.strip()
            if stripped and _is_specific_value(stripped):
                values.add(stripped.lower())
        elif isinstance(obj, (int, float)) and not isinstance(obj, bool):
            text = str(obj)
            if _is_specific_value(text):
                values.add(text.lower())

    collect(assessment.model_dump())
    return values


def _collect_supplied_ports(assessment: SecurityAssessment) -> set[str]:
    """Collect port numbers explicitly present in the supplied assessment."""
    ports: set[str] = set()

    def collect(obj: Any) -> None:
        if isinstance(obj, dict):
            for key, value in obj.items():
                if "port" in str(key).lower() and value not in (None, ""):
                    ports.add(str(value))
                collect(value)
        elif isinstance(obj, (list, tuple, set)):
            for item in obj:
                collect(item)

    collect(assessment.event_context.model_dump())
    collect(assessment.evidence)
    collect(assessment.retrieved_cti)
    return ports


def _collect_tokens(obj: Any, tokens: set[str] | None = None) -> set[str]:
    """Recursively extract all string and scalar leaf values.

    Safely handles dicts, lists, tuples, sets, strings, numbers, booleans,
    and None.
    """
    if tokens is None:
        tokens = set()

    if isinstance(obj, dict):
        for v in obj.values():
            _collect_tokens(v, tokens)
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            _collect_tokens(item, tokens)
    elif isinstance(obj, (int, float, bool)):
        tokens.add(str(obj).lower())
    elif isinstance(obj, str):
        stripped = obj.strip()
        if stripped:
            tokens.add(stripped.lower())

    return tokens


def _flatten_to_text(obj: Any) -> str:
    """Flatten a nested object into a single string for substring search.

    Safely handles dicts, lists, tuples, sets, strings, numbers, booleans,
    and None.
    """
    parts: list[str] = []

    def collect(o: Any) -> None:
        if isinstance(o, dict):
            for v in o.values():
                collect(v)
        elif isinstance(o, (list, tuple, set)):
            for item in o:
                collect(item)
        elif o is not None:
            text = str(o).strip()
            if text:
                parts.append(text)

    collect(obj)
    return " ".join(parts)

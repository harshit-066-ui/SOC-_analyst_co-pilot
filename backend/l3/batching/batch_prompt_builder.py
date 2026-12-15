"""Batch-aware prompt builder for L3 multi-alert analysis.

Extends the existing single-alert ``PromptBuilder`` sections with:

- A shared scenario-context section (entities common to the batch) so
  genuinely shared context is stated once instead of repeated.
- Clearly labelled per-alert sections so alert-specific evidence stays
  distinguishable.
- A strict output contract: one JSON object keyed by alert_id, holding a
  separate assessment per alert.  The model may relate the alerts in its
  reasoning but MUST NOT merge them into one assessment.

All grounding rules from the single-alert prompt are preserved verbatim
in spirit: no invented IPs, actors, CVEs, techniques or risk scores.
"""

from __future__ import annotations

from typing import Any

from l3.batching.batcher import Batch
from l3.batching.correlation import CorrelationResult
from l3.models.schemas import SecurityAssessment
from l3.reasoning.prompt_builder import PromptBuilder

# Per-alert evidence and CTI limits inside a BATCH prompt are tighter than
# the single-alert limits because the batch combines up to 3 alerts in one
# request.  Keeping each alert's context compact prevents the input from
# consuming the model's full context window before it can write any output.
_BATCH_MAX_EVIDENCE_CHARS = 150   # vs 400 for single-alert
_BATCH_MAX_CTI_SNIPPETS   = 2     # vs 5 for single-alert
_BATCH_MAX_EVIDENCE_ITEMS = 3     # cap number of evidence items per alert

BATCH_SYSTEM_PROMPT = """\
You are a SOC analyst. Analyse each alert using ONLY the evidence below.
Never invent IPs, CVEs, actors, techniques, or risk scores not in the data.
Keep all text fields to 1-2 sentences maximum.

Emit fields in EXACTLY this order for each alert_id. Reply with ONLY this JSON (no prose, no markdown):
{"alerts":{"<alert_id>":{"uncertainty":{"level":"<low|medium|high>","reasons":["<10 words>"]},"mitre_interpretation":[{"technique_id":"<from mapping only>","technique_name":"<from mapping only>","relevance":"<10 words>","evidence_basis":"<field name>"}],"summary":"<1 sentence>","supporting_evidence":["<verbatim value>"],"analyst_recommendation":["<imperative sentence>"],"reasoning":"<2 sentences max, cite [E-N]>","possible_interpretations":["<1 sentence>"]}}}
One entry per alert_id. No risk score.
"""


class BatchPromptBuilder:
    """Builds the batch-aware user prompt for up to three related alerts."""

    def __init__(self) -> None:
        self._single = PromptBuilder()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def build(
        self,
        assessments: list[SecurityAssessment],
        batch: Batch,
        correlation: CorrelationResult,
    ) -> str:
        sections: list[str] = [
            self._section_shared_context(assessments, batch, correlation)
        ]
        for idx, assessment in enumerate(assessments, 1):
            sections.append(self._section_alert(assessment, idx))
        sections.append(self._section_instructions(assessments))
        return "\n\n".join(s for s in sections if s.strip())

    # ------------------------------------------------------------------
    # Sections
    # ------------------------------------------------------------------

    def _section_shared_context(
        self,
        assessments: list[SecurityAssessment],
        batch: Batch,
        correlation: CorrelationResult,
    ) -> str:
        group = next(
            (g for g in correlation.groups if g.group_id == batch.group_id), None
        )
        lines = [
            "=== [SHARED SCENARIO CONTEXT] ===",
            f"Correlation Group : {batch.group_id}",
            f"Alerts in Batch   : {', '.join(batch.alert_ids)}",
        ]
        if group is not None and group.correlated:
            lines.append(f"Grouping Signals  : {', '.join(group.matched_signals)}")
            lines.append(f"Correlation Score : {group.max_pair_score:.2f}")
            lines.append(f"Grouping Reason   : {group.correlation_reason}")

        # Entities common to every alert in the batch (stated once, reused).
        shared: dict[str, Any] = {}
        first_ctx = assessments[0].event_context
        shared["Source Platform"] = first_ctx.source_platform
        shared["Username"] = first_ctx.username
        shared["Hostname"] = first_ctx.hostname
        shared["Source IP"] = first_ctx.source_ip
        shared["Destination IP"] = first_ctx.destination_ip

        for label, value in shared.items():
            if value in (None, "", "unknown"):
                continue
            if all(
                str(getattr(a.event_context, _field_of(label)) or "") == str(value)
                for a in assessments[1:]
            ):
                lines.append(f"Shared {label:<14}: {value}")

        if not group or not group.correlated:
            lines.append(
                "NOTE: This batch contains a single alert with no reliable "
                "correlation to other alerts."
            )
        return "\n".join(lines)

    def _section_alert(self, assessment: SecurityAssessment, index: int) -> str:
        # Build all sections but override evidence and CTI with tighter
        # batch limits so the combined 3-alert prompt stays compact.
        inner = [
            self._single._section_event(assessment),
            self._single._section_context(assessment),
            self._single._section_mitre(assessment),
            self._single._section_rule(assessment),
            self._single._section_sigma(assessment, limit=2, chars=100),
            self._single._section_external_intel(assessment, limit=2, chars=100),
            self._single._section_risk_factors(assessment),
            self._section_cti_compact(assessment),
            self._section_evidence_compact(assessment),
        ]
        body = "\n\n".join(s for s in inner if s.strip())
        header = (
            f"########## [ALERT {index} | ID: {assessment.alert_id}] ##########"
        )
        return f"{header}\n{body}"

    @staticmethod
    def _section_cti_compact(a: SecurityAssessment) -> str:
        """CTI section with batch-safe limits (fewer snippets, shorter text)."""
        import json as _json
        snippets = a.retrieved_cti[:_BATCH_MAX_CTI_SNIPPETS]
        if not snippets:
            return (
                "=== [RETRIEVED CTI] ===\n"
                "No threat intelligence retrieved. Do NOT invent CTI."
            )
        lines = ["=== [RETRIEVED CTI] ==="]
        for idx, item in enumerate(snippets, 1):
            text = _json.dumps(item, ensure_ascii=False)[:_BATCH_MAX_EVIDENCE_CHARS]
            lines.append(f"[CTI-{idx}] {text}")
        return "\n".join(lines)

    @staticmethod
    def _section_evidence_compact(a: SecurityAssessment) -> str:
        """Evidence section with batch-safe limits (fewer items, shorter text)."""
        import json as _json
        if not a.evidence:
            return (
                "=== [AVAILABLE EVIDENCE] ===\n"
                "No structured evidence provided. Uncertainty MUST be 'high'."
            )
        lines = ["=== [AVAILABLE EVIDENCE] ==="]
        for idx, item in enumerate(a.evidence[:_BATCH_MAX_EVIDENCE_ITEMS], 1):
            if isinstance(item, dict):
                text = _json.dumps(item, ensure_ascii=False)
            else:
                text = str(item)
            if len(text) > _BATCH_MAX_EVIDENCE_CHARS:
                text = text[:_BATCH_MAX_EVIDENCE_CHARS] + "…"
            lines.append(f"[E-{idx}] {text}")
        return "\n".join(lines)

    @staticmethod
    def _section_instructions(assessments: list[SecurityAssessment]) -> str:
        ids = ", ".join(a.alert_id for a in assessments)
        return (
            "=== [INSTRUCTIONS] ===\n"
            f"Analyse EACH of the following alert IDs separately: {ids}.\n"
            "- Produce one assessment per alert_id; never merge alerts.\n"
            "- Your reasoning may reference the shared scenario context, but "
            "must cite each alert's own evidence items by label (e.g., [E-1]).\n"
            "- supporting_evidence must list verbatim field values from that "
            "alert's evidence.\n"
            "- mitre_interpretation must only reference technique_ids from "
            "that alert's [MITRE MAPPING] or [SIGMA DETECTIONS].\n"
            "- If a field shows 'not available', do not assume a value for it.\n"
            "- Return ONLY the JSON object keyed by alert_id. No preamble, no "
            "trailing text.\n"
        )


_SHARED_FIELD_MAP = {
    "Source Platform": "source_platform",
    "Username": "username",
    "Hostname": "hostname",
    "Source IP": "source_ip",
    "Destination IP": "destination_ip",
}


def _field_of(label: str) -> str:
    return _SHARED_FIELD_MAP.get(label, label.lower().replace(" ", "_"))

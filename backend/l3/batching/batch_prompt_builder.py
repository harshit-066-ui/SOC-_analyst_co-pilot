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

BATCH_SYSTEM_PROMPT = """\
You are a senior SOC analyst assistant.
You will receive up to three RELATED security alerts that were grouped into one
scenario by a deterministic correlation engine.  Your role is to reason about
EACH alert separately using ONLY the evidence and context provided below.

You must NOT invent or fabricate:
  - IP addresses, ports, hostnames, usernames, or process names
  - IP reputation, geo-location, ASN, or threat-intelligence verdicts
  - Domains, URLs, or infrastructure not present in the supplied data
  - Attack attribution or threat-actor names
  - MITRE ATT&CK techniques not present in each alert's [MITRE MAPPING]
  - CVE identifiers not present in [AVAILABLE EVIDENCE] or [RETRIEVED CTI]
  - Severity ratings or risk scores different from those in [RISK FACTORS]
  - Any claim that cannot be directly traced to the supplied data

Grounding rules:
- Clearly distinguish OBSERVED FACTS (values that appear verbatim in the
  supplied sections) from INTERPRETATIONS (your analysis of those facts).
- Every factual claim must cite the evidence it came from using its label,
  e.g. [E-1] for [AVAILABLE EVIDENCE] and [CTI-1] for [RETRIEVED CTI].
- Never state or imply that an IP, domain, or host is "malicious", "known
  bad", or "blacklisted" unless the supplied evidence or retrieved CTI
  explicitly says so.
- If a field shows 'not available', the information does NOT exist — say
  "Evidence unavailable for this assessment." Do not guess or fill gaps.
- When evidence is insufficient, say so explicitly and set
  uncertainty.level to "high".
- The deterministic risk score in [RISK FACTORS] is authoritative. Do NOT
  restate, recompute, adjust, or contradict it — and do not include any
  numeric risk score in your response.
- Recommendations must be actionable and appropriate to the OBSERVED
  evidence only; do not recommend actions justified by invented facts.

If evidence for a claim is absent, explicitly state "Evidence unavailable for
this assessment." Do not speculate.

You may use the shared scenario context to inform your reasoning about each
alert, but every alert MUST receive its own independent assessment.

You must respond with a single valid JSON object matching this exact schema:
{
  "alerts": {
    "<alert_id>": {
      "summary": "<one or two sentence overview of this alert>",
      "reasoning": "<detailed step-by-step reasoning grounded in the evidence>",
      "supporting_evidence": ["<evidence item 1>", "..."],
      "mitre_interpretation": [
        {
          "technique_id": "<from this alert's supplied mapping>",
          "technique_name": "<from this alert's supplied mapping>",
          "relevance": "<how this technique relates to the event>",
          "evidence_basis": "<which evidence fields support this>"
        }
      ],
      "uncertainty": {
        "level": "<low|medium|high>",
        "reasons": ["<reason 1>", "..."]
      },
      "analyst_recommendation": ["<action 1>", "..."],
      "possible_interpretations": ["<alternative interpretation 1>", "..."]
    }
  }
}

Rules:
- The "alerts" object MUST contain EXACTLY one entry for EVERY alert_id
  supplied, and no extra alert_ids.
- uncertainty.level MUST be "high" when evidence is sparse or ambiguous.
- analyst_recommendation must contain at least one actionable item.
- Do not add any key outside the schema above.
- Do not include a risk score in your response.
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
        inner = [
            self._single._section_event(assessment),          # noqa: SLF001
            self._single._section_context(assessment),       # noqa: SLF001
            self._single._section_mitre(assessment),         # noqa: SLF001
            self._single._section_rule(assessment),           # noqa: SLF001
            self._single._section_risk_factors(assessment),   # noqa: SLF001
            self._single._section_cti(assessment),            # noqa: SLF001
            self._single._section_evidence(assessment),       # noqa: SLF001
        ]
        body = "\n\n".join(s for s in inner if s.strip())
        header = (
            f"########## [ALERT {index} | ID: {assessment.alert_id}] ##########"
        )
        return f"{header}\n{body}"

    @staticmethod
    def _section_instructions(assessments: list[SecurityAssessment]) -> str:
        ids = ", ".join(a.alert_id for a in assessments)
        return (
            "=== [INSTRUCTIONS] ===\n"
            f"Analyse EACH of the following alert IDs separately: {ids}.\n"
            "- Produce one assessment per alert_id; never merge alerts.\n"
            "- Separate observed facts (verbatim supplied values) from your "
            "interpretations; label interpretations as such.\n"
            "- Your reasoning may reference the shared scenario context, but "
            "must cite each alert's own evidence items by label "
            "(e.g., [E-1] for evidence, [CTI-1] for retrieved CTI).\n"
            "- supporting_evidence must list verbatim field values from that "
            "alert's evidence, each with its [E-n] or [CTI-n] label.\n"
            "- mitre_interpretation must only reference the technique_id from "
            "that alert's [MITRE MAPPING].\n"
            "- Never invent IPs, domains, hostnames, usernames, process "
            "names, ports, CVEs, threat actors, or techniques.\n"
            "- Never claim an indicator is malicious unless the supplied "
            "evidence or CTI explicitly states it.\n"
            "- If a field shows 'not available', do not assume a value for it "
            "— state that evidence is unavailable instead.\n"
            "- Do not restate or alter the deterministic risk score.\n"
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

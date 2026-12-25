"""Evidence-grounded prompt builder for PART 3 LLM reasoning.

Design principles
-----------------
1. EVERY section in the prompt is explicitly labelled so the model can map
   its reasoning to a concrete evidence source.
2. Only data present in SecurityAssessment is included — the builder never
   synthesises facts or fills gaps with assumptions.
3. The instructions block explicitly prohibits the model from inventing:
     - IP reputation / geo-location
     - Attack attribution / threat actors
     - MITRE techniques not in the supplied mapping
     - CVEs not listed in evidence
     - Severity or risk scores
4. The expected output format is a strict JSON object matching LLMAnalysis.
"""

from __future__ import annotations

import json
from typing import Any

from l3.config import MAX_CTI_SNIPPETS, MAX_EVIDENCE_ITEM_CHARS
from l3.models.schemas import SecurityAssessment


# ---------------------------------------------------------------------------
# System prompt (constant, defines model behaviour)
# ---------------------------------------------------------------------------

SYSTEM_PROMPT = """\
You are a SOC analyst. Analyse the alert using ONLY the evidence below.
Never invent IPs, CVEs, actors, techniques, or risk scores not in the data.

Emit fields in EXACTLY this order. Reply with ONLY this JSON (no prose, no markdown):
{"uncertainty":{"level":"<low|medium|high>","reasons":["<10 words max>"]},"mitre_interpretation":[{"technique_id":"<from mapping only>","technique_name":"<from mapping only>","relevance":"<10 words max>","evidence_basis":"<field name>"}],"summary":"<1 sentence>","supporting_evidence":["<verbatim value from evidence>"],"analyst_recommendation":["<imperative sentence>"],"reasoning":"<2 sentences max, cite [E-N] labels>","possible_interpretations":["<1 sentence>"]}
"""


# ---------------------------------------------------------------------------
# User prompt builder
# ---------------------------------------------------------------------------


class PromptBuilder:
    """Constructs the structured user prompt payload from a SecurityAssessment."""

    def build(self, assessment: SecurityAssessment) -> str:
        """Return a fully-formed user prompt string.

        The prompt is divided into clearly separated sections so the model
        can attribute each claim to a specific evidence source.
        """
        sections: list[str] = [
            self._section_event(assessment),
            self._section_context(assessment),
            self._section_mitre(assessment),
            self._section_rule(assessment),
            self._section_sigma(assessment),
            self._section_external_intel(assessment),
            self._section_graph(assessment),
            self._section_risk_factors(assessment),
            self._section_cti(assessment),
            self._section_evidence(assessment),
            self._section_instructions(),
        ]
        return "\n\n".join(s for s in sections if s.strip())

    # ------------------------------------------------------------------
    # Individual sections
    # ------------------------------------------------------------------

    @staticmethod
    def _section_event(a: SecurityAssessment) -> str:
        lines = [
            "=== [EVENT] ===",
            f"Alert ID       : {a.alert_id}",
            f"Alert Name     : {a.alert.rule_name or 'N/A'}",
            f"Description    : {a.alert.description or 'N/A'}",
            f"Alert Severity : {a.alert.severity}",
            f"Timestamp      : {a.timestamp}",
        ]
        return "\n".join(lines)

    @staticmethod
    def _section_context(a: SecurityAssessment) -> str:
        ctx = a.event_context
        lines = [
            "=== [CONTEXT] ===",
            f"Source Platform    : {ctx.source_platform}",
            f"Event Type         : {ctx.event_type}",
            f"Source IP          : {ctx.source_ip or 'not available'}",
            f"Destination IP     : {ctx.destination_ip or 'not available'}",
            f"Source Port        : {ctx.source_port or 'not available'}",
            f"Destination Port   : {ctx.destination_port or 'not available'}",
            f"Hostname           : {ctx.hostname or 'not available'}",
            f"Username           : {ctx.username or 'not available'}",
            f"Process            : {ctx.process_name or 'not available'}",
            f"Protocol           : {ctx.protocol or 'not available'}",
            f"Action             : {ctx.action or 'not available'}",
            f"Message            : {ctx.message or 'not available'}",
        ]
        return "\n".join(lines)

    @staticmethod
    def _section_mitre(a: SecurityAssessment) -> str:
        m = a.mitre
        if not m.technique_id and not m.tactic:
            return (
                "=== [MITRE MAPPING] ===\n"
                "No MITRE ATT&CK mapping was provided for this alert. "
                "Do NOT infer or assign techniques."
            )
        lines = [
            "=== [MITRE MAPPING] ===",
            f"Tactic         : {m.tactic or 'N/A'}",
            f"Technique ID   : {m.technique_id or 'N/A'}",
            f"Technique Name : {m.technique_name or 'N/A'}",
        ]
        if m.sub_technique:
            lines.append(f"Sub-technique  : {m.sub_technique}")
        lines.append(
            "IMPORTANT: Only reference technique_ids listed in "
            "[MITRE MAPPING] or [SIGMA DETECTIONS]. "
            "Do not add or invent additional techniques."
        )
        return "\n".join(lines)

    @staticmethod
    def _section_sigma(a: SecurityAssessment, limit: int = 5, chars: int = 160) -> str:
        """Approved Sigma matches (local + external), bounded and labelled."""
        detections = list(getattr(a, "sigma_detections", []) or [])
        if not detections:
            return ""
        lines = ["=== [SIGMA DETECTIONS] ==="]
        for det in detections[:limit]:
            if not isinstance(det, dict):
                continue
            techniques = []
            for tech in ((det.get("attack") or {}).get("techniques") or []):
                if isinstance(tech, dict):
                    techniques.append(
                        f"{tech.get('id') or '?'} {tech.get('name') or ''} "
                        f"[{tech.get('provenance') or 'unresolved'}]".strip()
                    )
            evidence = []
            for item in (det.get("matched_evidence") or [])[:3]:
                if isinstance(item, dict):
                    evidence.append(
                        f"{item.get('field')} {item.get('operator')} "
                        f"{item.get('expected')} (actual: {item.get('actual')})"
                    )
            source = det.get("rule_source") or "sigma"
            lines.append(
                f"Σ {det.get('rule_id') or '?'} — {det.get('title') or 'untitled'} "
                f"({det.get('level') or 'unknown'}, {source})"
            )
            if techniques:
                lines.append(f"  ATT&CK: {'; '.join(techniques)}"[: chars + 120])
            if evidence:
                lines.append(f"  Evidence: {'; '.join(evidence)}"[: chars + 200])
        lines.append(
            "Sigma detections are additional deterministic evidence; "
            "do not invent further Sigma matches or techniques."
        )
        return "\n".join(lines)

    @staticmethod
    def _section_external_intel(
        a: SecurityAssessment, limit: int = 3, chars: int = 160
    ) -> str:
        """Cache-backed MITRE/NVD/KEV context, bounded and labelled."""
        intel = getattr(a, "external_intelligence", None) or {}
        if not isinstance(intel, dict):
            return ""
        mitre = [m for m in (intel.get("mitre") or []) if isinstance(m, dict)][:limit]
        vulns = [
            v for v in (intel.get("vulnerabilities") or []) if isinstance(v, dict)
        ][:limit]
        kev = [k for k in (intel.get("known_exploited") or []) if isinstance(k, dict)][
            :limit
        ]
        if not (mitre or vulns or kev):
            return ""
        lines = ["=== [EXTERNAL INTELLIGENCE] ==="]
        for item in mitre:
            lines.append(
                f"MITRE {item.get('technique_id') or '?'} "
                f"{item.get('name') or ''} [{item.get('provenance') or 'mitre_cache'}]"
                + (
                    f": {str(item.get('description') or '')[:chars]}"
                    if item.get("description")
                    else ""
                )
            )
        for item in vulns:
            lines.append(
                f"NVD {item.get('cve_id') or '?'} "
                f"CVSS {item.get('cvss_score')} ({item.get('cvss_severity') or 'unknown'})"
                + (
                    f": {str(item.get('description') or '')[:chars]}"
                    if item.get("description")
                    else ""
                )
            )
        for item in kev:
            lines.append(
                f"KEV {item.get('cve_id') or '?'} known-exploited"
                + (
                    f"; required action: {str(item.get('required_action') or '')[:chars]}"
                    if item.get("required_action")
                    else ""
                )
                + (f"; due {item.get('due_date')}" if item.get("due_date") else "")
            )
        lines.append(
            "External intelligence is context only — cite only identifiers "
            "listed here; do not invent CVEs, scores, or techniques."
        )
        return "\n".join(lines)

    @staticmethod
    def _section_graph(
        a: SecurityAssessment, max_nodes: int = 10, max_rels: int = 15, chars: int = 120
    ) -> str:
        """Graph-derived context from the lightweight Knowledge Graph.

        Lists connected entities, relationship types, supporting event IDs,
        and provenance.  Clearly labelled as graph-derived so the LLM does
        not confuse it with vector retrieval or external intelligence.
        """
        graph_context = list(getattr(a, "graph_context", []) or [])
        if not graph_context:
            return ""
        lines = ["=== [GRAPH-RETRIEVED CONTEXT] ==="]
        relationship_nodes = []
        for item in graph_context[:max_nodes]:
            if not isinstance(item, dict):
                continue
            # Special marker entry carrying relationships + source events.
            if "_graph_relationships" in item:
                relationship_nodes = list(item.get("_graph_relationships", []))
                source_events = list(item.get("_graph_source_events", []))
                lines.append(
                    f"Source events: {', '.join(source_events[:10])}"
                )
                continue
            node_id = item.get("node_id", "?")
            node_type = item.get("node_type", "?")
            value = item.get("value", "?")
            props = item.get("properties", {}) or {}
            src_events = item.get("source_event_ids", []) or []
            # Build a compact, human-readable line.
            extra = ""
            if props:
                prop_str = "; ".join(
                    f"{k}={v}" for k, v in list(props.items())[:3]
                )
                extra = f" [{prop_str}]"
            lines.append(
                f"  {node_type.upper()}: {value}{extra}"
                f" (evidence: {', '.join(src_events[:5])})"
            )
        if relationship_nodes:
            lines.append("Relationships:")
            for rel in relationship_nodes[:max_rels]:
                if not isinstance(rel, dict):
                    continue
                src = rel.get("source_id", "?")
                tgt = rel.get("target_id", "?")
                rtype = rel.get("relationship_type", "?")
                src_events = rel.get("source_event_ids", []) or []
                lines.append(
                    f"  {src} --{rtype}--> {tgt}"
                    f" (evidence: {', '.join(src_events[:5])})"
                )
        lines.append(
            "Graph relationships are recorded associations supported by "
            "event evidence — they do not prove malicious activity by "
            "themselves.  Do not invent relationships or techniques not "
            "listed here."
        )
        return "\n".join(lines)

    @staticmethod
    def _section_rule(a: SecurityAssessment) -> str:
        r = a.triggering_rule
        lines = [
            "=== [RULE RESULT] ===",
            f"Rule ID        : {r.id or 'N/A'}",
            f"Rule Name      : {r.name or 'N/A'}",
            f"Condition      : {r.condition or 'N/A'}",
        ]
        if r.threshold is not None:
            lines.append(f"Threshold      : {r.threshold}")
        return "\n".join(lines)

    @staticmethod
    def _section_risk_factors(a: SecurityAssessment) -> str:
        risk = a.risk
        if a.triggering_rule.id in ("SIGMA_ONLY", "UNMATCHED_SUSPICIOUS"):
            return (
                "=== [RISK FACTORS] ===\n"
                "No deterministic risk score exists for this unit (no Part 2 rule fired).\n"
                "Do NOT assign, quote, or invent a risk score. "
                "Analyse the evidence only; any AI-only finding is provisional."
            )
        lines = [
            "=== [RISK FACTORS] ===",
            f"Risk Score : {risk.score:.1f} / 100  (AUTHORITATIVE — do not change)",
            f"Risk Level : {risk.level}",
            "Factors    :",
        ]
        if risk.factors:
            for factor in risk.factors:
                lines.append(f"  • {factor}")
        else:
            lines.append("  (No specific factors recorded)")
        lines.append(
            "IMPORTANT: Do not alter, recompute, or contradict the risk score above."
        )
        return "\n".join(lines)

    @staticmethod
    def _section_cti(a: SecurityAssessment) -> str:
        snippets = a.retrieved_cti[:MAX_CTI_SNIPPETS]
        if not snippets:
            return (
                "=== [RETRIEVED CTI] ===\n"
                "No threat intelligence was retrieved for this alert. "
                "Do NOT invent CTI, threat actors, or CVEs."
            )
        lines = ["=== [RETRIEVED CTI] ==="]
        for idx, item in enumerate(snippets, 1):
            # Truncate each snippet to avoid token bloat
            text = json.dumps(item, ensure_ascii=False)[:MAX_EVIDENCE_ITEM_CHARS]
            lines.append(f"[CTI-{idx}] {text}")
        return "\n".join(lines)

    @staticmethod
    def _section_evidence(a: SecurityAssessment) -> str:
        if not a.evidence:
            return (
                "=== [AVAILABLE EVIDENCE] ===\n"
                "No structured evidence was provided. "
                "Uncertainty level MUST be 'high'."
            )
        lines = ["=== [AVAILABLE EVIDENCE] ==="]
        for idx, item in enumerate(a.evidence, 1):
            text = _truncate_evidence(item)
            lines.append(f"[E-{idx}] {text}")
        return "\n".join(lines)

    @staticmethod
    def _section_instructions() -> str:
        return (
            "=== [INSTRUCTIONS] ===\n"
            "Analyse the alert using ONLY the information in the sections above.\n"
            "- Your summary must be 1–2 sentences.\n"
            "- Your reasoning must cite specific evidence items by their label (e.g., [E-1]).\n"
            "- supporting_evidence must list verbatim field values from the evidence.\n"
            "- mitre_interpretation must only reference technique_ids from [MITRE MAPPING] or [SIGMA DETECTIONS].\n"
            "- If a field above shows 'not available', do not assume a value for it.\n"
            "- [GRAPH-RETRIEVED CONTEXT] lists recorded entity relationships from event evidence.  "
            "A relationship does not prove malicious activity; do not invent relationships.\n"
            "- Return ONLY the JSON object. No preamble, no trailing text.\n"
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _truncate_evidence(item: Any) -> str:
    """Serialise an evidence item and truncate to avoid prompt bloat."""
    if isinstance(item, dict):
        text = json.dumps(item, ensure_ascii=False)
    else:
        text = str(item)
    if len(text) > MAX_EVIDENCE_ITEM_CHARS:
        text = text[: MAX_EVIDENCE_ITEM_CHARS] + "…(truncated)"
    return text

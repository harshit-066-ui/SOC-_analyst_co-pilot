"""Configuration B — LLM Only.

Pipeline:  L2 enrichment → LLM direct analysis (no rule findings, no RAG)
Disabled:  Rule engine, Risk scoring, RAG, Judge
XAI:        deterministic explanation for every event

The LLM receives the enriched event context but NOT Part 2 rule findings.
Any risk estimate is clearly labelled as LLM-derived, not authoritative.
"""

from __future__ import annotations

import logging
import time
from typing import Any

from evaluation.configs.common import (
    safe_dict,
    safe_list,
    safe_str,
    validate_evaluation_response,
    xai_explanation_fields,
)
from l2.enricher import enrich_event
from l2.models import ContextEnrichedEvent
from l3.config import AI_MAX_TOKENS
from l3.reasoning.ai_client import LLMUnavailableError, AIClient

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# LLM-Only system prompt — explicitly withholds rule engine findings
# ---------------------------------------------------------------------------

_SYSTEM_PROMPT = """\
You are a SOC analyst. Analyze the event using ONLY the context provided.
Never invent IPs, CVEs, actors, or techniques not in the data.
Emit fields in EXACTLY this order. Reply with ONLY this JSON (no prose, no markdown, no extra keys):
{"classification":"<malicious|benign|uncertain>","estimated_risk_score":<0-100>,"confidence":"<low|medium|high>","estimated_severity":"<low|medium|high|critical>","summary":"<1 sentence>","mitre_techniques":["<if evidenced, else []>"],"reasoning":"<2 sentences max>","recommendations":["<action>"],"uncertainty_reasons":["<reason>"]}
classification MUST be exactly malicious, benign, or uncertain. estimated_risk_score is an LLM estimate only.
"""


def _build_event_prompt(enriched: ContextEnrichedEvent) -> str:
    """Build a prompt from an enriched event without rule findings."""
    event = getattr(enriched, "event", {})
    if not isinstance(event, dict):
        event = {}

    asset = getattr(enriched, "asset_context", None)
    user = getattr(enriched, "user_context", None)
    threat = getattr(enriched, "threat_context", None)
    mitre = getattr(enriched, "mitre_attack", None)

    source_platform = safe_str(event.get("source_platform"), default="unknown")
    event_type = safe_str(event.get("event_type"), default="unknown")
    timestamp = safe_str(event.get("timestamp"), default="unknown")
    action = safe_str(event.get("action"), default="unknown")
    message = safe_str(event.get("message"), default="not available", max_len=150)

    lines = [
        "=== [EVENT CONTEXT] ===",
        f"Source Platform : {source_platform}",
        f"Event Type      : {event_type}",
        f"Timestamp       : {timestamp}",
        f"Action          : {action}",
        f"Message         : {message}",
    ]

    src = safe_dict(event.get("source"))
    dst = safe_dict(event.get("destination"))
    if src.get("ip"):
        lines.append(f"Source IP       : {safe_str(src['ip'])}")
    if dst.get("ip"):
        lines.append(f"Destination IP  : {safe_str(dst['ip'])}")
    if src.get("port") is not None:
        lines.append(f"Source Port     : {safe_str(src['port'])}")
    if dst.get("port") is not None:
        lines.append(f"Destination Port: {safe_str(dst['port'])}")

    usr_evt = safe_dict(event.get("user"))
    if usr_evt.get("name"):
        lines.append(f"Event User      : {safe_str(usr_evt['name'])}")

    proc_evt = safe_dict(event.get("process"))
    if proc_evt.get("name"):
        lines.append(f"Process Name    : {safe_str(proc_evt['name'])}")

    lines.append("")
    lines.append("=== [ASSET CONTEXT] ===")
    lines.append(f"Asset Criticality : {safe_str(getattr(asset, 'criticality', None), default='unknown')}")
    lines.append(f"Asset Type        : {safe_str(getattr(asset, 'asset_type', None), default='unknown')}")
    lines.append(f"Hostname          : {safe_str(getattr(asset, 'hostname', None), default='unknown')}")

    lines.append("")
    lines.append("=== [USER CONTEXT] ===")
    lines.append(f"Username          : {safe_str(getattr(user, 'username', None), default='unknown')}")
    lines.append(f"Privilege Level   : {safe_str(getattr(user, 'privilege_level', None), default='unknown')}")

    ioc_matches = getattr(threat, "ioc_matches", None)
    if isinstance(ioc_matches, list) and ioc_matches:
        lines.append("")
        lines.append("=== [THREAT INDICATORS] ===")
        for ioc in ioc_matches[:2]:  # keep short
            lines.append(f"  IOC: {safe_str(ioc)}")

    techniques = getattr(mitre, "techniques", None)
    if isinstance(techniques, list) and techniques:
        lines.append("")
        lines.append("=== [L2 MITRE HINTS] ===")
        for t in techniques[:2]:  # keep short
            lines.append(f"  {safe_str(t)}")

    lines.append("")
    lines.append("=== [INSTRUCTIONS] ===")
    lines.append("Analyze this event and provide your assessment as JSON.")
    lines.append(
        "NOTE: No deterministic rule engine has been run. This is a pure LLM assessment."
    )

    return "\n".join(lines)


def run(
    normalized_events: list[dict[str, Any]],
    llm_client: AIClient | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Run LLM-Only configuration.

    Returns (results, errors).
    """
    errors: list[str] = []
    results: list[dict[str, Any]] = []
    client = llm_client or AIClient()

    # Step 1: L2 enrichment
    try:
        enriched_list = [enrich_event(e) for e in normalized_events]
    except Exception as exc:
        err = f"[llm_only] L2 enrichment failed: {exc}"
        logger.exception(err)
        errors.append(err)
        return [], errors

    # Step 2: LLM analysis per event (no rule findings, no RAG)
    from l3.routing import build_unmatched_unit

    for event, enriched in zip(normalized_events, enriched_list):
        event_id = str(event.get("event_id", "")) if isinstance(event, dict) else ""
        # Deterministic XAI for every event (no LLM involved).
        try:
            xai_unit = build_unmatched_unit(enriched, ["llm_only_no_rule_engine"])
            xai_fields = xai_explanation_fields(xai_unit)
        except Exception:
            xai_fields = {}
        t0 = time.perf_counter()
        try:
            prompt = _build_event_prompt(enriched)
            raw_text = client.complete(
                system_prompt=_SYSTEM_PROMPT,
                user_prompt=prompt,
                temperature=0.1,
                max_tokens=AI_MAX_TOKENS,
                validator=validate_evaluation_response,
            )
            parsed = validate_evaluation_response(raw_text)
            latency_ms = (time.perf_counter() - t0) * 1000

            results.append(
                {
                    "event_id": event_id,
                    "status": "completed",
                    "alert_fired": parsed.get("classification") == "malicious",
                    "rule_ids_fired": [],
                    "rule_names_fired": [],
                    "risk_score": parsed.get("estimated_risk_score"),
                    "risk_level": parsed.get("estimated_severity"),
                    "risk_score_source": "llm_estimate",
                    "llm_summary": parsed.get("summary", ""),
                    "llm_reasoning": parsed.get("reasoning", ""),
                    "llm_status": "available",
                    "llm_model": client.model,
                    "llm_recommendation": parsed.get("recommendations", []),
                    "mitre_technique_id": (
                        parsed.get("mitre_techniques", [None])[0]
                        if parsed.get("mitre_techniques")
                        else None
                    ),
                    **xai_fields,
                    "latency_ms": latency_ms,
                    "raw_output": parsed,
                }
            )
        except LLMUnavailableError as exc:
            latency_ms = (time.perf_counter() - t0) * 1000
            err = f"[llm_only] LLM unavailable for event {event_id}: {exc}"
            logger.warning(err)
            errors.append(err)
            results.append(
                {
                    "event_id": event_id,
                    "status": "failed",
                    "alert_fired": False,
                    "rule_ids_fired": [],
                    "rule_names_fired": [],
                    "risk_score": None,
                    "risk_level": None,
                    "risk_score_source": "none",
                    "llm_status": "unavailable",
                    "llm_model": client.model,
                    "latency_ms": latency_ms,
                    "error": str(exc),
                    **xai_fields,
                    "raw_output": {},
                }
            )
        except Exception as exc:
            latency_ms = (time.perf_counter() - t0) * 1000
            err = f"[llm_only] Unexpected error for event {event_id}: {exc}"
            logger.exception(err)
            errors.append(err)
            results.append(
                {
                    "event_id": event_id,
                    "status": "failed",
                    "alert_fired": False,
                    "rule_ids_fired": [],
                    "rule_names_fired": [],
                    "risk_score": None,
                    "risk_level": None,
                    "risk_score_source": "none",
                    "llm_status": "failed",
                    "llm_model": getattr(client, "model", None),
                    "latency_ms": latency_ms,
                    "error": str(exc),
                    **xai_fields,
                    "raw_output": {},
                }
            )

    return results, errors

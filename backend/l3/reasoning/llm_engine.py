"""LLM engine — orchestrates prompt construction, API call, and response parsing.

This module is the single entry point for LLM reasoning.  All callers should
use LLMEngine.analyze() and handle the returned LLMAnalysis or check for
llm_status == LLMStatus.UNAVAILABLE in FinalSecurityAssessment.

Failure contract
----------------
If the LLM is unreachable, returns a structured unavailability object so that
the rest of the pipeline (XAI, validation) can continue without the LLM.
The application will NEVER crash due to LLM failure.
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from datetime import datetime
from typing import Any

from l3.config import OPENROUTER_MODEL, SCHEMA_VERSION
from l3.models.schemas import (
    LLMAnalysis,
    LLMStatus,
    MitreInterpretation,
    ModelMetadata,
    SecurityAssessment,
    UncertaintyBlock,
    UncertaintyLevel,
)
from l3.reasoning.openrouter_client import LLMUnavailableError, OpenRouterClient
from l3.reasoning.prompt_builder import SYSTEM_PROMPT, PromptBuilder

logger = logging.getLogger(__name__)


class LLMEngine:
    """Drives the full LLM reasoning cycle for a single SecurityAssessment.

    Parameters
    ----------
    client:
        Injected OpenRouterClient.  Defaults to a fresh instance using config.
    """

    def __init__(self, client: OpenRouterClient | None = None) -> None:
        self._client = client or OpenRouterClient()
        self._prompt_builder = PromptBuilder()

    @property
    def client(self) -> OpenRouterClient:
        """The underlying OpenRouter client (shared with batch engine)."""
        return self._client

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def analyze(
        self, assessment: SecurityAssessment
    ) -> tuple[LLMAnalysis | None, LLMStatus, str | None]:
        """Run LLM reasoning for the given SecurityAssessment.

        Returns
        -------
        (LLMAnalysis | None, LLMStatus, error_message | None)
            - LLMAnalysis is None when the LLM is unavailable.
            - LLMStatus reflects availability.
            - error_message is set when unavailable.
        """
        user_prompt = self._prompt_builder.build(assessment)

        logger.info(
            "Starting LLM analysis | alert_id=%s | model=%s",
            assessment.alert_id,
            self._client.model,
        )

        try:
            raw_text = self._client.complete(
                system_prompt=SYSTEM_PROMPT,
                user_prompt=user_prompt,
                temperature=0.1,
                max_tokens=2048,
            )
        except LLMUnavailableError as exc:
            logger.warning("LLM unavailable: %s", exc)
            return None, LLMStatus.UNAVAILABLE, str(exc)

        # Parse and validate response
        try:
            llm_analysis = self._parse_response(raw_text, assessment)
            logger.info(
                "LLM analysis complete | alert_id=%s", assessment.alert_id
            )
            return llm_analysis, LLMStatus.AVAILABLE, None
        except Exception as exc:  # noqa: BLE001
            logger.error(
                "Failed to parse LLM response for alert_id=%s: %s",
                assessment.alert_id,
                exc,
            )
            # Return partial status — we got a response but couldn't parse it
            return None, LLMStatus.PARTIAL, (
                f"LLM response received but could not be parsed: {exc}"
            )

    # ------------------------------------------------------------------
    # Public parsing helper (shared with the batch-aware engine)
    # ------------------------------------------------------------------

    def parse_analysis_dict(
        self, data: dict[str, Any], assessment: SecurityAssessment
    ) -> LLMAnalysis:
        """Parse an already-extracted per-alert JSON dict into LLMAnalysis.

        Shared by the single-alert path and the batch-aware engine so both
        apply identical MITRE filtering and schema rules.
        """
        return self._build_analysis(data, assessment)

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _parse_response(
        self, raw_text: str, assessment: SecurityAssessment
    ) -> LLMAnalysis:
        """Parse LLM JSON text into a validated LLMAnalysis model."""
        data = self._extract_json(raw_text)
        return self._build_analysis(data, assessment)

    def _build_analysis(
        self, data: dict[str, Any], assessment: SecurityAssessment
    ) -> LLMAnalysis:
        """Validate the raw response dict and build an LLMAnalysis.

        Strict contract: missing/empty required fields, wrong container
        types, or an invalid uncertainty block raise ``ValueError`` so the
        caller records a PARTIAL result instead of a fabricated success.
        Unsupported MITRE technique IDs are PRESERVED (not discarded) so the
        Judge can detect and report them.
        """
        if not isinstance(data, dict):
            raise ValueError(
                f"LLM response payload is not a JSON object: {type(data).__name__}"
            )

        summary = _require_nonempty_str(data, "summary")
        reasoning = _require_nonempty_str(data, "reasoning")

        supporting_evidence = _coerce_str_list_field(
            data, "supporting_evidence"
        )
        analyst_recommendation = _coerce_str_list_field(
            data, "analyst_recommendation"
        )
        possible_interpretations = _coerce_str_list_field(
            data, "possible_interpretations"
        )
        uncertainty = _build_uncertainty(data.get("uncertainty"))

        # MITRE interpretation — preserve every supplied entry, including
        # technique IDs that do NOT match the Part 2 mapping.  The Judge is
        # responsible for flagging unsupported techniques; silently dropping
        # them here would hide hallucinations.
        mitre_interps = _build_mitre_interpretations(
            data.get("mitre_interpretation")
        )

        # Model metadata
        metadata = ModelMetadata(
            provider="OpenRouter",
            model=self._client.model,
            timestamp=datetime.utcnow().isoformat() + "Z",
            response_id=str(uuid.uuid4()),
        )

        return LLMAnalysis(
            alert_id=assessment.alert_id,
            summary=summary,
            reasoning=reasoning,
            supporting_evidence=supporting_evidence,
            mitre_interpretation=mitre_interps,
            uncertainty=uncertainty,
            analyst_recommendation=analyst_recommendation,
            possible_interpretations=possible_interpretations,
            model_metadata=metadata,
            schema_version=SCHEMA_VERSION,
        )

    @staticmethod
    def _extract_json(raw_text: str) -> dict[str, Any]:
        """Extract a JSON object from the LLM's response text.

        Handles:
        - Direct JSON objects
        - Markdown fenced JSON blocks (```json ... ``` or ``` ... ```) anywhere in text
        - Stripping <think>...</think> reasoning tags
        - Outermost JSON boundary detection
        """
        text = raw_text.strip()

        # 1. Strip reasoning/thinking tags (common in DeepSeek / reasoning models)
        text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()

        # 2. Check for markdown code fences anywhere in the text
        code_fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, flags=re.DOTALL)
        if code_fence_match:
            candidate = code_fence_match.group(1).strip()
            try:
                data = json.loads(candidate)
                if isinstance(data, dict):
                    return data
            except json.JSONDecodeError:
                pass

        # 3. Try parsing text directly as JSON
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                return data
        except json.JSONDecodeError:
            pass

        # 4. Fallback: locate outermost matching curly braces { ... }
        first_brace = text.find("{")
        last_brace = text.rfind("}")
        if first_brace != -1 and last_brace > first_brace:
            candidate = text[first_brace : last_brace + 1].strip()
            try:
                data = json.loads(candidate)
                if isinstance(data, dict):
                    return data
                raise ValueError(f"Expected JSON object, got {type(data).__name__}")
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"LLM response contains invalid JSON: {exc}\n---\n{candidate[:300]}"
                ) from exc

        raise ValueError(
            f"No JSON object found in LLM response:\n---\n{text[:300]}"
        )

# ---------------------------------------------------------------------------
# Response validation helpers
# ---------------------------------------------------------------------------


def _require_nonempty_str(data: dict[str, Any], field: str) -> str:
    """Return a required string field or raise ``ValueError``.

    Missing, non-string, empty, or whitespace-only values are rejected —
    placeholder defaults must never make incomplete output look valid.
    """
    value = data.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            f"LLM response missing required field '{field}' "
            f"(got {type(value).__name__})"
        )
    return value.strip()


def _coerce_str_list_field(data: dict[str, Any], field: str) -> list[str]:
    """Validate an optional list-of-strings field.

    Missing/None -> ``[]``.  A non-list value raises ``ValueError``; list
    items are coerced to strings and empty entries dropped.
    """
    value = data.get(field)
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(
            f"LLM response field '{field}' must be a list, "
            f"got {type(value).__name__}"
        )
    result: list[str] = []
    for item in value:
        if isinstance(item, (dict, list)):
            raise ValueError(
                f"LLM response field '{field}' contains a non-scalar item"
            )
        text = str(item).strip()
        if text:
            result.append(text)
    return result


def _build_uncertainty(value: Any) -> UncertaintyBlock:
    """Build a validated UncertaintyBlock or raise ``ValueError``."""
    if not isinstance(value, dict):
        raise ValueError(
            "LLM response missing or invalid 'uncertainty' object "
            f"(got {type(value).__name__})"
        )
    level_raw = value.get("level")
    if not isinstance(level_raw, str):
        raise ValueError(
            "LLM response 'uncertainty.level' must be a string, "
            f"got {type(level_raw).__name__}"
        )
    try:
        level = UncertaintyLevel(level_raw.strip().lower())
    except ValueError as exc:
        raise ValueError(
            f"LLM response 'uncertainty.level' has invalid value "
            f"'{level_raw}' — expected low|medium|high"
        ) from exc

    reasons_raw = value.get("reasons", [])
    if reasons_raw is None:
        reasons_raw = []
    if not isinstance(reasons_raw, list):
        raise ValueError(
            "LLM response 'uncertainty.reasons' must be a list, "
            f"got {type(reasons_raw).__name__}"
        )
    reasons = [str(r).strip() for r in reasons_raw if str(r).strip()]
    return UncertaintyBlock(level=level, reasons=reasons)


def _build_mitre_interpretations(value: Any) -> list[MitreInterpretation]:
    """Build MITRE interpretation entries, preserving unsupported IDs."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(
            f"LLM response field 'mitre_interpretation' must be a list, "
            f"got {type(value).__name__}"
        )
    interps: list[MitreInterpretation] = []
    for item in value:
        if not isinstance(item, dict):
            logger.warning(
                "Skipping non-object mitre_interpretation entry: %r", item
            )
            continue
        interps.append(
            MitreInterpretation(
                technique_id=str(item.get("technique_id", "") or ""),
                technique_name=str(item.get("technique_name", "") or ""),
                relevance=str(item.get("relevance", "") or ""),
                evidence_basis=str(item.get("evidence_basis", "") or ""),
            )
        )
    return interps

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
import time
import uuid
from datetime import datetime
from typing import Any

from l3.config import AI_MAX_TOKENS, SCHEMA_VERSION
from l3.models.schemas import (
    LLMAnalysis,
    LLMStatus,
    MitreInterpretation,
    ModelMetadata,
    SecurityAssessment,
    UncertaintyBlock,
    UncertaintyLevel,
)
from l3.reasoning.ai_client import AIClient, LLMUnavailableError
from l3.reasoning.prompt_builder import SYSTEM_PROMPT, PromptBuilder

logger = logging.getLogger(__name__)


class LLMEngine:
    """Drives the full LLM reasoning cycle for a single SecurityAssessment.

    Parameters
    ----------
    client:
        Injected AIClient.  Defaults to a fresh instance using config.
    """

    def __init__(self, client: AIClient | None = None) -> None:
        self._client = client or AIClient()
        self._prompt_builder = PromptBuilder()

    @property
    def client(self) -> AIClient:
        """The underlying AI client (shared with the batch engine)."""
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

        llm_start = time.time()
        logger.info(
            "Starting LLM analysis | alert_id=%s | model=%s | "
            "provider=%s",
            assessment.alert_id,
            self._client.model,
            self._client.provider,
        )

        try:
            raw_text = self._client.complete(
                system_prompt=SYSTEM_PROMPT,
                user_prompt=user_prompt,
                temperature=0.1,
                max_tokens=AI_MAX_TOKENS,
            )
        except LLMUnavailableError as exc:
            elapsed = time.time() - llm_start
            logger.warning(
                "LLM unavailable | alert_id=%s | model=%s | "
                "elapsed=%.3fs | error=%s",
                assessment.alert_id,
                self._client.model,
                elapsed,
                str(exc)[:200],
            )
            return None, LLMStatus.UNAVAILABLE, str(exc)

        # Parse and validate response
        try:
            llm_analysis = self._parse_response(raw_text, assessment)
            elapsed = time.time() - llm_start
            logger.info(
                "LLM analysis complete | alert_id=%s | model=%s | "
                "elapsed=%.3fs",
                assessment.alert_id,
                self._client.model,
                elapsed,
            )
            return llm_analysis, LLMStatus.AVAILABLE, None
        except Exception as exc:  # noqa: BLE001
            elapsed = time.time() - llm_start
            logger.error(
                "Failed to parse LLM response | alert_id=%s | model=%s | "
                "elapsed=%.3fs | error=%s",
                assessment.alert_id,
                self._client.model,
                elapsed,
                str(exc)[:200],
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

        # Build uncertainty block
        uncertainty_data = data.get("uncertainty", {})
        if isinstance(uncertainty_data, str):
            uncertainty_data = {"level": uncertainty_data, "reasons": []}
        uncertainty = UncertaintyBlock(
            level=self._coerce_uncertainty(
                uncertainty_data.get("level", "high")
            ),
            reasons=_ensure_str_list(uncertainty_data.get("reasons", [])),
        )

        # Build MITRE interpretation list — only from supplied mappings:
        # the Part 2 mapping plus techniques on Sigma detections.
        supplied_technique_id = assessment.mitre.technique_id
        supplied_technique_name = assessment.mitre.technique_name
        allowed_techniques: dict[str, str] = {}
        if supplied_technique_id:
            allowed_techniques[supplied_technique_id] = supplied_technique_name
        for det in getattr(assessment, "sigma_detections", []) or []:
            if isinstance(det, dict):
                for tech in ((det.get("attack") or {}).get("techniques") or []):
                    if isinstance(tech, dict) and tech.get("id"):
                        allowed_techniques[str(tech["id"])] = str(
                            tech.get("name") or ""
                        )
        raw_mitre = data.get("mitre_interpretation", [])
        mitre_interps: list[MitreInterpretation] = []
        for item in raw_mitre if isinstance(raw_mitre, list) else []:
            if not isinstance(item, dict):
                continue
            tech_id = item.get("technique_id", "")
            # Only accept technique IDs present in the supplied evidence
            if tech_id and tech_id not in allowed_techniques:
                logger.warning(
                    "LLM returned unsupported technique_id=%s (allowed %s) — discarding",
                    tech_id,
                    sorted(allowed_techniques),
                )
                continue
            mitre_interps.append(
                MitreInterpretation(
                    technique_id=tech_id or supplied_technique_id,
                    technique_name=item.get(
                        "technique_name",
                        allowed_techniques.get(tech_id, supplied_technique_name),
                    ),
                    relevance=str(item.get("relevance", "")),
                    evidence_basis=str(item.get("evidence_basis", "")),
                )
            )

        # Model metadata
        metadata = ModelMetadata(
            provider=getattr(self._client, "_base_url", "ai_provider"),
            model=self._client.model,
            timestamp=datetime.utcnow().isoformat() + "Z",
            response_id=str(uuid.uuid4()),
        )

        return LLMAnalysis(
            alert_id=assessment.alert_id,
            summary=str(data.get("summary", "")).strip() or "No summary provided.",
            reasoning=str(data.get("reasoning", "")).strip() or "No reasoning provided.",
            supporting_evidence=_ensure_str_list(
                data.get("supporting_evidence", [])
            ),
            mitre_interpretation=mitre_interps,
            uncertainty=uncertainty,
            analyst_recommendation=_ensure_str_list(
                data.get("analyst_recommendation", [])
            ),
            possible_interpretations=_ensure_str_list(
                data.get("possible_interpretations", [])
            ),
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

    @staticmethod
    def _coerce_uncertainty(value: Any) -> UncertaintyLevel:
        """Map a raw string to UncertaintyLevel, defaulting to HIGH on failure."""
        try:
            return UncertaintyLevel(str(value).lower())
        except ValueError:
            return UncertaintyLevel.HIGH


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _ensure_str_list(value: Any) -> list[str]:
    """Convert a raw value to a list of strings."""
    if isinstance(value, list):
        return [str(item) for item in value]
    if isinstance(value, str):
        return [value] if value.strip() else []
    return []

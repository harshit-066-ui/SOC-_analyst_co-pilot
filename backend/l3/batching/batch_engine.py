"""Batch-aware LLM processing for up to three correlated alerts.

Contract
--------
``BatchLLMEngine.analyze_batch`` sends ONE chat-completion request for
the whole batch (genuine batching: shared context stated once, one API
call for up to three alerts), then maps the response back to the
original alert IDs.

Failure handling (controlled, never uncontrolled):
- Malformed / unparseable batch response, missing alert IDs, or
  incomplete per-alert assessments trigger a CONTROLLED per-alert
  fallback using the existing single-alert ``LLMEngine.analyze`` (which
  itself retains the OpenRouter primary/fallback behaviour).
- Valid results for other alerts in the same batch are preserved.
- One batch failing never affects another batch.
- Every alert ends with a traceable outcome: an ``LLMAnalysis`` or a
  structured (unavailable / partial, error) result.

No LLM is used for grouping — the engine only consumes batches produced
by the deterministic correlation engine.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any

from l3.batching.batch_prompt_builder import BATCH_SYSTEM_PROMPT, BatchPromptBuilder
from l3.config import AI_MAX_TOKENS
from l3.models.schemas import LLMAnalysis, LLMStatus, SecurityAssessment
from l3.reasoning.ai_client import AIClient, LLMUnavailableError
from l3.reasoning.llm_engine import LLMEngine

logger = logging.getLogger(__name__)

# Token budget per batch: generous per alert (reasoning models spend
# budget on internal reasoning before the JSON answer), capped at the
# configured global maximum and further clamped to the model's
# OpenRouter limits by the AIClient at send time.
_TOKENS_PER_ALERT = 8192
_BATCH_TOKEN_FLOOR = 2048


@dataclass
class BatchLLMResult:
    """Per-alert LLM outcomes plus batch-level execution metrics."""

    per_alert: dict[str, tuple[LLMAnalysis | None, LLMStatus, str | None]] = field(
        default_factory=dict
    )
    llm_request_count: int = 0
    retry_count: int = 0
    fallback_count: int = 0
    elapsed_seconds: float = 0.0
    batch_fallback_alerts: list[str] = field(default_factory=list)
    batch_response_valid: bool = True
    batch_error: str | None = None

    @property
    def successful_alerts(self) -> list[str]:
        return [aid for aid, (a, s, _) in self.per_alert.items() if a is not None]

    @property
    def failed_alerts(self) -> list[str]:
        return [aid for aid, (a, _, _) in self.per_alert.items() if a is None]


class BatchLLMEngine:
    """Batch-aware LLM analysis with per-alert identity preservation."""

    def __init__(self, client: AIClient | None = None) -> None:
        self._client = client or AIClient()
        self._engine = LLMEngine(client=self._client)
        self._prompt_builder = BatchPromptBuilder()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def analyze_batch(
        self,
        assessments: list[SecurityAssessment],
        batch,  # l3.batching.batcher.Batch (avoid circular import in signature)
        correlation,  # l3.batching.correlation.CorrelationResult
    ) -> BatchLLMResult:
        """Analyse up to three related alerts in one LLM request.

        Returns a :class:`BatchLLMResult` keyed by the ORIGINAL alert IDs.
        """
        result = BatchLLMResult()
        by_id = {a.alert_id: a for a in assessments}
        # Defensive: never process the same alert twice, even if a batch
        # were (erroneously) built with duplicate IDs.  Order preserved.
        unique_ids: list[str] = []
        for aid in batch.alert_ids:
            if aid not in unique_ids:
                unique_ids.append(aid)
        # Unknown IDs (defensive) are skipped, never crash the batch flow.
        ordered = [by_id[aid] for aid in unique_ids if aid in by_id]

        requests_before = self._client.request_count
        retries_before = self._client.retry_count
        fallbacks_before = self._client.fallback_count
        start = time.perf_counter()

        # ---- single batch request ---------------------------------------
        user_prompt = self._prompt_builder.build(ordered, batch, correlation)
        max_tokens = min(
            AI_MAX_TOKENS, _TOKENS_PER_ALERT * len(ordered) + _BATCH_TOKEN_FLOOR
        )
        batch_analysis: dict[str, dict[str, Any]] | None = None
        batch_error: str | None = None

        try:
            raw_text = self._client.complete(
                system_prompt=BATCH_SYSTEM_PROMPT,
                user_prompt=user_prompt,
                temperature=0.1,
                max_tokens=max_tokens,
            )
            batch_analysis = self._extract_batch_payload(raw_text, ordered)
        except Exception as exc:  # noqa: BLE001
            batch_error = str(exc)
            result.batch_response_valid = False
            # Accurate logging: a sticky connection/infrastructure failure
            # on the client (e.g. TLS certificate verification) means NO
            # individual fallback will be attempted — later batches also
            # fail fast with zero further requests.
            connection_failed = (
                getattr(self._client, "connection_failure", None) is not None
            )
            fail_fast = (
                "no further requests will be attempted" in str(exc)
            )
            if fail_fast:
                # Sticky fail-fast: this batch issued ZERO requests; the
                # connection failure was already reported by the first
                # affected batch.
                logger.info(
                    "Batch %s skipped: client already in connection-failure "
                    "state; no LLM request attempted, individual fallback "
                    "skipped.",
                    batch.batch_id,
                )
            elif connection_failed:
                logger.warning(
                    "Batch %s LLM request failed: connection/infrastructure "
                    "failure detected; skipping individual-alert fallback. "
                    "Error: %s",
                    batch.batch_id,
                    exc,
                )
            else:
                logger.warning(
                    "Batch %s LLM request failed: %s — falling back to "
                    "individual alerts",
                    batch.batch_id,
                    exc,
                )

        # ---- map response to alert IDs (identity verified) -------------
        for assessment in ordered:
            aid = assessment.alert_id
            payload = (batch_analysis or {}).get(aid)
            if payload is not None:
                # A payload with neither summary nor reasoning is treated as
                # malformed (the single-alert parser would otherwise fill
                # placeholders) — route it to the individual fallback.
                has_content = bool(
                    str(payload.get("summary") or "").strip()
                    or str(payload.get("reasoning") or "").strip()
                )
                if not has_content:
                    result.per_alert[aid] = (
                        None,
                        LLMStatus.PARTIAL,
                        "batch response payload for this alert is empty or "
                        "missing summary/reasoning",
                    )
                else:
                    try:
                        analysis = self._engine.parse_analysis_dict(
                            payload, assessment
                        )
                        result.per_alert[aid] = (
                            analysis,
                            LLMStatus.AVAILABLE,
                            None,
                        )
                    except Exception as exc:  # noqa: BLE001
                        logger.warning(
                            "Assessment for %s failed schema validation: %s",
                            aid,
                            exc,
                        )
                        result.per_alert[aid] = (None, LLMStatus.PARTIAL, str(exc))
            else:
                result.per_alert[aid] = (
                    None,
                    LLMStatus.PARTIAL,
                    "Alert missing from batch response"
                    + (f" (batch error: {batch_error})" if batch_error else ""),
                )

        # ---- failure routing ---------------------------------------------
        # Connection-infrastructure failures (TLS certificate verification,
        # unreachable network) are sticky on the client: retrying individual
        # alerts would only repeat the doomed connection.  All alerts get an
        # explicit UNAVAILABLE status with the connection error, keeping
        # their original IDs; NO individual requests are attempted.
        connection_down = getattr(self._client, "connection_failure", None)

        for assessment in ordered:
            aid = assessment.alert_id
            if result.per_alert[aid][0] is None and connection_down is not None:
                result.per_alert[aid] = (
                    None,
                    LLMStatus.UNAVAILABLE,
                    f"LLM unreachable (connection/infrastructure failure): "
                    f"{connection_down}",
                )

        # ---- controlled individual fallback -----------------------------
        # Only for RECOVERABLE batch failures (malformed / incomplete /
        # missing per-alert payloads).  Never entered when the connection
        # itself is down.
        if connection_down is None:
            for assessment in ordered:
                aid = assessment.alert_id
                analysis, status, error = result.per_alert[aid]
                if analysis is None:
                    result.batch_fallback_alerts.append(aid)
                    logger.info(
                        "Individual fallback for alert %s (batch %s)", aid, batch.batch_id
                    )
                    try:
                        result.per_alert[aid] = self._engine.analyze(assessment)
                    except Exception as exc:  # noqa: BLE001
                        logger.warning(
                            "Individual fallback failed for alert %s: %s", aid, exc
                        )
                        result.per_alert[aid] = (None, LLMStatus.UNAVAILABLE, str(exc))

        result.elapsed_seconds = time.perf_counter() - start
        result.llm_request_count = self._client.request_count - requests_before
        result.retry_count = self._client.retry_count - retries_before
        result.fallback_count = self._client.fallback_count - fallbacks_before
        result.batch_error = batch_error
        return result

    # ------------------------------------------------------------------
    # Response extraction
    # ------------------------------------------------------------------

    def _extract_batch_payload(
        self, raw_text: str, assessments: list[SecurityAssessment]
    ) -> dict[str, dict[str, Any]]:
        """Extract and identity-verify the batch response.

        Accepted shapes:
        - ``{"alerts": {"<alert_id>": {...}, ...}}``
        - a dict directly keyed by the known alert IDs
        - ``{"assessments": [{"alert_id": ..., ...}, ...]}``

        The order of model-generated assessments is NEVER trusted —
        mapping is verified by alert_id.
        """
        text = raw_text.strip()
        candidate: dict[str, Any] | None = None

        # Markdown fence
        import re

        fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, flags=re.DOTALL)
        if fence:
            try:
                parsed = json.loads(fence.group(1))
                if isinstance(parsed, dict):
                    candidate = parsed
            except json.JSONDecodeError:
                pass
        if candidate is None:
            try:
                parsed = json.loads(text)
                if isinstance(parsed, dict):
                    candidate = parsed
            except json.JSONDecodeError:
                first, last = text.find("{"), text.rfind("}")
                if first != -1 and last > first:
                    try:
                        parsed = json.loads(text[first : last + 1])
                        if isinstance(parsed, dict):
                            candidate = parsed
                    except json.JSONDecodeError:
                        candidate = None

        if candidate is None:
            raise ValueError("Batch LLM response is not a JSON object")

        payload: dict[str, dict[str, Any]] = {}

        inner = candidate.get("alerts")
        if isinstance(inner, dict):
            payload = {str(k): v for k, v in inner.items() if isinstance(v, dict)}
        elif isinstance(inner, list):
            for item in inner:
                if isinstance(item, dict) and item.get("alert_id"):
                    payload[str(item["alert_id"])] = item

        if not payload:
            listing = candidate.get("assessments")
            if isinstance(listing, list):
                for item in listing:
                    if isinstance(item, dict) and item.get("alert_id"):
                        payload[str(item["alert_id"])] = item

        if not payload:
            # Direct alert-id-keyed dict?
            known = {a.alert_id for a in assessments}
            direct = {
                str(k): v
                for k, v in candidate.items()
                if str(k) in known and isinstance(v, dict)
            }
            if direct:
                payload = direct

        # Identity verification.
        # The model sometimes returns IDs with minor formatting differences
        # (extra spaces, different case, truncated suffix).  Build a
        # canonical lookup: normalized_id -> original_id so we can recover
        # near-matches rather than silently discarding them.
        known = {a.alert_id for a in assessments}
        # Canonical form: strip whitespace, uppercase
        canonical = {aid.strip().upper(): aid for aid in known}

        normalized_payload: dict[str, dict[str, Any]] = {}
        unresolved: list[str] = []

        for raw_aid, v in payload.items():
            # Exact match first
            if raw_aid in known:
                normalized_payload[raw_aid] = v
                continue
            # Normalized match (case/whitespace)
            norm = raw_aid.strip().upper()
            if norm in canonical:
                resolved = canonical[norm]
                logger.debug(
                    "Batch response ID '%s' normalized to known ID '%s'",
                    raw_aid, resolved,
                )
                normalized_payload[resolved] = v
                continue
            # Prefix match — model may have truncated the ID
            prefix_match = next(
                (orig for orig in known if orig.upper().startswith(norm[:8]) or norm.startswith(orig.upper()[:8])),
                None,
            )
            if prefix_match:
                logger.debug(
                    "Batch response ID '%s' matched by prefix to known ID '%s'",
                    raw_aid, prefix_match,
                )
                normalized_payload[prefix_match] = v
                continue
            unresolved.append(raw_aid)

        if unresolved:
            logger.warning(
                "Batch response contained unresolvable alert IDs (discarded): %s "
                "(known IDs: %s)",
                unresolved,
                sorted(known),
            )
        return normalized_payload

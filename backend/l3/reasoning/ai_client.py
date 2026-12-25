"""OpenRouter HTTP client with primary/fallback models and token budgets.

OpenRouter (https://openrouter.ai/api/v1) is the sole supported AI
provider. Model selection stays environment-driven (``AI_PRIMARY_MODEL``
/ ``AI_FALLBACK_MODEL`` / ``AI_BASE_URL`` in ``l3/config.py``); nothing
here assumes a local/self-hosted endpoint.

Responsibilities
----------------
- Read AI_API_KEY from the environment (never hardcoded).
- Primary model with graceful fallback on recoverable upstream errors.
- Context-aware completion-token budgets clamped to the model's
  OpenRouter output cap and remaining context window.
- Truncation recovery: ``finish_reason: length`` responses are retried
  with an escalated token budget (never the same limit again); only
  complete, valid outputs are ever accepted.
- Automatic recovery from provider response_format incompatibility.
- Per-call diagnostics: provider, model, configured/effective budgets,
  actual usage, finish reason, truncation status, retries, outcome.
- Raise LLMUnavailableError for all unrecoverable failure modes so the
  caller can degrade gracefully — the application must NEVER crash due
  to LLM unavailability.
"""

from __future__ import annotations

import json
import logging
import ssl
from typing import Any, Callable

import httpx
import time
import truststore
import uuid

from l3.config import (
    AI_API_KEY,
    AI_BASE_URL,
    AI_FALLBACK_MODEL,
    AI_MAX_TOKENS,
    AI_MIN_COMPLETION_TOKENS,
    AI_PRIMARY_MODEL,
    AI_TIMEOUT,
    AI_TOKEN_SAFETY_MARGIN_TOKENS,
    AI_TRUNCATION_ESCALATION_MULTIPLIER,
    AI_TRUNCATION_MAX_ESCALATIONS,
    model_token_limits,
)

logger = logging.getLogger(__name__)


class LLMUnavailableError(Exception):
    """Raised when the LLM is unreachable or returns an unusable response."""


class TruncatedResponseError(LLMUnavailableError):
    """The provider stopped mid-response (``finish_reason: length``).

    Carries the model and provider-reported ``usage`` so the caller can
    retry with an escalated completion-token budget.  The truncated
    content itself is never returned or accepted as a valid output.
    """

    def __init__(
        self,
        message: str,
        *,
        model: str = "",
        usage: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.model = model
        self.usage = usage or {}
        self.finish_reason = "length"


# ---------------------------------------------------------------------------
# SSL / TLS certificate-verification failure detection
# ---------------------------------------------------------------------------

_SSL_FAILURE_MARKERS = (
    "CERTIFICATE_VERIFY_FAILED",
    "certificate verify failed",
    "unable to get local issuer certificate",
    "self signed certificate",
    "self-signed certificate",
    "ssl: certificate",
)


def _is_ssl_verification_failure(exc: BaseException | None) -> bool:
    """True when the failure is a TLS certificate-verification problem.

    These are client-environment/infrastructure failures: retrying the
    request or switching models cannot fix them, and certificate
    validation is NEVER bypassed (no verify=False, no insecure flags).
    """
    if exc is None:
        return False
    try:
        import ssl as _ssl

        if isinstance(exc, _ssl.SSLError):
            return True
        if isinstance(exc, _ssl.SSLCertVerificationError):
            return True
    except Exception:  # noqa: BLE001
        pass
    text = str(exc).lower()
    return any(marker.lower() in text for marker in _SSL_FAILURE_MARKERS)


def _is_recoverable_error(exc: Exception) -> bool:
    """Determine if an error on the primary model warrants trying fallback."""
    if _is_ssl_verification_failure(exc):
        return False
    if isinstance(exc, (httpx.TimeoutException, httpx.RequestError)):
        return True
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        if code in (429, 500, 502, 503, 504, 404):
            return True
        if code == 400:
            text = exc.response.text.lower()
            if "auth" in text or "unauthorized" in text or "api key" in text or "credit" in text:
                return False
            return True
        if code in (401, 403):
            return False
    if isinstance(exc, TruncatedResponseError):
        # Handled by the dedicated budget-escalation path in
        # _attempt_model — never by a same-budget corrective retry.
        return False
    if isinstance(exc, LLMUnavailableError):
        msg = str(exc).lower()
        if "api key" in msg or "unauthorized" in msg or "auth" in msg or "credit" in msg:
            return False
        # Empty response: the model returned HTTP 200 but no content.
        # Retrying with the same token budget will produce the same result —
        # this is a provider/model token-cap issue, not a transient error.
        if "empty response" in msg:
            return False
        # Truncated: finish_reason=length means the output budget was
        # exhausted. The fallback model has the same budget — won't help.
        if "finish_reason: length" in msg or "response truncated" in msg:
            return False
        return True
    if isinstance(exc, (ValueError, json.JSONDecodeError)):
        return True
    return False


def _categorize_failure(exc: Exception | None) -> str:
    """Classify an exception into a failure category for logging."""
    if exc is None:
        return "none"
    if _is_ssl_verification_failure(exc):
        return "ssl_certificate_verification_failure"
    if isinstance(exc, httpx.TimeoutException):
        return "timeout"
    if isinstance(exc, httpx.HTTPStatusError):
        return f"http_{exc.response.status_code}"
    if isinstance(exc, httpx.RequestError):
        return "network_error"
    if isinstance(exc, (json.JSONDecodeError, ValueError)):
        return "invalid_json_or_schema"
    if isinstance(exc, LLMUnavailableError):
        msg = str(exc).lower()
        if "empty response" in msg:
            return "empty_response"
        if "truncated" in msg or "finish_reason: length" in msg:
            return "truncated"
        if "timeout" in msg or "timed out" in msg:
            return "timeout"
        if "api error" in msg:
            return "provider_api_error"
    return "general_error"


def _is_response_format_unsupported(exc: Exception) -> bool:
    """Check if an HTTP 400 error was caused by response_format incompatibility."""
    if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code == 400:
        text = exc.response.text.lower()
        return (
            "response format" in text
            or "response_format" in text
            or "json_object is not supported" in text
            or "json_object" in text
        )
    if isinstance(exc, LLMUnavailableError):
        msg = str(exc).lower()
        return "response format" in msg or "json_object" in msg
    return False


class AIClient:
    """OpenRouter client with primary/fallback models and token budgets.

    The provider is OpenRouter (see ``AI_BASE_URL`` in .env); model
    selection remains environment-driven with no code changes needed.

    Parameters
    ----------
    model:
        Backward-compatibility shorthand for primary_model.
    primary_model:
        Override primary model (defaults to AI_PRIMARY_MODEL from env).
    fallback_model:
        Override fallback model (defaults to AI_FALLBACK_MODEL from env).
    base_url:
        Override provider base URL (defaults to AI_BASE_URL from env).
    """

    COMPLETIONS_PATH = "/chat/completions"

    def __init__(
        self,
        model: str | None = None,
        primary_model: str | None = None,
        fallback_model: str | None = None,
        base_url: str | None = None,
    ) -> None:
        self.primary_model = primary_model or model or AI_PRIMARY_MODEL
        self.fallback_model = fallback_model or AI_FALLBACK_MODEL
        self.last_used_model: str = self.primary_model
        self.last_finish_reason: str | None = None
        self.last_usage: dict[str, Any] = {}
        # Read max_tokens from config at call time (not import time) so a
        # server restart with a new .env value is picked up without having
        # to recreate the client.  Callers can still override per-call.
        self.default_max_tokens: int | None = None  # None = read from config each call
        # Execution-time measurement counters (used by performance report).
        self.request_count: int = 0
        self.retry_count: int = 0
        self.fallback_count: int = 0
        # Cumulative provider-reported token usage (Benchmark Section C).
        # Only values actually present in a provider ``usage`` object are
        # accumulated — nothing is estimated when a provider omits usage.
        self.usage_input_tokens_total: int = 0
        self.usage_output_tokens_total: int = 0
        self.usage_input_reported_count: int = 0
        self.usage_output_reported_count: int = 0
        # Truncation diagnostics (cumulative) + last-call diagnostics.
        self.truncation_count: int = 0
        self.truncation_recovery_attempts: int = 0
        self.truncation_recovered_count: int = 0
        self.last_truncated: bool = False
        self.last_configured_max_tokens: int | None = None
        self.last_effective_max_tokens: int | None = None
        self.last_prompt_tokens_estimate: int | None = None
        self.last_recovery_outcome: str = ""
        self.last_diagnostics: dict[str, Any] = {}
        # Sticky connection-infrastructure failure (e.g. TLS certificate
        # verification).  Once set, complete() fails fast.
        self.connection_failure: str | None = None
        self._api_key = AI_API_KEY
        self._base_url = (base_url or AI_BASE_URL).rstrip("/")
        self._timeout = AI_TIMEOUT
        # Provider label for diagnostics (OpenRouter is the sole provider;
        # anything else is reported by its URL host rather than assumed).
        host = self._base_url.split("://", 1)[-1].split("/", 1)[0]
        self.provider: str = "openrouter" if "openrouter.ai" in host else (host or "openrouter")
        # TLS context backed by the Windows native certificate store.
        # Certificate verification stays ENABLED — verify=False is never used.
        self._ssl_context = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        # Cache of models where providers rejected response_format json_object.
        self._unsupported_response_format_models: set[str] = set()

    @property
    def model(self) -> str:
        """Active / last-used model identifier (backward compatibility)."""
        return self.last_used_model or self.primary_model

    @model.setter
    def model(self, value: str) -> None:
        self.primary_model = value
        self.last_used_model = value

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def complete(
        self,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.1,
        max_tokens: int | None = None,
        validator: Callable[[str], Any] | None = None,
        max_retries_per_model: int = 1,
    ) -> str:
        """Send a chat-completion request with primary model and automatic fallback.

        Returns the raw assistant message text (validated JSON if a
        validator is provided).

        Raises LLMUnavailableError when all models fail or an
        unrecoverable error occurs.
        """
        if not self._api_key:
            elapsed = time.time() - request_start
            logger.error(
                "LLM request failed | request_id=%s | provider=%s | "
                "model=%s | status=failed | elapsed=%.3fs | "
                "error=API_KEY_NOT_CONFIGURED",
                request_id, self.provider, self.primary_model, elapsed,
            )
            raise LLMUnavailableError(
                "AI_API_KEY is not set. "
                "Export the variable in your shell or .env file."
            )

        if self.connection_failure is not None:
            elapsed = time.time() - request_start
            logger.error(
                "LLM request failed | request_id=%s | provider=%s | "
                "model=%s | status=failed | elapsed=%.3fs | "
                "error=connection_failure: %s",
                request_id, self.provider, self.primary_model, elapsed,
                self.connection_failure,
            )
            raise LLMUnavailableError(
                "AI provider is unreachable due to a connection/infrastructure "
                "failure; no further requests will be attempted in this "
                f"process: {self.connection_failure}"
            )

        self.request_count += 1

        # Generate a request ID for tracing this LLM call through logs
        request_id = f"req_{int(time.time()*1000)}_{self.request_count}"
        request_start = time.time()

        # Configured completion-token budget for this call (the value the
        # caller/env asked for).  The *effective* per-model budget is
        # derived from it inside _attempt_model via _completion_budget
        # (model output cap + remaining context window) and may be
        # escalated after a truncation.  No hardcoded fallback budget:
        # unset means the configured AI_MAX_TOKENS from l3/config.py.
        configured_max_tokens = (
            max_tokens
            if max_tokens is not None
            else (
                self.default_max_tokens
                if self.default_max_tokens is not None
                else AI_MAX_TOKENS
            )
        )

        logger.info(
            "LLM request started | request_id=%s | provider=%s | model=%s | "
            "configured_max_tokens=%d",
            request_id, self.provider, self.primary_model,
            configured_max_tokens,
        )
        self.last_configured_max_tokens = configured_max_tokens
        self.last_truncated = False
        self.last_recovery_outcome = ""

        # 1. Attempt Primary Model
        primary_content, primary_err = self._attempt_model(
            model=self.primary_model,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            temperature=temperature,
            max_tokens=configured_max_tokens,
            validator=validator,
            max_retries_per_model=max_retries_per_model,
        )
        if primary_content is not None:
            self.last_used_model = self.primary_model
            elapsed = time.time() - request_start
            usage = self.last_usage if isinstance(self.last_usage, dict) else {}
            logger.info(
                "LLM request completed | request_id=%s | provider=%s | "
                "model=%s | status=success | "
                "elapsed=%.3fs | completion_tokens=%s | "
                "finish_reason=%s",
                request_id, self.provider, self.primary_model, elapsed,
                usage.get("completion_tokens"), self.last_finish_reason,
            )
            return primary_content

        # 2. Attempt Fallback Model
        if self.fallback_model and self.fallback_model != self.primary_model:
            self.fallback_count += 1
            logger.warning(
                "Primary model %s failed (%s); attempting fallback model %s",
                self.primary_model,
                primary_err,
                self.fallback_model,
            )
            fallback_content, fallback_err = self._attempt_model(
                model=self.fallback_model,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                temperature=temperature,
                max_tokens=configured_max_tokens,
                validator=validator,
                max_retries_per_model=max_retries_per_model,
            )
            if fallback_content is not None:
                self.last_used_model = self.fallback_model
                elapsed = time.time() - request_start
                usage = self.last_usage if isinstance(self.last_usage, dict) else {}
                logger.info(
                    "LLM request completed | request_id=%s | provider=%s | "
                    "model=%s | status=success | "
                    "elapsed=%.3fs | completion_tokens=%s | "
                    "finish_reason=%s (fallback)",
                    request_id, self.provider, self.fallback_model, elapsed,
                    usage.get("completion_tokens"), self.last_finish_reason,
                )
                return fallback_content

            logger.error(
                "Both primary (%s) and fallback (%s) models failed. "
                "Primary: %s | Fallback: %s",
                self.primary_model,
                self.fallback_model,
                primary_err,
                fallback_err,
            )
            elapsed = time.time() - request_start
            logger.error(
                "LLM request failed | request_id=%s | provider=%s | "
                "models=[%s, %s] | status=failed | elapsed=%.3fs | "
                "primary_error=%s | fallback_error=%s",
                request_id, self.provider, self.primary_model,
                self.fallback_model, elapsed,
                str(primary_err)[:200], str(fallback_err)[:200],
            )
            raise LLMUnavailableError(
                f"Both primary model ({self.primary_model}) and fallback model "
                f"({self.fallback_model}) failed. "
                f"Primary: {primary_err}; Fallback: {fallback_err}"
            ) from fallback_err

        elapsed = time.time() - request_start
        logger.error(
            "LLM request failed | request_id=%s | provider=%s | "
            "model=%s | status=failed | elapsed=%.3fs | error=%s",
            request_id, self.provider, self.primary_model, elapsed,
            str(primary_err)[:200],
        )
        raise (
            primary_err
            if isinstance(primary_err, LLMUnavailableError)
            else LLMUnavailableError(str(primary_err))
        ) from primary_err

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    # -- completion-token budgeting + diagnostics -------------------------

    @staticmethod
    def _estimate_prompt_tokens(system_prompt: str, user_prompt: str) -> int:
        """Conservative prompt-token estimate (~3 chars/token + overhead).

        Used only to reserve context headroom; actual provider-reported
        ``prompt_tokens`` are recorded separately in diagnostics.
        """
        total_chars = len(system_prompt or "") + len(user_prompt or "")
        return total_chars // 3 + 16

    def _completion_budget(
        self, model: str, configured_max: int, system_prompt: str, user_prompt: str
    ) -> tuple[int, int]:
        """Effective completion budget for one request.

        ``min(configured, model output cap, context - prompt - margin)``,
        floored at ``AI_MIN_COMPLETION_TOKENS`` when the context ceiling
        allows it.  Returns ``(effective_tokens, prompt_token_estimate)``.
        """
        prompt_estimate = self._estimate_prompt_tokens(system_prompt, user_prompt)
        context_window, max_output = model_token_limits(model)
        budget = int(configured_max or AI_MAX_TOKENS)
        if max_output:
            budget = min(budget, int(max_output))
        if context_window:
            ceiling = int(context_window) - prompt_estimate - int(
                AI_TOKEN_SAFETY_MARGIN_TOKENS
            )
            budget = min(budget, ceiling)
            if budget < int(AI_MIN_COMPLETION_TOKENS) and ceiling >= int(
                AI_MIN_COMPLETION_TOKENS
            ):
                budget = int(AI_MIN_COMPLETION_TOKENS)
        return max(budget, 256), prompt_estimate

    def _escalate_budget(
        self, model: str, current_budget: int, system_prompt: str, user_prompt: str
    ) -> int:
        """Next budget after a truncation (never <= current when headroom)."""
        multiplier = max(2, int(AI_TRUNCATION_ESCALATION_MULTIPLIER))
        escalated = max(current_budget * multiplier, current_budget + 4096)
        context_window, max_output = model_token_limits(model)
        if max_output:
            escalated = min(escalated, int(max_output))
        if context_window:
            prompt_estimate = self._estimate_prompt_tokens(system_prompt, user_prompt)
            ceiling = (
                int(context_window)
                - prompt_estimate
                - int(AI_TOKEN_SAFETY_MARGIN_TOKENS)
            )
            escalated = min(escalated, ceiling)
        return escalated

    def _record_diagnostics(
        self,
        *,
        model: str,
        configured_max_tokens: int,
        effective_max_tokens: int,
        prompt_tokens_estimate: int,
        attempts: int,
        truncated: bool,
        recovery_outcome: str,
    ) -> None:
        """Store last-call diagnostics (Section: token-capacity reporting)."""
        usage = self.last_usage if isinstance(self.last_usage, dict) else {}
        self.last_configured_max_tokens = configured_max_tokens
        self.last_effective_max_tokens = effective_max_tokens
        self.last_prompt_tokens_estimate = prompt_tokens_estimate
        self.last_truncated = truncated
        self.last_recovery_outcome = recovery_outcome
        self.last_diagnostics = {
            "provider": self.provider,
            "model": model,
            "configured_max_tokens": configured_max_tokens,
            "effective_max_tokens": effective_max_tokens,
            "prompt_tokens_estimate": prompt_tokens_estimate,
            "prompt_tokens_actual": usage.get("prompt_tokens", usage.get("input_tokens")),
            "completion_tokens_actual": usage.get(
                "completion_tokens", usage.get("output_tokens")
            ),
            "total_tokens_actual": usage.get("total_tokens"),
            "finish_reason": self.last_finish_reason,
            "truncated": truncated,
            "retry_count": self.retry_count,
            "truncation_count": self.truncation_count,
            "truncation_recovery_attempts": self.truncation_recovery_attempts,
            "truncation_recovered_count": self.truncation_recovered_count,
            "attempts": attempts,
            "recovery_outcome": recovery_outcome,
        }
        logger.info(
            "LLM call diagnostics | provider=%s model=%s configured_max=%d "
            "effective_max=%d prompt_est=%d completion_actual=%s "
            "finish_reason=%s truncated=%s attempts=%d outcome=%s",
            self.provider,
            model,
            configured_max_tokens,
            effective_max_tokens,
            prompt_tokens_estimate,
            self.last_diagnostics["completion_tokens_actual"],
            self.last_finish_reason,
            truncated,
            attempts,
            recovery_outcome,
        )

    def _attempt_model(
        self,
        model: str,
        system_prompt: str,
        user_prompt: str,
        temperature: float,
        max_tokens: int,
        validator: Callable[[str], Any] | None,
        max_retries_per_model: int,
    ) -> tuple[str | None, Exception | None]:
        """Try a single model with corrective + truncation-escalation retries.

        ``max_tokens`` is the *configured* budget for this call.  The
        effective budget sent per attempt is derived by
        ``_completion_budget``; a truncated (``finish_reason: length``)
        response retries with an escalated budget (bounded by the model
        cap/context and by ``AI_TRUNCATION_MAX_ESCALATIONS``) and is
        never accepted as a successful output.  When no headroom
        remains, ``(None, error)`` is returned so complete() can try
        the fallback model with its own budget.
        """
        configured_max = int(max_tokens or AI_MAX_TOKENS)
        current_budget, prompt_estimate = self._completion_budget(
            model, configured_max, system_prompt, user_prompt
        )
        current_prompt = user_prompt
        current_model_err: Exception | None = None
        attempts = 0
        corrective_used = False
        escalations = 0

        while True:
            attempts += 1
            # Re-derive the prompt estimate / clamp for this attempt's
            # prompt (corrective retries append a suffix).
            prompt_estimate = self._estimate_prompt_tokens(
                system_prompt, current_prompt
            )
            current_budget, _ = self._completion_budget(
                model, current_budget, system_prompt, current_prompt
            )
            try:
                content = self._send_completion(
                    model=model,
                    system_prompt=system_prompt,
                    user_prompt=current_prompt,
                    temperature=temperature,
                    max_tokens=current_budget,
                )
                if validator is not None:
                    validator(content)
                self.last_used_model = model
                outcome = (
                    "recovered_after_truncation" if escalations else "completed"
                )
                if escalations:
                    self.truncation_recovered_count += 1
                self._record_diagnostics(
                    model=model,
                    configured_max_tokens=configured_max,
                    effective_max_tokens=current_budget,
                    prompt_tokens_estimate=prompt_estimate,
                    attempts=attempts,
                    truncated=False,
                    recovery_outcome=outcome,
                )
                logger.info(
                    "Model %s succeeded (attempt %d, finish_reason=%s, "
                    "effective_max_tokens=%d, outcome=%s)",
                    model,
                    attempts,
                    self.last_finish_reason,
                    current_budget,
                    outcome,
                )
                return content, None

            except TruncatedResponseError as exc:
                current_model_err = exc
                self.last_truncated = True
                logger.warning(
                    "Model %s truncated (finish_reason=length, "
                    "effective_max_tokens=%d, escalations=%d): %s",
                    model,
                    current_budget,
                    escalations,
                    exc,
                )
                exhausted = escalations >= max(0, int(AI_TRUNCATION_MAX_ESCALATIONS))
                next_budget = (
                    self._escalate_budget(
                        model, current_budget, system_prompt, current_prompt
                    )
                    if not exhausted
                    else current_budget
                )
                if exhausted or next_budget <= current_budget:
                    self._record_diagnostics(
                        model=model,
                        configured_max_tokens=configured_max,
                        effective_max_tokens=current_budget,
                        prompt_tokens_estimate=prompt_estimate,
                        attempts=attempts,
                        truncated=True,
                        recovery_outcome="truncated_unrecovered",
                    )
                    err = LLMUnavailableError(
                        f"Model {model} response truncated (finish_reason: length) "
                        f"and no completion-token headroom remains after "
                        f"{attempts} attempt(s): {exc}"
                    )
                    err.__cause__ = exc
                    return None, err
                escalations += 1
                self.truncation_recovery_attempts += 1
                self.retry_count += 1
                logger.info(
                    "Retrying model %s with escalated budget %d -> %d "
                    "(truncation recovery %d)",
                    model,
                    current_budget,
                    next_budget,
                    escalations,
                )
                current_budget = next_budget
                # Same user prompt (content was cut off, not wrong); only
                # the budget changes — never repeat the same limit.
                current_prompt = user_prompt
                prompt_estimate = self._estimate_prompt_tokens(
                    system_prompt, current_prompt
                )
                continue

            except Exception as exc:
                current_model_err = exc
                category = _categorize_failure(exc)
                logger.warning(
                    "Model %s attempt %d failed (category=%s): %s",
                    model,
                    attempts,
                    category,
                    exc,
                )
                if not _is_recoverable_error(exc):
                    logger.error(
                        "Model %s unrecoverable error (category=%s): %s",
                        model,
                        category,
                        exc,
                    )
                    raise (
                        exc
                        if isinstance(exc, LLMUnavailableError)
                        else LLMUnavailableError(str(exc))
                    ) from exc
                if corrective_used or max_retries_per_model < 1:
                    break
                corrective_used = True
                self.retry_count += 1
                current_prompt = (
                    f"{user_prompt}\n\n"
                    f"[CORRECTION REQUIRED]: Your previous response failed due to {category} "
                    f"({current_model_err}). Respond with ONLY a valid, complete JSON object "
                    f"conforming strictly to the requested schema. Keep the summary and reasoning "
                    f"concise to prevent truncation."
                )
                logger.info(
                    "Retrying model %s (corrective attempt, category=%s)",
                    model,
                    category,
                )
                continue

        failure_msg = (
            f"{model} failed after {attempts} attempt(s): {current_model_err}"
        )
        logger.error("Model %s failed. %s", model, failure_msg)
        err = LLMUnavailableError(f"Model failed. {failure_msg}")
        err.__cause__ = current_model_err
        return None, err

    def _send_completion(
        self,
        model: str,
        system_prompt: str,
        user_prompt: str,
        temperature: float,
        max_tokens: int,
    ) -> str:
        """Send a single chat-completion request to OpenRouter."""
        headers = self._build_headers()
        send_response_format = model not in self._unsupported_response_format_models
        payload = self._build_payload(
            model=model,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            temperature=temperature,
            max_tokens=max_tokens,
            include_response_format=send_response_format,
        )

        try:
            response = httpx.post(
                f"{self._base_url}{self.COMPLETIONS_PATH}",
                headers=headers,
                json=payload,
                timeout=self._timeout,
                verify=self._ssl_context,
            )
            return self._extract_content(response, model=model)
        except httpx.HTTPStatusError as exc:
            if send_response_format and _is_response_format_unsupported(exc):
                logger.warning(
                    "Provider for model %s does not support response_format "
                    "json_object; retrying with prompt-enforced JSON.",
                    model,
                )
                self._unsupported_response_format_models.add(model)
                self.retry_count += 1
                fallback_payload = self._build_payload(
                    model=model,
                    system_prompt=system_prompt,
                    user_prompt=user_prompt,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    include_response_format=False,
                )
                try:
                    retry_response = httpx.post(
                        f"{self._base_url}{self.COMPLETIONS_PATH}",
                        headers=headers,
                        json=fallback_payload,
                        timeout=self._timeout,
                        verify=self._ssl_context,
                    )
                    return self._extract_content(retry_response, model=model)
                except Exception as retry_exc:
                    self._handle_http_error(retry_exc, model)
            self._handle_http_error(exc, model)
        except httpx.TimeoutException as exc:
            raise LLMUnavailableError(
                f"Request for model {model} timed out after {self._timeout}s: {exc}"
            ) from exc
        except httpx.RequestError as exc:
            if _is_ssl_verification_failure(exc):
                self.connection_failure = (
                    "TLS/SSL certificate verification failed while contacting "
                    "the AI provider — the local trust store could not validate "
                    "the server certificate. Fix the Python certificate bundle "
                    "or proxy CA configuration and restart."
                )
                raise LLMUnavailableError(
                    f"{self.connection_failure} Underlying error: {exc}"
                ) from exc
            raise LLMUnavailableError(
                f"Network error contacting AI provider for model {model}: {exc}"
            ) from exc

    def _handle_http_error(self, exc: Exception, model: str) -> None:
        if isinstance(exc, httpx.HTTPStatusError):
            body = exc.response.text[:500]
            raise LLMUnavailableError(
                f"AI provider returned HTTP {exc.response.status_code} "
                f"for model {model}: {body}"
            ) from exc
        raise exc

    def _build_headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
            "HTTP-Referer": "https://soc-analyst-copilot",
            "X-Title": "SOC Analyst Co-Pilot",
        }

    def _build_payload(
        self,
        model: str,
        system_prompt: str,
        user_prompt: str,
        temperature: float,
        max_tokens: int,
        include_response_format: bool = True,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if include_response_format:
            payload["response_format"] = {"type": "json_object"}
        return payload

    def _extract_content(self, response: httpx.Response, model: str) -> str:
        """Parse HTTP response and extract assistant message text."""
        try:
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            body = exc.response.text[:500]
            raise LLMUnavailableError(
                f"AI provider returned HTTP {exc.response.status_code} "
                f"for model {model}: {body}"
            ) from exc

        try:
            data: dict[str, Any] = response.json()
        except Exception as exc:
            raise LLMUnavailableError(
                f"Failed to decode JSON from AI provider for model {model}: {exc}"
            ) from exc

        if "error" in data:
            err = data["error"]
            msg = err.get("message", str(err)) if isinstance(err, dict) else str(err)
            raise LLMUnavailableError(
                f"AI provider API error for model {model}: {msg}"
            )

        try:
            choice = data["choices"][0]
            content: str = choice["message"]["content"]
            finish_reason = choice.get("finish_reason")
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMUnavailableError(
                f"Unexpected AI provider response shape for model {model}: {exc}\n"
                f"Response keys: {list(data.keys())}"
            ) from exc

        usage = data.get("usage") or {}
        self.last_finish_reason = finish_reason
        self.last_usage = usage
        # Accumulate provider-reported usage across calls (Section C
        # instrumentation).  Supports both OpenAI-style key names
        # (prompt_tokens/completion_tokens) and the newer
        # input_tokens/output_tokens aliases.  Non-integer or missing
        # values are ignored — never estimated.
        if isinstance(usage, dict):
            input_tokens = usage.get("prompt_tokens", usage.get("input_tokens"))
            output_tokens = usage.get("completion_tokens", usage.get("output_tokens"))
            if isinstance(input_tokens, int) and not isinstance(input_tokens, bool):
                self.usage_input_tokens_total += input_tokens
                self.usage_input_reported_count += 1
            if isinstance(output_tokens, int) and not isinstance(output_tokens, bool):
                self.usage_output_tokens_total += output_tokens
                self.usage_output_reported_count += 1

        if finish_reason == "length":
            # Truncated output is NEVER accepted as successful, even if
            # the partial content happens to look parseable.  Checked
            # before the empty-content case so budget escalation can
            # still recover an empty-but-truncated reasoning response.
            self.truncation_count += 1
            self.last_truncated = True
            raise TruncatedResponseError(
                f"AI provider response truncated for model {model} "
                f"(finish_reason: length, completion_tokens: "
                f"{usage.get('completion_tokens', usage.get('output_tokens'))}).",
                model=model,
                usage=usage if isinstance(usage, dict) else {},
            )

        if not content or not content.strip():
            raise LLMUnavailableError(
                f"AI provider returned an empty response for model {model}."
            )

        logger.debug(
            "AI provider call complete | model=%s | finish_reason=%s | "
            "tokens=%s | chars=%d",
            model,
            finish_reason,
            usage.get("total_tokens"),
            len(content),
        )
        return content

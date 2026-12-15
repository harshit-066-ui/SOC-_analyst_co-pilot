"""Generic AI provider HTTP client with primary and fallback model support.

Works with any OpenAI-compatible chat-completions endpoint:
  - OpenRouter  (https://openrouter.ai/api/v1)
  - OpenAI      (https://api.openai.com/v1)
  - Local vLLM  (http://localhost:8000/v1)
  - Azure OpenAI, Groq, Fireworks, Mistral, etc.

Switch provider by changing AI_BASE_URL and AI_API_KEY in .env — no code
changes required anywhere else.

Responsibilities
----------------
- Read AI_API_KEY from the environment (never hardcoded).
- Primary model with graceful fallback on recoverable upstream errors.
- Automatic recovery from provider response_format incompatibility.
- Automatic recovery from truncated outputs and malformed JSON.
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
import truststore

from l3.config import (
    AI_API_KEY,
    AI_BASE_URL,
    AI_FALLBACK_MODEL,
    AI_MAX_TOKENS,
    AI_PRIMARY_MODEL,
    AI_TIMEOUT,
)

logger = logging.getLogger(__name__)


class LLMUnavailableError(Exception):
    """Raised when the LLM is unreachable or returns an unusable response."""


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
    """Generic AI provider client — works with any OpenAI-compatible endpoint.

    Change provider at any time by updating AI_BASE_URL + AI_API_KEY in
    .env.  No code changes required anywhere in the project.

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
        # Sticky connection-infrastructure failure (e.g. TLS certificate
        # verification).  Once set, complete() fails fast.
        self.connection_failure: str | None = None
        self._api_key = AI_API_KEY
        self._base_url = (base_url or AI_BASE_URL).rstrip("/")
        self._timeout = AI_TIMEOUT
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
            raise LLMUnavailableError(
                "AI_API_KEY is not set. "
                "Export the variable in your shell or .env file."
            )

        if self.connection_failure is not None:
            raise LLMUnavailableError(
                "AI provider is unreachable due to a connection/infrastructure "
                "failure; no further requests will be attempted in this "
                f"process: {self.connection_failure}"
            )

        self.request_count += 1

        effective_max_tokens = (
            max_tokens
            if max_tokens is not None
            else (
                self.default_max_tokens
                if self.default_max_tokens is not None
                else int(
                    __import__("os").getenv("AI_MAX_TOKENS")
                    or __import__("os").getenv("OPENROUTER_MAX_TOKENS")
                    or "512"
                )
            )
        )

        # 1. Attempt Primary Model
        primary_content, primary_err = self._attempt_model(
            model=self.primary_model,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            temperature=temperature,
            max_tokens=effective_max_tokens,
            validator=validator,
            max_retries_per_model=max_retries_per_model,
        )
        if primary_content is not None:
            self.last_used_model = self.primary_model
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
                max_tokens=effective_max_tokens,
                validator=validator,
                max_retries_per_model=max_retries_per_model,
            )
            if fallback_content is not None:
                self.last_used_model = self.fallback_model
                logger.info("Fallback model %s succeeded", self.fallback_model)
                return fallback_content

            logger.error(
                "Both primary (%s) and fallback (%s) models failed. "
                "Primary: %s | Fallback: %s",
                self.primary_model,
                self.fallback_model,
                primary_err,
                fallback_err,
            )
            raise LLMUnavailableError(
                f"Both primary model ({self.primary_model}) and fallback model "
                f"({self.fallback_model}) failed. "
                f"Primary: {primary_err}; Fallback: {fallback_err}"
            ) from fallback_err

        raise (
            primary_err
            if isinstance(primary_err, LLMUnavailableError)
            else LLMUnavailableError(str(primary_err))
        ) from primary_err

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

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
        """Try a single model with corrective retries."""
        current_model_err: Exception | None = None

        for attempt in range(max_retries_per_model + 1):
            if attempt == 0:
                current_prompt = user_prompt
            else:
                category = _categorize_failure(current_model_err)
                self.retry_count += 1
                current_prompt = (
                    f"{user_prompt}\n\n"
                    f"[CORRECTION REQUIRED]: Your previous response failed due to {category} "
                    f"({current_model_err}). Respond with ONLY a valid, complete JSON object "
                    f"conforming strictly to the requested schema. Keep the summary and reasoning "
                    f"concise to prevent truncation."
                )
                logger.info(
                    "Retrying model %s (attempt %d/%d) category=%s",
                    model,
                    attempt + 1,
                    max_retries_per_model + 1,
                    category,
                )

            try:
                content = self._send_completion(
                    model=model,
                    system_prompt=system_prompt,
                    user_prompt=current_prompt,
                    temperature=temperature,
                    max_tokens=max_tokens,
                )
                if validator is not None:
                    validator(content)
                self.last_used_model = model
                logger.info(
                    "Model %s succeeded (attempt %d/%d, finish_reason=%s)",
                    model,
                    attempt + 1,
                    max_retries_per_model + 1,
                    self.last_finish_reason,
                )
                return content, None

            except Exception as exc:
                current_model_err = exc
                category = _categorize_failure(exc)
                logger.warning(
                    "Model %s attempt %d/%d failed (category=%s): %s",
                    model,
                    attempt + 1,
                    max_retries_per_model + 1,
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

        failure_msg = (
            f"{model} failed after {max_retries_per_model + 1} attempt(s): "
            f"{current_model_err}"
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
        """Send a single chat-completion request to the configured AI provider."""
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

        if not content or not content.strip():
            raise LLMUnavailableError(
                f"AI provider returned an empty response for model {model}."
            )

        if finish_reason == "length":
            raise LLMUnavailableError(
                f"AI provider response truncated for model {model} "
                f"(finish_reason: length, completion_tokens: "
                f"{usage.get('completion_tokens')})."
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

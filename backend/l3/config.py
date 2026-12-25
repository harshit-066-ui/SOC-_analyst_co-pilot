"""L3 module configuration — all values driven by environment variables.

Never hardcode secrets here.  Set the following in your shell or .env file:

    AI_API_KEY             — required for LLM calls (OpenRouter is the
                             sole provider; AI_BASE_URL must point to it)
    AI_PRIMARY_MODEL       — optional, defaults to openai/gpt-oss-120b
    AI_FALLBACK_MODEL      — optional, defaults to qwen/qwen-2.5-72b-instruct
    AI_TIMEOUT             — optional, seconds (int), defaults to 60
    AI_BASE_URL            — optional, defaults to https://openrouter.ai/api/v1
    AI_MAX_TOKENS          — optional, configured completion-token budget,
                             defaults to 16384 (clamped per-model at send time)
    AI_CONTEXT_WINDOW_TOKENS / AI_MAX_OUTPUT_TOKENS_CAP
                           — optional manual overrides (0 = per-model table)
    AI_TOKEN_SAFETY_MARGIN_TOKENS / AI_MIN_COMPLETION_TOKENS
                           — optional budget guardrails (defaults 1024 / 2048)
    AI_TRUNCATION_MAX_ESCALATIONS
                           — optional truncation-recovery retries (default 2)

Old OPENROUTER_* names are still accepted as a fallback so existing
.env files and deployed environments continue working without changes.
"""

from __future__ import annotations

import os
from pathlib import Path
from dotenv import load_dotenv

# ---------------------------------------------------------------------------
# Load environment variables from .env
# ---------------------------------------------------------------------------

_BACKEND_DIR = Path(__file__).resolve().parent.parent
_ENV_FILE = _BACKEND_DIR / ".env"
if _ENV_FILE.exists():
    load_dotenv(dotenv_path=_ENV_FILE)
else:
    load_dotenv()

# ---------------------------------------------------------------------------
# AI provider settings
# New AI_* names are preferred; OPENROUTER_* names are accepted as fallback
# so old .env files keep working without any changes.
# ---------------------------------------------------------------------------

AI_API_KEY: str = os.getenv("AI_API_KEY") or os.getenv("OPENROUTER_API_KEY", "")
"""Secret key — MUST be set in the environment, never committed to code."""

AI_PRIMARY_MODEL: str = (
    os.getenv("AI_PRIMARY_MODEL")
    or os.getenv("OPENROUTER_PRIMARY_MODEL")
    or os.getenv("OPENROUTER_MODEL", "openai/gpt-oss-120b")
)
"""Primary model identifier for LLM reasoning."""

AI_FALLBACK_MODEL: str = (
    os.getenv("AI_FALLBACK_MODEL")
    or os.getenv("OPENROUTER_FALLBACK_MODEL", "qwen/qwen-2.5-72b-instruct")
)
"""Fallback model identifier if primary model is unavailable or rate-limited."""

AI_TIMEOUT: int = int(
    os.getenv("AI_TIMEOUT") or os.getenv("OPENROUTER_TIMEOUT", "60")
)
"""HTTP request timeout in seconds."""

AI_MAX_TOKENS: int = int(
    os.getenv("AI_MAX_TOKENS") or os.getenv("OPENROUTER_MAX_TOKENS", "16384")
)
"""Configured completion-token budget for LLM completions.

Substantially raised from the previous 512/4096 defaults, which caused
truncation of detailed assessments (gpt-oss-120b is a reasoning model:
its budget must cover internal reasoning tokens plus the structured
JSON answer).  The effective per-request budget is clamped at send
time to the model's OpenRouter limits and remaining context window
(see ``model_token_limits`` and the AIClient budget calculation);
truncated responses retry with an escalated budget instead of failing.
"""


def _int_env(*names: str, default: int) -> int:
    for name in names:
        raw = os.getenv(name)
        if raw:
            try:
                return int(raw)
            except ValueError:
                continue
    return default


AI_CONTEXT_WINDOW_TOKENS: int = _int_env(
    "AI_CONTEXT_WINDOW_TOKENS", "OPENROUTER_CONTEXT_WINDOW_TOKENS", default=0
)
"""Manual context-window override in tokens; 0 = use the per-model table."""

AI_MAX_OUTPUT_TOKENS_CAP: int = _int_env(
    "AI_MAX_OUTPUT_TOKENS_CAP", "OPENROUTER_MAX_OUTPUT_TOKENS_CAP", default=0
)
"""Manual maximum-output cap in tokens; 0 = use the per-model table."""

AI_TOKEN_SAFETY_MARGIN_TOKENS: int = _int_env(
    "AI_TOKEN_SAFETY_MARGIN_TOKENS", default=1024
)
"""Tokens of headroom kept between prompt+completion and the context window."""

AI_MIN_COMPLETION_TOKENS: int = _int_env("AI_MIN_COMPLETION_TOKENS", default=2048)
"""Floor for the effective completion budget when context headroom allows."""

AI_TRUNCATION_MAX_ESCALATIONS: int = _int_env(
    "AI_TRUNCATION_MAX_ESCALATIONS", default=2
)
"""Maximum budget-escalation retries after a truncated (finish_reason=
length) response, per model, before falling back to the next model."""

AI_TRUNCATION_ESCALATION_MULTIPLIER: int = _int_env(
    "AI_TRUNCATION_ESCALATION_MULTIPLIER", default=2
)
"""Budget multiplier applied on each truncation escalation (minimum 2)."""

# Verified OpenRouter model limits (public model listing, checked at
# implementation time): model -> (context window, max completion tokens).
# The output cap uses the conservative top-provider value; some routed
# endpoints allow more, which is safely ignored.  Unknown models fall
# back to the env overrides, then to no model-specific clamp.
MODEL_TOKEN_LIMITS: dict[str, tuple[int, int]] = {
    "openai/gpt-oss-120b": (131072, 65536),
}


def model_token_limits(model: str) -> tuple[int | None, int | None]:
    """Return ``(context_window, max_output_tokens)`` for ``model``.

    Environment overrides (``AI_CONTEXT_WINDOW_TOKENS`` /
    ``AI_MAX_OUTPUT_TOKENS_CAP``) win over the built-in table; unknown
    models yield ``None`` for whichever limit is not configured.
    """
    context, max_output = MODEL_TOKEN_LIMITS.get(model, (None, None))
    if AI_CONTEXT_WINDOW_TOKENS > 0:
        context = AI_CONTEXT_WINDOW_TOKENS
    if AI_MAX_OUTPUT_TOKENS_CAP > 0:
        max_output = AI_MAX_OUTPUT_TOKENS_CAP
    return context, max_output

AI_BASE_URL: str = (
    os.getenv("AI_BASE_URL")
    or os.getenv("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1")
)
"""Base URL for the OpenRouter API (the sole supported AI provider)."""

LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")
"""Logging level for the application."""

# ---------------------------------------------------------------------------
# Hybrid LLM routing policy (centralized in l3/routing.py)
# Deterministic-only completion is allowed ONLY when every skip criterion
# is met; defaults are conservative against missed attacks.
# ---------------------------------------------------------------------------

AI_ROUTING_ENABLED: bool = os.getenv("AI_ROUTING_ENABLED", "true").strip().lower() in (
    "1", "true", "yes", "on",
)
"""Master switch for selective LLM invocation.  False = analyse every
eligible unit (legacy behaviour for existing-rule assessments)."""

AI_ROUTE_SKIP_MIN_EVIDENCE: int = _int_env("AI_ROUTE_SKIP_MIN_EVIDENCE", default=5)
"""Minimum structured-evidence items required for deterministic-only skip."""

AI_ROUTE_SKIP_MAX_RISK_SCORE: float = float(
    os.getenv("AI_ROUTE_SKIP_MAX_RISK_SCORE") or 25
)
"""Maximum deterministic risk score eligible for deterministic-only skip."""

AI_ROUTE_UNMATCHED_MIN_INDICATORS: int = _int_env(
    "AI_ROUTE_UNMATCHED_MIN_INDICATORS", default=2
)
"""Suspicious-indicator count at which an unmatched event reaches AI review."""

AI_ROUTE_SUSPICIOUS_EVENT_TYPES: str = os.getenv(
    "AI_ROUTE_SUSPICIOUS_EVENT_TYPES",
    "authentication_failure,privilege_escalation,process_execution",
)
"""Comma-separated normalized event_type values counted as suspicious
indicators for unmatched-event routing (substring matches for
malware/c2/intrusion/exploit are always counted)."""

# ---------------------------------------------------------------------------
# Backward-compatibility aliases (used by existing code that still imports
# the old OPENROUTER_* names directly — no other file needs to change).
# ---------------------------------------------------------------------------

OPENROUTER_API_KEY = AI_API_KEY
OPENROUTER_PRIMARY_MODEL = AI_PRIMARY_MODEL
OPENROUTER_FALLBACK_MODEL = AI_FALLBACK_MODEL
OPENROUTER_TIMEOUT = AI_TIMEOUT
OPENROUTER_MAX_TOKENS = AI_MAX_TOKENS
OPENROUTER_BASE_URL = AI_BASE_URL
OPENROUTER_MODEL = AI_PRIMARY_MODEL

# ---------------------------------------------------------------------------
# L3 schema / feature flags
# ---------------------------------------------------------------------------

SCHEMA_VERSION: str = "1.0"

# Maximum characters of a single evidence item sent to the LLM (prevents
# token bloat from very large raw-event blobs).
MAX_EVIDENCE_ITEM_CHARS: int = 200

# Maximum number of CTI snippets included in a single prompt.
MAX_CTI_SNIPPETS: int = 3

# Evidence coverage threshold below which uncertainty must be "high".
LOW_EVIDENCE_THRESHOLD: float = 0.3

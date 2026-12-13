"""L3 module configuration — all values driven by environment variables.

Never hardcode secrets here.  Set the following in your shell or .env file:

    AI_API_KEY             — required for LLM calls
    AI_PRIMARY_MODEL       — optional, defaults to deepseek/deepseek-v4-pro
    AI_FALLBACK_MODEL      — optional, defaults to qwen/qwen-2.5-72b-instruct
    AI_TIMEOUT             — optional, seconds (int), defaults to 60
    AI_BASE_URL            — optional, defaults to https://openrouter.ai/api/v1
    AI_MAX_TOKENS          — optional, defaults to 4096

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
    or os.getenv("OPENROUTER_MODEL", "deepseek/deepseek-v4-pro")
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
    os.getenv("AI_MAX_TOKENS") or os.getenv("OPENROUTER_MAX_TOKENS", "4096")
)
"""Default upper bound on output tokens for LLM completions."""

AI_BASE_URL: str = (
    os.getenv("AI_BASE_URL")
    or os.getenv("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1")
)
"""Base URL for the AI provider API (any OpenAI-compatible endpoint)."""

LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")
"""Logging level for the application."""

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

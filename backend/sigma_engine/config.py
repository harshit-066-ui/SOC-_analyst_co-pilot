"""Sigma detection configuration — environment-driven, independent defaults.

Kept separate from the AI/LLM configuration (`l3/config.py`) and from the
external-intelligence configuration (`intel/config.py`); neither is read
or modified by Sigma.  The local rule repository defaults to
``backend/sigma_rules/`` and can be overridden with ``SIGMA_RULES_DIR``.
"""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

_BACKEND_DIR = Path(__file__).resolve().parent.parent
_ENV_FILE = _BACKEND_DIR / ".env"
if _ENV_FILE.exists():
    load_dotenv(dotenv_path=_ENV_FILE)
else:
    load_dotenv()


def _bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


SIGMA_ENABLED: bool = _bool("SIGMA_ENABLED", True)
"""Master switch.  False (or a missing YAML parser) disables Sigma only;
all existing deterministic detection continues exactly as before."""

_rules_env = os.getenv("SIGMA_RULES_DIR", "").strip()
SIGMA_RULES_DIR: Path = (
    Path(_rules_env) if _rules_env else _BACKEND_DIR / "sigma_rules"
)
"""Local Sigma rule repository (YAML files, organised by category)."""

_external_env = os.getenv("SIGMA_EXTERNAL_RULES_DIR", "").strip()
SIGMA_EXTERNAL_RULES_DIR: Path = (
    Path(_external_env)
    if _external_env
    else _BACKEND_DIR / "sigma_rules_external" / "active"
)
"""Approved+activated external Sigma rules (written only by the content
manager after validation and analyst activation; never hand-edited)."""

"""External intelligence configuration — environment-driven, LLM-independent.

These settings are completely separate from the generic AI/LLM configuration
in ``l3/config.py`` (AI_API_KEY / AI_BASE_URL / AI_*_MODEL ...).  Nothing here
assumes or changes any LLM provider.  All values come from the environment
(or ``backend/.env``) following the existing project convention; secrets are
never hardcoded.  The only credential is the *optional* NVD API key.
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


def _int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default


# Master switch.  When false, intelligence lookup is skipped entirely and
# event processing proceeds with existing hardcoded intelligence only.
INTEL_ENABLED: bool = _bool("INTEL_ENABLED", True)

# Local cache location.  Defaults to the existing runtime output directory
# (backend/output/intelligence_cache/) — the same JSON-file storage
# convention already used by the Evaluation Lab.  No new database.
from l1.config import OUTPUT_DIR  # noqa: E402  (single source of truth)

_cache_env = os.getenv("INTEL_CACHE_DIR", "").strip()
INTEL_CACHE_DIR: Path = Path(_cache_env) if _cache_env else OUTPUT_DIR / "intelligence_cache"

# --- Source endpoints (overridable, unauthenticated by default) -------------

MITRE_ATTACK_URL: str = os.getenv(
    "MITRE_ATTACK_URL",
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data"
    "/master/enterprise-attack/enterprise-attack.json",
)
"""Official MITRE ATT&CK STIX 2.1 Enterprise bundle (~50 MB; background sync only)."""

CISA_KEV_URL: str = os.getenv(
    "CISA_KEV_URL",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
)
"""Official CISA Known Exploited Vulnerabilities JSON feed (no auth required)."""

NVD_API_BASE_URL: str = os.getenv(
    "NVD_API_BASE_URL",
    "https://services.nvd.nist.gov/rest/json/cves/2.0",
)
"""Official NIST NVD CVE API 2.0 endpoint."""

# Optional — the NVD API works without a key at a lower rate limit
# (5 requests / 30 s without, 50 / 30 s with a key).  Leave blank to omit.
NVD_API_KEY: str = os.getenv("NVD_API_KEY", "").strip()

# --- Behaviour / performance bounds ------------------------------------------

INTEL_HTTP_TIMEOUT_SECONDS: int = _int("INTEL_HTTP_TIMEOUT_SECONDS", 30)
"""Timeout for a single external request during background sync."""

INTEL_NVD_HTTP_TIMEOUT_SECONDS: int = _int("INTEL_NVD_HTTP_TIMEOUT_SECONDS", 10)
"""Short timeout for live (in-processing-path) NVD lookups."""

INTEL_NVD_LIVE_LOOKUP_ENABLED: bool = _bool("INTEL_NVD_LIVE_LOOKUP_ENABLED", True)
"""Allow a live NVD request when a CVE in an event is missing/stale in cache.
Set false to make event processing strictly cache-only."""

INTEL_NVD_CACHE_TTL_DAYS: int = _int("INTEL_NVD_CACHE_TTL_DAYS", 30)
"""A cached NVD record older than this is considered stale (still usable as
fallback if a refresh attempt fails)."""

INTEL_MAX_CVES_PER_EVENT: int = _int("INTEL_MAX_CVES_PER_EVENT", 3)
"""Upper bound on CVE identifiers acted on per event (keeps the normal
processing path bounded regardless of event content)."""

INTEL_MAX_DESCRIPTION_CHARS: int = _int("INTEL_MAX_DESCRIPTION_CHARS", 500)
"""Descriptions are truncated to this length when intelligence is attached
to an enriched event, keeping output/prompt size bounded."""

INTEL_SYNC_ON_STARTUP: bool = _bool("INTEL_SYNC_ON_STARTUP", True)
"""Start background synchronisation automatically when the application
starts (daemon thread; never blocks startup or processing).  A fresh
cache (younger than the sync interval) is reused instead of re-syncing.
Set INTEL_SYNC_ON_STARTUP=false in the environment to opt out."""

INTEL_SYNC_INTERVAL_SECONDS: int = _int("INTEL_SYNC_INTERVAL_SECONDS", 86400)
"""Background re-synchronisation interval (default: daily)."""

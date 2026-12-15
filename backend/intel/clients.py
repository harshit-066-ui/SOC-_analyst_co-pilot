"""Minimal synchronous HTTP client for external intelligence sources.

Reuses ``httpx`` (already a project dependency — nothing new is installed).
Every outbound attempt is counted in ``intel.stats`` as a real external
request; cache lookups never pass through here.  Rate-limit (HTTP 429)
responses honour ``Retry-After`` with a bounded wait, and transient
network errors are retried a bounded number of times.  Any failure raises
``IntelAPIError`` — callers decide how to fall back; this module never
touches the cache itself.
"""

from __future__ import annotations

import logging
import time
from typing import Any

import httpx

from intel import stats
from intel.config import INTEL_HTTP_TIMEOUT_SECONDS

logger = logging.getLogger(__name__)


class IntelAPIError(Exception):
    """An external intelligence request failed (callers fall back safely)."""


def _retry_after_seconds(response: httpx.Response, default: float) -> float:
    raw = response.headers.get("Retry-After", "")
    try:
        return float(raw)
    except (TypeError, ValueError):
        return default


def fetch_json(
    url: str,
    *,
    source: str,
    kind: str = "background",
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float | None = None,
    max_retries: int = 2,
    max_retry_wait_seconds: float = 30.0,
) -> tuple[Any, float]:
    """GET ``url`` and return ``(parsed_json, elapsed_ms)``.

    ``source``/``kind`` attribute the request in the operational counters
    (``mitre``/``nvd``/``cisa`` × ``background``/``live``).
    """
    effective_timeout = float(timeout if timeout is not None else INTEL_HTTP_TIMEOUT_SECONDS)
    started = time.perf_counter()

    for attempt in range(max_retries + 1):
        stats.record_request(source, kind)
        try:
            response = httpx.get(
                url,
                params=params,
                headers=headers,
                timeout=effective_timeout,
            )
        except httpx.HTTPError as exc:
            if attempt < max_retries:
                time.sleep(min(0.5 * (2 ** attempt), max_retry_wait_seconds))
                continue
            stats.record_api_failure(source)
            raise IntelAPIError(f"{source} request to {url} failed: {exc}") from exc

        if response.status_code == 429 and attempt < max_retries:
            wait = min(
                _retry_after_seconds(response, 2.0 * (2 ** attempt)),
                max_retry_wait_seconds,
            )
            logger.warning(
                "External intelligence rate-limited (%s); waiting %.1fs before retry",
                source, wait,
            )
            time.sleep(wait)
            continue

        if response.status_code != 200:
            stats.record_api_failure(source)
            raise IntelAPIError(
                f"{source} request to {url} returned HTTP {response.status_code}"
            )

        try:
            payload = response.json()
        except ValueError as exc:
            stats.record_api_failure(source)
            raise IntelAPIError(f"{source} response from {url} was not valid JSON") from exc

        return payload, (time.perf_counter() - started) * 1000.0

    # Unreachable (loop always returns or raises), kept for type checkers.
    stats.record_api_failure(source)
    raise IntelAPIError(f"{source} request to {url} failed after retries")


def fetch_nvd_cves(
    params: dict[str, Any],
    *,
    api_key: str = "",
    timeout: float | None = None,
    max_retries: int = 1,
    max_retry_wait_seconds: float = 10.0,
    max_pages: int = 5,
) -> tuple[list[dict[str, Any]], float]:
    """Fetch NVD CVE API 2.0 results with offset pagination.

    Follows ``totalResults`` / ``startIndex`` / ``resultsPerPage`` until
    all results are collected or ``max_pages`` is reached.  Returns the
    list of raw ``cve`` objects plus total elapsed milliseconds.  The
    selective per-CVE lookup passes ``cveId`` and therefore normally
    completes in a single page.
    """
    from intel.config import NVD_API_BASE_URL

    headers = {"apiKey": api_key} if api_key else {}
    collected: list[dict[str, Any]] = []
    total_elapsed_ms = 0.0
    page_params = dict(params)
    page_params.setdefault("resultsPerPage", 2000)
    page_params.setdefault("startIndex", 0)

    for _ in range(max_pages):
        payload, elapsed_ms = fetch_json(
            NVD_API_BASE_URL,
            source="nvd",
            kind="live",
            params=page_params,
            headers=headers or None,
            timeout=timeout,
            max_retries=max_retries,
            max_retry_wait_seconds=max_retry_wait_seconds,
        )
        total_elapsed_ms += elapsed_ms
        if not isinstance(payload, dict):
            raise IntelAPIError("NVD response was not a JSON object")

        vulnerabilities = payload.get("vulnerabilities") or []
        for item in vulnerabilities:
            if isinstance(item, dict) and isinstance(item.get("cve"), dict):
                collected.append(item["cve"])

        total_results = payload.get("totalResults") or 0
        try:
            total_results = int(total_results)
        except (TypeError, ValueError):
            total_results = len(collected)
        if len(collected) >= total_results or not vulnerabilities:
            break
        page_params["startIndex"] = int(page_params["startIndex"]) + len(vulnerabilities)

    return collected, total_elapsed_ms

"""Backward-compatibility shim — re-exports everything from ai_client.

All new code should import from ``l3.reasoning.ai_client``.
This module stays so existing imports like::

    from l3.reasoning.openrouter_client import OpenRouterClient, LLMUnavailableError

continue to work without any changes.
"""

from l3.reasoning.ai_client import (  # noqa: F401
    AIClient,
    LLMUnavailableError,
    _categorize_failure,
    _is_recoverable_error,
    _is_response_format_unsupported,
    _is_ssl_verification_failure,
)

# OpenRouterClient is an alias for AIClient — same class, same behavior.
OpenRouterClient = AIClient

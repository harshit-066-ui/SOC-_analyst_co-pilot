"""Mapping layer between normalized application events and Sigma fields.

Sigma rules use log-source field names (e.g. ``Image``, ``UserName``,
``event_type``); the normalized event schema uses its own names
(``process.name``, ``user.name``, ``event_type``, ...).  This module is
the single place that translates between them:

- incoming event dicts are flattened to dotted keys,
- Sigma field names are matched case/underscore-insensitively,
- a small alias table covers the common Sigma field spellings.

Only fields actually present in the normalized event are exposed;
missing fields resolve to "not found" (Sigma conditions on them simply
do not match) — nothing is invented.
"""

from __future__ import annotations

import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

# Normalized Sigma field name (lowercase, alphanumerics only) -> candidate
# dotted keys in the flattened normalized event, in preference order.
FIELD_ALIASES: dict[str, list[str]] = {
    "message": ["message"],
    "eventtype": ["event_type"],
    "eventid": ["event_id"],
    "action": ["action"],
    "sourceplatform": ["source_platform"],
    "severity": ["severity"],
    "sourceip": ["source.ip", "source_ipv4"],
    "sourceipv4": ["source.ip"],
    "destinationip": ["destination.ip", "destination_ipv4"],
    "destinationipv4": ["destination.ip"],
    "destip": ["destination.ip"],
    "sourceport": ["source.port"],
    "destinationport": ["destination.port"],
    "hostname": ["source.hostname", "hostname"],
    "computername": ["source.hostname", "hostname"],
    "computer": ["source.hostname", "hostname"],
    "username": ["user.name", "username"],
    "user": ["user.name", "username"],
    "subjectusername": ["user.name", "username"],
    "targetusername": ["user.name", "username"],
    "accountname": ["user.name", "username"],
    "processname": ["process.name", "process_name"],
    "image": ["process.name", "process_name"],
    "process": ["process.name", "process_name"],
    "protocol": ["network.protocol", "protocol"],
    "commandline": ["process.command_line", "command_line"],
    "command": ["process.command_line", "command_line"],
}


def _normalize(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def _flatten(value: Any, prefix: str, out: dict[str, Any]) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            dotted = f"{prefix}.{key}" if prefix else str(key)
            _flatten(item, dotted, out)
    elif isinstance(value, (list, tuple)) and value and all(
        isinstance(item, dict) for item in value
    ):
        # List of objects: merge flattened items (first value wins per key).
        for item in value:
            _flatten(item, prefix, out)
    else:
        out[prefix] = value


def build_event_fields(enriched: Any) -> dict[str, Any]:
    """Flatten a normalized/enriched event into a Sigma-addressable dict.

    Accepts a ``ContextEnrichedEvent`` (preferred) or a plain normalized
    event dict.  Enriched context fills gaps only: ``user.name`` falls
    back to the enriched user context, ``source.hostname`` to the asset
    context hostname — the normalized event itself is never modified.
    """
    event: dict[str, Any] = {}
    if isinstance(enriched, dict):
        event = enriched
    else:
        raw = getattr(enriched, "event", None)
        if isinstance(raw, dict):
            event = raw

    fields: dict[str, Any] = {}
    _flatten(event, "", fields)

    if not isinstance(enriched, dict):
        if "user.name" not in fields:
            username = getattr(getattr(enriched, "user_context", None), "username", None)
            if username:
                fields["user.name"] = username
        if "source.hostname" not in fields:
            hostname = getattr(getattr(enriched, "asset_context", None), "hostname", None)
            if hostname:
                fields["source.hostname"] = hostname

    return fields


class FieldResolver:
    """Resolve Sigma field names against one event's flattened fields."""

    def __init__(self, fields: dict[str, Any]) -> None:
        self._fields = fields
        self._normalized_index: dict[str, str] = {}
        for key in fields:
            self._normalized_index.setdefault(_normalize(key), key)

    def resolve(self, sigma_field: str) -> tuple[bool, Any, str]:
        """Return ``(found, value, canonical_field_name)`` for a Sigma field."""
        candidates = FIELD_ALIASES.get(_normalize(sigma_field), [])
        for candidate in candidates:
            if candidate in self._fields:
                return True, self._fields[candidate], candidate
        # Direct / case-insensitive dotted-key match.
        if sigma_field in self._fields:
            return True, self._fields[sigma_field], sigma_field
        normalized_hit = self._normalized_index.get(_normalize(sigma_field))
        if normalized_hit is not None:
            return True, self._fields[normalized_hit], normalized_hit
        for candidate in candidates:
            hit = self._normalized_index.get(_normalize(candidate))
            if hit is not None:
                return True, self._fields[hit], hit
        return False, None, sigma_field

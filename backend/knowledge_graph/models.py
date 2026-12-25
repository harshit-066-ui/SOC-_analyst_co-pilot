"""Data models for the lightweight Knowledge Graph.

Pure dataclasses with deterministic identifiers.  No external
dependencies — standard library only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


class KGNodeType(str):
    """Node type labels used throughout the graph."""

    EVENT = "event"
    USER = "user"
    HOST = "host"
    IP = "ip"
    DOMAIN = "domain"
    HASH = "hash"
    URL = "url"
    MITRE_TECHNIQUE = "mitre_technique"
    CVE = "cve"


ALL_NODE_TYPES = (
    KGNodeType.EVENT,
    KGNodeType.USER,
    KGNodeType.HOST,
    KGNodeType.IP,
    KGNodeType.DOMAIN,
    KGNodeType.HASH,
    KGNodeType.URL,
    KGNodeType.MITRE_TECHNIQUE,
    KGNodeType.CVE,
)


class KGRelationshipType(str):
    """Relationship type labels used throughout the graph."""

    INVOLVES_USER = "involves_user"
    OBSERVED_ON = "observed_on"
    HAS_SOURCE_IP = "has_source_ip"
    HAS_DESTINATION_IP = "has_destination_ip"
    OBSERVED_DOMAIN = "observed_domain"
    OBSERVED_HASH = "observed_hash"
    REFERENCES_URL = "references_url"
    MAPS_TO_TECHNIQUE = "maps_to_technique"
    REFERENCES_CVE = "references_cve"


ALL_RELATIONSHIP_TYPES = (
    KGRelationshipType.INVOLVES_USER,
    KGRelationshipType.OBSERVED_ON,
    KGRelationshipType.HAS_SOURCE_IP,
    KGRelationshipType.HAS_DESTINATION_IP,
    KGRelationshipType.OBSERVED_DOMAIN,
    KGRelationshipType.OBSERVED_HASH,
    KGRelationshipType.REFERENCES_URL,
    KGRelationshipType.MAPS_TO_TECHNIQUE,
    KGRelationshipType.REFERENCES_CVE,
)


@dataclass(frozen=True)
class KGNode:
    """A single graph node.

    ``node_id`` is deterministic: ``<type>:<normalized_value>`` so the
    same entity always maps to the same node, preventing duplicates.
    """

    node_id: str
    node_type: str
    value: str
    """Human-readable primary value (e.g. IP address, username)."""

    properties: dict[str, Any] = field(default_factory=dict)
    """Optional additional properties (asset criticality, privilege
    level, MITRE description, CVSS score, etc.)."""

    source_event_ids: list[str] = field(default_factory=list)
    """Event IDs that contributed evidence for this node."""

    def add_source_event(self, event_id: str) -> None:
        """Record an event ID as evidence for this node (deduplicated)."""
        if event_id not in self.source_event_ids:
            self.source_event_ids.append(event_id)


@dataclass(frozen=True)
class KGRelationship:
    """A single directed graph relationship.

    ``relationship_id`` is deterministic:
    ``<source_id>:<rel_type>:<target_id>`` so the same relationship
    from the same event never duplicates.
    """

    relationship_id: str
    source_id: str
    target_id: str
    relationship_type: str
    properties: dict[str, Any] = field(default_factory=dict)
    source_event_ids: list[str] = field(default_factory=list)

    def add_source_event(self, event_id: str) -> None:
        """Record an event ID as evidence for this relationship."""
        if event_id not in self.source_event_ids:
            self.source_event_ids.append(event_id)


def make_node_id(node_type: str, value: str) -> str:
    """Build a deterministic node identifier.

    Normalises the value (strip, lowercase) so the same entity always
    maps to the same node regardless of case or surrounding whitespace.
    """
    normalised = value.strip().lower()
    return f"{node_type}:{normalised}"


def make_relationship_id(
    source_id: str, relationship_type: str, target_id: str
) -> str:
    """Build a deterministic relationship identifier."""
    return f"{source_id}:{relationship_type}:{target_id}"


def normalise_ip(value: str) -> str:
    """Normalise an IP address for consistent node identity."""
    return value.strip().lower()


def normalise_domain(value: str) -> str:
    """Normalise a domain name for consistent node identity."""
    return value.strip().lower()


def normalise_hash(value: str) -> str:
    """Normalise a hash for consistent node identity."""
    return value.strip().lower()


def normalise_url(value: str) -> str:
    """Normalise a URL for consistent node identity."""
    return value.strip().lower()


def normalise_username(value: str) -> str:
    """Normalise a username for consistent node identity."""
    return value.strip().lower()


def normalise_hostname(value: str) -> str:
    """Normalise a hostname for consistent node identity."""
    return value.strip().lower()


def normalise_technique_id(value: str) -> str:
    """Normalise a MITRE technique ID (e.g. 'T1110 - Brute Force' -> 't1110')."""
    return value.strip().split(" ")[0].upper()


def normalise_cve_id(value: str) -> str:
    """Normalise a CVE ID (e.g. 'cve-2021-44228' -> 'CVE-2021-44228')."""
    return value.strip().upper()

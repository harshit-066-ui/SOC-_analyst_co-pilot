"""Knowledge Graph builder.

Builds a :class:`KnowledgeGraph` from a list of L2-enriched events in a
single linear pass.  Entity extraction results, MITRE mappings, and
external intelligence (NVD CVEs, CISA KEV) are reused — nothing is
re-extracted or re-fetched.

Construction is linear in the number of entities and relationships:
each enriched event is visited once, each entity becomes at most one
node, each (event, entity) pair becomes at most one relationship.
"""

from __future__ import annotations

import logging
from typing import Any

from l2.models import ContextEnrichedEvent

from knowledge_graph.config import KGConfig
from knowledge_graph.graph import KnowledgeGraph
from knowledge_graph.models import (
    KGNode,
    KGRelationship,
    KGNodeType,
    KGRelationshipType,
    make_node_id,
    make_relationship_id,
    normalise_cve_id,
    normalise_domain,
    normalise_hash,
    normalise_hostname,
    normalise_ip,
    normalise_technique_id,
    normalise_url,
    normalise_username,
)

logger = logging.getLogger(__name__)


class GraphBuilder:
    """Builds a Knowledge Graph from enriched events."""

    def __init__(self, config: KGConfig | None = None) -> None:
        self.config = config or KGConfig()

    def build(self, enriched_events: list[ContextEnrichedEvent]) -> KnowledgeGraph:
        """Build a graph from enriched events.

        Linear pass: each event contributes its extracted entities as
        nodes and (event, entity) pairs as relationships, plus MITRE
        technique and CVE nodes/relationships where available.

        Returns an empty graph (no nodes/relationships) if there is
        nothing to build — never raises.
        """
        graph = KnowledgeGraph(
            max_nodes=self.config.max_nodes,
            max_relationships=self.config.max_relationships,
        )

        if not enriched_events:
            return graph

        for event in enriched_events:
            try:
                self._add_event(graph, event)
            except Exception as exc:  # one bad event must not stop the build
                logger.warning(
                    "Graph builder skipped event due to error: %s", exc
                )

        return graph

    # ------------------------------------------------------------------
    # Per-event construction
    # ------------------------------------------------------------------

    def _add_event(self, graph: KnowledgeGraph, event: ContextEnrichedEvent) -> None:
        raw_event = event.event or {}
        event_id = str(raw_event.get("event_id", ""))
        if not event_id:
            return  # Cannot provenance-anchor a node without an event ID.

        # Event node.
        event_node = KGNode(
            node_id=make_node_id(KGNodeType.EVENT, event_id),
            node_type=KGNodeType.EVENT,
            value=event_id,
            properties={
                "source_platform": raw_event.get("source_platform", ""),
                "event_type": raw_event.get("event_type", ""),
                "timestamp": raw_event.get("timestamp", ""),
            },
            source_event_ids=[event_id],
        )
        graph.add_node(event_node)

        entities = event.entities

        # --- Users ---
        for username in entities.users[: self.config.max_entities_per_event]:
            if not username:
                continue
            uid = normalise_username(username)
            user_node = KGNode(
                node_id=make_node_id(KGNodeType.USER, uid),
                node_type=KGNodeType.USER,
                value=username,
                properties={"privilege_level": event.user_context.privilege_level}
                if event.user_context and event.user_context.privilege_level
                else {},
                source_event_ids=[event_id],
            )
            graph.add_node(user_node)
            graph.add_relationship(
                KGRelationship(
                    relationship_id=make_relationship_id(
                        event_node.node_id,
                        KGRelationshipType.INVOLVES_USER,
                        user_node.node_id,
                    ),
                    source_id=event_node.node_id,
                    target_id=user_node.node_id,
                    relationship_type=KGRelationshipType.INVOLVES_USER,
                    source_event_ids=[event_id],
                )
            )

        # --- Hosts / Assets ---
        for hostname in entities.hosts[: self.config.max_entities_per_event]:
            if not hostname:
                continue
            hname = normalise_hostname(hostname)
            host_node = KGNode(
                node_id=make_node_id(KGNodeType.HOST, hname),
                node_type=KGNodeType.HOST,
                value=hostname,
                properties={
                    "asset_type": event.asset_context.asset_type
                    if event.asset_context
                    else "",
                    "criticality": event.asset_context.criticality
                    if event.asset_context
                    else "",
                },
                source_event_ids=[event_id],
            )
            graph.add_node(host_node)
            graph.add_relationship(
                KGRelationship(
                    relationship_id=make_relationship_id(
                        event_node.node_id,
                        KGRelationshipType.OBSERVED_ON,
                        host_node.node_id,
                    ),
                    source_id=event_node.node_id,
                    target_id=host_node.node_id,
                    relationship_type=KGRelationshipType.OBSERVED_ON,
                    source_event_ids=[event_id],
                )
            )

        # --- Source IP ---
        self._add_ip_node_and_rel(
            graph,
            event_node.node_id,
            event_id,
            entities.ips[: self.config.max_entities_per_event],
            KGRelationshipType.HAS_SOURCE_IP,
        )

        # --- Destination IP ---
        self._add_ip_node_and_rel(
            graph,
            event_node.node_id,
            event_id,
            entities.ips[: self.config.max_entities_per_event],
            KGRelationshipType.HAS_DESTINATION_IP,
        )

        # --- Domains ---
        for domain in entities.domains[: self.config.max_entities_per_event]:
            if not domain:
                continue
            dname = normalise_domain(domain)
            domain_node = KGNode(
                node_id=make_node_id(KGNodeType.DOMAIN, dname),
                node_type=KGNodeType.DOMAIN,
                value=domain,
                source_event_ids=[event_id],
            )
            graph.add_node(domain_node)
            graph.add_relationship(
                KGRelationship(
                    relationship_id=make_relationship_id(
                        event_node.node_id,
                        KGRelationshipType.OBSERVED_DOMAIN,
                        domain_node.node_id,
                    ),
                    source_id=event_node.node_id,
                    target_id=domain_node.node_id,
                    relationship_type=KGRelationshipType.OBSERVED_DOMAIN,
                    source_event_ids=[event_id],
                )
            )

        # --- Hashes ---
        for hash_value in entities.hashes[: self.config.max_entities_per_event]:
            if not hash_value:
                continue
            hval = normalise_hash(hash_value)
            hash_node = KGNode(
                node_id=make_node_id(KGNodeType.HASH, hval),
                node_type=KGNodeType.HASH,
                value=hash_value,
                source_event_ids=[event_id],
            )
            graph.add_node(hash_node)
            graph.add_relationship(
                KGRelationship(
                    relationship_id=make_relationship_id(
                        event_node.node_id,
                        KGRelationshipType.OBSERVED_HASH,
                        hash_node.node_id,
                    ),
                    source_id=event_node.node_id,
                    target_id=hash_node.node_id,
                    relationship_type=KGRelationshipType.OBSERVED_HASH,
                    source_event_ids=[event_id],
                )
            )

        # --- URLs ---
        for url_value in entities.urls[: self.config.max_entities_per_event]:
            if not url_value:
                continue
            uval = normalise_url(url_value)
            url_node = KGNode(
                node_id=make_node_id(KGNodeType.URL, uval),
                node_type=KGNodeType.URL,
                value=url_value,
                source_event_ids=[event_id],
            )
            graph.add_node(url_node)
            graph.add_relationship(
                KGRelationship(
                    relationship_id=make_relationship_id(
                        event_node.node_id,
                        KGRelationshipType.REFERENCES_URL,
                        url_node.node_id,
                    ),
                    source_id=event_node.node_id,
                    target_id=url_node.node_id,
                    relationship_type=KGRelationshipType.REFERENCES_URL,
                    source_event_ids=[event_id],
                )
            )

        # --- MITRE techniques ---
        mitre_techniques = (
            event.mitre_attack.techniques if event.mitre_attack else []
        )
        for technique in mitre_techniques[: self.config.max_entities_per_event]:
            if not technique:
                continue
            tid = normalise_technique_id(technique)
            technique_name = technique
            # Strip the "T#### - Name" suffix if present to keep just the ID.
            tid_only = tid.split(" ")[0] if " " in tid else tid
            tech_node = KGNode(
                node_id=make_node_id(KGNodeType.MITRE_TECHNIQUE, tid_only),
                node_type=KGNodeType.MITRE_TECHNIQUE,
                value=technique_name,
                properties={
                    "tactics": event.mitre_attack.tactics
                    if event.mitre_attack
                    else [],
                },
                source_event_ids=[event_id],
            )
            graph.add_node(tech_node)
            graph.add_relationship(
                KGRelationship(
                    relationship_id=make_relationship_id(
                        event_node.node_id,
                        KGRelationshipType.MAPS_TO_TECHNIQUE,
                        tech_node.node_id,
                    ),
                    source_id=event_node.node_id,
                    target_id=tech_node.node_id,
                    relationship_type=KGRelationshipType.MAPS_TO_TECHNIQUE,
                    source_event_ids=[event_id],
                )
            )

        # --- CVEs from external intelligence ---
        external = event.external_intelligence or {}
        cve_ids: list[str] = []
        if isinstance(external, dict):
            for vuln in external.get("vulnerabilities", []) or []:
                if isinstance(vuln, dict) and vuln.get("cve_id"):
                    cve_ids.append(vuln["cve_id"])
            for kev in external.get("known_exploited", []) or []:
                if isinstance(kev, dict) and kev.get("cve_id"):
                    cve_ids.append(kev["cve_id"])

        for cve_id in cve_ids[: self.config.max_entities_per_event]:
            if not cve_id:
                continue
            cve_norm = normalise_cve_id(cve_id)
            cve_node = KGNode(
                node_id=make_node_id(KGNodeType.CVE, cve_norm),
                node_type=KGNodeType.CVE,
                value=cve_id,
                source_event_ids=[event_id],
            )
            graph.add_node(cve_node)
            graph.add_relationship(
                KGRelationship(
                    relationship_id=make_relationship_id(
                        event_node.node_id,
                        KGRelationshipType.REFERENCES_CVE,
                        cve_node.node_id,
                    ),
                    source_id=event_node.node_id,
                    target_id=cve_node.node_id,
                    relationship_type=KGRelationshipType.REFERENCES_CVE,
                    source_event_ids=[event_id],
                )
            )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _add_ip_node_and_rel(
        self,
        graph: KnowledgeGraph,
        event_node_id: str,
        event_id: str,
        ips: list[str],
        relationship_type: str,
    ) -> None:
        """Add IP nodes and (event -> IP) relationships for one direction."""
        for ip in ips:
            if not ip:
                continue
            ip_norm = normalise_ip(ip)
            ip_node = KGNode(
                node_id=make_node_id(KGNodeType.IP, ip_norm),
                node_type=KGNodeType.IP,
                value=ip,
                source_event_ids=[event_id],
            )
            graph.add_node(ip_node)
            graph.add_relationship(
                KGRelationship(
                    relationship_id=make_relationship_id(
                        event_node_id, relationship_type, ip_node.node_id
                    ),
                    source_id=event_node_id,
                    target_id=ip_node.node_id,
                    relationship_type=relationship_type,
                    source_event_ids=[event_id],
                )
            )

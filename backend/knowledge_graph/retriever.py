"""Bounded graph retrieval for GraphRAG.

Given an alert and its enriched events, retrieves only graph context
relevant to that alert:

1. Identify event nodes associated with the alert.
2. Walk outgoing/incoming edges up to a bounded depth.
3. Collect connected entities (users, hosts, IPs, domains, hashes,
   URLs, MITRE techniques, CVEs).
4. Return evidence-supported context: node descriptors, relationship
   descriptors, supporting event IDs, provenance.

Traversal is bounded by depth, node count, and relationship count.
Cycles are prevented via a visited set.  Returns empty results safely
when nothing is found.
"""

from __future__ import annotations

from typing import Any

from knowledge_graph.config import KGConfig
from knowledge_graph.graph import KnowledgeGraph
from knowledge_graph.models import KGNode, KGRelationship, KGNodeType
from l2.models import ContextEnrichedEvent


class GraphRetriever:
    """Bounded graph retriever.

    One instance can be reused across alerts within a single pipeline
    execution (the graph itself is immutable after construction).
    """

    def __init__(self, config: KGConfig | None = None) -> None:
        self.config = config or KGConfig()

    def retrieve(
        self,
        alert_id: str,
        enriched_events: list[ContextEnrichedEvent],
        graph: KnowledgeGraph,
    ) -> dict[str, Any]:
        """Retrieve graph context relevant to one alert.

        Returns a dict with keys:

        * ``nodes`` — list of node descriptors (id, type, value,
          properties, source_event_ids).
        * ``relationships`` — list of relationship descriptors
          (id, source_id, target_id, type, properties,
          source_event_ids).
        * ``source_events`` — set of event IDs that contributed context.
        * ``empty`` — bool, True when no graph context was found.

        Never raises: returns an empty context dict on any failure.
        """
        result: dict[str, Any] = {
            "nodes": [],
            "relationships": [],
            "source_events": set(),
            "empty": True,
        }

        if graph is None:
            return result

        try:
            # 1. Find event nodes for this alert.
            event_node_ids = self._event_node_ids_for_alert(
                alert_id, enriched_events, graph
            )
            if not event_node_ids:
                return result

            # 2. Bounded BFS from event nodes.
            visited: set[str] = set()
            frontier: list[tuple[str, int]] = [
                (nid, 0) for nid in event_node_ids
            ]
            visited.update(event_node_ids)

            collected_nodes: dict[str, KGNode] = {}
            collected_rels: dict[str, KGRelationship] = {}
            source_events: set[str] = set(event_node_ids)

            depth_limit = max(0, int(self.config.max_traversal_depth))
            max_nodes = max(0, int(self.config.max_returned_nodes))
            max_rels = max(0, int(self.config.max_returned_relationships))

            while frontier and len(collected_nodes) < max_nodes:
                node_id, depth = frontier.pop(0)
                node = graph.get_node(node_id)
                if node is None:
                    continue
                collected_nodes[node_id] = node
                source_events.update(node.source_event_ids)

                if depth >= depth_limit:
                    continue

                # Expand neighbours (both directions).
                for neighbour_id in graph.neighbors(node_id):
                    if neighbour_id in visited:
                        continue
                    visited.add(neighbour_id)
                    neighbour = graph.get_node(neighbour_id)
                    if neighbour is None:
                        continue
                    # Record the relationship between node and neighbour.
                    self._add_relationships_between(
                        graph, node_id, neighbour_id, collected_rels
                    )
                    if len(collected_rels) >= max_rels:
                        # Still collect nodes but stop expanding.
                        continue
                    frontier.append((neighbour_id, depth + 1))

            # 3. MITRE and CVE nodes are already included if reached via
            #    traversal; additionally pull any MITRE/CVE nodes directly
            #    connected to event nodes (they may be one hop away).
            for event_node_id in event_node_ids:
                for rel_type in (
                    # MAPS_TO_TECHNIQUE and REFERENCES_CVE are already
                    # covered by generic neighbour expansion above, but we
                    # explicitly traverse them to guarantee inclusion.
                    "maps_to_technique",
                    "references_cve",
                ):
                    for target_id in graph.outgoing(event_node_id, rel_type):
                        target = graph.get_node(target_id)
                        if target is not None:
                            collected_nodes[target_id] = target
                            source_events.update(target.source_event_ids)
                            self._add_relationships_between(
                                graph, event_node_id, target_id, collected_rels
                            )

            # 4. Build output (respect caps).
            nodes_list: list[dict[str, Any]] = []
            for node in list(collected_nodes.values())[:max_nodes]:
                nodes_list.append(
                    {
                        "node_id": node.node_id,
                        "node_type": node.node_type,
                        "value": node.value,
                        "properties": dict(node.properties),
                        "source_event_ids": list(node.source_event_ids),
                    }
                )

            rels_list: list[dict[str, Any]] = []
            for rel in list(collected_rels.values())[:max_rels]:
                rels_list.append(
                    {
                        "relationship_id": rel.relationship_id,
                        "source_id": rel.source_id,
                        "target_id": rel.target_id,
                        "relationship_type": rel.relationship_type,
                        "properties": dict(rel.properties),
                        "source_event_ids": list(rel.source_event_ids),
                    }
                )

            result["nodes"] = nodes_list
            result["relationships"] = rels_list
            result["source_events"] = sorted(source_events)
            result["empty"] = len(nodes_list) == 0 and len(rels_list) == 0
            return result

        except Exception as exc:  # graph retrieval must never fail the pipeline
            logging.getLogger(__name__).warning(
                "Graph retrieval failed: %s", exc
            )
            result["empty"] = True
            return result

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _event_node_ids_for_alert(
        alert_id: str,
        enriched_events: list[ContextEnrichedEvent],
        graph: KnowledgeGraph,
    ) -> list[str]:
        """Find graph node IDs for events associated with this alert.

        The alert_id may match a normalized event's ``event_id`` field
        directly.  We look up each enriched event's ``event_id`` and
        check whether a corresponding event node exists in the graph.
        """
        found: list[str] = []
        for event in enriched_events:
            raw = event.event or {}
            eid = str(raw.get("event_id", ""))
            if not eid:
                continue
            node_id = f"{KGNodeType.EVENT}:{eid.strip().lower()}"
            if graph.get_node(node_id) is not None:
                found.append(node_id)
            # Also match by alert_id prefix (SIGMA-<eid> / UNMATCHED-<eid>).
            if alert_id.startswith("SIGMA-") or alert_id.startswith("UNMATCHED-"):
                alert_eid = alert_id.split("-", 1)[1]
                if eid == alert_eid:
                    node_id = f"{KGNodeType.EVENT}:{eid.strip().lower()}"
                    if node_id not in found and graph.get_node(node_id) is not None:
                        found.append(node_id)
        return found

    @staticmethod
    def _add_relationships_between(
        graph: KnowledgeGraph,
        source_id: str,
        target_id: str,
        collected: dict[str, KGRelationship],
    ) -> None:
        """Add all relationships between two nodes to the collected dict."""
        # Check outgoing from source to target.
        for rtype, targets in graph._outgoing.get(source_id, {}).items():
            if target_id in targets:
                rel_id = f"{source_id}:{rtype}:{target_id}"
                rel = graph.get_relationship(rel_id)
                if rel is not None:
                    collected[rel.relationship_id] = rel
        # Check outgoing from target to source (reverse direction).
        for rtype, targets in graph._outgoing.get(target_id, {}).items():
            if source_id in targets:
                rel_id = f"{target_id}:{rtype}:{source_id}"
                rel = graph.get_relationship(rel_id)
                if rel is not None:
                    collected[rel.relationship_id] = rel

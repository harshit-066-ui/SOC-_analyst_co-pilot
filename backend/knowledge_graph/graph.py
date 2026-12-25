"""In-memory Knowledge Graph with indexed adjacency lookups.

Pure standard library: dicts and sets only.  Thread-unsafe by design —
each pipeline execution builds its own graph instance, so no shared
mutable state exists across requests.

Node and relationship identifiers are deterministic (see ``models.py``),
which makes duplicate insertion a no-op while still recording provenance
(every node/relationship accumulates the event IDs that evidenced it).
"""

from __future__ import annotations

from typing import Any

from knowledge_graph.models import KGNode, KGRelationship


class KnowledgeGraph:
    """Thread-unsafe in-memory graph.  One instance per pipeline run.

    Nodes are keyed by deterministic ``node_id``.  Relationships are
    keyed by deterministic ``relationship_id``.  Adjacency indexes give
    average O(1) neighbour lookups.
    """

    def __init__(self, max_nodes: int = 500, max_relationships: int = 1000) -> None:
        self.max_nodes = max_nodes
        self.max_relationships = max_relationships

        # node_id -> KGNode
        self._nodes: dict[str, KGNode] = {}
        # relationship_id -> KGRelationship
        self._relationships: dict[str, KGRelationship] = {}

        # Adjacency indexes.
        # source_id -> {rel_type -> set[target_id]}
        self._outgoing: dict[str, dict[str, set[str]]] = {}
        # target_id -> {rel_type -> set[source_id]}
        self._incoming: dict[str, dict[str, set[str]]] = {}

    # ------------------------------------------------------------------
    # Node management
    # ------------------------------------------------------------------

    def add_node(self, node: KGNode) -> None:
        """Add or merge a node.

        If a node with the same ID already exists, the new node's
        source event IDs are merged into the existing node and the
        existing properties are retained (first-write wins for
        properties, last-write wins for source event accumulation).
        """
        if len(self._nodes) >= self.max_nodes and node.node_id not in self._nodes:
            return  # Graph capacity reached — drop silently.
        existing = self._nodes.get(node.node_id)
        if existing is None:
            self._nodes[node.node_id] = node
        else:
            for event_id in node.source_event_ids:
                existing.add_source_event(event_id)

    def get_node(self, node_id: str) -> KGNode | None:
        return self._nodes.get(node_id)

    def node_count(self) -> int:
        return len(self._nodes)

    # ------------------------------------------------------------------
    # Relationship management
    # ------------------------------------------------------------------

    def add_relationship(self, relationship: KGRelationship) -> None:
        """Add or merge a relationship.

        Duplicate relationship IDs are idempotent: source event IDs are
        merged into the existing relationship.
        """
        if (
            len(self._relationships) >= self.max_relationships
            and relationship.relationship_id not in self._relationships
        ):
            return  # Graph capacity reached — drop silently.

        existing = self._relationships.get(relationship.relationship_id)
        if existing is None:
            self._relationships[relationship.relationship_id] = relationship
            self._index_relationship(relationship)
        else:
            for event_id in relationship.source_event_ids:
                existing.add_source_event(event_id)

    def _index_relationship(self, relationship: KGRelationship) -> None:
        """Add a relationship to the adjacency indexes."""
        source = relationship.source_id
        target = relationship.target_id
        rtype = relationship.relationship_type
        self._outgoing.setdefault(source, {}).setdefault(rtype, set()).add(target)
        self._incoming.setdefault(target, {}).setdefault(rtype, set()).add(source)

    def get_relationship(self, relationship_id: str) -> KGRelationship | None:
        return self._relationships.get(relationship_id)

    def relationship_count(self) -> int:
        return len(self._relationships)

    # ------------------------------------------------------------------
    # Neighbourhood queries
    # ------------------------------------------------------------------

    def outgoing(
        self, node_id: str, relationship_type: str | None = None
    ) -> list[str]:
        """Target IDs reachable from ``node_id`` via outgoing edges.

        If ``relationship_type`` is given, only edges of that type are
        considered.
        """
        by_type = self._outgoing.get(node_id, {})
        if relationship_type is None:
            result: set[str] = set()
            for targets in by_type.values():
                result.update(targets)
            return sorted(result)
        return sorted(by_type.get(relationship_type, set()))

    def incoming(
        self, node_id: str, relationship_type: str | None = None
    ) -> list[str]:
        """Source IDs that point to ``node_id`` via incoming edges."""
        by_type = self._incoming.get(node_id, {})
        if relationship_type is None:
            result: set[str] = set()
            for sources in by_type.values():
                result.update(sources)
            return sorted(result)
        return sorted(by_type.get(relationship_type, set()))

    def neighbors(
        self, node_id: str, relationship_type: str | None = None
    ) -> list[str]:
        """All directly connected node IDs (incoming + outgoing)."""
        return sorted(
            set(self.outgoing(node_id, relationship_type))
            | set(self.incoming(node_id, relationship_type))
        )

    # ------------------------------------------------------------------
    # Snapshot (for retrieval/serialization)
    # ------------------------------------------------------------------

    def all_nodes(self) -> list[KGNode]:
        return list(self._nodes.values())

    def all_relationships(self) -> list[KGRelationship]:
        return list(self._relationships.values())

    def to_dict(self) -> dict[str, Any]:
        """Serialise the graph for debugging / diagnostics."""
        return {
            "node_count": self.node_count(),
            "relationship_count": self.relationship_count(),
            "nodes": [
                {
                    "node_id": n.node_id,
                    "node_type": n.node_type,
                    "value": n.value,
                    "properties": n.properties,
                    "source_event_ids": n.source_event_ids,
                }
                for n in self.all_nodes()
            ],
            "relationships": [
                {
                    "relationship_id": r.relationship_id,
                    "source_id": r.source_id,
                    "target_id": r.target_id,
                    "relationship_type": r.relationship_type,
                    "properties": r.properties,
                    "source_event_ids": r.source_event_ids,
                }
                for r in self.all_relationships()
            ],
        }

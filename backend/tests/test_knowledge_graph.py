"""Lightweight Knowledge Graph tests (backend/knowledge_graph/).

Pure decision-logic and data-structure tests: no LLM, RAG, vector store,
or network access.  Exercise graph construction, retrieval, bounded
traversal, duplicate prevention, provenance retention, and graceful
degradation.
"""

from types import SimpleNamespace

from knowledge_graph.builder import GraphBuilder
from knowledge_graph.config import KGConfig
from knowledge_graph.graph import KnowledgeGraph
from knowledge_graph.models import (
    KGNode,
    KGRelationship,
    KGNodeType,
    KGRelationshipType,
    make_node_id,
    make_relationship_id,
)
from knowledge_graph.retriever import GraphRetriever
from l2.models import (
    AssetContext,
    ContextEnrichedEvent,
    Entities,
    EnrichmentMetadata,
    MitreAttack,
    ThreatContext,
    UserContext,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_enriched_event(
    event_id: str,
    event_type: str = "authentication_failure",
    source_platform: str = "wazuh",
    ips: list[str] | None = None,
    domains: list[str] | None = None,
    users: list[str] | None = None,
    hosts: list[str] | None = None,
    hashes: list[str] | None = None,
    urls: list[str] | None = None,
    mitre_techniques: list[str] | None = None,
    cve_ids: list[str] | None = None,
    timestamp: str = "2026-10-20T08:00:01Z",
) -> ContextEnrichedEvent:
    """Build a ContextEnrichedEvent with the given entities/mitre/intel."""
    event = {
        "event_id": event_id,
        "event_type": event_type,
        "source_platform": source_platform,
        "timestamp": timestamp,
        "source": {"ip": ips[0] if ips else "10.0.0.1"},
        "destination": {"ip": ips[1] if len(ips) > 1 else "10.0.0.2"},
        "user": {"name": users[0] if users else "admin"},
        "message": "test event",
    }
    entities = Entities(
        ips=list(ips or []),
        domains=list(domains or []),
        users=list(users or []),
        hosts=list(hosts or []),
        hashes=list(hashes or []),
        urls=list(urls or []),
        ports=[],
    )
    asset_ctx = AssetContext(
        asset_type="server", criticality="critical", hostname="host-1"
    )
    user_ctx = UserContext(privilege_level="domain_admin")
    threat_ctx = ThreatContext(
        ioc_matches=[], threat_family=None, confidence=None,
        supporting_evidence=[],
    )
    mitre_ctx = MitreAttack(
        tactics=["Credential Access"],
        techniques=list(mitre_techniques or []),
        confidence=0.9,
        evidence=[],
    )
    external = {}
    if cve_ids:
        external["vulnerabilities"] = [{"cve_id": c} for c in cve_ids]
    return ContextEnrichedEvent(
        event=event,
        entities=entities,
        asset_context=asset_ctx,
        user_context=user_ctx,
        threat_context=threat_ctx,
        mitre_attack=mitre_ctx,
        retrieved_context=[],
        enrichment_metadata=EnrichmentMetadata(
            schema_version="1.0",
            enrichment_status="success",
            sources_used=["local_asset_db"],
        ),
        external_intelligence=external,
    )


# ---------------------------------------------------------------------------
# Node ID / relationship ID helpers
# ---------------------------------------------------------------------------

def test_make_node_id_deterministic():
    assert make_node_id(KGNodeType.IP, "10.0.0.1") == "ip:10.0.0.1"
    assert make_node_id(KGNodeType.IP, " 10.0.0.1 ") == "ip:10.0.0.1"
    assert make_node_id(KGNodeType.IP, "10.0.0.1") == make_node_id(
        KGNodeType.IP, "10.0.0.1"
    )


def test_make_relationship_id_deterministic():
    rid = make_relationship_id("ip:10.0.0.1", "has_source_ip", "event:e1")
    assert rid == "ip:10.0.0.1:has_source_ip:event:e1"
    assert make_relationship_id("a", "r", "b") == make_relationship_id("a", "r", "b")


# ---------------------------------------------------------------------------
# Graph node/relationship management
# ---------------------------------------------------------------------------

def test_graph_add_and_get_node():
    graph = KnowledgeGraph()
    node = KGNode(
        node_id="ip:10.0.0.1",
        node_type=KGNodeType.IP,
        value="10.0.0.1",
        source_event_ids=["e1"],
    )
    graph.add_node(node)
    assert graph.get_node("ip:10.0.0.1") is node
    assert graph.node_count() == 1


def test_graph_duplicate_node_merges_sources():
    graph = KnowledgeGraph()
    n1 = KGNode(
        node_id="ip:10.0.0.1",
        node_type=KGNodeType.IP,
        value="10.0.0.1",
        source_event_ids=["e1"],
    )
    n2 = KGNode(
        node_id="ip:10.0.0.1",
        node_type=KGNodeType.IP,
        value="10.0.0.1",
        source_event_ids=["e2"],
    )
    graph.add_node(n1)
    graph.add_node(n2)
    assert graph.node_count() == 1
    merged = graph.get_node("ip:10.0.0.1")
    assert set(merged.source_event_ids) == {"e1", "e2"}


def test_graph_add_and_get_relationship():
    graph = KnowledgeGraph()
    rel = KGRelationship(
        relationship_id="event:e1:involves_user:user:admin",
        source_id="event:e1",
        target_id="user:admin",
        relationship_type="involves_user",
        source_event_ids=["e1"],
    )
    graph.add_relationship(rel)
    assert graph.get_relationship("event:e1:involves_user:user:admin") is rel
    assert graph.relationship_count() == 1


def test_graph_duplicate_relationship_merges_sources():
    graph = KnowledgeGraph()
    r1 = KGRelationship(
        relationship_id="event:e1:involves_user:user:admin",
        source_id="event:e1",
        target_id="user:admin",
        relationship_type="involves_user",
        source_event_ids=["e1"],
    )
    r2 = KGRelationship(
        relationship_id="event:e1:involves_user:user:admin",
        source_id="event:e1",
        target_id="user:admin",
        relationship_type="involves_user",
        source_event_ids=["e2"],
    )
    graph.add_relationship(r1)
    graph.add_relationship(r2)
    assert graph.relationship_count() == 1
    merged = graph.get_relationship("event:e1:involves_user:user:admin")
    assert set(merged.source_event_ids) == {"e1", "e2"}


# ---------------------------------------------------------------------------
# Adjacency / neighbour queries
# ---------------------------------------------------------------------------

def test_graph_outgoing_and_incoming():
    graph = KnowledgeGraph()
    n_event = KGNode(
        node_id="event:e1", node_type=KGNodeType.EVENT, value="e1",
        source_event_ids=["e1"],
    )
    n_user = KGNode(
        node_id="user:admin", node_type=KGNodeType.USER, value="admin",
        source_event_ids=["e1"],
    )
    graph.add_node(n_event)
    graph.add_node(n_user)
    graph.add_relationship(
        KGRelationship(
            relationship_id="event:e1:involves_user:user:admin",
            source_id="event:e1",
            target_id="user:admin",
            relationship_type="involves_user",
            source_event_ids=["e1"],
        )
    )
    assert "user:admin" in graph.outgoing("event:e1")
    assert "event:e1" in graph.incoming("user:admin")
    assert "user:admin" in graph.neighbors("event:e1")


def test_graph_neighbors_with_type_filter():
    graph = KnowledgeGraph()
    n_event = KGNode(
        node_id="event:e1", node_type=KGNodeType.EVENT, value="e1",
        source_event_ids=["e1"],
    )
    n_ip = KGNode(
        node_id="ip:10.0.0.1", node_type=KGNodeType.IP, value="10.0.0.1",
        source_event_ids=["e1"],
    )
    graph.add_node(n_event)
    graph.add_node(n_ip)
    graph.add_relationship(
        KGRelationship(
            relationship_id="event:e1:has_source_ip:ip:10.0.0.1",
            source_id="event:e1",
            target_id="ip:10.0.0.1",
            relationship_type="has_source_ip",
            source_event_ids=["e1"],
        )
    )
    assert graph.outgoing("event:e1", "has_source_ip") == ["ip:10.0.0.1"]
    assert graph.outgoing("event:e1", "involves_user") == []


# ---------------------------------------------------------------------------
# GraphBuilder
# ---------------------------------------------------------------------------

def test_builder_creates_event_and_entity_nodes():
    builder = GraphBuilder(config=KGConfig(max_nodes=500, max_relationships=1000))
    event = _make_enriched_event(
        event_id="e1",
        ips=["10.0.0.1", "10.0.0.2"],
        users=["alice"],
        hosts=["host-1"],
        hashes=["abc123"],
        urls=["http://example.com"],
        mitre_techniques=["T1110 - Brute Force"],
    )
    graph = builder.build([event])
    assert graph.node_count() >= 6  # event + 2 ips + user + host + hash + url + technique
    assert graph.get_node("event:e1") is not None
    assert graph.get_node("ip:10.0.0.1") is not None
    assert graph.get_node("ip:10.0.0.2") is not None
    assert graph.get_node("user:alice") is not None
    assert graph.get_node("host:host-1") is not None
    assert graph.get_node("hash:abc123") is not None
    assert graph.get_node("url:http://example.com") is not None
    assert graph.get_node("mitre_technique:t1110") is not None


def test_builder_duplicate_nodes_across_events():
    builder = GraphBuilder(config=KGConfig())
    e1 = _make_enriched_event(event_id="e1", ips=["10.0.0.1"], users=["alice"])
    e2 = _make_enriched_event(event_id="e2", ips=["10.0.0.1"], users=["alice"])
    graph = builder.build([e1, e2])
    assert graph.node_count() == 4  # event:e1, event:e2, ip:10.0.0.1, user:alice
    ip_node = graph.get_node("ip:10.0.0.1")
    assert set(ip_node.source_event_ids) == {"e1", "e2"}
    user_node = graph.get_node("user:alice")
    assert set(user_node.source_event_ids) == {"e1", "e2"}


def test_builder_missing_fields_safe():
    builder = GraphBuilder(config=KGConfig())
    event = ContextEnrichedEvent(
        event={"event_id": "e1", "event_type": "generic_event"},
        entities=Entities(
            ips=[], domains=[], users=[], hosts=[], hashes=[], urls=[], ports=[]
        ),
        asset_context=AssetContext(asset_type=None, criticality=None, hostname=None),
        user_context=UserContext(privilege_level=None),
        threat_context=ThreatContext(
            ioc_matches=[], threat_family=None, confidence=None,
            supporting_evidence=[],
        ),
        mitre_attack=MitreAttack(tactics=[], techniques=[], confidence=None, evidence=[]),
        retrieved_context=[],
        enrichment_metadata=EnrichmentMetadata(
            schema_version="1.0", enrichment_status="success", sources_used=[]
        ),
        external_intelligence={},
    )
    graph = builder.build([event])
    # Only the event node should exist
    assert graph.node_count() == 1
    assert graph.get_node("event:e1") is not None


def test_builder_empty_input():
    builder = GraphBuilder(config=KGConfig())
    graph = builder.build([])
    assert graph.node_count() == 0
    assert graph.relationship_count() == 0


def test_builder_max_nodes_cap():
    builder = GraphBuilder(config=KGConfig(max_nodes=3, max_relationships=1000))
    events = [
        _make_enriched_event(event_id=f"e{i}", ips=[f"10.0.0.{i}"])
        for i in range(5)
    ]
    graph = builder.build(events)
    assert graph.node_count() <= 3


# ---------------------------------------------------------------------------
# GraphRetriever
# ---------------------------------------------------------------------------

def test_retriever_returns_context_for_alert():
    builder = GraphBuilder(config=KGConfig())
    e1 = _make_enriched_event(
        event_id="e1", ips=["10.0.0.1"], users=["alice"],
        mitre_techniques=["T1110 - Brute Force"],
    )
    graph = builder.build([e1])
    retriever = GraphRetriever(config=KGConfig())
    result = retriever.retrieve("e1", [e1], graph)
    assert result["empty"] is False
    assert len(result["nodes"]) >= 1
    assert any(n["node_id"] == "ip:10.0.0.1" for n in result["nodes"])
    assert "e1" in result["source_events"]


def test_retriever_empty_graph():
    retriever = GraphRetriever(config=KGConfig())
    result = retriever.retrieve("e1", [], None)
    assert result["empty"] is True
    assert result["nodes"] == []
    assert result["relationships"] == []


def test_retriever_no_matching_event():
    builder = GraphBuilder(config=KGConfig())
    e1 = _make_enriched_event(event_id="e1", ips=["10.0.0.1"])
    graph = builder.build([e1])
    retriever = GraphRetriever(config=KGConfig())
    # Request an alert for a different event that isn't in the graph
    result = retriever.retrieve("e999", [e1], graph)
    assert result["empty"] is True


def test_retriever_bounded_traversal():
    builder = GraphBuilder(config=KGConfig())
    # Chain: e1 -> ip:10.0.0.1 -> (shared with) e2
    e1 = _make_enriched_event(event_id="e1", ips=["10.0.0.1"])
    e2 = _make_enriched_event(event_id="e2", ips=["10.0.0.1"])
    graph = builder.build([e1, e2])
    retriever = GraphRetriever(
        config=KGConfig(max_traversal_depth=1, max_returned_nodes=10)
    )
    result = retriever.retrieve("e1", [e1, e2], graph)
    assert result["empty"] is False
    assert "ip:10.0.0.1" in {n["node_id"] for n in result["nodes"]}
    assert "event:e2" in {n["node_id"] for n in result["nodes"]}


def test_retriever_respects_max_nodes():
    builder = GraphBuilder(config=KGConfig())
    # Many events sharing one IP
    events = [
        _make_enriched_event(event_id=f"e{i}", ips=["10.0.0.1"])
        for i in range(20)
    ]
    graph = builder.build(events)
    retriever = GraphRetriever(
        config=KGConfig(max_traversal_depth=2, max_returned_nodes=3)
    )
    result = retriever.retrieve("e1", events, graph)
    assert len(result["nodes"]) <= 3


# ---------------------------------------------------------------------------
# GraphBuilder integration with enriched events (full flow)
# ---------------------------------------------------------------------------

def test_builder_preserves_provenance():
    builder = GraphBuilder(config=KGConfig())
    e1 = _make_enriched_event(
        event_id="e1", ips=["10.0.0.1"], users=["alice"],
        mitre_techniques=["T1110 - Brute Force"],
        cve_ids=["CVE-2021-44228"],
    )
    graph = builder.build([e1])
    ip_node = graph.get_node("ip:10.0.0.1")
    assert ip_node is not None
    assert "e1" in ip_node.source_event_ids
    cve_node = graph.get_node("cve:cve-2021-44228")
    assert cve_node is not None
    assert "e1" in cve_node.source_event_ids
    tech_node = graph.get_node("mitre_technique:t1110")
    assert tech_node is not None
    assert "Credential Access" in (tech_node.properties.get("tactics") or [])

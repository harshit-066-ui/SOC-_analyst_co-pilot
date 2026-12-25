"""Lightweight Python Knowledge Graph for GraphRAG.

Pure standard-library in-memory graph: nodes, relationships, adjacency
indexes, bounded retrieval.  No external database, no networkx, no Neo4j.

Designed for per-pipeline-execution use: build once, query boundedly,
discard after.  All failures degrade gracefully to empty results.
"""

from knowledge_graph.config import KGConfig
from knowledge_graph.graph import KnowledgeGraph
from knowledge_graph.models import (
    KGNode,
    KGRelationship,
    KGNodeType,
    KGRelationshipType,
)
from knowledge_graph.builder import GraphBuilder
from knowledge_graph.retriever import GraphRetriever

__all__ = [
    "KGConfig",
    "KnowledgeGraph",
    "KGNode",
    "KGRelationship",
    "KGNodeType",
    "KGRelationshipType",
    "GraphBuilder",
    "GraphRetriever",
]

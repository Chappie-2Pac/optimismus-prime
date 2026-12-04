from __future__ import annotations

from modules.prime_knowledge import EvidenceRef, KnowledgeObject
from modules.prime_retrieval import KnowledgeIndex, ProjectEdge


HASH = "a" * 64


def obj(object_id: str, statement: str) -> KnowledgeObject:
    return KnowledgeObject(
        object_id=object_id, object_type="Fact", statement=statement, status="verified",
        confidence=1.0, importance=0.5,
        source_refs=(EvidenceRef("source-1", HASH, "README.md:1", "scanner", "none", "none", (), "2026-12-04", "2026-12-04", None, "accepted", "strong"),),
        valid_from="2026-12-04", valid_until=None, supersedes=(), dependencies=(),
        verification_method="pytest", verification_result="pass",
    )


def test_retrieval_is_project_bound_and_traceable() -> None:
    first = obj("fact-1", "Rust engine is faster than the Python implementation")
    second = obj("fact-2", "CUDA test completed successfully")
    index = KnowledgeIndex().add("project-a", first).add("project-b", second)
    hits, trace = index.retrieve("project-a", "Rust engine", input_snapshot_hash=HASH)
    assert [hit.object_id for hit in hits] == ["fact-1"]
    assert hits[0].source_ids == ("source-1",)
    assert hits[0].source_validity == (("2026-12-04", None),)
    assert hits[0].coverage_bound == "project:project-a"
    assert not trace.unknown
    other_hits, other_trace = index.retrieve("project-a", "CUDA", input_snapshot_hash=HASH)
    assert other_hits == ()
    assert other_trace.unknown
    assert "fact-2" not in other_trace.hit_ids


def test_graph_edges_require_same_project_and_are_deterministic() -> None:
    a = obj("fact-a", "Rust engine is faster")
    b = obj("fact-b", "Use Rust engine")
    index = KnowledgeIndex().add("project-a", a).add("project-a", b)
    edge = ProjectEdge("project-a", "fact-b", "supports", "fact-a", "fact-b")
    assert index.add_edge(edge).graph_for("project-a") == (edge,)

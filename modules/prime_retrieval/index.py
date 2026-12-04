"""Small deterministic keyword/graph projection over the knowledge ledger.

This is deliberately a projection, not a second authority.  It never invents
claims and every hit retains its source evidence and the index snapshot hash.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Iterable

from modules.prime_contracts.canonical import canonical_hash, require_hash, require_id, require_text
from modules.prime_knowledge import KnowledgeObject


RELATIONS = frozenset({"supports", "contradicts", "implements", "blocks", "depends_on", "supersedes", "verified_by"})
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{1,63}")


def _tokens(value: str) -> frozenset[str]:
    return frozenset(item.lower() for item in TOKEN.findall(value))


@dataclass(frozen=True)
class RetrievalHit:
    project_id: str
    object_id: str
    object_hash: str
    object_type: str
    status: str
    statement: str
    source_ids: tuple[str, ...]
    source_spans: tuple[str, ...]
    source_validity: tuple[tuple[str, str | None], ...]
    coverage_bound: str
    score: int

    def __post_init__(self) -> None:
        require_id(self.project_id, "project_id")
        require_id(self.object_id, "object_id")
        require_hash(self.object_hash, "object_hash")
        require_text(self.object_type, "object_type")
        require_text(self.status, "status")
        require_text(self.statement, "statement")
        if not self.source_ids or not self.source_spans:
            raise ValueError("retrieval hits require source ids and spans")
        if len(self.source_ids) != len(self.source_spans) or len(self.source_ids) != len(self.source_validity):
            raise ValueError("retrieval provenance fields must have equal lengths")
        for valid_from, valid_until in self.source_validity:
            require_text(valid_from, "source_validity.valid_from", max_length=128)
            if valid_until is not None:
                require_text(valid_until, "source_validity.valid_until", max_length=128)
        require_text(self.coverage_bound, "coverage_bound", max_length=256)
        if self.score < 1:
            raise ValueError("retrieval score must be positive")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "prime-retrieval-hit.v1", "project_id": self.project_id, "object_id": self.object_id,
            "object_hash": self.object_hash, "object_type": self.object_type, "status": self.status,
            "statement": self.statement, "source_ids": list(self.source_ids), "source_spans": list(self.source_spans),
            "source_validity": [list(item) for item in self.source_validity],
            "coverage_bound": self.coverage_bound, "score": self.score,
        }


@dataclass(frozen=True)
class RetrievalTrace:
    project_id: str
    query: str
    index_snapshot_hash: str
    input_snapshot_hash: str
    hit_ids: tuple[str, ...]
    coverage_bound: str
    trace_hash: str

    def __post_init__(self) -> None:
        require_id(self.project_id, "project_id")
        require_text(self.query, "query")
        require_hash(self.index_snapshot_hash, "index_snapshot_hash")
        require_hash(self.input_snapshot_hash, "input_snapshot_hash")
        require_text(self.coverage_bound, "coverage_bound", max_length=256)
        require_hash(self.trace_hash, "trace_hash")

    @property
    def unknown(self) -> bool:
        return not self.hit_ids

    def _core(self) -> dict[str, Any]:
        return {
            "schema": "prime-retrieval-trace.v1", "project_id": self.project_id, "query": self.query,
            "index_snapshot_hash": self.index_snapshot_hash, "input_snapshot_hash": self.input_snapshot_hash,
            "hit_ids": list(self.hit_ids),
            "coverage_bound": self.coverage_bound,
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self._core(), "trace_hash": self.trace_hash}


@dataclass(frozen=True)
class ProjectEdge:
    project_id: str
    source_id: str
    relation: str
    target_id: str
    evidence_object_id: str

    def __post_init__(self) -> None:
        for label, value in (("project_id", self.project_id), ("source_id", self.source_id), ("target_id", self.target_id), ("evidence_object_id", self.evidence_object_id)):
            require_id(value, label)
        if self.relation not in RELATIONS:
            raise ValueError(f"unknown graph relation: {self.relation}")


@dataclass(frozen=True)
class KnowledgeIndex:
    """Immutable project-scoped projection."""

    entries: tuple[tuple[str, KnowledgeObject], ...] = ()
    edges: tuple[ProjectEdge, ...] = ()

    def add(self, project_id: str, obj: KnowledgeObject) -> "KnowledgeIndex":
        project = require_id(project_id, "project_id")
        existing = next(((scope, item) for scope, item in self.entries if item.object_id == obj.object_id), None)
        if existing is not None and (existing[0] != project or existing[1].object_hash != obj.object_hash):
            raise ValueError("project/object identity conflict")
        if existing is not None:
            return self
        return KnowledgeIndex(self.entries + ((project, obj),), self.edges)

    def add_edge(self, edge: ProjectEdge) -> "KnowledgeIndex":
        if not any(project == edge.project_id and obj.object_id == edge.source_id for project, obj in self.entries):
            raise ValueError("graph source is not indexed in project")
        if not any(project == edge.project_id and obj.object_id == edge.target_id for project, obj in self.entries):
            raise ValueError("graph target is not indexed in project")
        if not any(project == edge.project_id and obj.object_id == edge.evidence_object_id for project, obj in self.entries):
            raise ValueError("graph evidence is not indexed in project")
        if edge in self.edges:
            return self
        return KnowledgeIndex(self.entries, self.edges + (edge,))

    @property
    def snapshot_hash(self) -> str:
        return canonical_hash({
            "schema": "prime-knowledge-index.v1",
            "entries": [{"project_id": project, **obj.to_dict()} for project, obj in self.entries],
            "edges": [edge.__dict__ for edge in self.edges],
        })

    def retrieve(self, project_id: str, query: str, *, input_snapshot_hash: str, limit: int = 20) -> tuple[tuple[RetrievalHit, ...], RetrievalTrace]:
        project = require_id(project_id, "project_id")
        query_text = require_text(query, "query")
        snapshot = require_hash(input_snapshot_hash, "input_snapshot_hash")
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("limit must be an integer in [1,100]")
        query_tokens = _tokens(query_text)
        ranked: list[tuple[int, str, KnowledgeObject]] = []
        for scope, obj in self.entries:
            if scope != project or obj.status in {"rejected", "superseded", "stale"}:
                continue
            haystack = _tokens(obj.statement) | _tokens(obj.verification_method) | _tokens(obj.verification_result)
            score = len(query_tokens & haystack)
            if score:
                ranked.append((score, obj.object_id, obj))
        ranked.sort(key=lambda item: (-item[0], item[1]))
        hits = tuple(
            RetrievalHit(
                project_id=project, object_id=obj.object_id, object_hash=obj.object_hash, object_type=obj.object_type,
                status=obj.status, statement=obj.statement, source_ids=tuple(ref.source_id for ref in obj.source_refs),
                source_spans=tuple(ref.source_span for ref in obj.source_refs),
                source_validity=tuple((ref.valid_from, ref.valid_until) for ref in obj.source_refs),
                coverage_bound=f"project:{project}", score=score,
            )
            for score, _, obj in ranked[:limit]
        )
        core = {"schema": "prime-retrieval-trace.v1", "project_id": project, "query": query_text, "index_snapshot_hash": self.snapshot_hash, "input_snapshot_hash": snapshot, "hit_ids": [hit.object_id for hit in hits], "coverage_bound": f"project:{project}"}
        trace = RetrievalTrace(project, query_text, self.snapshot_hash, snapshot, tuple(hit.object_id for hit in hits), f"project:{project}", canonical_hash(core))
        return hits, trace

    def graph_for(self, project_id: str) -> tuple[ProjectEdge, ...]:
        project = require_id(project_id, "project_id")
        return tuple(edge for edge in self.edges if edge.project_id == project)

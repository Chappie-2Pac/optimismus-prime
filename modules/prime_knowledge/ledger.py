"""Strict ontology and append-only in-memory ledger for L5.

The ledger is deliberately not a second runtime authority.  It stores typed,
hash-bound claims and can only report candidates to the control plane; it
cannot mutate a Run/Card/Acceptance state.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from modules.prime_contracts.canonical import (
    canonical_hash,
    require_hash,
    require_id,
    require_string_list,
    require_text,
    require_unit_interval,
)


KNOWLEDGE_TYPES = frozenset(
    {
        "Fact",
        "Decision",
        "Hypothesis",
        "Task",
        "Artifact",
        "Error",
        "Event",
        "Gap",
        "Conflict",
        "Dependency",
        "WorkUnit",
        "TeachingUnit",
    }
)
KNOWLEDGE_STATUSES = frozenset(
    {"candidate", "active", "verified", "stale", "superseded", "contradicted", "resolved", "rejected", "open"}
)
EVIDENCE_GRADES = frozenset({"none", "weak", "moderate", "strong"})
REVIEW_STATUSES = frozenset({"unreviewed", "pending", "accepted", "rejected", "vetoed"})


@dataclass(frozen=True)
class EvidenceRef:
    source_id: str
    source_snapshot_hash: str
    source_span: str
    extraction_tool: str
    model_version: str
    prompt_version: str
    transformations: tuple[str, ...]
    created_at: str
    valid_from: str
    valid_until: str | None
    review_status: str
    evidence_grade: str

    def __post_init__(self) -> None:
        require_id(self.source_id, "source_id")
        require_hash(self.source_snapshot_hash, "source_snapshot_hash")
        require_text(self.source_span, "source_span", max_length=4096)
        require_text(self.extraction_tool, "extraction_tool", max_length=256)
        require_text(self.model_version, "model_version", max_length=256)
        require_text(self.prompt_version, "prompt_version", max_length=256)
        require_string_list(self.transformations, "transformations")
        require_text(self.created_at, "created_at", max_length=128)
        require_text(self.valid_from, "valid_from", max_length=128)
        if self.valid_until is not None:
            require_text(self.valid_until, "valid_until", max_length=128)
        if self.review_status not in REVIEW_STATUSES:
            raise ValueError(f"unknown evidence review status: {self.review_status}")
        if self.evidence_grade not in EVIDENCE_GRADES:
            raise ValueError(f"unknown evidence grade: {self.evidence_grade}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "source_snapshot_hash": self.source_snapshot_hash,
            "source_span": self.source_span,
            "extraction_tool": self.extraction_tool,
            "model_version": self.model_version,
            "prompt_version": self.prompt_version,
            "transformations": list(self.transformations),
            "created_at": self.created_at,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "review_status": self.review_status,
            "evidence_grade": self.evidence_grade,
        }

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "EvidenceRef":
        required = {
            "source_id",
            "source_snapshot_hash",
            "source_span",
            "extraction_tool",
            "model_version",
            "prompt_version",
            "transformations",
            "created_at",
            "valid_from",
            "valid_until",
            "review_status",
            "evidence_grade",
        }
        if set(value) != required:
            raise ValueError("EvidenceRef fields are not exact")
        return cls(
            source_id=require_id(value["source_id"], "source_id"),
            source_snapshot_hash=require_hash(value["source_snapshot_hash"], "source_snapshot_hash"),
            source_span=require_text(value["source_span"], "source_span", max_length=4096),
            extraction_tool=require_text(value["extraction_tool"], "extraction_tool", max_length=256),
            model_version=require_text(value["model_version"], "model_version", max_length=256),
            prompt_version=require_text(value["prompt_version"], "prompt_version", max_length=256),
            transformations=require_string_list(value["transformations"], "transformations"),
            created_at=require_text(value["created_at"], "created_at", max_length=128),
            valid_from=require_text(value["valid_from"], "valid_from", max_length=128),
            valid_until=(None if value["valid_until"] is None else require_text(value["valid_until"], "valid_until", max_length=128)),
            review_status=value["review_status"],
            evidence_grade=value["evidence_grade"],
        )


@dataclass(frozen=True)
class KnowledgeObject:
    object_id: str
    object_type: str
    statement: str
    status: str
    confidence: float
    importance: float
    source_refs: tuple[EvidenceRef, ...]
    valid_from: str
    valid_until: str | None
    supersedes: tuple[str, ...]
    dependencies: tuple[str, ...]
    verification_method: str
    verification_result: str

    def __post_init__(self) -> None:
        require_id(self.object_id, "object_id")
        if self.object_type not in KNOWLEDGE_TYPES:
            raise ValueError(f"unknown knowledge type: {self.object_type}")
        require_text(self.statement, "statement")
        if self.status not in KNOWLEDGE_STATUSES:
            raise ValueError(f"unknown knowledge status: {self.status}")
        require_unit_interval(self.confidence, "confidence")
        require_unit_interval(self.importance, "importance")
        if not isinstance(self.source_refs, tuple) or len(self.source_refs) > 4096:
            raise ValueError("source_refs must be a bounded tuple")
        if self.status in {"active", "verified"} and not self.source_refs:
            raise ValueError("active/verified knowledge requires source evidence")
        require_text(self.valid_from, "valid_from", max_length=128)
        if self.valid_until is not None:
            require_text(self.valid_until, "valid_until", max_length=128)
        require_string_list(self.supersedes, "supersedes")
        require_string_list(self.dependencies, "dependencies")
        require_text(self.verification_method, "verification_method", max_length=1024)
        require_text(self.verification_result, "verification_result", max_length=4096)

    def hash_payload(self) -> dict[str, Any]:
        return {
            "schema": "prime-knowledge-object.v1",
            "object_id": self.object_id,
            "object_type": self.object_type,
            "statement": self.statement,
            "status": self.status,
            "confidence": self.confidence,
            "importance": self.importance,
            "source_refs": [ref.to_dict() for ref in self.source_refs],
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "supersedes": list(self.supersedes),
            "dependencies": list(self.dependencies),
            "verification_method": self.verification_method,
            "verification_result": self.verification_result,
        }

    @property
    def object_hash(self) -> str:
        return canonical_hash(self.hash_payload())

    def to_dict(self) -> dict[str, Any]:
        return {**self.hash_payload(), "object_hash": self.object_hash}

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "KnowledgeObject":
        required = {
            "schema",
            "object_id",
            "object_type",
            "statement",
            "status",
            "confidence",
            "importance",
            "source_refs",
            "valid_from",
            "valid_until",
            "supersedes",
            "dependencies",
            "verification_method",
            "verification_result",
            "object_hash",
        }
        if set(value) != required or value["schema"] != "prime-knowledge-object.v1":
            raise ValueError("KnowledgeObject fields or schema are not exact")
        refs_value = value["source_refs"]
        if not isinstance(refs_value, list):
            raise ValueError("source_refs must be a list")
        obj = cls(
            object_id=require_id(value["object_id"], "object_id"),
            object_type=value["object_type"],
            statement=require_text(value["statement"], "statement"),
            status=value["status"],
            confidence=require_unit_interval(value["confidence"], "confidence"),
            importance=require_unit_interval(value["importance"], "importance"),
            source_refs=tuple(EvidenceRef.from_mapping(item) for item in refs_value),
            valid_from=require_text(value["valid_from"], "valid_from", max_length=128),
            valid_until=(None if value["valid_until"] is None else require_text(value["valid_until"], "valid_until", max_length=128)),
            supersedes=require_string_list(value["supersedes"], "supersedes"),
            dependencies=require_string_list(value["dependencies"], "dependencies"),
            verification_method=require_text(value["verification_method"], "verification_method", max_length=1024),
            verification_result=require_text(value["verification_result"], "verification_result", max_length=4096),
        )
        if value["object_hash"] != obj.object_hash:
            raise ValueError("KnowledgeObject hash mismatch")
        return obj

    @property
    def dispatch_eligible(self) -> bool:
        if self.object_type not in {"Task", "Artifact", "Error", "Decision"}:
            return False
        if self.status not in {"active", "verified"} or not self.source_refs:
            return False
        return all(ref.review_status == "accepted" and ref.evidence_grade in {"moderate", "strong"} for ref in self.source_refs)


@dataclass(frozen=True)
class KnowledgeLedger:
    objects: tuple[KnowledgeObject, ...] = ()

    def append(self, obj: KnowledgeObject) -> "KnowledgeLedger":
        existing = next((item for item in self.objects if item.object_id == obj.object_id), None)
        if existing is not None:
            if existing.object_hash != obj.object_hash:
                raise ValueError(f"knowledge identity conflict: {obj.object_id}")
            return self
        return KnowledgeLedger(self.objects + (obj,))

    def append_many(self, objects: Iterable[KnowledgeObject]) -> "KnowledgeLedger":
        ledger = self
        for obj in objects:
            ledger = ledger.append(obj)
        return ledger

    def get(self, object_id: str) -> KnowledgeObject | None:
        return next((item for item in self.objects if item.object_id == object_id), None)

    def dispatch_candidates(self) -> tuple[KnowledgeObject, ...]:
        return tuple(item for item in self.objects if item.dispatch_eligible)

    def unresolved_conflicts(self) -> tuple[KnowledgeObject, ...]:
        return tuple(item for item in self.objects if item.object_type == "Conflict" and item.status != "resolved")

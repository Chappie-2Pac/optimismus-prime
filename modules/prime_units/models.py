"""Deterministic WorkUnit/TeachingUnit objects with explicit quality gates."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Iterable, Mapping

from modules.prime_contracts.canonical import canonical_hash, require_id, require_string_list, require_text, require_unit_interval


WORK_STATUSES = frozenset({"candidate", "open", "reviewed", "quality_complete", "closed", "rejected"})
TEACHING_LIFECYCLE = frozenset({"candidate", "reviewed", "quality_complete", "promotion_eligible", "promoted", "rejected"})


def _bounded_text_tuple(values: Iterable[str], label: str) -> tuple[str, ...]:
    return require_string_list(tuple(values), label, max_items=4096)


@dataclass(frozen=True)
class WorkUnit:
    unit_id: str
    unit_kind: str
    parent_card_id: str
    parent_attempt_id: str | None
    purpose: str
    inputs: tuple[str, ...]
    observations: tuple[str, ...]
    claims: tuple[str, ...]
    decisions: tuple[str, ...]
    outputs: tuple[str, ...]
    open_questions: tuple[str, ...]
    next_actions: tuple[str, ...]
    failure_modes: tuple[str, ...]
    source_refs: tuple[str, ...]
    status: str
    acceptance_criteria: tuple[str, ...]
    result_quality: float
    reviewer_id: str | None
    resumable: bool
    derivation_ids: tuple[str, ...]
    creator_id: str
    created_at: str
    compression_loss: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        require_id(self.unit_id, "unit_id")
        require_id(self.unit_kind, "unit_kind")
        require_id(self.parent_card_id, "parent_card_id")
        if self.parent_attempt_id is not None:
            require_id(self.parent_attempt_id, "parent_attempt_id")
        require_text(self.purpose, "purpose")
        for label, values in (
            ("inputs", self.inputs),
            ("observations", self.observations),
            ("claims", self.claims),
            ("decisions", self.decisions),
            ("outputs", self.outputs),
            ("open_questions", self.open_questions),
            ("next_actions", self.next_actions),
            ("failure_modes", self.failure_modes),
            ("source_refs", self.source_refs),
            ("acceptance_criteria", self.acceptance_criteria),
            ("derivation_ids", self.derivation_ids),
            ("compression_loss", self.compression_loss),
        ):
            _bounded_text_tuple(values, label)
        if self.status not in WORK_STATUSES:
            raise ValueError(f"unknown WorkUnit status: {self.status}")
        require_unit_interval(self.result_quality, "result_quality")
        if self.reviewer_id is not None:
            require_id(self.reviewer_id, "reviewer_id")
            if self.reviewer_id == self.creator_id:
                raise ValueError("WorkUnit cannot be reviewed by its creator")
        require_id(self.creator_id, "creator_id")
        require_text(self.created_at, "created_at", max_length=128)
        if self.status in {"reviewed", "quality_complete", "closed"} and self.reviewer_id is None:
            raise ValueError("reviewed WorkUnit requires an independent reviewer")

    def hash_payload(self) -> dict[str, Any]:
        return {key: value for key, value in self.to_dict(include_hash=False).items()}

    @property
    def unit_hash(self) -> str:
        return canonical_hash(self.hash_payload())

    def to_dict(self, *, include_hash: bool = True) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema": "prime-work-unit.v1",
            "unit_id": self.unit_id,
            "unit_kind": self.unit_kind,
            "parent_card_id": self.parent_card_id,
            "parent_attempt_id": self.parent_attempt_id,
            "purpose": self.purpose,
            "inputs": list(self.inputs),
            "observations": list(self.observations),
            "claims": list(self.claims),
            "decisions": list(self.decisions),
            "outputs": list(self.outputs),
            "open_questions": list(self.open_questions),
            "next_actions": list(self.next_actions),
            "failure_modes": list(self.failure_modes),
            "source_refs": list(self.source_refs),
            "status": self.status,
            "acceptance_criteria": list(self.acceptance_criteria),
            "result_quality": self.result_quality,
            "reviewer_id": self.reviewer_id,
            "resumable": self.resumable,
            "derivation_ids": list(self.derivation_ids),
            "creator_id": self.creator_id,
            "created_at": self.created_at,
            "compression_loss": list(self.compression_loss),
        }
        if include_hash:
            result["unit_hash"] = self.unit_hash
        return result

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "WorkUnit":
        required = {
            "schema", "unit_id", "unit_kind", "parent_card_id", "parent_attempt_id", "purpose",
            "inputs", "observations", "claims", "decisions", "outputs", "open_questions",
            "next_actions", "failure_modes", "source_refs", "status", "acceptance_criteria",
            "result_quality", "reviewer_id", "resumable", "derivation_ids", "creator_id",
            "created_at", "compression_loss", "unit_hash",
        }
        if set(value) != required or value["schema"] != "prime-work-unit.v1":
            raise ValueError("WorkUnit fields or schema are not exact")
        list_fields = (
            "inputs", "observations", "claims", "decisions", "outputs", "open_questions",
            "next_actions", "failure_modes", "source_refs", "acceptance_criteria",
            "derivation_ids", "compression_loss",
        )
        data: dict[str, Any] = {field: tuple(value[field]) if isinstance(value[field], list) else value[field] for field in list_fields}
        data.update(
            unit_id=require_id(value["unit_id"], "unit_id"),
            unit_kind=require_id(value["unit_kind"], "unit_kind"),
            parent_card_id=require_id(value["parent_card_id"], "parent_card_id"),
            parent_attempt_id=(None if value["parent_attempt_id"] is None else require_id(value["parent_attempt_id"], "parent_attempt_id")),
            purpose=require_text(value["purpose"], "purpose"),
            status=value["status"],
            result_quality=value["result_quality"],
            reviewer_id=(None if value["reviewer_id"] is None else require_id(value["reviewer_id"], "reviewer_id")),
            resumable=value["resumable"],
            creator_id=require_id(value["creator_id"], "creator_id"),
            created_at=require_text(value["created_at"], "created_at", max_length=128),
        )
        if not isinstance(value["resumable"], bool):
            raise ValueError("resumable must be boolean")
        unit = cls(**data)
        if value["unit_hash"] != unit.unit_hash:
            raise ValueError("WorkUnit hash mismatch")
        return unit

    def mark_reviewed(self, reviewer_id: str, *, result_quality: float | None = None) -> "WorkUnit":
        reviewer = require_id(reviewer_id, "reviewer_id")
        if reviewer == self.creator_id:
            raise ValueError("WorkUnit cannot be reviewed by its creator")
        if self.status not in {"candidate", "open", "reviewed"}:
            raise ValueError(f"cannot review WorkUnit in status {self.status}")
        quality = self.result_quality if result_quality is None else require_unit_interval(result_quality, "result_quality")
        return replace(self, status="reviewed", reviewer_id=reviewer, result_quality=quality)

    def close(self) -> "WorkUnit":
        if self.status != "reviewed":
            raise ValueError("WorkUnit must be independently reviewed before close")
        if not self.outputs or not self.acceptance_criteria:
            raise ValueError("closed WorkUnit requires outputs and acceptance criteria")
        return replace(self, status="closed")


@dataclass(frozen=True)
class TeachingUnit:
    unit_id: str
    question: str
    context_refs: tuple[str, ...]
    candidate_answers: tuple[str, ...]
    expected_evidence: tuple[str, ...]
    learning_goal: str
    priority: float
    resolution: str | None
    resolved_by: str | None
    follow_up_check: str
    source_spans: tuple[str, ...]
    solution_key: str
    difficulty: str
    pre_test: str
    post_test: str
    quality_flags: tuple[str, ...]
    near_duplicate_key: str
    lifecycle: str
    creator_id: str
    reviewer_id: str | None
    created_at: str

    def __post_init__(self) -> None:
        require_id(self.unit_id, "unit_id")
        for label, values in (
            ("context_refs", self.context_refs),
            ("candidate_answers", self.candidate_answers),
            ("expected_evidence", self.expected_evidence),
            ("source_spans", self.source_spans),
            ("quality_flags", self.quality_flags),
        ):
            _bounded_text_tuple(values, label)
        for label, value in (
            ("question", self.question),
            ("learning_goal", self.learning_goal),
            ("follow_up_check", self.follow_up_check),
            ("solution_key", self.solution_key),
            ("difficulty", self.difficulty),
            ("pre_test", self.pre_test),
            ("post_test", self.post_test),
            ("near_duplicate_key", self.near_duplicate_key),
            ("creator_id", self.creator_id),
            ("created_at", self.created_at),
        ):
            if label == "creator_id":
                require_id(value, label)
            else:
                require_text(value, label, max_length=4096 if label not in {"created_at"} else 128)
        require_unit_interval(self.priority, "priority")
        if self.resolution is not None:
            require_text(self.resolution, "resolution", max_length=4096)
        if self.resolved_by is not None:
            require_id(self.resolved_by, "resolved_by")
        if self.lifecycle not in TEACHING_LIFECYCLE:
            raise ValueError(f"unknown TeachingUnit lifecycle: {self.lifecycle}")
        if self.reviewer_id is not None:
            require_id(self.reviewer_id, "reviewer_id")
            if self.reviewer_id == self.creator_id:
                raise ValueError("TeachingUnit cannot be reviewed by its creator")
        if self.lifecycle in {"reviewed", "quality_complete", "promotion_eligible", "promoted"} and self.reviewer_id is None:
            raise ValueError("quality-reviewed TeachingUnit requires an independent reviewer")
        if self.lifecycle in {"quality_complete", "promotion_eligible", "promoted"} and (self.resolution is None or self.resolved_by is None):
            raise ValueError("quality-complete TeachingUnit requires a resolution and resolver")

    def hash_payload(self) -> dict[str, Any]:
        return self.to_dict(include_hash=False)

    @property
    def unit_hash(self) -> str:
        return canonical_hash(self.hash_payload())

    @property
    def promotion_eligible(self) -> bool:
        required = (
            bool(self.context_refs),
            bool(self.expected_evidence),
            bool(self.solution_key),
            bool(self.pre_test),
            bool(self.post_test),
            self.reviewer_id is not None and self.reviewer_id != self.creator_id,
            self.lifecycle in {"quality_complete", "promotion_eligible"},
            not any(flag in {"critical", "provenance_missing", "semantic_error"} for flag in self.quality_flags),
            self.resolution is not None and self.resolved_by is not None,
            bool(self.source_spans),
        )
        return all(required)

    def promote(self) -> "TeachingUnit":
        if not self.promotion_eligible:
            raise ValueError("TeachingUnit quality gate is not satisfied")
        return replace(self, lifecycle="promoted")

    def mark_reviewed(self, reviewer_id: str, *, quality_flags: Iterable[str] = ()) -> "TeachingUnit":
        reviewer = require_id(reviewer_id, "reviewer_id")
        if reviewer == self.creator_id:
            raise ValueError("TeachingUnit cannot be reviewed by its creator")
        if self.lifecycle not in {"candidate", "reviewed"}:
            raise ValueError(f"cannot review TeachingUnit in lifecycle {self.lifecycle}")
        return replace(self, lifecycle="reviewed", reviewer_id=reviewer, quality_flags=_bounded_text_tuple(quality_flags, "quality_flags"))

    def mark_quality_complete(self, *, resolution: str, resolved_by: str, reviewer_id: str | None = None) -> "TeachingUnit":
        resolver = require_id(resolved_by, "resolved_by")
        if not resolution.strip():
            raise ValueError("resolution must be non-empty")
        reviewer = self.reviewer_id if reviewer_id is None else require_id(reviewer_id, "reviewer_id")
        if reviewer is None or reviewer == self.creator_id:
            raise ValueError("quality completion requires an independent reviewer")
        if self.lifecycle not in {"reviewed", "quality_complete", "promotion_eligible"}:
            raise ValueError(f"cannot complete TeachingUnit in lifecycle {self.lifecycle}")
        return replace(self, lifecycle="quality_complete", resolution=resolution, resolved_by=resolver, reviewer_id=reviewer)

    def to_dict(self, *, include_hash: bool = True) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema": "prime-teaching-unit.v1",
            "unit_id": self.unit_id,
            "question": self.question,
            "context_refs": list(self.context_refs),
            "candidate_answers": list(self.candidate_answers),
            "expected_evidence": list(self.expected_evidence),
            "learning_goal": self.learning_goal,
            "priority": self.priority,
            "resolution": self.resolution,
            "resolved_by": self.resolved_by,
            "follow_up_check": self.follow_up_check,
            "source_spans": list(self.source_spans),
            "solution_key": self.solution_key,
            "difficulty": self.difficulty,
            "pre_test": self.pre_test,
            "post_test": self.post_test,
            "quality_flags": list(self.quality_flags),
            "near_duplicate_key": self.near_duplicate_key,
            "lifecycle": self.lifecycle,
            "creator_id": self.creator_id,
            "reviewer_id": self.reviewer_id,
            "created_at": self.created_at,
        }
        if include_hash:
            result["unit_hash"] = self.unit_hash
        return result

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "TeachingUnit":
        required = {
            "schema", "unit_id", "question", "context_refs", "candidate_answers", "expected_evidence",
            "learning_goal", "priority", "resolution", "resolved_by", "follow_up_check", "source_spans",
            "solution_key", "difficulty", "pre_test", "post_test", "quality_flags", "near_duplicate_key",
            "lifecycle", "creator_id", "reviewer_id", "created_at", "unit_hash",
        }
        if set(value) != required or value["schema"] != "prime-teaching-unit.v1":
            raise ValueError("TeachingUnit fields or schema are not exact")
        list_fields = ("context_refs", "candidate_answers", "expected_evidence", "source_spans", "quality_flags")
        data: dict[str, Any] = {field: tuple(value[field]) if isinstance(value[field], list) else value[field] for field in list_fields}
        data.update(
            unit_id=require_id(value["unit_id"], "unit_id"),
            question=require_text(value["question"], "question"),
            learning_goal=require_text(value["learning_goal"], "learning_goal"),
            priority=value["priority"],
            resolution=(None if value["resolution"] is None else require_text(value["resolution"], "resolution", max_length=4096)),
            resolved_by=(None if value["resolved_by"] is None else require_id(value["resolved_by"], "resolved_by")),
            follow_up_check=require_text(value["follow_up_check"], "follow_up_check"),
            solution_key=require_text(value["solution_key"], "solution_key"),
            difficulty=require_text(value["difficulty"], "difficulty"),
            pre_test=require_text(value["pre_test"], "pre_test"),
            post_test=require_text(value["post_test"], "post_test"),
            near_duplicate_key=require_text(value["near_duplicate_key"], "near_duplicate_key"),
            lifecycle=value["lifecycle"],
            creator_id=require_id(value["creator_id"], "creator_id"),
            reviewer_id=(None if value["reviewer_id"] is None else require_id(value["reviewer_id"], "reviewer_id")),
            created_at=require_text(value["created_at"], "created_at", max_length=128),
        )
        unit = cls(**data)
        if value["unit_hash"] != unit.unit_hash:
            raise ValueError("TeachingUnit hash mismatch")
        return unit


@dataclass(frozen=True)
class TeachingUnitLedger:
    units: tuple[TeachingUnit, ...] = ()

    def append(self, unit: TeachingUnit) -> "TeachingUnitLedger":
        if any(existing.unit_id == unit.unit_id for existing in self.units):
            raise ValueError(f"TeachingUnit identity already exists: {unit.unit_id}")
        if any(existing.near_duplicate_key == unit.near_duplicate_key and existing.lifecycle not in {"rejected"} for existing in self.units):
            raise ValueError(f"near-duplicate TeachingUnit: {unit.near_duplicate_key}")
        return TeachingUnitLedger(self.units + (unit,))

    def append_many(self, units: Iterable[TeachingUnit]) -> "TeachingUnitLedger":
        ledger = self
        for unit in units:
            ledger = ledger.append(unit)
        return ledger

    def promoted(self) -> tuple[TeachingUnit, ...]:
        return tuple(unit for unit in self.units if unit.lifecycle == "promoted")

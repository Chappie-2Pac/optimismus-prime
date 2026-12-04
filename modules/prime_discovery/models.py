"""Immutable, fail-closed contracts for Optimismus Prime Layer 9.

Layer 9 observes gaps and prepares bounded proposals.  It does not write a
queue, start a worker, change a project scope, or create a run.  Admission is
represented by separate, explicitly supplied decisions and is evaluated as a
pure result only.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from modules.prime_contracts.canonical import (
    canonical_hash,
    require_hash,
    require_id,
    require_text,
    require_unit_interval,
)


GAP_TYPES = frozenset(
    {
        "missing_test",
        "unknown_build_command",
        "stale_plan",
        "unresolved_failure",
        "unknown_dependency",
        "missing_documentation",
        "conflicting_status",
        "uncertain_architecture",
        "provenance_gap",
        "resume_gap",
        "quality_gap",
        "context_gap",
    }
)

GAP_STATUSES = frozenset({"candidate", "open", "blocked", "stale", "resolved", "rejected"})
SOURCE_STATES = frozenset({"verified", "uncertain", "stale", "missing", "conflicted"})
ADMISSION_DECISIONS = frozenset({"proposal_only", "blocked", "admitted"})


def _require_bool(value: Any, label: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{label} must be a boolean")
    return value


def _unique_tuple(values: Any, label: str, validator, *, max_items: int = 4096) -> tuple[Any, ...]:
    if not isinstance(values, (list, tuple)) or len(values) > max_items:
        raise ValueError(f"{label} must be a bounded list or tuple")
    result = tuple(validator(value, f"{label}[]") for value in values)
    if len(set(result)) != len(result):
        raise ValueError(f"{label} must not contain duplicates")
    return result


def _text_item(value: Any, label: str) -> str:
    return require_text(value, label, max_length=4096)


def _scope_item(value: Any, label: str) -> str:
    text = require_text(value, label, max_length=2048)
    if text in {"*", "all", "global"}:
        raise ValueError(f"{label} must be an explicit bounded scope, not a wildcard")
    if text.startswith("/") or "\\" in text:
        raise ValueError(f"{label} must not be an absolute or platform-ambiguous path")
    if any(part == ".." for part in text.split("/")):
        raise ValueError(f"{label} must not contain parent traversal")
    return text


def _capability_item(value: Any, label: str) -> str:
    return require_id(value, label)


def _source_tuple(values: Any, label: str = "source_refs") -> tuple["SourceRef", ...]:
    if not isinstance(values, (list, tuple)) or len(values) > 4096:
        raise ValueError(f"{label} must be a bounded list or tuple")
    result: list[SourceRef] = []
    identities: set[tuple[str, str | None]] = set()
    for value in values:
        if not isinstance(value, SourceRef):
            raise ValueError(f"{label} must contain SourceRef objects")
        identity = (value.source_id, value.snapshot_hash)
        if identity in identities:
            raise ValueError(f"{label} must not contain duplicate source identities")
        identities.add(identity)
        result.append(value)
    return tuple(result)


def _source_dicts(values: tuple["SourceRef", ...]) -> list[dict[str, Any]]:
    return [value.to_dict() for value in values]


def _source_ready(values: tuple["SourceRef", ...], uncertainty: float) -> bool:
    return bool(values) and uncertainty == 0.0 and all(value.ready for value in values)


def _mapping_keys(value: Mapping[str, Any], expected: set[str], label: str) -> None:
    if not isinstance(value, Mapping) or set(value) != expected:
        raise ValueError(f"{label} fields are not exact")


@dataclass(frozen=True)
class SourceRef:
    """A bounded source snapshot with an explicit trust state.

    ``verified`` is deliberately not enough on its own: a source is ready
    only when it also has a snapshot hash, complete provenance and zero
    uncertainty.  Missing or uncertain source information therefore cannot
    cross the dispatch boundary.
    """

    source_id: str
    snapshot_hash: str | None
    source_kind: str = "observation"
    state: str = "uncertain"
    provenance_complete: bool = False
    uncertainty: float = 1.0

    def __post_init__(self) -> None:
        require_id(self.source_id, "source_id")
        if self.snapshot_hash is not None:
            require_hash(self.snapshot_hash, "snapshot_hash")
        require_id(self.source_kind, "source_kind")
        if self.state not in SOURCE_STATES:
            raise ValueError(f"unknown source state: {self.state}")
        _require_bool(self.provenance_complete, "provenance_complete")
        require_unit_interval(self.uncertainty, "uncertainty")

    @property
    def ready(self) -> bool:
        return (
            self.state == "verified"
            and self.snapshot_hash is not None
            and self.provenance_complete
            and self.uncertainty == 0.0
        )

    @property
    def proposal_only(self) -> bool:
        return not self.ready

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "snapshot_hash": self.snapshot_hash,
            "source_kind": self.source_kind,
            "state": self.state,
            "provenance_complete": self.provenance_complete,
            "uncertainty": self.uncertainty,
        }

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "SourceRef":
        _mapping_keys(
            value,
            {"source_id", "snapshot_hash", "source_kind", "state", "provenance_complete", "uncertainty"},
            "SourceRef",
        )
        return cls(
            source_id=require_id(value["source_id"], "source_id"),
            snapshot_hash=(None if value["snapshot_hash"] is None else require_hash(value["snapshot_hash"], "snapshot_hash")),
            source_kind=require_id(value["source_kind"], "source_kind"),
            state=value["state"],
            provenance_complete=_require_bool(value["provenance_complete"], "provenance_complete"),
            uncertainty=require_unit_interval(value["uncertainty"], "uncertainty"),
        )


@dataclass(frozen=True)
class Gap:
    """A typed, evidence-bound observation that something is unresolved."""

    gap_id: str
    gap_type: str
    statement: str
    source_refs: tuple[SourceRef, ...] = ()
    scope_targets: tuple[str, ...] = ()
    importance: float = 0.0
    unblock_value: float = 0.0
    uncertainty: float = 1.0
    status: str = "open"

    def __post_init__(self) -> None:
        require_id(self.gap_id, "gap_id")
        if self.gap_type not in GAP_TYPES:
            raise ValueError(f"unknown gap type: {self.gap_type}")
        _text_item(self.statement, "statement")
        object.__setattr__(self, "source_refs", _source_tuple(self.source_refs))
        object.__setattr__(self, "scope_targets", _unique_tuple(self.scope_targets, "scope_targets", _scope_item))
        require_unit_interval(self.importance, "importance")
        require_unit_interval(self.unblock_value, "unblock_value")
        require_unit_interval(self.uncertainty, "uncertainty")
        if self.status not in GAP_STATUSES:
            raise ValueError(f"unknown gap status: {self.status}")

    @property
    def source_ready(self) -> bool:
        return _source_ready(self.source_refs, self.uncertainty)

    @property
    def proposal_only(self) -> bool:
        return not self.source_ready

    def hash_payload(self) -> dict[str, Any]:
        return {
            "schema": "prime-discovery-gap.v1",
            "gap_id": self.gap_id,
            "gap_type": self.gap_type,
            "statement": self.statement,
            "source_refs": _source_dicts(self.source_refs),
            "scope_targets": list(self.scope_targets),
            "importance": self.importance,
            "unblock_value": self.unblock_value,
            "uncertainty": self.uncertainty,
            "status": self.status,
        }

    @property
    def gap_hash(self) -> str:
        return canonical_hash(self.hash_payload())

    def to_dict(self) -> dict[str, Any]:
        return {**self.hash_payload(), "gap_hash": self.gap_hash}

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "Gap":
        expected = {
            "schema",
            "gap_id",
            "gap_type",
            "statement",
            "source_refs",
            "scope_targets",
            "importance",
            "unblock_value",
            "uncertainty",
            "status",
            "gap_hash",
        }
        _mapping_keys(value, expected, "Gap")
        if value["schema"] != "prime-discovery-gap.v1":
            raise ValueError("unsupported Gap schema")
        gap = cls(
            gap_id=require_id(value["gap_id"], "gap_id"),
            gap_type=value["gap_type"],
            statement=_text_item(value["statement"], "statement"),
            source_refs=tuple(SourceRef.from_mapping(item) for item in value["source_refs"]),
            scope_targets=value["scope_targets"],
            importance=require_unit_interval(value["importance"], "importance"),
            unblock_value=require_unit_interval(value["unblock_value"], "unblock_value"),
            uncertainty=require_unit_interval(value["uncertainty"], "uncertainty"),
            status=value["status"],
        )
        if value["gap_hash"] != gap.gap_hash:
            raise ValueError("Gap hash mismatch")
        return gap


@dataclass(frozen=True)
class Opportunity:
    """A possible knowledge step, never an executable task by itself."""

    opportunity_id: str
    gap_id: str
    gap_hash: str
    title: str
    rationale: str
    source_refs: tuple[SourceRef, ...] = ()
    scope_targets: tuple[str, ...] = ()
    requested_capabilities: tuple[str, ...] = ()
    expected_artifacts: tuple[str, ...] = ()
    non_goals: tuple[str, ...] = ()
    importance: float = 0.0
    unblock_value: float = 0.0
    uncertainty: float = 1.0

    def __post_init__(self) -> None:
        require_id(self.opportunity_id, "opportunity_id")
        require_id(self.gap_id, "gap_id")
        require_hash(self.gap_hash, "gap_hash")
        _text_item(self.title, "title")
        _text_item(self.rationale, "rationale")
        object.__setattr__(self, "source_refs", _source_tuple(self.source_refs))
        object.__setattr__(self, "scope_targets", _unique_tuple(self.scope_targets, "scope_targets", _scope_item))
        object.__setattr__(
            self,
            "requested_capabilities",
            _unique_tuple(self.requested_capabilities, "requested_capabilities", _capability_item),
        )
        object.__setattr__(self, "expected_artifacts", _unique_tuple(self.expected_artifacts, "expected_artifacts", _text_item))
        object.__setattr__(self, "non_goals", _unique_tuple(self.non_goals, "non_goals", _text_item))
        require_unit_interval(self.importance, "importance")
        require_unit_interval(self.unblock_value, "unblock_value")
        require_unit_interval(self.uncertainty, "uncertainty")

    @property
    def source_ready(self) -> bool:
        return _source_ready(self.source_refs, self.uncertainty)

    @property
    def proposal_only(self) -> bool:
        return True

    @property
    def dispatchable(self) -> bool:
        return False

    def hash_payload(self) -> dict[str, Any]:
        return {
            "schema": "prime-discovery-opportunity.v1",
            "opportunity_id": self.opportunity_id,
            "gap_id": self.gap_id,
            "gap_hash": self.gap_hash,
            "title": self.title,
            "rationale": self.rationale,
            "source_refs": _source_dicts(self.source_refs),
            "scope_targets": list(self.scope_targets),
            "requested_capabilities": list(self.requested_capabilities),
            "expected_artifacts": list(self.expected_artifacts),
            "non_goals": list(self.non_goals),
            "importance": self.importance,
            "unblock_value": self.unblock_value,
            "uncertainty": self.uncertainty,
        }

    @property
    def opportunity_hash(self) -> str:
        return canonical_hash(self.hash_payload())

    def to_dict(self) -> dict[str, Any]:
        return {**self.hash_payload(), "opportunity_hash": self.opportunity_hash}


@dataclass(frozen=True)
class TaskProposal:
    """An immutable task proposal; it is never dispatchable by construction."""

    proposal_id: str
    opportunity_id: str
    opportunity_hash: str
    gap_id: str
    objective: str
    source_refs: tuple[SourceRef, ...] = ()
    scope_targets: tuple[str, ...] = ()
    requested_capabilities: tuple[str, ...] = ()
    non_goals: tuple[str, ...] = ()
    acceptance_criteria: tuple[str, ...] = ()
    expected_artifacts: tuple[str, ...] = ()
    importance: float = 0.0
    unblock_value: float = 0.0
    uncertainty: float = 1.0

    def __post_init__(self) -> None:
        require_id(self.proposal_id, "proposal_id")
        require_id(self.opportunity_id, "opportunity_id")
        require_hash(self.opportunity_hash, "opportunity_hash")
        require_id(self.gap_id, "gap_id")
        _text_item(self.objective, "objective")
        object.__setattr__(self, "source_refs", _source_tuple(self.source_refs))
        object.__setattr__(self, "scope_targets", _unique_tuple(self.scope_targets, "scope_targets", _scope_item))
        object.__setattr__(
            self,
            "requested_capabilities",
            _unique_tuple(self.requested_capabilities, "requested_capabilities", _capability_item),
        )
        object.__setattr__(self, "non_goals", _unique_tuple(self.non_goals, "non_goals", _text_item))
        object.__setattr__(
            self,
            "acceptance_criteria",
            _unique_tuple(self.acceptance_criteria, "acceptance_criteria", _text_item),
        )
        object.__setattr__(self, "expected_artifacts", _unique_tuple(self.expected_artifacts, "expected_artifacts", _text_item))
        require_unit_interval(self.importance, "importance")
        require_unit_interval(self.unblock_value, "unblock_value")
        require_unit_interval(self.uncertainty, "uncertainty")

    @property
    def source_ready(self) -> bool:
        return _source_ready(self.source_refs, self.uncertainty)

    @property
    def proposal_only(self) -> bool:
        return True

    @property
    def dispatchable(self) -> bool:
        """Always false: admission is a separate explicit decision boundary."""

        return False

    def hash_payload(self) -> dict[str, Any]:
        return {
            "schema": "prime-discovery-task-proposal.v1",
            "proposal_id": self.proposal_id,
            "opportunity_id": self.opportunity_id,
            "opportunity_hash": self.opportunity_hash,
            "gap_id": self.gap_id,
            "objective": self.objective,
            "source_refs": _source_dicts(self.source_refs),
            "scope_targets": list(self.scope_targets),
            "requested_capabilities": list(self.requested_capabilities),
            "non_goals": list(self.non_goals),
            "acceptance_criteria": list(self.acceptance_criteria),
            "expected_artifacts": list(self.expected_artifacts),
            "importance": self.importance,
            "unblock_value": self.unblock_value,
            "uncertainty": self.uncertainty,
        }

    @property
    def proposal_hash(self) -> str:
        return canonical_hash(self.hash_payload())

    def to_dict(self) -> dict[str, Any]:
        return {**self.hash_payload(), "proposal_hash": self.proposal_hash}


@dataclass(frozen=True)
class ScopeGateDecision:
    """An explicit, proposal-bound scope decision supplied by an authority."""

    decision_id: str
    proposal_hash: str
    approved: bool
    allowed_scope: tuple[str, ...]
    decided_by: str
    policy_hash: str
    reason: str

    def __post_init__(self) -> None:
        require_id(self.decision_id, "decision_id")
        require_hash(self.proposal_hash, "proposal_hash")
        _require_bool(self.approved, "approved")
        object.__setattr__(self, "allowed_scope", _unique_tuple(self.allowed_scope, "allowed_scope", _scope_item))
        require_id(self.decided_by, "decided_by")
        require_hash(self.policy_hash, "policy_hash")
        _text_item(self.reason, "reason")
        if self.approved and not self.allowed_scope:
            raise ValueError("an approved scope gate requires an explicit non-empty scope")

    @property
    def scope_approved(self) -> bool:
        return self.approved

    @property
    def decision_hash(self) -> str:
        return canonical_hash(self.to_dict(include_hash=False))

    def to_dict(self, *, include_hash: bool = True) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema": "prime-discovery-scope-gate.v1",
            "decision_id": self.decision_id,
            "proposal_hash": self.proposal_hash,
            "approved": self.approved,
            "allowed_scope": list(self.allowed_scope),
            "decided_by": self.decided_by,
            "policy_hash": self.policy_hash,
            "reason": self.reason,
        }
        if include_hash:
            result["decision_hash"] = self.decision_hash
        return result


@dataclass(frozen=True)
class CapabilityAdmission:
    """An explicit proposal-bound capability allowlist decision."""

    decision_id: str
    proposal_hash: str
    admitted: bool
    allowed_capabilities: tuple[str, ...]
    admitted_by: str
    policy_hash: str
    reason: str

    def __post_init__(self) -> None:
        require_id(self.decision_id, "decision_id")
        require_hash(self.proposal_hash, "proposal_hash")
        _require_bool(self.admitted, "admitted")
        object.__setattr__(
            self,
            "allowed_capabilities",
            _unique_tuple(self.allowed_capabilities, "allowed_capabilities", _capability_item),
        )
        require_id(self.admitted_by, "admitted_by")
        require_hash(self.policy_hash, "policy_hash")
        _text_item(self.reason, "reason")

    @property
    def capability_admitted(self) -> bool:
        return self.admitted

    @property
    def decision_hash(self) -> str:
        return canonical_hash(self.to_dict(include_hash=False))

    def to_dict(self, *, include_hash: bool = True) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema": "prime-discovery-capability-admission.v1",
            "decision_id": self.decision_id,
            "proposal_hash": self.proposal_hash,
            "admitted": self.admitted,
            "allowed_capabilities": list(self.allowed_capabilities),
            "admitted_by": self.admitted_by,
            "policy_hash": self.policy_hash,
            "reason": self.reason,
        }
        if include_hash:
            result["decision_hash"] = self.decision_hash
        return result


@dataclass(frozen=True)
class AdmissionResult:
    """Pure outcome of explicit gate evaluation; it performs no dispatch."""

    proposal_hash: str
    scope_decision_hash: str | None
    capability_decision_hash: str | None
    decision: str
    reasons: tuple[str, ...]
    source_ready: bool
    scope_approved: bool
    capability_admitted: bool
    dispatch_allowed: bool

    def __post_init__(self) -> None:
        require_hash(self.proposal_hash, "proposal_hash")
        if self.scope_decision_hash is not None:
            require_hash(self.scope_decision_hash, "scope_decision_hash")
        if self.capability_decision_hash is not None:
            require_hash(self.capability_decision_hash, "capability_decision_hash")
        if self.decision not in ADMISSION_DECISIONS:
            raise ValueError(f"unknown admission decision: {self.decision}")
        object.__setattr__(self, "reasons", _unique_tuple(self.reasons, "reasons", _text_item))
        _require_bool(self.source_ready, "source_ready")
        _require_bool(self.scope_approved, "scope_approved")
        _require_bool(self.capability_admitted, "capability_admitted")
        _require_bool(self.dispatch_allowed, "dispatch_allowed")
        if self.dispatch_allowed != (self.decision == "admitted"):
            raise ValueError("dispatch_allowed must exactly match an admitted decision")
        if self.decision == "admitted" and self.reasons:
            raise ValueError("an admitted result cannot contain failure reasons")
        if self.decision != "admitted" and not self.reasons:
            raise ValueError("a non-admitted result requires at least one reason")

    @property
    def admitted(self) -> bool:
        return self.decision == "admitted"

    @property
    def proposal_only(self) -> bool:
        return not self.dispatch_allowed

    @property
    def admission_hash(self) -> str:
        return canonical_hash(self.to_dict(include_hash=False))

    def to_dict(self, *, include_hash: bool = True) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema": "prime-discovery-admission-result.v1",
            "proposal_hash": self.proposal_hash,
            "scope_decision_hash": self.scope_decision_hash,
            "capability_decision_hash": self.capability_decision_hash,
            "decision": self.decision,
            "reasons": list(self.reasons),
            "source_ready": self.source_ready,
            "scope_approved": self.scope_approved,
            "capability_admitted": self.capability_admitted,
            "dispatch_allowed": self.dispatch_allowed,
        }
        if include_hash:
            result["admission_hash"] = self.admission_hash
        return result

"""Pure admission checks for executor identity, role, grant and budget."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from modules.prime_contracts.canonical import canonical_hash, require_hash, require_id, require_string_list


def capability_set_hash(capabilities: tuple[str, ...] | list[str]) -> str:
    """Return the canonical commitment used by a card for one capability set."""

    normalized = require_string_list(capabilities, "capabilities", allow_empty=False)
    return canonical_hash({"schema": "prime-capability-set.v1", "capabilities": sorted(normalized)})


def worker_identity_hash(worker_id: str, parent_worker_id: str | None) -> str:
    """Commit to the executor identity and its single parent edge."""

    actual_worker = require_id(worker_id, "worker_id")
    if parent_worker_id is not None:
        parent_worker_id = require_id(parent_worker_id, "parent_worker_id")
    return canonical_hash({
        "schema": "prime-worker-identity.v1",
        "worker_id": actual_worker,
        "parent_worker_id": parent_worker_id,
    })


def _validate_grant_parts(
    *,
    grant_id: str,
    worker_id: str,
    parent_worker_id: str | None,
    role: str,
    capabilities: tuple[str, ...],
    budget: dict[str, int],
    context_pack_hash: str,
) -> None:
    for label, value in (("grant_id", grant_id), ("worker_id", worker_id), ("role", role)):
        require_id(value, label)
    if parent_worker_id is not None:
        require_id(parent_worker_id, "parent_worker_id")
        if parent_worker_id == worker_id:
            raise ValueError("worker recursion is forbidden")
    require_string_list(capabilities, "capabilities", allow_empty=False)
    if not isinstance(budget, dict) or not budget:
        raise ValueError("worker budget must be a non-empty map")
    for key, value in budget.items():
        require_id(key, "budget key")
        if type(value) is not int or value < 0:
            raise ValueError("worker budgets must be non-negative integers")
    if not any(value > 0 for value in budget.values()):
        raise ValueError("worker budget must contain usable capacity")
    require_hash(context_pack_hash, "context_pack_hash")


@dataclass(frozen=True)
class WorkerGrantTemplate:
    """Unbound grant material supplied before a dispatch intent exists.

    The template is never admissible on its own.  ``bind`` creates the one
    immutable grant whose dispatch hash is the final intent hash.
    """

    grant_id: str
    worker_id: str
    parent_worker_id: str | None
    role: str
    capabilities: tuple[str, ...]
    budget: dict[str, int]
    context_pack_hash: str

    def __post_init__(self) -> None:
        _validate_grant_parts(
            grant_id=self.grant_id,
            worker_id=self.worker_id,
            parent_worker_id=self.parent_worker_id,
            role=self.role,
            capabilities=self.capabilities,
            budget=self.budget,
            context_pack_hash=self.context_pack_hash,
        )

    @property
    def template_hash(self) -> str:
        return canonical_hash({
            "schema": "prime-worker-grant-template.v1",
            "grant_id": self.grant_id,
            "worker_id": self.worker_id,
            "parent_worker_id": self.parent_worker_id,
            "role": self.role,
            "capabilities": list(self.capabilities),
            "budget": dict(sorted(self.budget.items())),
            "context_pack_hash": self.context_pack_hash,
        })

    @property
    def identity_hash(self) -> str:
        return worker_identity_hash(self.worker_id, self.parent_worker_id)

    @property
    def capability_set_hash(self) -> str:
        return capability_set_hash(self.capabilities)

    def bind(self, dispatch_intent_hash: str) -> "WorkerGrant":
        require_hash(dispatch_intent_hash, "dispatch_intent_hash")
        return WorkerGrant(
            self.grant_id,
            self.worker_id,
            self.parent_worker_id,
            self.role,
            self.capabilities,
            dict(self.budget),
            self.context_pack_hash,
            dispatch_intent_hash,
        )


@dataclass(frozen=True)
class WorkerGrant:
    grant_id: str
    worker_id: str
    parent_worker_id: str | None
    role: str
    capabilities: tuple[str, ...]
    budget: dict[str, int]
    context_pack_hash: str
    dispatch_intent_hash: str

    def __post_init__(self) -> None:
        _validate_grant_parts(
            grant_id=self.grant_id,
            worker_id=self.worker_id,
            parent_worker_id=self.parent_worker_id,
            role=self.role,
            capabilities=self.capabilities,
            budget=self.budget,
            context_pack_hash=self.context_pack_hash,
        )
        require_hash(self.dispatch_intent_hash, "dispatch_intent_hash")

    @property
    def grant_hash(self) -> str:
        return canonical_hash({
            "schema": "prime-worker-grant.v1", "grant_id": self.grant_id, "worker_id": self.worker_id,
            "parent_worker_id": self.parent_worker_id, "role": self.role, "capabilities": list(self.capabilities),
            "budget": dict(sorted(self.budget.items())), "context_pack_hash": self.context_pack_hash,
            "dispatch_intent_hash": self.dispatch_intent_hash,
        })

    @property
    def template_hash(self) -> str:
        return WorkerGrantTemplate(
            self.grant_id,
            self.worker_id,
            self.parent_worker_id,
            self.role,
            self.capabilities,
            dict(self.budget),
            self.context_pack_hash,
        ).template_hash

    @property
    def identity_hash(self) -> str:
        return worker_identity_hash(self.worker_id, self.parent_worker_id)

    @property
    def capability_set_hash(self) -> str:
        return capability_set_hash(self.capabilities)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "prime-worker-grant.v1",
            "grant_id": self.grant_id,
            "worker_id": self.worker_id,
            "parent_worker_id": self.parent_worker_id,
            "role": self.role,
            "capabilities": list(self.capabilities),
            "budget": dict(sorted(self.budget.items())),
            "context_pack_hash": self.context_pack_hash,
            "dispatch_intent_hash": self.dispatch_intent_hash,
            "grant_hash": self.grant_hash,
        }

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "WorkerGrant":
        required = {
            "schema", "grant_id", "worker_id", "parent_worker_id", "role", "capabilities",
            "budget", "context_pack_hash", "dispatch_intent_hash", "grant_hash",
        }
        if set(value) != required or value["schema"] != "prime-worker-grant.v1":
            raise ValueError("WorkerGrant fields or schema are not exact")
        grant = cls(
            grant_id=require_id(value["grant_id"], "grant_id"),
            worker_id=require_id(value["worker_id"], "worker_id"),
            parent_worker_id=(None if value["parent_worker_id"] is None else require_id(value["parent_worker_id"], "parent_worker_id")),
            role=require_id(value["role"], "role"),
            capabilities=require_string_list(value["capabilities"], "capabilities", allow_empty=False),
            budget=dict(value["budget"]) if isinstance(value["budget"], dict) else value["budget"],
            context_pack_hash=require_hash(value["context_pack_hash"], "context_pack_hash"),
            dispatch_intent_hash=require_hash(value["dispatch_intent_hash"], "dispatch_intent_hash"),
        )
        if require_hash(value["grant_hash"], "grant_hash") != grant.grant_hash:
            raise ValueError("WorkerGrant hash mismatch")
        return grant


@dataclass(frozen=True)
class WorkerAdmission:
    state: str
    worker_id: str
    grant_hash: str
    identity_hash: str
    parent_worker_id: str | None
    requested_capabilities: tuple[str, ...]
    reasons: tuple[str, ...]
    admission_hash: str

    def __post_init__(self) -> None:
        if self.state not in {"ADMITTED", "QUARANTINED"}:
            raise ValueError("worker admission state must be ADMITTED or QUARANTINED")
        require_id(self.worker_id, "worker_id")
        require_hash(self.grant_hash, "grant_hash")
        require_hash(self.identity_hash, "identity_hash")
        if self.parent_worker_id is not None:
            require_id(self.parent_worker_id, "parent_worker_id")
        require_string_list(self.requested_capabilities, "requested_capabilities", allow_empty=False)
        if self.identity_hash != worker_identity_hash(self.worker_id, self.parent_worker_id):
            raise ValueError("worker identity hash mismatch")
        require_string_list(self.reasons, "reasons")
        if self.state == "ADMITTED" and self.reasons:
            raise ValueError("admitted worker cannot have failure reasons")
        if self.state == "QUARANTINED" and not self.reasons:
            raise ValueError("quarantined worker requires a reason")
        require_hash(self.admission_hash, "admission_hash")
        if self.admission_hash != canonical_hash(self._core()):
            raise ValueError("worker admission hash mismatch")

    @property
    def admitted(self) -> bool:
        return self.state == "ADMITTED"

    def _core(self) -> dict[str, Any]:
        return {
            "schema": "prime-worker-admission.v1", "state": self.state,
            "worker_id": self.worker_id, "grant_hash": self.grant_hash,
            "identity_hash": self.identity_hash, "parent_worker_id": self.parent_worker_id,
            "requested_capabilities": list(self.requested_capabilities),
            "reasons": list(self.reasons),
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self._core(), "admission_hash": self.admission_hash}

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "WorkerAdmission":
        required = {
            "schema", "state", "worker_id", "grant_hash", "identity_hash", "parent_worker_id",
            "requested_capabilities", "reasons", "admission_hash",
        }
        if set(value) != required or value["schema"] != "prime-worker-admission.v1":
            raise ValueError("WorkerAdmission fields or schema are not exact")
        admission = cls(
            state=value["state"],
            worker_id=require_id(value["worker_id"], "worker_id"),
            grant_hash=require_hash(value["grant_hash"], "grant_hash"),
            identity_hash=require_hash(value["identity_hash"], "identity_hash"),
            parent_worker_id=(None if value["parent_worker_id"] is None else require_id(value["parent_worker_id"], "parent_worker_id")),
            requested_capabilities=require_string_list(value["requested_capabilities"], "requested_capabilities", allow_empty=False),
            reasons=require_string_list(value["reasons"], "reasons"),
            admission_hash=require_hash(value["admission_hash"], "admission_hash"),
        )
        if admission.admission_hash != canonical_hash(admission._core()):
            raise ValueError("WorkerAdmission hash mismatch")
        return admission


def admit_worker(
    grant: WorkerGrant,
    *,
    requested_capabilities: tuple[str, ...],
    worker_id: str,
    active_worker_ids: tuple[str, ...] = (),
    parent_worker_id: str | None = None,
) -> WorkerAdmission:
    """Evaluate one grant; no process is spawned and no state is written."""

    if not isinstance(grant, WorkerGrant):
        raise TypeError("grant must be a WorkerGrant")
    requested = require_string_list(requested_capabilities, "requested_capabilities", allow_empty=False)
    actual_worker = require_id(worker_id, "worker_id")
    active = set(require_string_list(active_worker_ids, "active_worker_ids"))
    effective_parent = grant.parent_worker_id if parent_worker_id is None else require_id(parent_worker_id, "parent_worker_id")
    reasons: list[str] = []
    if actual_worker != grant.worker_id:
        reasons.append("identity_conflict")
    if actual_worker in active:
        reasons.append("identity_conflict")
    if effective_parent != grant.parent_worker_id:
        reasons.append("identity_conflict")
    if effective_parent == actual_worker:
        reasons.append("worker_recursion")
    if any(capability not in grant.capabilities for capability in requested):
        reasons.append("grant_violation")
    state = "ADMITTED" if not reasons else "QUARANTINED"
    unique_reasons = tuple(dict.fromkeys(reasons))
    identity_hash = worker_identity_hash(actual_worker, effective_parent)
    core = {
        "schema": "prime-worker-admission.v1", "state": state, "worker_id": actual_worker,
        "grant_hash": grant.grant_hash, "identity_hash": identity_hash,
        "parent_worker_id": effective_parent, "requested_capabilities": list(requested),
        "reasons": list(unique_reasons),
    }
    return WorkerAdmission(
        state,
        actual_worker,
        grant.grant_hash,
        identity_hash,
        effective_parent,
        requested,
        unique_reasons,
        canonical_hash(core),
    )

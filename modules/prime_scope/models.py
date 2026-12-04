"""Fail-closed L0 scope objects.

The scope layer is intentionally independent from the runtime FSM.  It can
only produce an admission decision; a caller must still persist a dispatch
intent through the control plane before any worker is started.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from modules.prime_contracts.canonical import canonical_hash, require_id, require_string_list, require_text


SCOPE_STATES = frozenset({"ACTIVE", "PAUSED", "BLOCKED"})


@dataclass(frozen=True)
class Goal:
    goal_id: str
    statement: str
    success_criteria: tuple[str, ...]
    project_id: str
    created_at: str

    def __post_init__(self) -> None:
        require_id(self.goal_id, "goal_id")
        require_id(self.project_id, "project_id")
        require_text(self.statement, "statement")
        require_string_list(self.success_criteria, "success_criteria", allow_empty=False)
        require_text(self.created_at, "created_at", max_length=128)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "prime-goal.v1",
            "goal_id": self.goal_id,
            "statement": self.statement,
            "success_criteria": list(self.success_criteria),
            "project_id": self.project_id,
            "created_at": self.created_at,
            "goal_hash": canonical_hash({
                "schema": "prime-goal.v1",
                "goal_id": self.goal_id,
                "statement": self.statement,
                "success_criteria": list(self.success_criteria),
                "project_id": self.project_id,
                "created_at": self.created_at,
            }),
        }


@dataclass(frozen=True)
class NonGoal:
    non_goal_id: str
    statement: str

    def __post_init__(self) -> None:
        require_id(self.non_goal_id, "non_goal_id")
        require_text(self.statement, "statement")

    def to_dict(self) -> dict[str, Any]:
        core = {"schema": "prime-non-goal.v1", "non_goal_id": self.non_goal_id, "statement": self.statement}
        return {**core, "non_goal_hash": canonical_hash(core)}


@dataclass(frozen=True)
class ScopePolicy:
    policy_id: str
    project_id: str
    goal_id: str
    allowed_capabilities: tuple[str, ...]
    allowed_roots: tuple[str, ...]
    non_goal_ids: tuple[str, ...]
    state: str
    policy_version: str

    def __post_init__(self) -> None:
        require_id(self.policy_id, "policy_id")
        require_id(self.project_id, "project_id")
        require_id(self.goal_id, "goal_id")
        require_string_list(self.allowed_capabilities, "allowed_capabilities", allow_empty=False)
        require_string_list(self.allowed_roots, "allowed_roots", allow_empty=False)
        require_string_list(self.non_goal_ids, "non_goal_ids")
        if self.state not in SCOPE_STATES:
            raise ValueError(f"unknown scope state: {self.state}")
        require_id(self.policy_version, "policy_version")

    def to_dict(self) -> dict[str, Any]:
        core = {
            "schema": "prime-scope-policy.v1",
            "policy_id": self.policy_id,
            "project_id": self.project_id,
            "goal_id": self.goal_id,
            "allowed_capabilities": list(self.allowed_capabilities),
            "allowed_roots": list(self.allowed_roots),
            "non_goal_ids": list(self.non_goal_ids),
            "state": self.state,
            "policy_version": self.policy_version,
        }
        return {**core, "policy_hash": canonical_hash(core)}

    def admit(self, *, goal_id: str, project_id: str, requested_capabilities: tuple[str, ...], scope_unclear: bool = False) -> "ScopeDecision":
        requested = require_string_list(requested_capabilities, "requested_capabilities")
        reasons: list[str] = []
        if scope_unclear:
            reasons.append("scope_unclear")
        if self.state != "ACTIVE":
            reasons.append(f"scope_{self.state.lower()}")
        if goal_id != self.goal_id:
            reasons.append("goal_conflict")
        if project_id != self.project_id:
            reasons.append("project_conflict")
        if any(capability not in self.allowed_capabilities for capability in requested):
            reasons.append("capability_outside_scope")
        return ScopeDecision(
            state="ADMITTED" if not reasons else "PAUSED",
            policy_id=self.policy_id,
            goal_id=goal_id,
            project_id=project_id,
            requested_capabilities=requested,
            reasons=tuple(reasons),
        )


@dataclass(frozen=True)
class ScopeDecision:
    state: str
    policy_id: str
    goal_id: str
    project_id: str
    requested_capabilities: tuple[str, ...]
    reasons: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.state not in {"ADMITTED", "PAUSED"}:
            raise ValueError("scope decision state must be ADMITTED or PAUSED")
        require_id(self.policy_id, "policy_id")
        require_id(self.goal_id, "goal_id")
        require_id(self.project_id, "project_id")
        require_string_list(self.requested_capabilities, "requested_capabilities")
        require_string_list(self.reasons, "reasons")
        if self.state == "ADMITTED" and self.reasons:
            raise ValueError("admitted scope decision cannot contain rejection reasons")
        if self.state == "PAUSED" and not self.reasons:
            raise ValueError("paused scope decision requires a reason")

    @property
    def dispatchable(self) -> bool:
        return self.state == "ADMITTED"

    def to_dict(self) -> dict[str, Any]:
        core = {
            "schema": "prime-scope-decision.v1",
            "state": self.state,
            "policy_id": self.policy_id,
            "goal_id": self.goal_id,
            "project_id": self.project_id,
            "requested_capabilities": list(self.requested_capabilities),
            "reasons": list(self.reasons),
        }
        return {**core, "decision_hash": canonical_hash(core)}

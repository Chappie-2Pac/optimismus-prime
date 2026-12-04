"""Fail-closed immutable planning objects.

Planning may propose an execution graph, but this module never starts a
process or writes the scheduler queue.  The control plane remains the only
dispatch authority.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from modules.prime_contracts.canonical import canonical_hash, require_hash, require_id, require_string_list, require_text


class PlanError(ValueError):
    """The plan is incomplete, cyclic, or hash-inconsistent."""


def _texts(value: Any, label: str, *, allow_empty: bool = True) -> tuple[str, ...]:
    try:
        return require_string_list(value, label, allow_empty=allow_empty, max_items=256)
    except ValueError as exc:
        raise PlanError(str(exc)) from exc


@dataclass(frozen=True)
class PlanStep:
    step_id: str
    action: str
    depends_on: tuple[str, ...]
    preconditions: tuple[str, ...]
    postconditions: tuple[str, ...]
    evidence_required: tuple[str, ...]

    def __post_init__(self) -> None:
        require_id(self.step_id, "step_id")
        require_id(self.action, "action")
        for label, value in (("depends_on", self.depends_on), ("preconditions", self.preconditions), ("postconditions", self.postconditions), ("evidence_required", self.evidence_required)):
            _texts(value, label)
        if not self.postconditions:
            raise PlanError("every plan step requires a verifiable postcondition")

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id, "action": self.action, "depends_on": list(self.depends_on),
            "preconditions": list(self.preconditions), "postconditions": list(self.postconditions),
            "evidence_required": list(self.evidence_required),
        }


@dataclass(frozen=True)
class Plan:
    plan_id: str
    goal_id: str
    task_id: str
    version: int
    objective: str
    non_goals: tuple[str, ...]
    assumptions: tuple[str, ...]
    steps: tuple[PlanStep, ...]
    dependencies: tuple[str, ...]
    risks: tuple[str, ...]
    capabilities: tuple[str, ...]
    budgets: Mapping[str, int]
    expected_artifacts: tuple[str, ...]
    verification_strategy: tuple[str, ...]
    rollback_strategy: tuple[str, ...]
    stop_conditions: tuple[str, ...]
    supersedes: str | None
    plan_hash: str

    def __post_init__(self) -> None:
        for label, value in (("plan_id", self.plan_id), ("goal_id", self.goal_id), ("task_id", self.task_id)):
            require_id(value, label)
        if type(self.version) is not int or self.version < 1:
            raise PlanError("version must be a positive integer")
        require_text(self.objective, "objective")
        for label, value in (("non_goals", self.non_goals), ("assumptions", self.assumptions), ("dependencies", self.dependencies), ("risks", self.risks), ("capabilities", self.capabilities), ("expected_artifacts", self.expected_artifacts), ("verification_strategy", self.verification_strategy), ("rollback_strategy", self.rollback_strategy), ("stop_conditions", self.stop_conditions)):
            _texts(value, label, allow_empty=label not in {"capabilities", "verification_strategy", "stop_conditions"})
        if not self.steps:
            raise PlanError("plan requires at least one step")
        if not isinstance(self.budgets, Mapping) or not self.budgets:
            raise PlanError("plan requires bounded budgets")
        for key, value in self.budgets.items():
            require_id(key, "budget key")
            if type(value) is not int or value < 0:
                raise PlanError("budget values must be non-negative integers")
        if self.supersedes is not None:
            require_id(self.supersedes, "supersedes")
        self.topological_order()
        require_hash(self.plan_hash, "plan_hash")
        if self.plan_hash != canonical_hash(self.hash_payload()):
            raise PlanError("plan hash mismatch")

    def hash_payload(self) -> dict[str, Any]:
        return {
            "schema": "prime-plan.v2", "plan_id": self.plan_id, "goal_id": self.goal_id, "task_id": self.task_id,
            "version": self.version, "objective": self.objective, "non_goals": list(self.non_goals),
            "assumptions": list(self.assumptions), "steps": [step.to_dict() for step in self.steps],
            "dependencies": list(self.dependencies), "risks": list(self.risks), "capabilities": list(self.capabilities),
            "budgets": dict(sorted(self.budgets.items())), "expected_artifacts": list(self.expected_artifacts),
            "verification_strategy": list(self.verification_strategy), "rollback_strategy": list(self.rollback_strategy),
            "stop_conditions": list(self.stop_conditions), "supersedes": self.supersedes,
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self.hash_payload(), "plan_hash": self.plan_hash}

    def topological_order(self) -> tuple[str, ...]:
        by_id: dict[str, PlanStep] = {}
        for step in self.steps:
            if step.step_id in by_id:
                raise PlanError(f"duplicate plan step: {step.step_id}")
            by_id[step.step_id] = step
        known = set(by_id)
        for step in self.steps:
            missing = set(step.depends_on) - known
            if missing:
                raise PlanError(f"step {step.step_id} depends on missing steps: {sorted(missing)}")
        remaining = {step_id: set(step.depends_on) for step_id, step in by_id.items()}
        order: list[str] = []
        while remaining:
            ready = sorted(step_id for step_id, deps in remaining.items() if not deps)
            if not ready:
                raise PlanError("plan contains a dependency cycle")
            order.extend(ready)
            for step_id in ready:
                remaining.pop(step_id)
            for deps in remaining.values():
                deps.difference_update(ready)
        return tuple(order)

    @classmethod
    def create(cls, **values: Any) -> "Plan":
        if "plan_hash" in values:
            raise PlanError("Plan.create does not accept a caller-supplied plan_hash")
        steps = tuple(value if isinstance(value, PlanStep) else PlanStep(**value) for value in values.get("steps", ()))
        candidate = dict(values, steps=steps)
        provisional = {"schema": "prime-plan.v2", **candidate}
        provisional["steps"] = [step.to_dict() for step in steps]
        provisional["budgets"] = dict(sorted(candidate["budgets"].items()))
        plan_hash = canonical_hash(provisional)
        return cls(**candidate, plan_hash=plan_hash)

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "Plan":
        required = {"schema", "plan_id", "goal_id", "task_id", "version", "objective", "non_goals", "assumptions", "steps", "dependencies", "risks", "capabilities", "budgets", "expected_artifacts", "verification_strategy", "rollback_strategy", "stop_conditions", "supersedes", "plan_hash"}
        if set(value) != required or value["schema"] != "prime-plan.v2":
            raise PlanError("Plan fields or schema are not exact")
        if not isinstance(value["steps"], list):
            raise PlanError("steps must be a list")
        steps: list[PlanStep] = []
        for raw in value["steps"]:
            if not isinstance(raw, Mapping) or set(raw) != {"step_id", "action", "depends_on", "preconditions", "postconditions", "evidence_required"}:
                raise PlanError("PlanStep fields are not exact")
            steps.append(PlanStep(
                step_id=require_id(raw["step_id"], "step_id"), action=require_id(raw["action"], "action"),
                depends_on=tuple(raw["depends_on"]), preconditions=tuple(raw["preconditions"]),
                postconditions=tuple(raw["postconditions"]), evidence_required=tuple(raw["evidence_required"]),
            ))
        return cls(
            plan_id=require_id(value["plan_id"], "plan_id"), goal_id=require_id(value["goal_id"], "goal_id"),
            task_id=require_id(value["task_id"], "task_id"), version=value["version"], objective=require_text(value["objective"], "objective"),
            non_goals=tuple(value["non_goals"]), assumptions=tuple(value["assumptions"]), steps=tuple(steps),
            dependencies=tuple(value["dependencies"]), risks=tuple(value["risks"]), capabilities=tuple(value["capabilities"]),
            budgets=value["budgets"], expected_artifacts=tuple(value["expected_artifacts"]),
            verification_strategy=tuple(value["verification_strategy"]), rollback_strategy=tuple(value["rollback_strategy"]),
            stop_conditions=tuple(value["stop_conditions"]), supersedes=value["supersedes"], plan_hash=value["plan_hash"],
        )

    def revise(self, *, plan_id: str, version: int, **changes: Any) -> "Plan":
        if version <= self.version:
            raise PlanError("revised plan version must increase")
        values = {field: getattr(self, field) for field in self.__dataclass_fields__ if field not in {"plan_hash", "supersedes"}}
        values.update(changes)
        values["plan_id"] = require_id(plan_id, "plan_id")
        values["version"] = version
        values["supersedes"] = self.plan_id
        return Plan.create(**values)

from __future__ import annotations

import pytest

from modules.prime_plan_engine import Plan, PlanError


def plan() -> Plan:
    return Plan.create(
        plan_id="plan-1", goal_id="goal-1", task_id="task-1", version=1,
        objective="verify the release", non_goals=("publish",), assumptions=("source is local",),
        steps=(
            {"step_id": "inspect", "action": "read", "depends_on": (), "preconditions": (), "postconditions": ("snapshot exists",), "evidence_required": ("snapshot",)},
            {"step_id": "test", "action": "test", "depends_on": ("inspect",), "preconditions": ("snapshot exists",), "postconditions": ("tests pass",), "evidence_required": ("test report",)},
        ),
        dependencies=(), risks=("stale source",), capabilities=("read", "test"), budgets={"steps": 2},
        expected_artifacts=("test report",), verification_strategy=("independent verifier",),
        rollback_strategy=("discard candidate",), stop_conditions=("source drift",), supersedes=None,
    )


def test_plan_is_immutable_hash_bound_and_deterministic() -> None:
    first = plan()
    second = plan()
    assert first.plan_hash == second.plan_hash
    assert first.topological_order() == ("inspect", "test")
    assert Plan.from_mapping(first.to_dict()) == first
    revised = first.revise(plan_id="plan-2", version=2, objective="verify the updated release")
    assert revised.supersedes == first.plan_id
    assert revised.version == 2


def test_plan_rejects_cycles_and_unverifiable_steps() -> None:
    with pytest.raises(PlanError, match="cycle"):
        Plan.create(
            plan_id="plan-cycle", goal_id="goal-1", task_id="task-1", version=1,
            objective="cycle", non_goals=("publish",), assumptions=(),
            steps=(
                {"step_id": "a", "action": "a", "depends_on": ("b",), "preconditions": (), "postconditions": ("a done",), "evidence_required": ()},
                {"step_id": "b", "action": "b", "depends_on": ("a",), "preconditions": (), "postconditions": ("b done",), "evidence_required": ()},
            ),
            dependencies=(), risks=(), capabilities=("read",), budgets={"steps": 2}, expected_artifacts=("report",),
            verification_strategy=("test",), rollback_strategy=("discard",), stop_conditions=("drift",), supersedes=None,
        )
    with pytest.raises(PlanError, match="postcondition"):
        Plan.create(
            plan_id="plan-empty", goal_id="goal-1", task_id="task-1", version=1,
            objective="empty", non_goals=("publish",), assumptions=(),
            steps=({"step_id": "a", "action": "a", "depends_on": (), "preconditions": (), "postconditions": (), "evidence_required": ()},),
            dependencies=(), risks=(), capabilities=("read",), budgets={"steps": 1}, expected_artifacts=("report",),
            verification_strategy=("test",), rollback_strategy=("discard",), stop_conditions=("drift",), supersedes=None,
        )

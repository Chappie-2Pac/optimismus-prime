"""Pure scheduler projection; it emits intent but never starts a worker."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from modules.prime_contracts.canonical import canonical_hash, require_hash, require_id, require_string_list, require_text, require_unit_interval


@dataclass(frozen=True)
class QueueCandidate:
    card_id: str
    plan_id: str
    plan_version: str
    queue_hash: str
    policy_hash: str
    context_pack_hash: str
    input_snapshot_hash: str
    capability_set_hash: str
    priority: float
    depends_on: tuple[str, ...] = ()
    state: str = "READY"

    def __post_init__(self) -> None:
        for label, value in (("card_id", self.card_id), ("plan_id", self.plan_id), ("plan_version", self.plan_version)):
            require_id(value, label)
        for label, value in (("queue_hash", self.queue_hash), ("policy_hash", self.policy_hash), ("context_pack_hash", self.context_pack_hash), ("input_snapshot_hash", self.input_snapshot_hash), ("capability_set_hash", self.capability_set_hash)):
            require_hash(value, label)
        require_unit_interval(self.priority, "priority")
        require_string_list(self.depends_on, "depends_on")
        if self.state != "READY":
            raise ValueError("only READY queue candidates can enter the scheduler projection")

    def to_dict(self) -> dict[str, Any]:
        return {"schema": "prime-queue-candidate.v1", **self.__dict__, "depends_on": list(self.depends_on)}


@dataclass(frozen=True)
class DispatchIntent:
    intent_id: str
    card_id: str
    plan_id: str
    plan_version: str
    queue_hash: str
    policy_hash: str
    context_pack_hash: str
    input_snapshot_hash: str
    capability_set_hash: str
    run_id: str
    dispatch_id: str
    fencing_token: str
    idempotency_key: str
    intent_hash: str

    def __post_init__(self) -> None:
        for label, value in (("intent_id", self.intent_id), ("card_id", self.card_id), ("plan_id", self.plan_id), ("plan_version", self.plan_version), ("run_id", self.run_id), ("dispatch_id", self.dispatch_id)):
            require_id(value, label)
        require_text(self.fencing_token, "fencing_token", max_length=256)
        for label, value in (("queue_hash", self.queue_hash), ("policy_hash", self.policy_hash), ("context_pack_hash", self.context_pack_hash), ("input_snapshot_hash", self.input_snapshot_hash), ("capability_set_hash", self.capability_set_hash)):
            require_hash(value, label)
        require_text(self.idempotency_key, "idempotency_key", max_length=256)
        require_hash(self.intent_hash, "intent_hash")
        if self.intent_hash != canonical_hash(self._core()):
            raise ValueError("dispatch intent hash mismatch")

    def _core(self) -> dict[str, Any]:
        return {
            "schema": "prime-dispatch-intent.v1", "intent_id": self.intent_id, "card_id": self.card_id,
            "plan_id": self.plan_id, "plan_version": self.plan_version, "queue_hash": self.queue_hash,
            "policy_hash": self.policy_hash, "context_pack_hash": self.context_pack_hash,
            "input_snapshot_hash": self.input_snapshot_hash, "capability_set_hash": self.capability_set_hash,
            "run_id": self.run_id, "dispatch_id": self.dispatch_id, "fencing_token": self.fencing_token,
            "idempotency_key": self.idempotency_key,
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self._core(), "intent_hash": self.intent_hash}


@dataclass(frozen=True)
class SchedulerDecision:
    state: str
    intent: DispatchIntent | None
    reason: str | None

    def __post_init__(self) -> None:
        if self.state not in {"DISPATCH_INTENDED", "BLOCKED"}:
            raise ValueError("invalid scheduler decision state")
        if self.state == "DISPATCH_INTENDED" and self.intent is None:
            raise ValueError("dispatch-intended decision requires an intent")
        if self.state == "BLOCKED" and (self.intent is not None or not self.reason):
            raise ValueError("blocked scheduler decision requires a reason and no intent")


def select_candidate(
    candidates: Iterable[QueueCandidate],
    *,
    queue_hash: str,
    policy_hash: str,
    context_pack_hash: str,
    input_snapshot_hash: str | None = None,
    run_id: str,
    dispatch_id: str,
    fencing_token: str,
    completed_cards: Iterable[str] = (),
    active_dispatch_card_id: str | None = None,
) -> SchedulerDecision:
    """Select exactly one candidate from a stable snapshot.

    All binding hashes are checked before sorting.  A stale candidate is
    ignored; it never becomes a best-effort dispatch.
    """

    expected_queue = require_hash(queue_hash, "queue_hash")
    expected_policy = require_hash(policy_hash, "policy_hash")
    expected_context = require_hash(context_pack_hash, "context_pack_hash")
    expected_input = None if input_snapshot_hash is None else require_hash(input_snapshot_hash, "input_snapshot_hash")
    bound_run_id = require_id(run_id, "run_id")
    bound_dispatch_id = require_id(dispatch_id, "dispatch_id")
    bound_fencing_token = require_text(fencing_token, "fencing_token", max_length=256)
    completed = set(require_string_list(tuple(completed_cards), "completed_cards"))
    if active_dispatch_card_id is not None:
        require_id(active_dispatch_card_id, "active_dispatch_card_id")
        return SchedulerDecision("BLOCKED", None, "active_dispatch_exists")
    ready: list[QueueCandidate] = []
    for candidate in candidates:
        if not isinstance(candidate, QueueCandidate):
            raise ValueError("scheduler candidates must be QueueCandidate objects")
        if (
            candidate.queue_hash != expected_queue
            or candidate.policy_hash != expected_policy
            or candidate.context_pack_hash != expected_context
            or (expected_input is not None and candidate.input_snapshot_hash != expected_input)
        ):
            continue
        if any(dependency not in completed for dependency in candidate.depends_on):
            continue
        ready.append(candidate)
    if not ready:
        return SchedulerDecision("BLOCKED", None, "no_dispatch_intent")
    selected = sorted(ready, key=lambda item: (-item.priority, item.card_id))[0]
    key = "dispatch-" + canonical_hash({
        "card_id": selected.card_id, "plan_id": selected.plan_id,
        "plan_version": selected.plan_version, "input_snapshot_hash": selected.input_snapshot_hash,
        "run_id": bound_run_id, "dispatch_id": bound_dispatch_id, "fencing_token": bound_fencing_token,
    })
    core = {
        "schema": "prime-dispatch-intent.v1", "intent_id": "pending", "card_id": selected.card_id,
        "plan_id": selected.plan_id, "plan_version": selected.plan_version, "queue_hash": selected.queue_hash,
        "policy_hash": selected.policy_hash, "context_pack_hash": selected.context_pack_hash,
        "input_snapshot_hash": selected.input_snapshot_hash, "capability_set_hash": selected.capability_set_hash,
        "run_id": bound_run_id, "dispatch_id": bound_dispatch_id, "fencing_token": bound_fencing_token,
        "idempotency_key": key,
    }
    intent_hash = canonical_hash(core)
    intent = DispatchIntent(
        intent_id=f"intent-{intent_hash}", card_id=selected.card_id, plan_id=selected.plan_id,
        plan_version=selected.plan_version, queue_hash=selected.queue_hash, policy_hash=selected.policy_hash,
        context_pack_hash=selected.context_pack_hash, input_snapshot_hash=selected.input_snapshot_hash,
        capability_set_hash=selected.capability_set_hash, run_id=bound_run_id,
        dispatch_id=bound_dispatch_id, fencing_token=bound_fencing_token, idempotency_key=key,
        intent_hash=canonical_hash({**core, "intent_id": f"intent-{intent_hash}"}),
    )
    return SchedulerDecision("DISPATCH_INTENDED", intent, None)

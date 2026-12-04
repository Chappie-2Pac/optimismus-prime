"""Pure, immutable supervisor state machine.

The existing SQLite P0 control plane remains the runtime adapter.  This
contract captures the later reviewed loop and makes the critical ordering
rules executable without granting the FSM filesystem or process authority.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from modules.prime_contracts.canonical import canonical_hash, require_hash, require_id


class SupervisorTransitionError(ValueError):
    """An event does not satisfy the supervisor's evidence gate."""


RUN_STATES = frozenset({"READY", "DISPATCHING", "RUNNING", "VERIFYING", "REVIEWING", "ADVANCING", "COMPLETED", "BLOCKED"})


@dataclass(frozen=True)
class SupervisorEvent:
    event_id: str
    event_type: str
    from_state: str
    to_state: str
    dispatch_intent_hash: str | None = None
    receipt_hash: str | None = None
    review_hash: str | None = None
    acceptance_txn_hash: str | None = None
    previous_event_hash: str | None = None
    event_hash: str | None = None

    def __post_init__(self) -> None:
        require_id(self.event_id, "event_id")
        if self.from_state not in RUN_STATES or self.to_state not in RUN_STATES:
            raise SupervisorTransitionError("unknown supervisor state")
        for label, value in (("dispatch_intent_hash", self.dispatch_intent_hash), ("receipt_hash", self.receipt_hash), ("review_hash", self.review_hash), ("acceptance_txn_hash", self.acceptance_txn_hash), ("previous_event_hash", self.previous_event_hash), ("event_hash", self.event_hash)):
            if value is not None:
                require_hash(value, label)

    def core(self) -> dict[str, Any]:
        return {key: value for key, value in {
            "schema": "prime-supervisor-event.v1", "event_id": self.event_id, "event_type": self.event_type,
            "from_state": self.from_state, "to_state": self.to_state, "dispatch_intent_hash": self.dispatch_intent_hash,
            "receipt_hash": self.receipt_hash, "review_hash": self.review_hash, "acceptance_txn_hash": self.acceptance_txn_hash,
            "previous_event_hash": self.previous_event_hash,
        }.items()}

    @property
    def computed_hash(self) -> str:
        return canonical_hash(self.core())


@dataclass(frozen=True)
class SupervisorState:
    run_id: str
    card_id: str
    state: str = "READY"
    dispatch_intent_hash: str | None = None
    receipt_hash: str | None = None
    review_hash: str | None = None
    acceptance_txn_hash: str | None = None
    events: tuple[SupervisorEvent, ...] = ()

    def __post_init__(self) -> None:
        require_id(self.run_id, "run_id")
        require_id(self.card_id, "card_id")
        if self.state not in RUN_STATES:
            raise SupervisorTransitionError("unknown supervisor state")
        for label, value in (("dispatch_intent_hash", self.dispatch_intent_hash), ("receipt_hash", self.receipt_hash), ("review_hash", self.review_hash), ("acceptance_txn_hash", self.acceptance_txn_hash)):
            if value is not None:
                require_hash(value, label)
        previous: str | None = None
        previous_event_hash: str | None = None
        for event in self.events:
            expected_from = "READY" if previous is None else previous
            if event.from_state != expected_from:
                raise SupervisorTransitionError("event chain state discontinuity")
            if event.previous_event_hash != previous_event_hash:
                raise SupervisorTransitionError("event chain hash discontinuity")
            if event.event_hash is None or event.event_hash != event.computed_hash:
                raise SupervisorTransitionError("event hash mismatch")
            previous = event.to_state
            previous_event_hash = event.event_hash
        if self.events and self.events[-1].to_state != self.state:
            raise SupervisorTransitionError("state does not match last event")

    @property
    def done(self) -> bool:
        return self.state == "COMPLETED"

    def transition(self, event_type: str, *, dispatch_intent_hash: str | None = None, receipt_hash: str | None = None, review_hash: str | None = None, acceptance_txn_hash: str | None = None) -> "SupervisorState":
        current = self.state
        rules: dict[tuple[str, str], str] = {
            ("READY", "DISPATCH_INTENDED"): "DISPATCHING",
            ("DISPATCHING", "EXECUTOR_ACKED"): "RUNNING",
            ("RUNNING", "RECEIPT_VERIFIED"): "VERIFYING",
            ("VERIFYING", "REVIEW_STARTED"): "REVIEWING",
            ("REVIEWING", "REVIEW_PASSED"): "REVIEWING",
            ("REVIEWING", "ACCEPTANCE_COMMITTED"): "ADVANCING",
            ("ADVANCING", "NEXT_CARD_DISPATCH_INTENDED"): "DISPATCHING",
            ("ADVANCING", "RUN_COMPLETED"): "COMPLETED",
        }
        next_state = rules.get((current, event_type))
        if next_state is None:
            raise SupervisorTransitionError(f"illegal transition {current} -> {event_type}")
        if event_type in {"DISPATCH_INTENDED", "NEXT_CARD_DISPATCH_INTENDED"}:
            if dispatch_intent_hash is None:
                raise SupervisorTransitionError("continue requires a committed dispatch intent")
            require_hash(dispatch_intent_hash, "dispatch_intent_hash")
        if event_type == "EXECUTOR_ACKED" and self.dispatch_intent_hash is None:
            raise SupervisorTransitionError("executor ack without dispatch intent")
        if event_type == "RECEIPT_VERIFIED":
            if self.dispatch_intent_hash is None or receipt_hash is None:
                raise SupervisorTransitionError("receipt requires dispatch intent and receipt hash")
            require_hash(receipt_hash, "receipt_hash")
        if event_type == "REVIEW_STARTED" and self.receipt_hash is None:
            raise SupervisorTransitionError("review requires verified receipt")
        if event_type == "REVIEW_PASSED":
            if self.receipt_hash is None or review_hash is None:
                raise SupervisorTransitionError("review pass requires receipt and review hash")
            require_hash(review_hash, "review_hash")
        if event_type == "ACCEPTANCE_COMMITTED":
            if self.receipt_hash is None or self.review_hash is None or acceptance_txn_hash is None:
                raise SupervisorTransitionError("acceptance requires receipt and independent review")
            require_hash(acceptance_txn_hash, "acceptance_txn_hash")
        event = SupervisorEvent(
            event_id=f"event-{len(self.events) + 1}", event_type=event_type, from_state=current, to_state=next_state,
            dispatch_intent_hash=dispatch_intent_hash or self.dispatch_intent_hash,
            receipt_hash=receipt_hash or self.receipt_hash, review_hash=review_hash or self.review_hash,
            acceptance_txn_hash=acceptance_txn_hash or self.acceptance_txn_hash,
            previous_event_hash=None if not self.events else self.events[-1].event_hash,
        )
        event = SupervisorEvent(**{**event.__dict__, "event_hash": event.computed_hash})
        return SupervisorState(
            run_id=self.run_id, card_id=self.card_id, state=next_state,
            dispatch_intent_hash=event.dispatch_intent_hash, receipt_hash=event.receipt_hash,
            review_hash=event.review_hash, acceptance_txn_hash=event.acceptance_txn_hash,
            events=self.events + (event,),
        )

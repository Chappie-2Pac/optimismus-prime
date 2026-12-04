from __future__ import annotations

import pytest

from modules.prime_supervisor import SupervisorState, SupervisorTransitionError


HASH = "a" * 64


def test_reviewed_supervisor_requires_intent_receipt_review_and_acceptance() -> None:
    state = SupervisorState("run-1", "card-1")
    with pytest.raises(SupervisorTransitionError, match="dispatch intent"):
        state.transition("DISPATCH_INTENDED")
    state = state.transition("DISPATCH_INTENDED", dispatch_intent_hash=HASH)
    state = state.transition("EXECUTOR_ACKED")
    state = state.transition("RECEIPT_VERIFIED", receipt_hash=HASH)
    state = state.transition("REVIEW_STARTED")
    state = state.transition("REVIEW_PASSED", review_hash=HASH)
    state = state.transition("ACCEPTANCE_COMMITTED", acceptance_txn_hash=HASH)
    assert state.state == "ADVANCING"
    state = state.transition("RUN_COMPLETED")
    assert state.done


def test_supervisor_rejects_duplicate_continue_and_out_of_order_events() -> None:
    state = SupervisorState("run-1", "card-1")
    with pytest.raises(SupervisorTransitionError, match="illegal"):
        state.transition("RECEIPT_VERIFIED", receipt_hash=HASH)
    state = state.transition("DISPATCH_INTENDED", dispatch_intent_hash=HASH)
    with pytest.raises(SupervisorTransitionError, match="illegal"):
        state.transition("DISPATCH_INTENDED", dispatch_intent_hash=HASH)

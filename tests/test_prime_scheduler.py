from __future__ import annotations

from modules.prime_scheduler import QueueCandidate, select_candidate


HASH = "a" * 64
OTHER = "b" * 64


def candidate(card_id: str, priority: float, *, queue_hash: str = HASH, depends_on: tuple[str, ...] = ()) -> QueueCandidate:
    return QueueCandidate(card_id, "plan-1", "v1", queue_hash, HASH, HASH, OTHER, HASH, priority, depends_on)


def test_scheduler_selection_is_deterministic_and_emits_one_intent() -> None:
    binding = {"run_id": "run-1", "dispatch_id": "dispatch-1", "fencing_token": "fence-1"}
    decision = select_candidate((candidate("card-b", 0.5), candidate("card-a", 0.5)), queue_hash=HASH, policy_hash=HASH, context_pack_hash=HASH, **binding)
    assert decision.state == "DISPATCH_INTENDED"
    assert decision.intent is not None
    assert decision.intent.card_id == "card-a"
    again = select_candidate((candidate("card-b", 0.5), candidate("card-a", 0.5)), queue_hash=HASH, policy_hash=HASH, context_pack_hash=HASH, **binding)
    assert again.intent == decision.intent
    changed = select_candidate(
        (candidate("card-b", 0.5), candidate("card-a", 0.5)),
        queue_hash=HASH, policy_hash=HASH, context_pack_hash=HASH,
        run_id="run-2", dispatch_id="dispatch-2", fencing_token="fence-2",
    )
    assert changed.intent != decision.intent


def test_scheduler_fails_closed_on_stale_hashes_dependencies_or_active_dispatch() -> None:
    binding = {"run_id": "run-1", "dispatch_id": "dispatch-1", "fencing_token": "fence-1"}
    assert select_candidate((candidate("card-1", 1.0, queue_hash=OTHER),), queue_hash=HASH, policy_hash=HASH, context_pack_hash=HASH, **binding).reason == "no_dispatch_intent"
    assert select_candidate((candidate("card-1", 1.0, depends_on=("card-0",)),), queue_hash=HASH, policy_hash=HASH, context_pack_hash=HASH, **binding).reason == "no_dispatch_intent"
    assert select_candidate((candidate("card-1", 1.0),), queue_hash=HASH, policy_hash=HASH, context_pack_hash=HASH, active_dispatch_card_id="card-active", **binding).reason == "active_dispatch_exists"


def test_scheduler_can_bind_selection_to_the_input_snapshot() -> None:
    assert select_candidate(
        (candidate("card-1", 1.0),),
        queue_hash=HASH,
        policy_hash=HASH,
        context_pack_hash=HASH,
        input_snapshot_hash=OTHER,
        run_id="run-1", dispatch_id="dispatch-1", fencing_token="fence-1",
    ).state == "DISPATCH_INTENDED"
    assert select_candidate(
        (candidate("card-1", 1.0),),
        queue_hash=HASH,
        policy_hash=HASH,
        context_pack_hash=HASH,
        input_snapshot_hash=HASH,
        run_id="run-1", dispatch_id="dispatch-1", fencing_token="fence-1",
    ).reason == "no_dispatch_intent"

from __future__ import annotations

from dataclasses import replace

import pytest

from modules.prime_evidence import AcceptanceLedger, Receipt, Review, accept_receipt
from modules.prime_provenance import BuildManifest, verify_manifest_binding
from modules.prime_scope import Goal, NonGoal, ScopePolicy


HASH = "a" * 64
OTHER_HASH = "b" * 64


def test_scope_policy_pauses_unclear_or_out_of_scope_work() -> None:
    goal = Goal("goal-1", "finish the release gate", ("all required tests pass",), "project-1", "2026-12-04")
    non_goal = NonGoal("non-goal-publish", "do not publish without explicit approval")
    policy = ScopePolicy(
        policy_id="policy-1", project_id=goal.project_id, goal_id=goal.goal_id,
        allowed_capabilities=("read", "test"), allowed_roots=("project-1",),
        non_goal_ids=(non_goal.non_goal_id,), state="ACTIVE", policy_version="v1",
    )
    admitted = policy.admit(goal_id=goal.goal_id, project_id=goal.project_id, requested_capabilities=("read", "test"))
    assert admitted.dispatchable
    paused = policy.admit(goal_id=goal.goal_id, project_id=goal.project_id, requested_capabilities=("publish",), scope_unclear=True)
    assert paused.state == "PAUSED"
    assert set(paused.reasons) == {"scope_unclear", "capability_outside_scope"}


def test_build_manifest_roundtrip_and_drift_gate() -> None:
    manifest = BuildManifest(
        build_id="build-1", source_snapshot_hash=HASH, input_refs=("source-1",),
        tool_versions=(("scanner", "1.0"),), model_versions=(("none", "none"),),
        prompt_versions=(("none", "none"),), policy_hash=OTHER_HASH,
        created_at="2026-12-04", valid_from="2026-12-04", valid_until=None,
    )
    assert BuildManifest.from_mapping(manifest.to_dict()) == manifest
    verify_manifest_binding(manifest, source_snapshot_hash=HASH, policy_hash=OTHER_HASH)
    with pytest.raises(ValueError, match="provenance_drift"):
        verify_manifest_binding(manifest, source_snapshot_hash=OTHER_HASH, policy_hash=OTHER_HASH)
    with pytest.raises(ValueError, match="hash mismatch"):
        BuildManifest.from_mapping({**manifest.to_dict(), "manifest_hash": OTHER_HASH})


def valid_receipt() -> Receipt:
    draft = Receipt(
        receipt_id="receipt-1", run_id="run-1", card_id="card-1", attempt_id="attempt-1",
        dispatch_id="dispatch-1", worker_id="worker-1", artifact_manifest_hash=HASH,
        input_snapshot_hash=OTHER_HASH, output_hashes=(HASH,), result="PASS", receipt_hash=HASH,
    )
    return replace(draft, receipt_hash=draft.computed_hash)


def valid_review(receipt: Receipt) -> Review:
    draft = Review(
        review_id="review-1", receipt_hash=receipt.receipt_hash,
        artifact_manifest_hash=receipt.artifact_manifest_hash, reviewer_id="reviewer-1",
        reviewer_session_id="review-session-1", review_domain_id="independent-domain",
        decision="PASS", findings=(), review_hash=HASH,
    )
    return replace(draft, review_hash=draft.computed_hash)


def test_acceptance_requires_fresh_independent_review_and_is_idempotent() -> None:
    receipt = valid_receipt()
    review = valid_review(receipt)
    transaction = accept_receipt(receipt, review, expected_card_id="card-1")
    assert transaction.state == "COMMITTED"
    ledger = AcceptanceLedger().append(transaction).append(transaction)
    assert ledger.transactions == (transaction,)
    assert Receipt.from_mapping(receipt.to_dict()) == receipt
    assert Review.from_mapping(review.to_dict()) == review

    self_review = replace(review, reviewer_id=receipt.worker_id)
    self_review = replace(self_review, review_hash=self_review.computed_hash)
    with pytest.raises(ValueError, match="self-review"):
        accept_receipt(receipt, self_review)
    altered_review = replace(review, receipt_hash=OTHER_HASH)
    altered_review = replace(altered_review, review_hash=altered_review.computed_hash)
    with pytest.raises(ValueError, match="binding drift"):
        accept_receipt(receipt, altered_review)

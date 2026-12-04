from __future__ import annotations

import json
import sqlite3

import pytest

from modules.prime_evidence import Receipt, Review
from modules.prime_p1_loop import P1CardSpec, P1InjectedCrash, P1Loop, P1StateError
from modules.prime_worker_admission import (
    WorkerAdmission,
    WorkerGrant,
    WorkerGrantTemplate,
    admit_worker,
    capability_set_hash,
)


HASH = "a" * 64
OTHER = "b" * 64
CAPABILITIES = ("read", "test")
CAPABILITY_HASH = capability_set_hash(CAPABILITIES)


def make_loop(tmp_path):
    return P1Loop.create(
        tmp_path / "p1.sqlite",
        run_id="run-1",
        project_id="project-1",
        goal_id="goal-1",
        queue_hash=HASH,
        policy_hash=HASH,
        context_pack_hash=HASH,
        cards=(
            P1CardSpec("card-c", 0.7, HASH, CAPABILITY_HASH),
            P1CardSpec("card-a", 0.9, HASH, CAPABILITY_HASH),
            P1CardSpec("card-b", 0.8, HASH, CAPABILITY_HASH),
        ),
    )


def grant_template(ordinal: int = 1) -> WorkerGrantTemplate:
    return WorkerGrantTemplate(
        f"grant-{ordinal}", "worker-1", "mother-1", "tester", CAPABILITIES,
        {"turns": 5, "seconds": 30}, HASH,
    )


def seal_receipt(card_id: str, attempt_id: str, dispatch_id: str, ordinal: int, *, run_id: str = "run-1") -> Receipt:
    draft = Receipt(
        f"receipt-{ordinal}", run_id, card_id, attempt_id, dispatch_id, "worker-1",
        HASH, HASH, (HASH,), "PASS", HASH,
    )
    return Receipt.from_mapping({**draft.to_dict(), "receipt_hash": draft.computed_hash})


def review_for(receipt: Receipt, ordinal: int, decision: str = "PASS") -> Review:
    draft = Review(
        f"review-{ordinal}", receipt.receipt_hash, receipt.artifact_manifest_hash,
        "reviewer-1", f"session-{ordinal}", "review-domain-1", decision, (), HASH,
    )
    return Review.from_mapping({**draft.to_dict(), "review_hash": draft.computed_hash})


def drive_one(loop: P1Loop, ordinal: int, *, decision: str = "PASS"):
    dispatched = loop.dispatch_next("run-1", grant=grant_template(ordinal))
    assert dispatched["status"] == "DISPATCH_INTENDED"
    intent = dispatched["intent"]
    admission = WorkerAdmission.from_mapping(dispatched["admission"])
    ack = loop.ack_worker(intent["intent_id"], "worker-1", admission=admission)
    assert ack["status"] == "ACKED"
    receipt = seal_receipt(intent["card_id"], dispatched["attempt_id"], intent["intent_id"], ordinal)
    loop.submit_receipt(receipt)
    loop.verify_receipt(receipt.receipt_id)
    review = review_for(receipt, ordinal, decision)
    loop.submit_review(review)
    return receipt, review


def test_p1_runs_three_cards_serially_and_commits_sqlite_acceptance(tmp_path) -> None:
    loop = make_loop(tmp_path)
    try:
        accepted = []
        for ordinal in range(1, 4):
            receipt, review = drive_one(loop, ordinal)
            txn = loop.accept(review.review_id)
            assert txn.state == "COMMITTED"
            assert loop.accept(review.review_id) == txn
            accepted.append(txn)
        snapshot = loop.snapshot("run-1")
        assert snapshot["run"]["state"] == "COMPLETED"
        assert [card["state"] for card in snapshot["cards"]] == ["DONE", "DONE", "DONE"]
        assert len(snapshot["acceptance_txns"]) == 3
        assert len(snapshot["intents"]) == 3
        assert loop.verify_event_chain("run-1")
    finally:
        loop.close()


def test_p1_duplicate_continue_and_queue_drift_are_blocked(tmp_path) -> None:
    loop = make_loop(tmp_path)
    try:
        first = loop.dispatch_next("run-1", grant=grant_template())
        duplicate = loop.dispatch_next("run-1")
        assert duplicate["status"] == "DUPLICATE"
        assert duplicate["intent"]["intent_id"] == first["intent"]["intent_id"]
        with pytest.raises(P1StateError, match="queue_hash drift"):
            loop.dispatch_next("run-1", queue_hash=OTHER)
    finally:
        loop.close()


def test_p1_transaction_rolls_back_after_crash_and_replays_once(tmp_path) -> None:
    loop = make_loop(tmp_path)
    try:
        loop.set_failpoint("dispatch-after-write")
        with pytest.raises(P1InjectedCrash):
            loop.dispatch_next("run-1", grant=grant_template())
        snapshot = loop.snapshot("run-1")
        assert snapshot["run"]["state"] == "READY"
        assert snapshot["intents"] == []
        retried = loop.dispatch_next("run-1", grant=grant_template())
        assert retried["status"] == "DISPATCH_INTENDED"
    finally:
        loop.close()


def test_p1_review_veto_blocks_without_acceptance(tmp_path) -> None:
    loop = make_loop(tmp_path)
    try:
        _, review = drive_one(loop, 1, decision="FAIL")
        snapshot = loop.snapshot("run-1")
        assert snapshot["run"]["state"] == "BLOCKED"
        assert snapshot["cards"][0]["state"] == "BLOCKED"
        assert snapshot["acceptance_txns"] == []
        with pytest.raises(ValueError):
            loop.accept(review.review_id)
    finally:
        loop.close()


def test_p1_event_log_is_immutable_after_reopen(tmp_path) -> None:
    loop = make_loop(tmp_path)
    loop.close()
    reopened = P1Loop(tmp_path / "p1.sqlite")
    try:
        assert reopened.verify_event_chain("run-1")
        row = reopened.conn.execute("SELECT event_no FROM events WHERE run_id='run-1' LIMIT 1").fetchone()
        with pytest.raises(sqlite3.IntegrityError):
            reopened.conn.execute("DELETE FROM events WHERE run_id='run-1' AND event_no=?", (row[0],))
    finally:
        reopened.close()


def test_p1_evidence_and_acceptance_records_are_append_only(tmp_path) -> None:
    loop = make_loop(tmp_path)
    try:
        dispatched = loop.dispatch_next("run-1", grant=grant_template())
        admission = WorkerAdmission.from_mapping(dispatched["admission"])
        loop.ack_worker(dispatched["intent"]["intent_id"], "worker-1", admission=admission)
        receipt = seal_receipt(dispatched["intent"]["card_id"], dispatched["attempt_id"], dispatched["intent"]["intent_id"], 1)
        loop.submit_receipt(receipt)
        loop.verify_receipt(receipt.receipt_id)
        review = review_for(receipt, 1)
        loop.submit_review(review)
        txn = loop.accept(review.review_id)
        with pytest.raises(sqlite3.IntegrityError):
            loop.conn.execute("UPDATE receipts SET body_json=? WHERE receipt_id=?", ("{}", receipt.receipt_id))
        with pytest.raises(sqlite3.IntegrityError):
            loop.conn.execute("DELETE FROM reviews WHERE review_id=?", (review.review_id,))
        with pytest.raises(sqlite3.IntegrityError):
            loop.conn.execute("UPDATE acceptance_txns SET body_json=? WHERE acceptance_txn_id=?", ("{}", txn.acceptance_txn_id))
    finally:
        loop.close()


def test_p1_persists_exact_attempt_grant_and_replays_after_reopen(tmp_path) -> None:
    loop = make_loop(tmp_path)
    dispatched = loop.dispatch_next("run-1", grant=grant_template())
    attempt_id = dispatched["attempt_id"]
    try:
        replay = loop.verify_attempt(attempt_id)
        assert replay["role"] == "tester"
        assert replay["grant_id"] == "grant-1"
        assert replay["capabilities"] == list(CAPABILITIES)
        assert replay["budget"] == {"seconds": 30, "turns": 5}
        row = loop.conn.execute("SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
        assert row["worker_id"] == "worker-1"
        assert row["role"] == "tester"
        assert WorkerGrant.from_mapping(json.loads(row["grant_json"])).grant_hash == row["grant_hash"]
        assert json.loads(row["budget_json"]) == {"seconds": 30, "turns": 5}
    finally:
        loop.close()

    reopened = P1Loop(tmp_path / "p1.sqlite")
    try:
        assert reopened.verify_attempt(attempt_id) == replay
        assert reopened.snapshot("run-1")["attempts"][0]["grant_hash"] == replay["grant_hash"]
    finally:
        reopened.close()


def test_p1_missing_admission_fails_closed_and_is_replayed_as_quarantine(tmp_path) -> None:
    loop = make_loop(tmp_path)
    try:
        dispatched = loop.dispatch_next("run-1", grant=grant_template())
        result = loop.ack_worker(dispatched["intent"]["intent_id"], "worker-1")
        assert result["status"] == "QUARANTINED"
        snapshot = loop.snapshot("run-1")
        assert snapshot["run"]["state"] == "QUARANTINED"
        assert snapshot["attempts"][0]["state"] == "QUARANTINED"
        assert json.loads(snapshot["attempts"][0]["quarantine_json"])["reason"] == "admission_required"
        assert loop.verify_attempt(dispatched["attempt_id"])["state"] == "QUARANTINED"
    finally:
        loop.close()


def test_p1_grant_violation_is_quarantined_and_persisted(tmp_path) -> None:
    loop = make_loop(tmp_path)
    try:
        dispatched = loop.dispatch_next("run-1", grant=grant_template())
        bound_grant = WorkerGrant.from_mapping(dispatched["grant"])
        violating = admit_worker(
            bound_grant,
            requested_capabilities=("write",),
            worker_id="worker-1",
        )
        result = loop.ack_worker(dispatched["intent"]["intent_id"], "worker-1", admission=violating)
        assert result["status"] == "QUARANTINED"
        snapshot = loop.snapshot("run-1")
        quarantine = json.loads(snapshot["attempts"][0]["quarantine_json"])
        assert quarantine["admission"]["state"] == "QUARANTINED"
        assert "grant_violation" in quarantine["admission"]["reasons"]
        assert snapshot["attempts"][0]["state"] == "QUARANTINED"
    finally:
        loop.close()


def test_p1_active_identity_recursion_is_quarantined_before_ack(tmp_path) -> None:
    loop = make_loop(tmp_path)
    try:
        dispatched = loop.dispatch_next("run-1", grant=grant_template(), active_worker_ids=("worker-1",))
        assert dispatched["status"] == "QUARANTINED"
        assert "identity_conflict" in dispatched["admission"]["reasons"]
        assert loop.snapshot("run-1")["attempts"][0]["state"] == "QUARANTINED"
        with pytest.raises(P1StateError):
            loop.ack_worker(dispatched["intent"]["intent_id"], "worker-1", admission=WorkerAdmission.from_mapping(dispatched["admission"]))
    finally:
        loop.close()


def test_p1_replay_rejects_tampered_persisted_budget(tmp_path) -> None:
    loop = make_loop(tmp_path)
    try:
        dispatched = loop.dispatch_next("run-1", grant=grant_template())
        row = loop.conn.execute("SELECT grant_json FROM attempts WHERE attempt_id=?", (dispatched["attempt_id"],)).fetchone()
        grant_value = json.loads(row["grant_json"])
        grant_value["budget"]["turns"] = 999
        loop.conn.execute("UPDATE attempts SET grant_json=? WHERE attempt_id=?", (json.dumps(grant_value, sort_keys=True, separators=(",", ":")), dispatched["attempt_id"]))
        with pytest.raises(P1StateError, match="persisted worker grant"):
            loop.verify_attempt(dispatched["attempt_id"])
    finally:
        loop.close()


def test_p1_rejects_cross_run_receipt_before_persisting_it(tmp_path) -> None:
    loop = make_loop(tmp_path)
    try:
        loop._create_run(
            "run-2", "project-1", "goal-1", HASH, HASH, HASH,
            (
                P1CardSpec("card-x", 0.9, HASH, CAPABILITY_HASH),
                P1CardSpec("card-y", 0.8, HASH, CAPABILITY_HASH),
                P1CardSpec("card-z", 0.7, HASH, CAPABILITY_HASH),
            ),
        )
        dispatched = loop.dispatch_next("run-1", grant=grant_template())
        admission = WorkerAdmission.from_mapping(dispatched["admission"])
        loop.ack_worker(dispatched["intent"]["intent_id"], "worker-1", admission=admission)
        forged = seal_receipt(
            dispatched["intent"]["card_id"], dispatched["attempt_id"], dispatched["intent"]["intent_id"],
            99, run_id="run-2",
        )
        with pytest.raises(P1StateError, match="receipt run binding drift"):
            loop.submit_receipt(forged)
        assert loop.conn.execute("SELECT COUNT(*) FROM receipts").fetchone()[0] == 0
        assert loop.conn.execute("SELECT state FROM runs WHERE run_id='run-1'").fetchone()[0] == "RUNNING"
    finally:
        loop.close()

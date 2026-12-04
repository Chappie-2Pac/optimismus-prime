"""Pure L15 acceptance gate.

This module deliberately does not mutate the Mother SQLite state.  It
validates a sealed receipt and an independent review, then returns an
immutable AcceptanceTxn that a separately authorized control-plane adapter
may commit exactly once.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from modules.prime_contracts.canonical import canonical_hash, require_hash, require_id, require_string_list, require_text


@dataclass(frozen=True)
class Receipt:
    receipt_id: str
    run_id: str
    card_id: str
    attempt_id: str
    dispatch_id: str
    worker_id: str
    artifact_manifest_hash: str
    input_snapshot_hash: str
    output_hashes: tuple[str, ...]
    result: str
    receipt_hash: str

    def __post_init__(self) -> None:
        for label, value in (("receipt_id", self.receipt_id), ("run_id", self.run_id), ("card_id", self.card_id), ("attempt_id", self.attempt_id), ("dispatch_id", self.dispatch_id), ("worker_id", self.worker_id)):
            require_id(value, label)
        for label, value in (("artifact_manifest_hash", self.artifact_manifest_hash), ("input_snapshot_hash", self.input_snapshot_hash)):
            require_hash(value, label)
        if not self.output_hashes:
            raise ValueError("output_hashes must not be empty")
        for value in self.output_hashes:
            require_hash(value, "output_hashes[]")
        require_text(self.result, "result", max_length=128)

    def _core(self) -> dict[str, Any]:
        return {
            "schema": "prime-receipt.v1", "receipt_id": self.receipt_id, "run_id": self.run_id,
            "card_id": self.card_id, "attempt_id": self.attempt_id, "dispatch_id": self.dispatch_id,
            "worker_id": self.worker_id, "artifact_manifest_hash": self.artifact_manifest_hash,
            "input_snapshot_hash": self.input_snapshot_hash, "output_hashes": list(self.output_hashes),
            "result": self.result,
        }

    @property
    def computed_hash(self) -> str:
        return canonical_hash(self._core())

    def to_dict(self) -> dict[str, Any]:
        return {**self._core(), "receipt_hash": self.receipt_hash}

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "Receipt":
        required = {"schema", "receipt_id", "run_id", "card_id", "attempt_id", "dispatch_id", "worker_id", "artifact_manifest_hash", "input_snapshot_hash", "output_hashes", "result", "receipt_hash"}
        if set(value) != required or value["schema"] != "prime-receipt.v1":
            raise ValueError("Receipt fields or schema are not exact")
        receipt = cls(
            receipt_id=require_id(value["receipt_id"], "receipt_id"), run_id=require_id(value["run_id"], "run_id"),
            card_id=require_id(value["card_id"], "card_id"), attempt_id=require_id(value["attempt_id"], "attempt_id"),
            dispatch_id=require_id(value["dispatch_id"], "dispatch_id"), worker_id=require_id(value["worker_id"], "worker_id"),
            artifact_manifest_hash=require_hash(value["artifact_manifest_hash"], "artifact_manifest_hash"),
            input_snapshot_hash=require_hash(value["input_snapshot_hash"], "input_snapshot_hash"),
            output_hashes=require_string_list(value["output_hashes"], "output_hashes", allow_empty=False),
            result=require_text(value["result"], "result", max_length=128), receipt_hash=require_hash(value["receipt_hash"], "receipt_hash"),
        )
        if receipt.receipt_hash != receipt.computed_hash:
            raise ValueError("Receipt hash mismatch")
        return receipt


@dataclass(frozen=True)
class Review:
    review_id: str
    receipt_hash: str
    artifact_manifest_hash: str
    reviewer_id: str
    reviewer_session_id: str
    review_domain_id: str
    decision: str
    findings: tuple[str, ...]
    review_hash: str

    def __post_init__(self) -> None:
        for label, value in (("review_id", self.review_id), ("reviewer_id", self.reviewer_id), ("reviewer_session_id", self.reviewer_session_id), ("review_domain_id", self.review_domain_id)):
            require_id(value, label)
        require_hash(self.receipt_hash, "receipt_hash")
        require_hash(self.artifact_manifest_hash, "artifact_manifest_hash")
        if self.decision not in {"PASS", "FAIL", "BLOCKED"}:
            raise ValueError("review decision must be PASS, FAIL or BLOCKED")
        require_string_list(self.findings, "findings")

    def _core(self) -> dict[str, Any]:
        return {
            "schema": "prime-review.v1", "review_id": self.review_id, "receipt_hash": self.receipt_hash,
            "artifact_manifest_hash": self.artifact_manifest_hash, "reviewer_id": self.reviewer_id,
            "reviewer_session_id": self.reviewer_session_id, "review_domain_id": self.review_domain_id,
            "decision": self.decision, "findings": list(self.findings),
        }

    @property
    def computed_hash(self) -> str:
        return canonical_hash(self._core())

    def to_dict(self) -> dict[str, Any]:
        return {**self._core(), "review_hash": self.review_hash}

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "Review":
        required = {"schema", "review_id", "receipt_hash", "artifact_manifest_hash", "reviewer_id", "reviewer_session_id", "review_domain_id", "decision", "findings", "review_hash"}
        if set(value) != required or value["schema"] != "prime-review.v1":
            raise ValueError("Review fields or schema are not exact")
        review = cls(
            review_id=require_id(value["review_id"], "review_id"), receipt_hash=require_hash(value["receipt_hash"], "receipt_hash"),
            artifact_manifest_hash=require_hash(value["artifact_manifest_hash"], "artifact_manifest_hash"),
            reviewer_id=require_id(value["reviewer_id"], "reviewer_id"), reviewer_session_id=require_id(value["reviewer_session_id"], "reviewer_session_id"),
            review_domain_id=require_id(value["review_domain_id"], "review_domain_id"), decision=value["decision"],
            findings=tuple(value["findings"]) if isinstance(value["findings"], list) else value["findings"], review_hash=require_hash(value["review_hash"], "review_hash"),
        )
        if review.review_hash != review.computed_hash:
            raise ValueError("Review hash mismatch")
        return review


@dataclass(frozen=True)
class AcceptanceTxn:
    acceptance_txn_id: str
    idempotency_key: str
    receipt_id: str
    receipt_hash: str
    review_id: str
    review_hash: str
    state: str
    transaction_hash: str

    def __post_init__(self) -> None:
        for label, value in (("acceptance_txn_id", self.acceptance_txn_id), ("receipt_id", self.receipt_id), ("review_id", self.review_id)):
            require_id(value, label)
        require_text(self.idempotency_key, "idempotency_key", max_length=512)
        for label, value in (("receipt_hash", self.receipt_hash), ("review_hash", self.review_hash), ("transaction_hash", self.transaction_hash)):
            require_hash(value, label)
        if self.state != "COMMITTED":
            raise ValueError("only committed acceptance transactions can be constructed")

    def _core(self) -> dict[str, Any]:
        return {
            "schema": "prime-acceptance-txn.v1", "acceptance_txn_id": self.acceptance_txn_id,
            "idempotency_key": self.idempotency_key, "receipt_id": self.receipt_id,
            "receipt_hash": self.receipt_hash, "review_id": self.review_id, "review_hash": self.review_hash,
            "state": self.state,
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self._core(), "transaction_hash": self.transaction_hash}


def accept_receipt(receipt: Receipt, review: Review, *, expected_card_id: str | None = None) -> AcceptanceTxn:
    """Create a committed transaction only when all independent bindings pass."""

    if receipt.receipt_hash != receipt.computed_hash:
        raise ValueError("receipt drift")
    if review.review_hash != review.computed_hash:
        raise ValueError("review drift")
    if review.decision != "PASS":
        raise ValueError("review is not passing")
    if review.receipt_hash != receipt.receipt_hash or review.artifact_manifest_hash != receipt.artifact_manifest_hash:
        raise ValueError("review/receipt binding drift")
    if review.reviewer_id == receipt.worker_id:
        raise ValueError("self-review is forbidden")
    if expected_card_id is not None and receipt.card_id != require_id(expected_card_id, "expected_card_id"):
        raise ValueError("card binding drift")
    idempotency_key = f"accept:{receipt.run_id}:{receipt.card_id}:{receipt.attempt_id}:{receipt.receipt_hash}:{review.review_hash}"
    core = {
        "schema": "prime-acceptance-txn.v1", "idempotency_key": idempotency_key,
        "receipt_id": receipt.receipt_id, "receipt_hash": receipt.receipt_hash,
        "review_id": review.review_id, "review_hash": review.review_hash, "state": "COMMITTED",
    }
    transaction_hash = canonical_hash(core)
    return AcceptanceTxn(
        acceptance_txn_id=f"acceptance-{transaction_hash}", idempotency_key=idempotency_key,
        receipt_id=receipt.receipt_id, receipt_hash=receipt.receipt_hash, review_id=review.review_id,
        review_hash=review.review_hash, state="COMMITTED", transaction_hash=transaction_hash,
    )


@dataclass(frozen=True)
class AcceptanceLedger:
    transactions: tuple[AcceptanceTxn, ...] = ()

    def append(self, transaction: AcceptanceTxn) -> "AcceptanceLedger":
        existing = next((item for item in self.transactions if item.idempotency_key == transaction.idempotency_key), None)
        if existing is not None:
            if existing.transaction_hash != transaction.transaction_hash:
                raise ValueError("acceptance idempotency conflict")
            return self
        return AcceptanceLedger(self.transactions + (transaction,))

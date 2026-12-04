"""Contract and adversarial tests for the Layer 7 ContextPack."""

from __future__ import annotations

import copy
from collections import OrderedDict
import unittest

from modules.prime_context import (
    CONTEXT_PACK_FIELDS,
    ContextPack,
    ContextPackBuilder,
    ContextPackError,
    LossLedger,
    build_context_pack,
    verify_hash,
)


HASH = "a" * 64
OTHER_HASH = "b" * 64


def loss_ledger(**overrides: object) -> dict[str, object]:
    values: dict[str, object] = {
        "source_item_count": 30,
        "retained_item_count": 25,
        "omitted_item_count": 5,
        "source_size_tokens": 1000,
        "retained_size_tokens": 600,
        "compression_ratio": 0.6,
        "reconstruction_recall": 0.9,
        "critical_context_recall": 1.0,
        "provenance_coverage": 0.95,
        "type_recall": {
            "facts": 0.9,
            "decisions": 1.0,
            "tasks": 0.9,
            "hypotheses": 0.8,
            "errors": 0.9,
        },
        "task_loss": 1,
        "decision_loss": 0,
        "blocker_loss": 0,
        "provenance_loss": 1,
        "receipt_loss": 0,
        "critical_decisions_total": 2,
        "critical_decisions_retained": 2,
        "critical_blockers_total": 1,
        "critical_blockers_retained": 1,
        "critical_receipts_total": 1,
        "critical_receipts_retained": 1,
        "contradiction_rate": 0.0,
        "omitted_refs": ["fact:omitted-001"],
        "uncertain_refs": ["hypothesis:uncertain-001"],
        "critical_omissions": [],
        "loss_report": [
            "Five non-critical source items were omitted by the bounded projection.",
            "One task and one provenance item remain outside the pack; retrieve omitted_refs before relying on them.",
        ],
    }
    values.update(overrides)
    return values


def pack_fields(**overrides: object) -> dict[str, object]:
    values: dict[str, object] = {
        "context_pack_id": "pack-001",
        "pack_version": 1,
        "base_snapshot_id": "base-001",
        "project_id": "project-001",
        "goal_id": "goal-001",
        "run_id": "run-001",
        "card_id": "card-001",
        "plan_version": "plan-v1",
        "goal_and_non_goals": {
            "goal": "Verify the bounded context projection.",
            "non_goals": ["No autonomous scope expansion."],
        },
        "allowed_actions": ["inspect", "test", "report"],
        "input_snapshot_ref": {
            "snapshot_id": "input-001",
            "snapshot_hash": HASH,
            "base_snapshot_id": "base-001",
            "scope": ["modules/", "tests/"],
        },
        "active_decisions": [
            {"decision_id": "decision-001", "statement": "Use the bounded pack."},
        ],
        "active_blockers": [
            {"blocker_id": "blocker-001", "statement": "Review is still required."},
        ],
        "accepted_decisions": [
            {"decision_id": "decision-002", "statement": "Keep raw sources addressable."},
        ],
        "open_tasks": [{"task_id": "task-001", "status": "open"}],
        "hypotheses": [{"id": "hypothesis-001", "statement": "A bounded pack is resumable."}],
        "relevant_claims_and_evidence": [
            {"claim_id": "claim-001", "evidence_refs": ["evidence-001"]},
        ],
        "required_artifacts": [{"artifact_id": "artifact-001", "artifact_hash": OTHER_HASH}],
        "prior_receipt": {
            "receipt_id": "receipt-001",
            "receipt_hash": OTHER_HASH,
            "result": "EVIDENCE_VERIFIED",
        },
        "expected_postcondition": {"state": "EVIDENCE_VERIFIED", "receipt_required": True},
        "next_allowed_actions": ["review", "resume"],
        "budget_remaining": {"attempts": 2, "tokens": 5000, "seconds": 120},
        "recovery_point": {"checkpoint_id": "checkpoint-001", "checkpoint_hash": HASH},
        "retrieval_trace": [{"source_id": "source-001", "rank": 1}],
        "unknowns": ["unknown-001"],
        "stop_conditions": ["budget_exhausted", "policy_changed"],
        "compression_version": "compression-v1",
        "loss_ledger": loss_ledger(),
    }
    values.update(overrides)
    return values


class ContextPackTests(unittest.TestCase):
    def test_complete_wire_shape_and_deterministic_hash(self) -> None:
        pack = build_context_pack(**pack_fields())
        wire = pack.to_mapping()

        self.assertEqual(set(wire), set(CONTEXT_PACK_FIELDS))
        self.assertTrue(pack.verify_hash())
        self.assertTrue(verify_hash(wire))
        self.assertEqual(pack.context_pack_hash, ContextPack.from_mapping(wire).context_pack_hash)

        reordered = OrderedDict(reversed(list(wire.items())))
        reordered["goal_and_non_goals"] = OrderedDict(
            reversed(list(reordered["goal_and_non_goals"].items()))
        )
        self.assertEqual(pack.context_pack_hash, ContextPack.from_mapping(reordered).context_pack_hash)

    def test_hash_binds_version_snapshot_and_context(self) -> None:
        pack = build_context_pack(**pack_fields())
        self.assertTrue(
            pack.verify_bindings(
                pack_version=1,
                base_snapshot_id="base-001",
                project_id="project-001",
                goal_id="goal-001",
                run_id="run-001",
                card_id="card-001",
                plan_version="plan-v1",
            )
        )
        self.assertFalse(pack.verify_bindings(pack_version=2))

        changed = pack.to_mapping()
        changed["base_snapshot_id"] = "base-002"
        self.assertFalse(verify_hash(changed))
        with self.assertRaises(ContextPackError):
            ContextPack.from_mapping(changed)

    def test_from_mapping_rejects_missing_extra_and_hash_drift(self) -> None:
        wire = build_context_pack(**pack_fields()).to_mapping()

        missing = dict(wire)
        del missing["loss_ledger"]
        with self.assertRaises(ContextPackError):
            ContextPack.from_mapping(missing)

        extra = dict(wire)
        extra["untrusted_extra"] = "must not be ignored"
        with self.assertRaises(ContextPackError):
            ContextPack.from_mapping(extra)

        drifted = dict(wire)
        drifted["context_pack_hash"] = OTHER_HASH
        with self.assertRaises((ContextPackError, ValueError)):
            ContextPack.from_mapping(drifted)
        self.assertFalse(verify_hash(drifted))

    def test_loss_ledger_records_measurable_compression(self) -> None:
        pack = build_context_pack(**pack_fields())
        ledger = pack.loss_ledger

        self.assertEqual(ledger.omitted_item_count, 5)
        self.assertEqual(ledger.compression_ratio, 0.6)
        self.assertEqual(ledger["retained_size_tokens"], 600)
        self.assertEqual(ledger.loss_ledger_hash, pack.loss_ledger_hash)
        self.assertTrue(ledger.loss_report)

        bad_ratio = loss_ledger(compression_ratio=0.7)
        with self.assertRaises(ContextPackError):
            LossLedger.from_mapping(bad_ratio)
        bad_counts = loss_ledger(omitted_item_count=4)
        with self.assertRaises(ContextPackError):
            LossLedger.from_mapping(bad_counts)

    def test_critical_decisions_blockers_and_receipt_cannot_be_lost(self) -> None:
        for overrides in (
            {"decision_loss": 1},
            {"critical_decisions_retained": 1},
            {"blocker_loss": 1},
            {"critical_blockers_retained": 0},
            {"receipt_loss": 1},
            {"critical_receipts_retained": 0},
            {"critical_omissions": ["decision:decision-001"]},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(ContextPackError):
                    build_context_pack(**pack_fields(loss_ledger=loss_ledger(**overrides)))

        with self.assertRaises(ContextPackError):
            build_context_pack(
                **pack_fields(
                    active_decisions=[{"statement": "no stable id"}],
                )
            )

    def test_receipt_absence_is_explicit_and_counted(self) -> None:
        fields = pack_fields(
            prior_receipt=None,
            loss_ledger=loss_ledger(
                critical_receipts_total=0,
                critical_receipts_retained=0,
            ),
        )
        pack = build_context_pack(**fields)
        self.assertIsNone(pack.prior_receipt)
        self.assertEqual(pack.critical_references["receipts"], ())

        with self.assertRaises(ContextPackError):
            build_context_pack(
                **pack_fields(
                    prior_receipt=None,
                    loss_ledger=loss_ledger(),
                )
            )

    def test_snapshot_and_goal_bindings_are_required(self) -> None:
        with self.assertRaises(ContextPackError):
            build_context_pack(
                **pack_fields(
                    input_snapshot_ref={"snapshot_id": "input-001", "snapshot_hash": "not-a-hash"}
                )
            )
        with self.assertRaises(ContextPackError):
            build_context_pack(
                **pack_fields(
                    input_snapshot_ref={
                        "snapshot_id": "input-001",
                        "snapshot_hash": HASH,
                        "base_snapshot_id": "different-base",
                    }
                )
            )
        with self.assertRaises(ContextPackError):
            build_context_pack(**pack_fields(goal_and_non_goals={"goal": "missing non-goals"}))

    def test_builder_requires_complete_input_and_freezes_nested_values(self) -> None:
        fields = pack_fields()
        with self.assertRaises(ContextPackError):
            ContextPackBuilder({"context_pack_id": "pack-001"}).build()

        pack = ContextPackBuilder(fields).build()
        fields["goal_and_non_goals"]["goal"] = "mutated after build"  # type: ignore[index]
        self.assertEqual(pack.goal_and_non_goals["goal"], "Verify the bounded context projection.")
        self.assertTrue(pack.verify_hash())

    def test_non_json_values_and_unbounded_budget_fail_closed(self) -> None:
        with self.assertRaises(ContextPackError):
            build_context_pack(**pack_fields(retrieval_trace=[{1: "invalid key"}]))
        with self.assertRaises(ContextPackError):
            build_context_pack(**pack_fields(budget_remaining={"tokens": -1}))

    def test_builder_and_wire_round_trip_are_independent(self) -> None:
        pack = build_context_pack(**pack_fields())
        wire = pack.to_mapping()
        clone = copy.deepcopy(wire)
        clone["unknowns"].append("additional-unknown")

        self.assertEqual(pack.unknowns, ("unknown-001",))
        self.assertFalse(verify_hash(clone))
        with self.assertRaises(ContextPackError):
            ContextPack.from_mapping(clone)

    def test_long_resume_wave_preserves_critical_context_across_three_compressions(self) -> None:
        critical = None
        for turn in range(1, 121):
            pack = build_context_pack(
                **pack_fields(
                    context_pack_id=f"pack-{turn:03d}",
                    pack_version=turn,
                    compression_version=f"compression-v{((turn - 1) % 3) + 1}",
                    run_id="run-long-resume",
                    card_id=f"card-{((turn - 1) % 3) + 1:03d}",
                )
            )
            current = pack.critical_references
            if critical is None:
                critical = current
            self.assertEqual(current, critical)
            self.assertEqual(pack.loss_ledger.critical_context_recall, 1.0)
            self.assertTrue(pack.verify_hash())


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Run the deterministic Prime 16-layer contract smoke gate.

This command is intentionally read-only.  It validates the machine contract,
imports every registered implementation package, and exercises one bounded
pure path per newly completed contract.  It never starts workers, writes the
queue, modifies a project, or changes the SQLite control plane.
"""

from __future__ import annotations

import argparse
import importlib
import json
from pathlib import Path
import sys
from typing import Any

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.prime_validate_16_layer_contract import ContractError, load_contract, validate_contract


MODULES = (
    "modules.prime_contracts",
    "modules.prime_scope",
    "modules.prime_provenance",
    "modules.prime_knowledge",
    "modules.prime_retrieval",
    "modules.prime_context",
    "modules.prime_units",
    "modules.prime_discovery",
    "modules.prime_plan_engine",
    "modules.prime_scheduler",
    "modules.prime_evidence",
    "modules.prime_worker_admission",
    "modules.prime_execution",
    "modules.prime_ingestion",
    "modules.prime_supervisor",
    "modules.prime_p1_loop",
)


def _smoke() -> dict[str, Any]:
    """Exercise only in-memory, side-effect-free contract paths."""

    from modules.prime_contracts.canonical import canonical_hash
    from modules.prime_discovery import Gap, SourceRef, triage_gap
    from modules.prime_evidence import Receipt, Review, accept_receipt
    from modules.prime_execution import ExecutionSpec, validate_execution
    from modules.prime_knowledge import EvidenceRef, KnowledgeObject
    from modules.prime_plan_engine import Plan
    from modules.prime_provenance import BuildManifest, verify_manifest_binding
    from modules.prime_retrieval import KnowledgeIndex
    from modules.prime_scheduler import QueueCandidate, select_candidate
    from modules.prime_scope import ScopePolicy
    from modules.prime_supervisor import SupervisorState
    from modules.prime_units import TeachingUnit
    from modules.prime_worker_admission import WorkerGrant, admit_worker

    digest = "a" * 64
    evidence = EvidenceRef("source-1", digest, "memory:1", "smoke", "none", "none", (), "now", "now", None, "accepted", "strong")
    knowledge = KnowledgeObject("decision-1", "Decision", "Use the verified smoke path.", "active", 1.0, 1.0, (evidence,), "now", None, (), (), "smoke", "pass")
    hits, trace = KnowledgeIndex().add("project-1", knowledge).retrieve("project-1", "verified smoke", input_snapshot_hash=digest)
    manifest = BuildManifest("build-1", digest, ("source-1",), (("smoke", "1"),), (("none", "none"),), (("none", "none"),), digest, "now", "now", None)
    verify_manifest_binding(manifest, source_snapshot_hash=digest, policy_hash=digest)
    scope = ScopePolicy("policy-1", "project-1", "goal-1", ("read",), ("project-1",), (), "ACTIVE", "v1")
    assert scope.admit(goal_id="goal-1", project_id="project-1", requested_capabilities=("read",)).dispatchable
    gap = Gap("gap-1", "missing_test", "A test is missing.", (SourceRef("scan-1", digest, "scan", "verified", True, 0.0),), ("project-1/tests",), 0.5, 0.5, 0.0)
    triage = triage_gap(gap, title="Add test", rationale="The scan found the gap.")
    plan = Plan.create(
        plan_id="plan-1", goal_id="goal-1", task_id="task-1", version=1, objective="verify", non_goals=("publish",),
        assumptions=(), steps=({"step_id": "test", "action": "test", "depends_on": (), "preconditions": (), "postconditions": ("pass",), "evidence_required": ("report",)},),
        dependencies=(), risks=(), capabilities=("read",), budgets={"steps": 1}, expected_artifacts=("report",),
        verification_strategy=("smoke",), rollback_strategy=("discard",), stop_conditions=("drift",), supersedes=None,
    )
    candidate = QueueCandidate("card-1", "plan-1", "v1", digest, digest, digest, digest, digest, 1.0)
    scheduled = select_candidate(
        (candidate,), queue_hash=digest, policy_hash=digest, context_pack_hash=digest,
        run_id="run-1", dispatch_id="dispatch-1", fencing_token="fence-1",
    )
    grant = WorkerGrant("grant-1", "worker-1", "mother-1", "smoke", ("read",), {"steps": 1}, digest, scheduled.intent.intent_hash if scheduled.intent else digest)
    admission = admit_worker(grant, requested_capabilities=("read",), worker_id="worker-1", parent_worker_id="mother-1")
    execution = validate_execution(ExecutionSpec("exec-1", "python3", ("-V",), str(ROOT), str(ROOT), ("read_only_tests",)), available_capabilities=("read_only_tests",))
    state = SupervisorState("run-1", "card-1").transition("DISPATCH_INTENDED", dispatch_intent_hash=digest).transition("EXECUTOR_ACKED").transition("RECEIPT_VERIFIED", receipt_hash=digest).transition("REVIEW_STARTED").transition("REVIEW_PASSED", review_hash=digest)
    receipt_draft = Receipt("receipt-1", "run-1", "card-1", "attempt-1", "dispatch-1", "worker-1", digest, digest, (digest,), "PASS", digest)
    receipt = Receipt.from_mapping({**receipt_draft.to_dict(), "receipt_hash": receipt_draft.computed_hash})
    review_draft = Review("review-1", receipt.receipt_hash, digest, "reviewer-1", "session-1", "domain-1", "PASS", (), digest)
    review = Review.from_mapping({**review_draft.to_dict(), "review_hash": review_draft.computed_hash})
    transaction = accept_receipt(receipt, review)
    state = state.transition("ACCEPTANCE_COMMITTED", acceptance_txn_hash=transaction.transaction_hash)
    return {
        "knowledge_hit_count": len(hits), "retrieval_unknown": trace.unknown, "triage_dispatchable": triage.dispatchable,
        "plan_order": list(plan.topological_order()), "scheduler_state": scheduled.state, "worker_state": admission.state,
        "execution_state": execution.state, "supervisor_state": state.state, "acceptance_state": transaction.state,
        "smoke_hash": canonical_hash({"plan": plan.plan_hash, "transaction": transaction.transaction_hash}),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--contract", type=Path, default=ROOT / "contracts" / "prime_16_layer_contract.json")
    parser.add_argument("--require-complete", action="store_true")
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)
    try:
        contract = load_contract(args.contract.resolve())
        summary = validate_contract(args.contract.resolve(), require_complete=args.require_complete)
        imported: list[str] = []
        for module_name in MODULES:
            importlib.import_module(module_name)
            imported.append(module_name)
        smoke = _smoke()
    except (ContractError, ImportError, OSError, TypeError, ValueError, AssertionError) as exc:
        result = {"status": "FAIL", "error": str(exc)}
        print(json.dumps(result, ensure_ascii=False, sort_keys=True) if args.as_json else f"status=FAIL\nerror={exc}")
        return 111
    result = {"status": "PASS", "contract": summary, "imported_module_count": len(imported), "smoke": smoke, "complete": bool(contract and summary["complete"])}
    if args.as_json:
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    else:
        print(f"status=PASS\ncomplete={str(result['complete']).lower()}\nimported_module_count={len(imported)}\nsmoke_supervisor_state={smoke['supervisor_state']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

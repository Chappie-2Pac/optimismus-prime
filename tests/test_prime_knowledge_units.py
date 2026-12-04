from __future__ import annotations

from dataclasses import replace

import pytest

from modules.prime_knowledge import EvidenceRef, KnowledgeLedger, KnowledgeObject
from modules.prime_units import TeachingUnit, TeachingUnitLedger, WorkUnit


HASH = "a" * 64


def evidence(*, review_status: str = "accepted", grade: str = "strong") -> EvidenceRef:
    return EvidenceRef(
        source_id="source-1",
        source_snapshot_hash=HASH,
        source_span="README.md:10-14",
        extraction_tool="deterministic-test",
        model_version="none",
        prompt_version="none",
        transformations=(),
        created_at="2026-12-04T00:00:00Z",
        valid_from="2026-12-04T00:00:00Z",
        valid_until=None,
        review_status=review_status,
        evidence_grade=grade,
    )


def knowledge(*, object_id: str = "decision-1", object_type: str = "Decision", status: str = "active", refs: tuple[EvidenceRef, ...] | None = None) -> KnowledgeObject:
    return KnowledgeObject(
        object_id=object_id,
        object_type=object_type,
        statement="Use the verified local test command.",
        status=status,
        confidence=0.9,
        importance=0.8,
        source_refs=(evidence(),) if refs is None else refs,
        valid_from="2026-12-04T00:00:00Z",
        valid_until=None,
        supersedes=(),
        dependencies=(),
        verification_method="pytest",
        verification_result="pass",
    )


def test_knowledge_is_hash_bound_and_dispatch_requires_accepted_evidence() -> None:
    item = knowledge()
    restored = KnowledgeObject.from_mapping(item.to_dict())
    assert restored == item
    assert item.dispatch_eligible
    assert KnowledgeLedger().append(item).dispatch_candidates() == (item,)

    weak = knowledge(refs=(evidence(review_status="unreviewed", grade="weak"),))
    assert not weak.dispatch_eligible
    assert KnowledgeLedger().append(weak).dispatch_candidates() == ()

    altered = item.to_dict()
    altered["statement"] = "A different statement."
    with pytest.raises(ValueError, match="hash mismatch"):
        KnowledgeObject.from_mapping(altered)


def test_knowledge_never_promotes_hypothesis_or_silent_conflict() -> None:
    hypothesis = knowledge(object_id="hypothesis-1", object_type="Hypothesis")
    assert not hypothesis.dispatch_eligible
    conflict = knowledge(object_id="conflict-1", object_type="Conflict", status="open")
    original_decision = knowledge()
    ledger = KnowledgeLedger().append(original_decision).append(hypothesis).append(conflict)
    assert ledger.unresolved_conflicts() == (conflict,)

    changed = knowledge(object_id="decision-1", refs=(evidence(grade="moderate"),))
    with pytest.raises(ValueError, match="identity conflict"):
        ledger.append(changed)


def work_unit() -> WorkUnit:
    return WorkUnit(
        unit_id="work-1",
        unit_kind="verification",
        parent_card_id="card-1",
        parent_attempt_id="attempt-1",
        purpose="Verify the implementation contract.",
        inputs=("input snapshot",),
        observations=("test output",),
        claims=("the contract is deterministic",),
        decisions=("keep the gate fail-closed",),
        outputs=("report.json",),
        open_questions=(),
        next_actions=("independent review",),
        failure_modes=("stale evidence",),
        source_refs=("source-1",),
        status="candidate",
        acceptance_criteria=("report validates",),
        result_quality=0.8,
        reviewer_id=None,
        resumable=True,
        derivation_ids=("decision-1",),
        creator_id="worker-1",
        created_at="2026-12-04T00:00:00Z",
        compression_loss=(),
    )


def teaching_unit() -> TeachingUnit:
    return TeachingUnit(
        unit_id="teaching-1",
        question="Why must a receipt be hash-bound?",
        context_refs=("context-1",),
        candidate_answers=("To detect drift.",),
        expected_evidence=("receipt hash matches artifact",),
        learning_goal="Recognize provenance drift.",
        priority=0.9,
        resolution=None,
        resolved_by=None,
        follow_up_check="revalidate the receipt",
        source_spans=("MASTERPLAN:1500",),
        solution_key="hash-bound evidence detects mutation",
        difficulty="medium",
        pre_test="identify the receipt hash",
        post_test="explain the drift check",
        quality_flags=(),
        near_duplicate_key="receipt-provenance-drift",
        lifecycle="candidate",
        creator_id="teacher-1",
        reviewer_id=None,
        created_at="2026-12-04T00:00:00Z",
    )


def test_work_unit_lifecycle_requires_independent_review_and_roundtrips() -> None:
    unit = work_unit()
    assert WorkUnit.from_mapping(unit.to_dict()) == unit
    reviewed = unit.mark_reviewed("reviewer-1", result_quality=0.95)
    assert reviewed.status == "reviewed"
    assert reviewed.close().status == "closed"
    with pytest.raises(ValueError, match="creator"):
        unit.mark_reviewed("worker-1")
    with pytest.raises(ValueError, match="hash mismatch"):
        WorkUnit.from_mapping({**unit.to_dict(), "unit_hash": "b" * 64})


def test_teaching_unit_quality_lifecycle_and_near_duplicate_gate() -> None:
    unit = teaching_unit()
    reviewed = unit.mark_reviewed("reviewer-1")
    complete = reviewed.mark_quality_complete(resolution="A receipt binds the artifact hash.", resolved_by="reviewer-1")
    assert complete.promotion_eligible
    promoted = complete.promote()
    assert promoted.lifecycle == "promoted"
    assert TeachingUnit.from_mapping(promoted.to_dict()) == promoted

    with pytest.raises(ValueError, match="creator"):
        unit.mark_reviewed("teacher-1")
    duplicate = replace(teaching_unit(), unit_id="teaching-2")
    with pytest.raises(ValueError, match="near-duplicate"):
        TeachingUnitLedger().append(unit).append(duplicate)
    with pytest.raises(ValueError, match="hash mismatch"):
        TeachingUnit.from_mapping({**promoted.to_dict(), "unit_hash": "b" * 64})


def test_teaching_unit_cannot_be_quality_complete_without_resolution() -> None:
    unit = teaching_unit().mark_reviewed("reviewer-1")
    with pytest.raises(ValueError, match="resolution"):
        TeachingUnit(
            **{**unit.__dict__, "lifecycle": "quality_complete"},
        )

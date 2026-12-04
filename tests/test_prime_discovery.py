"""Acceptance and adversarial tests for Prime Layer 9 discovery."""

from __future__ import annotations

import math

import pytest

from modules.prime_discovery import (
    GAP_TYPES,
    AdmissionResult,
    CapabilityAdmission,
    Gap,
    ScopeGateDecision,
    SourceRef,
    TaskProposal,
    admit_task_proposal,
    opportunity_from_gap,
    task_proposal_from_opportunity,
    triage_gap,
)


HASH_A = "a" * 64
HASH_B = "b" * 64


def verified_source() -> SourceRef:
    return SourceRef(
        source_id="scan:001",
        snapshot_hash=HASH_A,
        source_kind="scan_event",
        state="verified",
        provenance_complete=True,
        uncertainty=0.0,
    )


def make_gap(*, source_refs: tuple[SourceRef, ...] | None = None, uncertainty: float = 0.0) -> Gap:
    return Gap(
        gap_id="gap:001",
        gap_type="missing_test",
        statement="A documented behavior has no regression test.",
        source_refs=(verified_source(),) if source_refs is None else source_refs,
        scope_targets=("project:prime/tests",),
        importance=0.8,
        unblock_value=0.9,
        uncertainty=uncertainty,
    )


def make_opportunity(gap: Gap | None = None, **kwargs):
    return opportunity_from_gap(
        make_gap() if gap is None else gap,
        title="Add a bounded regression test",
        rationale="The observed gap blocks confidence in the affected behavior.",
        requested_capabilities=("read:tests",),
        expected_artifacts=("test-report",),
        non_goals=("no production code changes",),
        **kwargs,
    )


def make_proposal(gap: Gap | None = None, **kwargs) -> TaskProposal:
    opportunity = make_opportunity(gap)
    proposal_id = kwargs.pop("proposal_id", "proposal:001")
    return task_proposal_from_opportunity(
        opportunity,
        proposal_id=proposal_id,
        objective="Add and verify the missing regression test.",
        acceptance_criteria=("The focused test passes from a clean checkout.",),
        **kwargs,
    )


def decisions_for(proposal: TaskProposal, *, scope: tuple[str, ...] | None = None, capabilities: tuple[str, ...] | None = None):
    return (
        ScopeGateDecision(
            decision_id="scope:001",
            proposal_hash=proposal.proposal_hash,
            approved=True,
            allowed_scope=proposal.scope_targets if scope is None else scope,
            decided_by="human:reviewer",
            policy_hash=HASH_B,
            reason="Explicitly approved for this proposal only.",
        ),
        CapabilityAdmission(
            decision_id="cap:001",
            proposal_hash=proposal.proposal_hash,
            admitted=True,
            allowed_capabilities=proposal.requested_capabilities if capabilities is None else capabilities,
            admitted_by="human:reviewer",
            policy_hash=HASH_B,
            reason="Explicitly admitted for this proposal only.",
        ),
    )


def test_gap_type_catalog_matches_layer_9_contract() -> None:
    assert GAP_TYPES == {
        "missing_test",
        "unknown_build_command",
        "stale_plan",
        "unresolved_failure",
        "unknown_dependency",
        "missing_documentation",
        "conflicting_status",
        "uncertain_architecture",
        "provenance_gap",
        "resume_gap",
        "quality_gap",
        "context_gap",
    }


def test_gap_and_proposal_hashes_are_deterministic_and_self_excluding() -> None:
    first = make_proposal()
    second = make_proposal()

    assert first.proposal_hash == second.proposal_hash
    assert first.to_dict()["proposal_hash"] == first.proposal_hash
    assert "proposal_hash" not in first.hash_payload()
    assert "gap_hash" not in make_gap().hash_payload()


def test_mapping_hash_drift_is_rejected() -> None:
    gap = make_gap()
    payload = gap.to_dict()
    payload["statement"] = "tampered"

    with pytest.raises(ValueError, match="hash mismatch"):
        Gap.from_mapping(payload)


def test_invalid_gap_type_and_non_finite_score_fail_closed() -> None:
    with pytest.raises(ValueError, match="unknown gap type"):
        Gap(gap_id="gap:bad", gap_type="new_mission", statement="not allowed")

    with pytest.raises(ValueError, match="importance"):
        Gap(gap_id="gap:nan", gap_type="quality_gap", statement="bad", importance=math.nan)


def test_source_reference_requires_a_real_snapshot_for_verified_state() -> None:
    source = SourceRef(
        source_id="scan:missing-hash",
        snapshot_hash=None,
        state="verified",
        provenance_complete=True,
        uncertainty=0.0,
    )
    assert not source.ready
    assert source.proposal_only


def test_uncertain_source_stays_proposal_only_even_with_approved_gates() -> None:
    uncertain = SourceRef(
        source_id="scan:uncertain",
        snapshot_hash=HASH_A,
        source_kind="report",
        state="uncertain",
        provenance_complete=False,
        uncertainty=0.7,
    )
    proposal = make_proposal(make_gap(source_refs=(uncertain,), uncertainty=0.0))
    scope_gate, capability = decisions_for(proposal)

    result = admit_task_proposal(proposal, scope_gate, capability)

    assert result.decision == "proposal_only"
    assert not result.dispatch_allowed
    assert "uncertain_source" in result.reasons
    assert "missing_provenance" in result.reasons


def test_missing_sources_are_proposal_only() -> None:
    proposal = make_proposal(make_gap(source_refs=()))
    scope_gate, capability = decisions_for(proposal)

    result = admit_task_proposal(proposal, scope_gate, capability)

    assert result.proposal_only
    assert result.decision == "proposal_only"
    assert "missing_source_evidence" in result.reasons


def test_source_uncertainty_metric_alone_blocks_admission() -> None:
    proposal = make_proposal(make_gap(uncertainty=0.2))
    scope_gate, capability = decisions_for(proposal)

    result = admit_task_proposal(proposal, scope_gate, capability)

    assert result.decision == "proposal_only"
    assert "uncertain_proposal" in result.reasons


def test_triage_exposes_opportunity_without_automatic_task_or_dispatch() -> None:
    triage = triage_gap(
        make_gap(),
        title="Investigate the missing test",
        rationale="The scan found an observable test gap.",
    )

    assert triage.task_proposal is None
    assert triage.opportunity.dispatchable is False
    assert triage.dispatchable is False
    assert triage.disposition == "opportunity_only"


def test_task_creation_is_explicit_and_still_not_dispatchable() -> None:
    triage = triage_gap(
        make_gap(),
        title="Create the regression task",
        rationale="The gap is actionable inside the existing scope.",
        make_task_proposal=True,
        objective="Create the regression test.",
        acceptance_criteria=("The test passes.",),
        requested_capabilities=("read:tests",),
    )

    assert triage.task_proposal is not None
    assert triage.task_proposal.dispatchable is False
    assert triage.task_proposal.proposal_only
    assert triage.disposition == "proposal_only"


def test_task_creation_requires_explicit_acceptance_criteria() -> None:
    opportunity = make_opportunity()

    with pytest.raises(ValueError, match="acceptance criteria"):
        task_proposal_from_opportunity(opportunity, objective="Do the work.", acceptance_criteria=())


def test_opportunity_cannot_expand_gap_scope() -> None:
    with pytest.raises(ValueError, match="expand the Gap scope"):
        make_opportunity(scope_targets=("project:prime/tests", "project:prime/src"))


def test_task_proposal_cannot_expand_opportunity_scope_or_capabilities() -> None:
    opportunity = make_opportunity()

    with pytest.raises(ValueError, match="expand the Opportunity scope"):
        task_proposal_from_opportunity(
            opportunity,
            objective="Do the work.",
            acceptance_criteria=("The test passes.",),
            scope_targets=("project:prime/tests", "project:prime/src"),
        )
    with pytest.raises(ValueError, match="expand the Opportunity request"):
        task_proposal_from_opportunity(
            opportunity,
            objective="Do the work.",
            acceptance_criteria=("The test passes.",),
            requested_capabilities=("write:repo",),
        )


def test_admission_requires_both_explicit_decisions() -> None:
    proposal = make_proposal()

    missing_scope = admit_task_proposal(
        proposal,
        None,
        decisions_for(proposal)[1],
    )
    missing_capability = admit_task_proposal(
        proposal,
        decisions_for(proposal)[0],
        None,
    )

    assert missing_scope.decision == "blocked"
    assert "scope_gate_missing" in missing_scope.reasons
    assert missing_capability.decision == "blocked"
    assert "capability_admission_missing" in missing_capability.reasons


def test_approved_admission_is_proposal_bound_and_has_no_side_effect() -> None:
    proposal = make_proposal()
    scope_gate, capability = decisions_for(proposal)

    result = admit_task_proposal(proposal, scope_gate, capability)

    assert result.decision == "admitted"
    assert result.admitted
    assert result.dispatch_allowed
    assert result.reasons == ()
    assert result.to_dict()["admission_hash"] == result.admission_hash
    # Admission only returns a proof-like value; the proposal itself remains
    # non-dispatchable until a later control-plane layer consumes it.
    assert proposal.dispatchable is False


def test_scope_gate_must_cover_exact_proposal_without_silent_expansion() -> None:
    proposal = make_proposal()
    scope_gate, capability = decisions_for(proposal, scope=("project:prime/src",))

    result = admit_task_proposal(proposal, scope_gate, capability)

    assert result.decision == "blocked"
    assert not result.scope_approved
    assert "scope_not_contained" in result.reasons


def test_capability_admission_must_cover_exact_request() -> None:
    proposal = make_proposal()
    scope_gate, capability = decisions_for(proposal, capabilities=("read:docs",))

    result = admit_task_proposal(proposal, scope_gate, capability)

    assert result.decision == "blocked"
    assert not result.capability_admitted
    assert "capability_not_contained" in result.reasons


def test_gate_decisions_bound_to_another_proposal_are_rejected() -> None:
    proposal = make_proposal()
    other = make_proposal(proposal_id="proposal:002")
    foreign_scope, foreign_capability = decisions_for(other)

    result = admit_task_proposal(proposal, foreign_scope, foreign_capability)

    assert result.decision == "blocked"
    assert "scope_gate_proposal_mismatch" in result.reasons
    assert "capability_proposal_mismatch" in result.reasons


def test_denied_scope_or_capability_never_becomes_dispatchable() -> None:
    proposal = make_proposal()
    scope_gate, capability = decisions_for(proposal)
    denied_scope = ScopeGateDecision(
        decision_id="scope:denied",
        proposal_hash=proposal.proposal_hash,
        approved=False,
        allowed_scope=(),
        decided_by="human:reviewer",
        policy_hash=HASH_B,
        reason="The requested scope is not approved.",
    )
    denied_capability = CapabilityAdmission(
        decision_id="cap:denied",
        proposal_hash=proposal.proposal_hash,
        admitted=False,
        allowed_capabilities=(),
        admitted_by="human:reviewer",
        policy_hash=HASH_B,
        reason="The requested capability is not approved.",
    )

    assert admit_task_proposal(proposal, denied_scope, capability).decision == "blocked"
    assert admit_task_proposal(proposal, scope_gate, denied_capability).decision == "blocked"


def test_wildcards_and_parent_traversal_are_rejected_at_scope_boundary() -> None:
    gap = make_gap()
    with pytest.raises(ValueError, match="wildcard"):
        opportunity_from_gap(
            gap,
            title="Bad scope",
            rationale="Bad scope",
            scope_targets=("*",),
        )

    with pytest.raises(ValueError, match="parent traversal"):
        opportunity_from_gap(
            gap,
            title="Bad scope",
            rationale="Bad scope",
            scope_targets=("project/../outside",),
        )


def test_admission_result_rejects_inconsistent_dispatch_claims() -> None:
    with pytest.raises(ValueError, match="dispatch_allowed"):
        AdmissionResult(
            proposal_hash=HASH_A,
            scope_decision_hash=None,
            capability_decision_hash=None,
            decision="proposal_only",
            reasons=("uncertain_source",),
            source_ready=False,
            scope_approved=False,
            capability_admitted=False,
            dispatch_allowed=True,
        )

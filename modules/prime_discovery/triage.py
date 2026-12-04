"""Pure Layer 9 triage and admission helpers.

The functions in this module only construct immutable objects and evaluate
explicit decisions.  They never touch the filesystem, queue, process table,
network, or runtime control plane.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from modules.prime_contracts.canonical import canonical_hash, require_id, require_text

from .models import (
    AdmissionResult,
    CapabilityAdmission,
    Gap,
    Opportunity,
    ScopeGateDecision,
    SourceRef,
    TaskProposal,
)


def _bounded_values(values: Iterable[str], label: str) -> tuple[str, ...]:
    if isinstance(values, (str, bytes)):
        raise ValueError(f"{label} must be a bounded iterable of strings")
    try:
        result = tuple(values)
    except TypeError as exc:
        raise ValueError(f"{label} must be a bounded iterable of strings") from exc
    if len(result) > 4096:
        raise ValueError(f"{label} is too large")
    if any(not isinstance(value, str) or not value.strip() or "\x00" in value for value in result):
        raise ValueError(f"{label} must contain bounded non-empty strings")
    if len(set(result)) != len(result):
        raise ValueError(f"{label} must not contain duplicates")
    return result


def _bounded_scope_values(values: Iterable[str], label: str) -> tuple[str, ...]:
    result = _bounded_values(values, label)
    for value in result:
        if value in {"*", "all", "global"}:
            raise ValueError(f"{label} contains a wildcard scope")
        if value.startswith("/") or "\\" in value:
            raise ValueError(f"{label} contains an absolute or platform-ambiguous path")
        if any(part == ".." for part in value.split("/")):
            raise ValueError(f"{label} contains parent traversal")
    return result


def _dedupe_reasons(reasons: Iterable[str]) -> tuple[str, ...]:
    result: list[str] = []
    for reason in reasons:
        if reason not in result:
            result.append(reason)
    return tuple(result)


def _default_opportunity_id(gap: Gap) -> str:
    return f"opp-{gap.gap_hash[:24]}"


def _default_proposal_id(opportunity: Opportunity) -> str:
    return f"task-{opportunity.opportunity_hash[:24]}"


def opportunity_from_gap(
    gap: Gap,
    *,
    opportunity_id: str | None = None,
    title: str,
    rationale: str,
    scope_targets: Iterable[str] | None = None,
    requested_capabilities: Iterable[str] = (),
    expected_artifacts: Iterable[str] = (),
    non_goals: Iterable[str] = (),
) -> Opportunity:
    """Create an opportunity without converting it into executable work.

    The opportunity may narrow a gap's scope, but it may never broaden it.
    The source references and triage metrics are copied from the gap and are
    therefore part of the deterministic opportunity hash.
    """

    if not isinstance(gap, Gap):
        raise TypeError("gap must be a Gap")
    if gap.status in {"resolved", "rejected"}:
        raise ValueError(f"cannot triage a {gap.status} gap")
    requested_scope = gap.scope_targets if scope_targets is None else _bounded_scope_values(scope_targets, "scope_targets")
    if not set(requested_scope).issubset(set(gap.scope_targets)):
        raise ValueError("opportunity scope would expand the Gap scope")
    capabilities = _bounded_values(requested_capabilities, "requested_capabilities")
    artifacts = _bounded_values(expected_artifacts, "expected_artifacts")
    goals = _bounded_values(non_goals, "non_goals")
    return Opportunity(
        opportunity_id=_default_opportunity_id(gap) if opportunity_id is None else require_id(opportunity_id, "opportunity_id"),
        gap_id=gap.gap_id,
        gap_hash=gap.gap_hash,
        title=require_text(title, "title", max_length=4096),
        rationale=require_text(rationale, "rationale", max_length=4096),
        source_refs=gap.source_refs,
        scope_targets=requested_scope,
        requested_capabilities=capabilities,
        expected_artifacts=artifacts,
        non_goals=goals,
        importance=gap.importance,
        unblock_value=gap.unblock_value,
        uncertainty=gap.uncertainty,
    )


def task_proposal_from_opportunity(
    opportunity: Opportunity,
    *,
    objective: str,
    acceptance_criteria: Iterable[str],
    proposal_id: str | None = None,
    scope_targets: Iterable[str] | None = None,
    requested_capabilities: Iterable[str] | None = None,
    non_goals: Iterable[str] | None = None,
    expected_artifacts: Iterable[str] | None = None,
) -> TaskProposal:
    """Explicitly turn an opportunity into a bounded TaskProposal.

    This function still does not admit or dispatch the task.  It requires an
    explicit objective and acceptance criteria, and it rejects any attempt to
    widen the opportunity's scope or capability request.
    """

    if not isinstance(opportunity, Opportunity):
        raise TypeError("opportunity must be an Opportunity")
    requested_scope = opportunity.scope_targets if scope_targets is None else _bounded_scope_values(scope_targets, "scope_targets")
    if not set(requested_scope).issubset(set(opportunity.scope_targets)):
        raise ValueError("TaskProposal scope would expand the Opportunity scope")
    capabilities = (
        opportunity.requested_capabilities
        if requested_capabilities is None
        else _bounded_values(requested_capabilities, "requested_capabilities")
    )
    if not set(capabilities).issubset(set(opportunity.requested_capabilities)):
        raise ValueError("TaskProposal capabilities would expand the Opportunity request")
    goals = opportunity.non_goals if non_goals is None else _bounded_values(non_goals, "non_goals")
    artifacts = opportunity.expected_artifacts if expected_artifacts is None else _bounded_values(expected_artifacts, "expected_artifacts")
    criteria = _bounded_values(acceptance_criteria, "acceptance_criteria")
    if not criteria:
        raise ValueError("TaskProposal requires explicit acceptance criteria")
    return TaskProposal(
        proposal_id=_default_proposal_id(opportunity) if proposal_id is None else require_id(proposal_id, "proposal_id"),
        opportunity_id=opportunity.opportunity_id,
        opportunity_hash=opportunity.opportunity_hash,
        gap_id=opportunity.gap_id,
        objective=require_text(objective, "objective", max_length=4096),
        source_refs=opportunity.source_refs,
        scope_targets=requested_scope,
        requested_capabilities=capabilities,
        non_goals=goals,
        acceptance_criteria=criteria,
        expected_artifacts=artifacts,
        importance=opportunity.importance,
        unblock_value=opportunity.unblock_value,
        uncertainty=opportunity.uncertainty,
    )


@dataclass(frozen=True)
class TriageResult:
    """Visible intermediate result of the Gap → Opportunity → Proposal chain."""

    gap_hash: str
    opportunity: Opportunity
    task_proposal: TaskProposal | None
    disposition: str
    reasons: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.gap_hash != self.opportunity.gap_hash:
            raise ValueError("TriageResult is not bound to the opportunity's Gap")
        if self.task_proposal is not None:
            if self.task_proposal.opportunity_hash != self.opportunity.opportunity_hash:
                raise ValueError("TriageResult is not bound to the opportunity")
        if self.disposition not in {"opportunity_only", "proposal_only"}:
            raise ValueError(f"unknown triage disposition: {self.disposition}")
        if self.disposition == "proposal_only" and self.task_proposal is None:
            raise ValueError("proposal_only triage requires a TaskProposal")
        object.__setattr__(self, "reasons", _bounded_values(self.reasons, "reasons"))

    @property
    def proposal(self) -> TaskProposal | None:
        return self.task_proposal

    @property
    def dispatchable(self) -> bool:
        return False

    @property
    def triage_hash(self) -> str:
        return canonical_hash(self.to_dict(include_hash=False))

    def to_dict(self, *, include_hash: bool = True) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema": "prime-discovery-triage-result.v1",
            "gap_hash": self.gap_hash,
            "opportunity": self.opportunity.to_dict(),
            "task_proposal": None if self.task_proposal is None else self.task_proposal.to_dict(),
            "disposition": self.disposition,
            "reasons": list(self.reasons),
        }
        if include_hash:
            result["triage_hash"] = self.triage_hash
        return result


def _triage_reasons(gap: Gap) -> tuple[str, ...]:
    reasons: list[str] = []
    if not gap.source_refs:
        reasons.append("missing_source_evidence")
    for source in gap.source_refs:
        if source.state != "verified":
            reasons.append("uncertain_source")
        if source.snapshot_hash is None:
            reasons.append("missing_snapshot_hash")
        if not source.provenance_complete:
            reasons.append("missing_provenance")
        if source.uncertainty > 0.0:
            reasons.append("uncertain_source")
    if gap.uncertainty > 0.0:
        reasons.append("uncertain_gap")
    return _dedupe_reasons(reasons)


def triage_gap(
    gap: Gap,
    *,
    title: str,
    rationale: str,
    make_task_proposal: bool = False,
    opportunity_id: str | None = None,
    proposal_id: str | None = None,
    objective: str | None = None,
    acceptance_criteria: Iterable[str] = (),
    scope_targets: Iterable[str] | None = None,
    requested_capabilities: Iterable[str] = (),
    expected_artifacts: Iterable[str] = (),
    non_goals: Iterable[str] = (),
) -> TriageResult:
    """Triage a Gap into visible intermediate objects.

    ``make_task_proposal`` is opt-in and only creates a proposal.  It does not
    accept a scope gate, issue a capability grant, or make anything
    dispatchable.  Those decisions must be supplied separately to
    :func:`admit_task_proposal`.
    """

    if not isinstance(gap, Gap):
        raise TypeError("gap must be a Gap")
    opportunity = opportunity_from_gap(
        gap,
        opportunity_id=opportunity_id,
        title=title,
        rationale=rationale,
        scope_targets=scope_targets,
        requested_capabilities=requested_capabilities,
        expected_artifacts=expected_artifacts,
        non_goals=non_goals,
    )
    proposal: TaskProposal | None = None
    if make_task_proposal:
        if objective is None:
            raise ValueError("explicit TaskProposal creation requires an objective")
        proposal = task_proposal_from_opportunity(
            opportunity,
            proposal_id=proposal_id,
            objective=objective,
            acceptance_criteria=acceptance_criteria,
        )
    return TriageResult(
        gap_hash=gap.gap_hash,
        opportunity=opportunity,
        task_proposal=proposal,
        disposition="proposal_only" if proposal is not None else "opportunity_only",
        reasons=_triage_reasons(gap),
    )


def _append_reason(reasons: list[str], reason: str) -> None:
    if reason not in reasons:
        reasons.append(reason)


def admit_task_proposal(
    proposal: TaskProposal,
    scope_gate: ScopeGateDecision | None,
    capability_admission: CapabilityAdmission | None,
) -> AdmissionResult:
    """Evaluate explicit admission decisions without dispatching anything.

    A successful result means only that a later control-plane layer may
    consider the proposal.  This function does not create a queue item,
    dispatch intent, process, or run.  Source uncertainty always wins over
    gate approvals and yields ``proposal_only``.
    """

    if not isinstance(proposal, TaskProposal):
        raise TypeError("proposal must be a TaskProposal")
    reasons: list[str] = []
    source_ready = proposal.source_ready
    if not proposal.source_refs:
        _append_reason(reasons, "missing_source_evidence")
    for source in proposal.source_refs:
        if source.state != "verified" or source.uncertainty > 0.0:
            _append_reason(reasons, "uncertain_source")
        if source.snapshot_hash is None:
            _append_reason(reasons, "missing_snapshot_hash")
        if not source.provenance_complete:
            _append_reason(reasons, "missing_provenance")
    if proposal.uncertainty > 0.0:
        _append_reason(reasons, "uncertain_proposal")

    scope_approved = False
    scope_decision_hash: str | None = None
    if scope_gate is None:
        _append_reason(reasons, "scope_gate_missing")
    elif not isinstance(scope_gate, ScopeGateDecision):
        _append_reason(reasons, "scope_gate_invalid")
    else:
        scope_decision_hash = scope_gate.decision_hash
        if scope_gate.proposal_hash != proposal.proposal_hash:
            _append_reason(reasons, "scope_gate_proposal_mismatch")
        elif not scope_gate.approved:
            _append_reason(reasons, "scope_not_approved")
        elif not proposal.scope_targets:
            _append_reason(reasons, "scope_empty")
        elif not set(proposal.scope_targets).issubset(set(scope_gate.allowed_scope)):
            _append_reason(reasons, "scope_not_contained")
        else:
            scope_approved = True

    capability_admitted = False
    capability_decision_hash: str | None = None
    if capability_admission is None:
        _append_reason(reasons, "capability_admission_missing")
    elif not isinstance(capability_admission, CapabilityAdmission):
        _append_reason(reasons, "capability_admission_invalid")
    else:
        capability_decision_hash = capability_admission.decision_hash
        if capability_admission.proposal_hash != proposal.proposal_hash:
            _append_reason(reasons, "capability_proposal_mismatch")
        elif not capability_admission.admitted:
            _append_reason(reasons, "capability_not_admitted")
        elif not set(proposal.requested_capabilities).issubset(set(capability_admission.allowed_capabilities)):
            _append_reason(reasons, "capability_not_contained")
        else:
            capability_admitted = True

    if source_ready and not reasons:
        decision = "admitted"
    elif not source_ready:
        decision = "proposal_only"
    else:
        decision = "blocked"
    return AdmissionResult(
        proposal_hash=proposal.proposal_hash,
        scope_decision_hash=scope_decision_hash,
        capability_decision_hash=capability_decision_hash,
        decision=decision,
        reasons=tuple(reasons),
        source_ready=source_ready,
        scope_approved=scope_approved,
        capability_admitted=capability_admitted,
        dispatch_allowed=decision == "admitted",
    )


evaluate_admission = admit_task_proposal

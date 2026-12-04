"""Optimismus Prime Layer 9: bounded, non-autonomous discovery contracts."""

from .models import (
    ADMISSION_DECISIONS,
    GAP_STATUSES,
    GAP_TYPES,
    SOURCE_STATES,
    AdmissionResult,
    CapabilityAdmission,
    Gap,
    Opportunity,
    ScopeGateDecision,
    SourceRef,
    TaskProposal,
)
from .triage import (
    TriageResult,
    admit_task_proposal,
    evaluate_admission,
    opportunity_from_gap,
    task_proposal_from_opportunity,
    triage_gap,
)

__all__ = [
    "ADMISSION_DECISIONS",
    "GAP_STATUSES",
    "GAP_TYPES",
    "SOURCE_STATES",
    "AdmissionResult",
    "CapabilityAdmission",
    "Gap",
    "Opportunity",
    "ScopeGateDecision",
    "SourceRef",
    "TaskProposal",
    "TriageResult",
    "admit_task_proposal",
    "evaluate_admission",
    "opportunity_from_gap",
    "task_proposal_from_opportunity",
    "triage_gap",
]

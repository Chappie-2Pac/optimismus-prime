from __future__ import annotations

import pytest

from modules.prime_worker_admission import (
    WorkerAdmission,
    WorkerGrant,
    WorkerGrantTemplate,
    admit_worker,
)


HASH = "a" * 64


def grant() -> WorkerGrant:
    return WorkerGrant("grant-1", "worker-1", "mother-1", "verifier", ("read", "test"), {"turns": 5}, HASH, HASH)


def test_worker_admission_requires_identity_and_capability_boundaries() -> None:
    admitted = admit_worker(grant(), requested_capabilities=("read", "test"), worker_id="worker-1", active_worker_ids=(), parent_worker_id="mother-1")
    assert admitted.admitted
    assert admit_worker(grant(), requested_capabilities=("write",), worker_id="worker-1").state == "QUARANTINED"
    assert "grant_violation" in admit_worker(grant(), requested_capabilities=("write",), worker_id="worker-1").reasons


def test_worker_recursion_and_identity_conflict_quarantine() -> None:
    recursive = admit_worker(grant(), requested_capabilities=("read",), worker_id="worker-1", parent_worker_id="worker-1")
    assert recursive.state == "QUARANTINED"
    assert "worker_recursion" in recursive.reasons
    conflict = admit_worker(grant(), requested_capabilities=("read",), worker_id="worker-2", active_worker_ids=("worker-2",))
    assert conflict.state == "QUARANTINED"
    assert "identity_conflict" in conflict.reasons


def test_grant_and_admission_are_hash_bound_replayable_objects() -> None:
    template = WorkerGrantTemplate("grant-1", "worker-1", "mother-1", "tester", ("read",), {"turns": 2}, HASH)
    sealed = template.bind(HASH)
    restored_grant = WorkerGrant.from_mapping(sealed.to_dict())
    admission = admit_worker(restored_grant, requested_capabilities=("read",), worker_id="worker-1")
    restored_admission = WorkerAdmission.from_mapping(admission.to_dict())
    assert restored_grant.grant_hash == sealed.grant_hash
    assert restored_admission.admission_hash == admission.admission_hash
    assert restored_admission.identity_hash == sealed.identity_hash


def test_invalid_budget_and_self_parent_are_rejected_before_admission() -> None:
    with pytest.raises(ValueError, match="usable capacity"):
        WorkerGrantTemplate("grant-1", "worker-1", "mother-1", "tester", ("read",), {"turns": 0}, HASH)
    with pytest.raises(ValueError, match="recursion"):
        WorkerGrantTemplate("grant-1", "worker-1", "worker-1", "tester", ("read",), {"turns": 1}, HASH)

from __future__ import annotations

import json
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import tempfile
import textwrap

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "mother_control_plane" / "fixtures" / "p0_single_card.json"
sys.path.insert(0, str(ROOT / "modules" / "mother-control-plane"))
import control_plane  # noqa: E402


def test_real_child_sigkill_rolls_back_and_recovery_replays_once() -> None:
    spec = json.loads(FIXTURE.read_text(encoding="utf-8"))
    child = textwrap.dedent(
        """
        import json, os, signal, sys
        sys.path.insert(0, sys.argv[3] + "/modules/mother-control-plane")
        from control_plane import ControlPlane
        from fault_injection import FaultPlan

        class FatalPlan(FaultPlan):
            def trip(self, commit_point, hook):
                if self.target == f"{commit_point}.{hook}":
                    os.kill(os.getpid(), signal.SIGKILL)
                return super().trip(commit_point, hook)

        db_path, spec_json, root = sys.argv[1:4]
        with ControlPlane(db_path, fault_plan=FatalPlan(target="C6.after_replace")) as cp:
            cp.run_p0(json.loads(spec_json))
        """
    )
    with tempfile.TemporaryDirectory(prefix="prime-l4-sigkill-") as temp:
        db_path = str(Path(temp) / "control.sqlite")
        result = subprocess.run(
            [sys.executable, "-c", child, db_path, json.dumps(spec), str(ROOT)],
            cwd=ROOT,
            check=False,
        )
        assert result.returncode == -signal.SIGKILL
        with control_plane.ControlPlane(db_path) as cp:
            recovered = cp.recover(spec["run_id"], spec)
            assert recovered["run"]["state"] == "VERIFYING"
            assert recovered["cards"][0]["state"] == "SUBMITTED"
            assert cp.verify_event_chain(spec["run_id"])
            replayed = cp.recover(spec["run_id"], spec)
            assert len(replayed["events"]) == len(recovered["events"])
            assert cp.executor.spawn_count(f"dispatch-attempt-{spec['card_id']}-001") == 1


def test_legacy_schema_is_rejected_before_runtime_use(tmp_path: Path) -> None:
    legacy = tmp_path / "legacy.sqlite"
    connection = sqlite3.connect(legacy)
    try:
        connection.executescript(
            """
            CREATE TABLE events (event_id TEXT PRIMARY KEY, event_no INTEGER NOT NULL,
                run_id TEXT NOT NULL, payload_json TEXT NOT NULL);
            CREATE TABLE transactions (transaction_id TEXT PRIMARY KEY, run_id TEXT NOT NULL);
            """
        )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(control_plane.ControlPlaneError, match="schema_migration_required"):
        control_plane.ControlPlane(legacy)

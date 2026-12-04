"""End-to-end tests for the real Packages 1–2 P0 dispatch bridge."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import sqlite3
import tempfile
import time
import unittest

from modules.p0_dispatch.runtime import P0Dispatcher, ProvenanceDrift, _boot_id, _proc_parent, _proc_starttime
from control_plane import ControlPlane


ROOT = Path(__file__).resolve().parents[1]
def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class P0DispatchBridgeTests(unittest.TestCase):
    def setUp(self) -> None:
        (ROOT / "runtime" / "runs").mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix="p0-dispatch-test-", dir=str(ROOT / "runtime" / "runs"))
        self.run = Path(self.temp.name)
        self.processes: list[int] = []
        self.card_id = "card-p0-e2e-001"
        self._write_fixture()

    def tearDown(self) -> None:
        for pid in self.processes:
            parent = _proc_parent(pid)
            try:
                os.killpg(os.getpgid(pid), signal.SIGTERM)
            except ProcessLookupError:
                pass
            time.sleep(0.05)
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            if parent and parent != os.getpid():
                try:
                    os.kill(parent, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        self.temp.cleanup()

    def _write_fixture(self, *, behavior: str = "ack") -> None:
        values = {
            "queue": {
                "schema": 1,
                "updated": "2026-11-28T00:00:00Z",
                "tasks": [{"id": self.card_id, "status": "READY", "title": "P0 single-card dispatch"}],
            },
            "plan": {"plan_id": "plan-p0-e2e", "plan_version": "p0-e2e.v1", "card_id": self.card_id},
            "policy": {"max_workers": 1, "acceptance_enabled": False, "allow_following_card": False, "network": "none"},
            "input_snapshot": {"source": "p0-e2e", "value": "stable"},
        }
        paths: dict[str, Path] = {}
        for name, value in values.items():
            path = self.run / ("QUEUE.json" if name == "queue" else f"{name}.json")
            path.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
            paths[name] = path
        spec = {
            "schema": "prime-p0-dispatch.v1",
            "project_id": "p0-e2e-project",
            "run_id": self.run.name,
            "card_id": self.card_id,
            "goal_id": "goal-p0-e2e",
            "plan_id": "plan-p0-e2e",
            "plan_version": "p0-e2e.v1",
            "paths": {name: str(path.name) for name, path in paths.items()},
            "provenance": {name: {"sha256": digest(path)} for name, path in paths.items()},
            "worker": {"ack_timeout_seconds": 2, "hold_seconds": 30, "behavior": behavior},
            "non_goals": ["ACCEPTED", "DONE", "next card"],
        }
        (self.run / "p0_dispatch.json").write_text(json.dumps(spec, sort_keys=True) + "\n", encoding="utf-8")

        # The direct API tests emulate the parent Prime writer lease.  The
        # shell integration test creates the same metadata through Prime.
        self.lease = {
            "schema_version": 1,
            "token": "p0-test-token-0123456789abcdef",
            "pid": os.getpid(),
            "starttime": _proc_starttime(os.getpid()),
            "boot_id": _boot_id(),
            "run_dir": str(self.run),
            "role": "p0-test",
            "expires_at_epoch": int(time.time()) + 300,
        }

    def dispatcher(self) -> P0Dispatcher:
        return P0Dispatcher(
            self.run,
            project_root=ROOT,
            supervisor_lease=self.lease,
        )

    def test_continue_starts_one_real_worker_and_reaches_running(self) -> None:
        result = self.dispatcher().dispatch_once()
        self.processes.append(int(result["worker_pid"]))

        self.assertEqual("RUNNING", result["dispatch_status"])
        self.assertEqual("EXECUTOR_ACKED", result["ack_status"])
        self.assertEqual("RUNNING", result["dispatch_state"])
        self.assertEqual("RUNNING", result["attempt_state"])
        self.assertEqual("IN_PROGRESS", result["card_state"])
        self.assertEqual("RUNNING", result["run_state"])
        self.assertEqual(1, result["spawn_count"])
        self.assertGreater(int(result["worker_pid"]), 0)
        self.assertTrue(Path(f"/proc/{result['worker_pid']}").exists())

        db = sqlite3.connect(self.run / "p0-control.sqlite")
        dispatch = db.execute("SELECT state,pid,process_starttime,boot_id,command_hash,executor_kind,idempotency_key FROM dispatches").fetchone()
        self.assertEqual("RUNNING", dispatch[0])
        self.assertEqual(int(result["worker_pid"]), dispatch[1])
        self.assertTrue(dispatch[2] and dispatch[3] and dispatch[4])
        self.assertEqual("process", dispatch[5])
        self.assertEqual(
            f"idempotency:{self.run.name}:p0-e2e.v1:{self.card_id}:1",
            dispatch[6],
        )
        self.assertEqual(1, db.execute("SELECT COUNT(*) FROM dispatches").fetchone()[0])
        self.assertEqual(1, db.execute("SELECT COUNT(*) FROM cards WHERE state='IN_PROGRESS'").fetchone()[0])
        self.assertEqual(0, db.execute("SELECT COUNT(*) FROM acceptance_txns WHERE state='COMMITTED'").fetchone()[0])

    def test_clean_p0_fixture_is_imported_once_as_ready(self) -> None:
        fixture = ROOT / "tests" / "mother_control_plane" / "fixtures" / "p0_dispatch"
        source = json.loads((fixture / "p0_dispatch.json").read_text(encoding="utf-8"))
        spec = {
            **source,
            "mode": "card",
            "queue_hash": source["provenance"]["queue"]["sha256"],
            "policy_hash": source["provenance"]["policy"]["sha256"],
            "card_hash": "p0-fixture-card-hash",
            "capability_set_hash": "p0-fixture-capability-hash",
            "input_snapshot_hash": source["provenance"]["input_snapshot"]["sha256"],
            "context_pack_hash": source["provenance"]["plan"]["sha256"],
            "command_hash": "p0-fixture-command-hash",
            "title": "P0 single-card dispatch fixture",
            "objective": "import exactly one READY card",
            "dependencies": [],
            "postconditions": ["EXECUTOR_ACKED", "RUNNING"],
            "budget": {"attempts": 1, "walltime_seconds": 30},
            "next_action": {"action": "stop_p0", "reason": "running-boundary"},
        }
        db_path = Path(self.temp.name) / "fixture-control.sqlite"
        with ControlPlane(db_path) as cp:
            cp.create_project(spec)
            cp._ensure_run_and_card(spec)
            snapshot = cp.snapshot(spec["run_id"])
            self.assertEqual("READY", snapshot["cards"][0]["state"])
            self.assertEqual(1, snapshot["counts"]["cards"])
            self.assertEqual(1, snapshot["counts"]["runs"])

    def test_second_continue_is_idempotent_and_does_not_spawn(self) -> None:
        first = self.dispatcher().dispatch_once()
        self.processes.append(int(first["worker_pid"]))
        second = self.dispatcher().dispatch_once()

        self.assertEqual("IDEMPOTENT_REPLAY", second["dispatch_status"])
        self.assertEqual(first["dispatch_id"], second["dispatch_id"])
        self.assertEqual(first["worker_pid"], second["worker_pid"])
        self.assertEqual(1, second["spawn_count"])
        db = sqlite3.connect(self.run / "p0-control.sqlite")
        self.assertEqual(1, db.execute("SELECT COUNT(*) FROM dispatches").fetchone()[0])
        self.assertEqual(1, db.execute("SELECT COUNT(*) FROM events WHERE event_type='EXECUTOR_ACKED'").fetchone()[0])

    def test_queue_drift_blocks_before_spawn(self) -> None:
        queue = self.run / "QUEUE.json"
        queue.write_text(queue.read_text(encoding="utf-8") + "\n", encoding="utf-8")

        with self.assertRaises(ProvenanceDrift) as caught:
            self.dispatcher().dispatch_once()

        self.assertEqual("provenance_drift", caught.exception.code)
        self.assertFalse((self.run / "p0-control.sqlite").exists())
        self.assertFalse((self.run / "p0-sandbox").exists())

    def test_queue_drift_after_c3_quarantines_before_spawn(self) -> None:
        dispatcher = self.dispatcher()
        original_revalidation = dispatcher._revalidate_provenance

        def drift_then_revalidate(spec, paths):
            queue = self.run / "QUEUE.json"
            queue.write_text(queue.read_text(encoding="utf-8") + "\n", encoding="utf-8")
            return original_revalidation(spec, paths)

        # C0-C3 finish first; the injected change is made at the exact
        # revalidation boundary immediately before ProcessExecutor.spawn().
        dispatcher._revalidate_provenance = drift_then_revalidate
        result = dispatcher.dispatch_once()

        self.assertEqual("PROVENANCE_DRIFT", result["dispatch_status"])
        self.assertEqual("BLOCKED", result["dispatch_state"])
        self.assertEqual(0, result["spawn_count"])
        self.assertFalse((self.run / "p0-sandbox").exists())
        db = sqlite3.connect(self.run / "p0-control.sqlite")
        self.assertEqual("BLOCKED", db.execute("SELECT state FROM dispatches").fetchone()[0])
        self.assertEqual(1, db.execute("SELECT COUNT(*) FROM events WHERE event_type='DISPATCH_UNCONFIRMED'").fetchone()[0])

    def test_missing_ack_is_quarantined_without_retry(self) -> None:
        self._write_fixture(behavior="no_ack")
        result = self.dispatcher().dispatch_once()

        self.assertEqual("DISPATCH_UNCONFIRMED", result["dispatch_status"])
        self.assertEqual("BLOCKED", result["dispatch_state"])
        db = sqlite3.connect(self.run / "p0-control.sqlite")
        self.assertEqual("BLOCKED", db.execute("SELECT state FROM dispatches").fetchone()[0])
        self.assertEqual("BLOCKED", db.execute("SELECT state FROM runs").fetchone()[0])
        self.assertEqual(1, db.execute("SELECT COUNT(*) FROM dispatches").fetchone()[0])
        self.assertEqual(1, db.execute("SELECT COUNT(*) FROM events WHERE event_type='DISPATCH_UNCONFIRMED'").fetchone()[0])


if __name__ == "__main__":
    unittest.main()

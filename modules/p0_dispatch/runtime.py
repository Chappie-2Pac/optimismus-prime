"""Real single-card P0 dispatch bridge.

The existing ``mother-control-plane`` module remains the state machine and
SQLite authority.  This adapter supplies the one capability it intentionally
did not contain: a real, bounded process launcher.  The order is important:

    C0/C1/C2/C3 SQLite commits
    -> process spawn (outside a SQLite transaction)
    -> worker Ack validation
    -> C4/C5 SQLite commits

This module stops at ``RUNNING``.  It does not select a following card and it
does not enter the receipt, review, acceptance, or ``DONE`` paths.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Any, Mapping


MODULE_ROOT = Path(__file__).resolve().parents[1]
CONTROL_ROOT = MODULE_ROOT / "mother-control-plane"
if str(CONTROL_ROOT) not in sys.path:
    sys.path.insert(0, str(CONTROL_ROOT))

from control_plane import (  # noqa: E402
    ControlPlane,
    EvidenceError,
    StateConflict,
    canonical_hash,
    canonical_json,
)


SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class P0DispatchError(RuntimeError):
    """A fail-closed P0 dispatcher error with a stable machine code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class ProvenanceDrift(P0DispatchError):
    def __init__(self, path: Path, expected: str, actual: str):
        super().__init__(
            "provenance_drift",
            f"{path}: expected {expected}, observed {actual}",
        )
        self.path = path
        self.expected = expected
        self.actual = actual


class WallClock:
    """Wall clock required for a real lease and Ack deadline."""

    def now(self) -> str:
        return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")

    def epoch(self) -> int:
        return int(time.time())


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise P0DispatchError("provenance_unreadable", f"cannot read {path}: {exc}") from exc
    return digest.hexdigest()


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise P0DispatchError("invalid_provenance", f"cannot read JSON {path}: {exc}") from exc


def _atomic_json(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary_path = Path(temporary)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_path, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temporary_path.unlink(missing_ok=True)


def _proc_starttime(pid: int) -> str:
    try:
        text = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        closing = text.rfind(")")
        fields = text[closing + 2 :].split()
        # The suffix starts at field 3 (state); field 22 is index 19.
        return fields[19]
    except (OSError, IndexError, ValueError) as exc:
        raise P0DispatchError("process_identity_unavailable", f"cannot read starttime for pid {pid}: {exc}") from exc


def _boot_id() -> str:
    try:
        value = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    except OSError as exc:
        raise P0DispatchError("process_identity_unavailable", f"cannot read boot id: {exc}") from exc
    if not value:
        raise P0DispatchError("process_identity_unavailable", "kernel boot id is empty")
    return value


def _process_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return Path(f"/proc/{pid}").exists()


def _proc_parent(pid: int) -> int | None:
    try:
        text = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        closing = text.rfind(")")
        fields = text[closing + 2 :].split()
        # The suffix starts at field 3 (state); ppid is field 4, index 1.
        return int(fields[1])
    except (OSError, IndexError, ValueError):
        return None


def _proc_descendants(root_pid: int) -> list[int]:
    """Return the current child tree of a launcher without trusting names."""

    children: dict[int, list[int]] = {}
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        parent = _proc_parent(pid)
        if parent is not None:
            children.setdefault(parent, []).append(pid)
    result: list[int] = []
    pending = list(children.get(root_pid, []))
    while pending:
        pid = pending.pop()
        result.append(pid)
        pending.extend(children.get(pid, []))
    return result


@dataclass(frozen=True)
class ProcessIdentity:
    pid: int
    starttime: str
    boot_id: str
    pidfd_ref: str
    cgroup_ref: str
    run_token: str
    fencing_epoch: int
    command_hash: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "starttime": self.starttime,
            "boot_id": self.boot_id,
            "pidfd_ref": self.pidfd_ref,
            "cgroup_ref": self.cgroup_ref,
            "run_token": self.run_token,
            "fencing_epoch": self.fencing_epoch,
            "command_hash": self.command_hash,
        }


class ProcessExecutor:
    """Exactly-one process executor for a single P0 dispatch.

    Bubblewrap supplies a private network namespace and makes the host root
    read-only.  Only the per-dispatch sandbox is rebound writable.  The
    worker's Ack is the authority for the process identity; the launcher never
    trusts a PID alone.
    """

    def __init__(
        self,
        *,
        worker_script: Path,
        sandbox: Path,
        ack_path: Path,
        ack_timeout: float,
        hold_seconds: float,
        behavior: str = "ack",
        use_bwrap: bool = True,
    ) -> None:
        if os.geteuid() == 0:
            raise P0DispatchError("unprivileged_required", "refusing to launch the P0 worker as root")
        self.worker_script = worker_script.resolve()
        self.sandbox = sandbox.resolve()
        self.ack_path = ack_path.resolve()
        self.ack_timeout = max(0.1, float(ack_timeout))
        self.hold_seconds = float(hold_seconds)
        self.behavior = behavior
        self.use_bwrap = bool(use_bwrap)
        if not self.use_bwrap and os.environ.get("PRIME_ALLOW_UNSANDBOXED_TESTS") != "1":
            raise P0DispatchError(
                "sandbox_required",
                "refusing an unsandboxed worker; set PRIME_ALLOW_UNSANDBOXED_TESTS=1 only for an explicit test",
            )
        if self.use_bwrap and shutil.which("bwrap") is None:
            raise P0DispatchError("sandbox_unavailable", "bwrap is required for the P0 network/filesystem sandbox")
        self._processes: dict[str, subprocess.Popen[bytes]] = {}
        self.spawned: dict[str, ProcessIdentity] = {}
        self.acks: dict[str, dict[str, Any]] = {}
        self.spawn_requests: dict[str, int] = {}
        self.running: set[str] = set()

    @staticmethod
    def logical_command(
        *,
        worker_script: Path,
        ack_path: Path,
        dispatch_id: str,
        attempt_id: str,
        run_token: str,
        fencing_epoch: int,
        hold_seconds: float,
        behavior: str,
    ) -> list[str]:
        return [
            sys.executable,
            str(worker_script.resolve()),
            "--ack-path",
            str(ack_path.resolve()),
            "--dispatch-id",
            dispatch_id,
            "--attempt-id",
            attempt_id,
            "--run-token",
            run_token,
            "--fencing-epoch",
            str(fencing_epoch),
            "--hold-seconds",
            str(hold_seconds),
            "--behavior",
            behavior,
        ]

    @classmethod
    def command_hash_for(cls, **kwargs: Any) -> str:
        command = cls.logical_command(**kwargs)
        return canonical_hash({"argv": command, "network": "none", "filesystem": "sandbox-rw"})

    def _launch_command(self, logical: list[str]) -> list[str]:
        if not self.use_bwrap:
            return logical
        # The root view is read-only; the sandbox is mounted writable after
        # the root bind.  No --die-with-parent is used: the dispatcher is
        # allowed to exit after RUNNING while the acknowledged worker remains.
        command = [
            str(shutil.which("bwrap")),
            "--new-session",
            "--unshare-net",
            "--ro-bind",
            "/",
            "/",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
        ]
        worker_root = self.worker_script.parent.parent
        # Host user homes and runtime sockets are not worker input. Hide them
        # after the read-only root bind, then re-create and re-bind only the
        # project checkout that contains the allowlisted worker script. This
        # keeps the logical absolute command stable while preventing reads of
        # ~/.ssh, keyrings, model credentials, or host service sockets.
        if worker_root.is_relative_to(Path("/home")):
            command.extend(["--tmpfs", "/home"])
            relative_parts = worker_root.relative_to(Path("/home")).parts
            parent = Path("/home")
            for part in relative_parts[:-1]:
                parent /= part
                command.extend(["--dir", str(parent)])
            command.extend(["--ro-bind", str(worker_root), str(worker_root)])
        if worker_root.is_relative_to(Path("/dev")):
            # ``--dev /dev`` hides host paths below /dev (notably /dev/shm).
            # Re-expose the read-only worker project after that mount operation.
            command.extend(["--ro-bind", str(worker_root), str(worker_root)])
        command.extend(["--tmpfs", "/run"])
        command.extend([
            # ``--dev /dev`` replaces the host device tree, including
            # ``/dev/shm``.  Bind the writable sandbox after that operation;
            # otherwise sandboxes living below /dev/shm disappear inside the
            # namespace and ``--chdir`` fails before the worker can ACK.
            "--bind",
            str(self.sandbox),
            str(self.sandbox),
            "--chdir",
            str(self.sandbox),
            *logical,
        ])
        return command

    def spawn(
        self,
        *,
        dispatch_id: str,
        run_token: str,
        fencing_epoch: int,
        command_hash: str,
    ) -> ProcessIdentity:
        existing = self.spawned.get(dispatch_id)
        if existing is not None:
            if existing.run_token != run_token or existing.fencing_epoch != fencing_epoch or existing.command_hash != command_hash:
                raise P0DispatchError("executor_identity_conflict", f"identity conflict for {dispatch_id}")
            return existing
        if self.spawn_requests.get(dispatch_id, 0) >= 1:
            raise P0DispatchError("duplicate_spawn", f"second spawn refused for {dispatch_id}")
        self.sandbox.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.sandbox, 0o700)
        self.ack_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        logical = self.logical_command(
            worker_script=self.worker_script,
            ack_path=self.ack_path,
            dispatch_id=dispatch_id,
            attempt_id=dispatch_id.removeprefix("dispatch-"),
            run_token=run_token,
            fencing_epoch=fencing_epoch,
            hold_seconds=self.hold_seconds,
            behavior=self.behavior,
        )
        expected_hash = self.command_hash_for(
            worker_script=self.worker_script,
            ack_path=self.ack_path,
            dispatch_id=dispatch_id,
            attempt_id=dispatch_id.removeprefix("dispatch-"),
            run_token=run_token,
            fencing_epoch=fencing_epoch,
            hold_seconds=self.hold_seconds,
            behavior=self.behavior,
        )
        if expected_hash != command_hash:
            raise P0DispatchError("command_hash_mismatch", f"SQLite command hash does not match launch command for {dispatch_id}")
        try:
            self.ack_path.unlink(missing_ok=True)
        except OSError as exc:
            raise P0DispatchError("ack_path_unusable", f"cannot clear Ack path {self.ack_path}: {exc}") from exc
        log_path = self.sandbox / "worker.log"
        log_stream = log_path.open("ab")
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "LANG": "C.UTF-8",
            "PYTHONNOUSERSITE": "1",
            "HOME": str(self.sandbox),
            "P0_DISPATCH_SANDBOX": "1",
            "P0_NETWORK": "none",
            "P0_COMMAND_HASH": command_hash,
        }
        try:
            process = subprocess.Popen(
                self._launch_command(logical),
                cwd=self.sandbox,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=log_stream,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                close_fds=True,
            )
        except (OSError, ValueError) as exc:
            log_stream.close()
            raise P0DispatchError("spawn_failed", f"worker spawn failed: {exc}") from exc
        log_stream.close()
        self._processes[dispatch_id] = process
        self.spawn_requests[dispatch_id] = 1
        identity = ProcessIdentity(
            pid=process.pid,
            starttime=_proc_starttime(process.pid),
            boot_id=_boot_id(),
            pidfd_ref=f"/proc/{process.pid}",
            cgroup_ref=f"p0-dispatch/{dispatch_id}",
            run_token=run_token,
            fencing_epoch=fencing_epoch,
            command_hash=command_hash,
        )
        self.spawned[dispatch_id] = identity
        return identity

    def _ack_identity(self, dispatch_id: str, ack: Mapping[str, Any]) -> ProcessIdentity:
        fields = ("pid", "starttime", "boot_id", "command_hash", "run_token", "fencing_epoch")
        if any(field not in ack for field in fields):
            raise P0DispatchError("invalid_executor_ack", f"Ack for {dispatch_id} misses an identity field")
        identity = self.spawned[dispatch_id]
        actual = ProcessIdentity(
            pid=int(ack["pid"]),
            starttime=str(ack["starttime"]),
            boot_id=str(ack["boot_id"]),
            pidfd_ref=str(ack.get("pidfd_ref", f"/proc/{int(ack['pid'])}")),
            cgroup_ref=str(ack.get("cgroup_ref", f"p0-dispatch/{dispatch_id}")),
            run_token=str(ack["run_token"]),
            fencing_epoch=int(ack["fencing_epoch"]),
            command_hash=str(ack["command_hash"]),
        )
        if actual.run_token != identity.run_token or actual.fencing_epoch != identity.fencing_epoch or actual.command_hash != identity.command_hash:
            raise P0DispatchError("invalid_executor_ack", f"Ack identity fence mismatch for {dispatch_id}")
        same_launcher = actual.pid == identity.pid or _proc_parent(actual.pid) == identity.pid
        actual_starttime = _proc_starttime(actual.pid) if _process_alive(actual.pid) else None
        if not same_launcher or actual.starttime != actual_starttime or actual.boot_id != identity.boot_id or not _process_alive(actual.pid):
            raise P0DispatchError(
                "invalid_executor_ack",
                f"Ack process identity is not live for {dispatch_id} "
                f"(ack_pid={actual.pid},spawn_pid={identity.pid},"
                f"ack_ppid={_proc_parent(actual.pid)},"
                f"ack_start={actual.starttime},observed_start={actual_starttime},spawn_start={identity.starttime},"
                f"ack_boot={actual.boot_id},spawn_boot={identity.boot_id},"
                f"alive={_process_alive(actual.pid)})",
            )
        if int(ack.get("expires_at_epoch", 0)) <= int(time.time()):
            raise P0DispatchError("invalid_executor_ack", f"Ack expired for {dispatch_id}")
        return actual

    def wait_for_ack(self, dispatch_id: str) -> ProcessIdentity:
        deadline = time.monotonic() + self.ack_timeout
        while time.monotonic() < deadline:
            if self.ack_path.is_file():
                ack = _read_json(self.ack_path)
                expected_attempt = dispatch_id.removeprefix("dispatch-")
                if (
                    ack.get("dispatch_id") != dispatch_id
                    or ack.get("attempt_id") != expected_attempt
                    or ack.get("schema") != "prime-p0-executor-ack.v1"
                ):
                    raise P0DispatchError("invalid_executor_ack", f"Ack belongs to another dispatch: {dispatch_id}")
                identity = self._ack_identity(dispatch_id, ack)
                self.acks[dispatch_id] = dict(ack)
                self.spawned[dispatch_id] = identity
                return identity
            process = self._processes.get(dispatch_id)
            if process is not None and process.poll() is not None:
                break
            time.sleep(0.02)
        raise P0DispatchError("dispatch_unconfirmed", f"worker Ack timeout for {dispatch_id}")

    def acknowledge(self, dispatch_id: str, identity: ProcessIdentity) -> None:
        if self.spawned.get(dispatch_id) != identity or dispatch_id not in self.acks:
            raise P0DispatchError("invalid_executor_ack", f"unverified Ack for {dispatch_id}")
        if not _process_alive(identity.pid):
            raise P0DispatchError("dispatch_unconfirmed", f"worker exited before control-plane Ack for {dispatch_id}")

    def mark_running(self, dispatch_id: str, identity: ProcessIdentity) -> None:
        self.acknowledge(dispatch_id, identity)
        self.running.add(dispatch_id)

    def mark_exit(self, dispatch_id: str, identity: ProcessIdentity) -> int:
        self.acknowledge(dispatch_id, identity)
        self.running.discard(dispatch_id)
        return 0

    def identity_for(self, dispatch_id: str) -> ProcessIdentity | None:
        return self.spawned.get(dispatch_id)

    def derive_identity(self, **_: Any) -> ProcessIdentity:
        raise P0DispatchError("recovery_required", "a real process identity cannot be derived without a surviving worker")

    def adopt(self, dispatch_id: str, identity: ProcessIdentity) -> ProcessIdentity:
        self.spawned[dispatch_id] = identity
        self.acks.setdefault(dispatch_id, {"dispatch_id": dispatch_id})
        return identity

    def spawn_count(self, dispatch_id: str) -> int:
        return 1 if dispatch_id in self.spawned else 0

    def spawn_request_count(self, dispatch_id: str) -> int:
        return self.spawn_requests.get(dispatch_id, 0)

    def terminate(self, dispatch_id: str) -> None:
        process = self._processes.get(dispatch_id)
        identity = self.spawned.get(dispatch_id)
        launcher_pid = process.pid if process is not None else (identity.pid if identity is not None else 0)
        descendants = _proc_descendants(launcher_pid) if launcher_pid > 0 else []
        if identity is not None and identity.pid not in descendants and identity.pid != launcher_pid:
            descendants.append(identity.pid)
        for pid in descendants:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        if identity is not None and _process_alive(identity.pid):
            try:
                os.killpg(os.getpgid(identity.pid), signal.SIGTERM)
            except ProcessLookupError:
                pass
        if process is None or process.poll() is not None:
            return
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        try:
            process.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            for pid in descendants:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=1.0)


def _stable_lease(metadata: Mapping[str, Any]) -> dict[str, Any]:
    required = ("schema_version", "token", "pid", "starttime", "boot_id", "run_dir", "role", "expires_at_epoch")
    if any(key not in metadata for key in required):
        raise P0DispatchError("supervisor_lease_invalid", "writer lease metadata is incomplete")
    if int(metadata["schema_version"]) != 1:
        raise P0DispatchError("supervisor_lease_invalid", "unsupported writer lease schema")
    pid = int(metadata["pid"])
    if not _process_alive(pid) or _proc_starttime(pid) != str(metadata["starttime"]) or _boot_id() != str(metadata["boot_id"]):
        raise P0DispatchError("supervisor_lease_invalid", "writer lease owner identity is stale")
    if int(metadata["expires_at_epoch"]) <= int(time.time()):
        raise P0DispatchError("supervisor_lease_expired", "writer lease has expired")
    return {
        "schema_version": 1,
        "token": str(metadata["token"]),
        "pid": pid,
        "starttime": str(metadata["starttime"]),
        "boot_id": str(metadata["boot_id"]),
        "run_dir": str(Path(str(metadata["run_dir"])).resolve()),
        "role": str(metadata["role"]),
    }


class P0Dispatcher:
    """Admission, one real spawn, Ack, and RUNNING checkpoint."""

    def __init__(
        self,
        run_dir: str | Path,
        *,
        project_root: str | Path | None = None,
        worker_script: str | Path | None = None,
        clock: Any | None = None,
        supervisor_lease: Mapping[str, Any] | None = None,
        use_bwrap: bool = True,
    ) -> None:
        self.run_dir = Path(run_dir).resolve()
        self.project_root = Path(project_root).resolve() if project_root is not None else self.run_dir
        self.worker_script = Path(worker_script).resolve() if worker_script is not None else self.project_root / "scripts" / "prime_p0_worker.py"
        self.clock = clock or WallClock()
        self.supervisor_lease = dict(supervisor_lease) if supervisor_lease is not None else None
        self.use_bwrap = use_bwrap

    def _read_supervisor_lease(self) -> dict[str, Any]:
        if self.supervisor_lease is not None:
            lease = _stable_lease(self.supervisor_lease)
            if lease["run_dir"] != str(self.run_dir):
                raise P0DispatchError("supervisor_lease_invalid", "writer lease belongs to another run")
            return lease
        path = self.run_dir / "writer" / "active.d" / "owner.json"
        metadata = _read_json(path)
        token = os.environ.get("PRIME_WRITER_TOKEN", "")
        if token == "" or token != str(metadata.get("token", "")):
            raise P0DispatchError("supervisor_lease_invalid", "dispatcher is not running under the Prime writer lease")
        lease = _stable_lease(metadata)
        if lease["run_dir"] != str(self.run_dir):
            raise P0DispatchError("supervisor_lease_invalid", "writer lease belongs to another run")
        return lease

    def _path(self, raw: Mapping[str, Any], name: str) -> Path:
        paths = raw.get("paths", {})
        value = raw.get(f"{name}_path", paths.get(name))
        if not isinstance(value, str) or not value:
            raise P0DispatchError("invalid_spec", f"missing path for {name}")
        path = Path(value)
        if not path.is_absolute():
            path = self.run_dir / path
        return path.resolve()

    def _provenance(self, raw: Mapping[str, Any], name: str, path: Path) -> dict[str, Any]:
        entries = raw.get("provenance", {})
        item = entries.get(name) if isinstance(entries, Mapping) else None
        expected = item.get("sha256") if isinstance(item, Mapping) else raw.get(f"{name}_hash")
        if not isinstance(expected, str) or not SHA256_RE.fullmatch(expected):
            raise P0DispatchError("invalid_spec", f"missing SHA256 for {name}")
        if path.is_symlink() or not path.is_file():
            raise P0DispatchError("provenance_unreadable", f"{name} is not a regular file: {path}")
        actual = _sha256(path)
        if actual != expected:
            raise ProvenanceDrift(path, expected, actual)
        return {"path": str(path), "sha256": expected}

    def _load_spec(self) -> tuple[dict[str, Any], dict[str, Path], dict[str, Any]]:
        raw = _read_json(self.run_dir / "p0_dispatch.json")
        if not isinstance(raw, Mapping) or raw.get("schema") != "prime-p0-dispatch.v1":
            raise P0DispatchError("invalid_spec", "p0_dispatch.json has an unsupported schema")
        required = ("project_id", "run_id", "card_id", "goal_id", "plan_id", "plan_version")
        missing = [key for key in required if not raw.get(key)]
        if missing:
            raise P0DispatchError("invalid_spec", f"missing fields: {', '.join(missing)}")
        if str(raw["run_id"]) != self.run_dir.name and raw.get("run_dir_name_binding", True):
            raise P0DispatchError("invalid_spec", "run_id must bind to the run directory name")
        paths = {name: self._path(raw, name) for name in ("queue", "plan", "policy", "input_snapshot")}
        provenance = {name: self._provenance(raw, name, paths[name]) for name in paths}
        queue = _read_json(paths["queue"])
        if not isinstance(queue, Mapping) or not isinstance(queue.get("tasks"), list):
            raise P0DispatchError("invalid_queue", "QUEUE.json must contain a tasks list")
        cards = [item for item in queue["tasks"] if isinstance(item, Mapping) and str(item.get("id")) == str(raw["card_id"])]
        if len(cards) != 1:
            raise P0DispatchError("invalid_queue", f"queue must contain exactly one selected card: {raw['card_id']}")
        if str(cards[0].get("status", "READY")) not in {"READY", "pending", "in_progress"}:
            raise P0DispatchError("card_not_dispatchable", f"card is not dispatchable: {cards[0].get('status')}")
        policy = _read_json(paths["policy"])
        if not isinstance(policy, Mapping) or int(policy.get("max_workers", 1)) != 1 or bool(policy.get("acceptance_enabled", False)) or bool(policy.get("allow_following_card", False)):
            raise P0DispatchError("policy_rejected", "P0 policy must allow one worker and disable acceptance/advancement")
        plan = _read_json(paths["plan"])
        # The digest proves that the plan file did not change, while these
        # optional identity fields prove that the selected plan actually
        # names the card/version admitted by this dispatch.  Older plan
        # projections may omit the fields, so absence remains compatible.
        if isinstance(plan, Mapping):
            for field in ("plan_id", "plan_version", "card_id"):
                if field in plan and str(plan[field]) != str(raw[field]):
                    raise P0DispatchError(
                        "invalid_spec",
                        f"plan {field} does not match dispatch spec",
                    )
        _read_json(paths["input_snapshot"])
        attempt = int(raw.get("attempt", 1))
        if attempt != 1:
            raise P0DispatchError("invalid_spec", "this P0 bridge accepts attempt 1 only")
        attempt_id = f"attempt-{raw['card_id']}-001"
        dispatch_id = f"dispatch-{attempt_id}"
        sandbox = self._path(raw, "sandbox") if raw.get("sandbox_path") or raw.get("paths", {}).get("sandbox") else self.run_dir / "p0-sandbox" / str(raw["card_id"]) / "attempt-001"
        if not sandbox.is_relative_to(self.run_dir):
            raise P0DispatchError("sandbox_rejected", "sandbox must remain inside the Prime run directory")
        ack_path = sandbox / "executor_ack.json"
        worker = raw.get("worker", {}) if isinstance(raw.get("worker", {}), Mapping) else {}
        ack_timeout = float(worker.get("ack_timeout_seconds", 5.0))
        hold_seconds = float(worker.get("hold_seconds", 300.0))
        behavior = str(worker.get("behavior", "ack"))
        command_hash = ProcessExecutor.command_hash_for(
            worker_script=self.worker_script,
            ack_path=ack_path,
            dispatch_id=dispatch_id,
            attempt_id=attempt_id,
            run_token=f"run-token:{raw['run_id']}:{attempt_id}",
            fencing_epoch=1,
            hold_seconds=hold_seconds,
            behavior=behavior,
        )
        if raw.get("command_hash") is not None and str(raw["command_hash"]) != command_hash:
            raise P0DispatchError("command_hash_mismatch", "p0_dispatch.json command_hash does not match the worker command")
        spec = dict(raw)
        spec.update(
            {
                "mode": "card",
                "queue_hash": provenance["queue"]["sha256"],
                "policy_hash": provenance["policy"]["sha256"],
                "card_hash": str(raw.get("card_hash", canonical_hash(cards[0]))),
                "capability_set_hash": str(raw.get("capability_set_hash", canonical_hash({"capabilities": ["p0-process"]}))),
                "input_snapshot_hash": provenance["input_snapshot"]["sha256"],
                "context_pack_hash": str(raw.get("context_pack_hash", provenance["plan"]["sha256"])),
                "command_hash": command_hash,
                "dispatch_key": f"dispatch-key:{raw['run_id']}:{raw['plan_version']}:{raw['card_id']}:{attempt}",
                "idempotency_key": f"idempotency:{raw['run_id']}:{raw['plan_version']}:{raw['card_id']}:{attempt}",
                "executor_kind": "process",
                "worker_id": f"process-worker:{raw['card_id']}",
                "title": str(raw.get("title", cards[0].get("title", raw["card_id"]))),
                "objective": str(raw.get("objective", cards[0].get("objective", "P0 single-card dispatch"))),
                "non_goals": list(raw.get("non_goals", ["ACCEPTED", "DONE", "next card"])),
                "dependencies": list(raw.get("dependencies", cards[0].get("depends_on", []))),
                "postconditions": list(raw.get("postconditions", ["EXECUTOR_ACKED", "RUNNING"])),
                "budget": dict(raw.get("budget", {"attempts": 1, "walltime_seconds": 300})),
                "next_action": {"action": "stop_p0", "reason": "running-boundary"},
                "canonical_root": str(raw.get("canonical_root", self.project_root)),
                "path_policy_hash": str(raw.get("path_policy_hash", canonical_hash({"sandbox": str(sandbox)}))),
                "source_manifest_hash": str(raw.get("source_manifest_hash", canonical_hash({"queue": provenance["queue"]}))),
                "provenance": provenance,
                "plan_hash": provenance["plan"]["sha256"],
                "worker": {"ack_timeout_seconds": ack_timeout, "hold_seconds": hold_seconds, "behavior": behavior},
                "sandbox_path": str(sandbox),
                "ack_path": str(ack_path),
                "attempt": attempt,
            }
        )
        return spec, paths, {"queue": queue, "card": cards[0], "policy": policy, "attempt_id": attempt_id, "dispatch_id": dispatch_id, "sandbox": sandbox, "ack_path": ack_path}

    def _persisted_or_new_spec(self, cp: ControlPlane, spec: dict[str, Any], lease: Mapping[str, Any]) -> dict[str, Any]:
        stable = dict(lease)
        spec = dict(spec)
        spec["supervisor_lease"] = stable
        row = cp.conn.execute("SELECT input_spec_json FROM runs WHERE run_id=?", (spec["run_id"],)).fetchone()
        if row is None:
            return spec
        persisted = json.loads(row[0])
        if canonical_json(persisted) != canonical_json(spec):
            raise StateConflict(f"run idempotency/provenance conflict: {spec['run_id']}")
        return persisted

    @staticmethod
    def _revalidate_provenance(spec: Mapping[str, Any], paths: Mapping[str, Path]) -> None:
        """Re-read all bound inputs after C3 and immediately before spawn."""

        bound = spec.get("provenance", {})
        for name, path in paths.items():
            item = bound.get(name, {}) if isinstance(bound, Mapping) else {}
            expected = item.get("sha256") if isinstance(item, Mapping) else None
            if not isinstance(expected, str) or not path.is_file() or path.is_symlink():
                raise P0DispatchError("provenance_drift", f"bound provenance disappeared: {path}")
            actual = _sha256(path)
            if actual != expected:
                raise ProvenanceDrift(path, expected, actual)

    @staticmethod
    def _snapshot_dispatch(cp: ControlPlane, run_id: str) -> dict[str, Any] | None:
        rows = cp.conn.execute("SELECT * FROM dispatches WHERE run_id=? ORDER BY created_at,dispatch_id", (run_id,)).fetchall()
        return dict(rows[0]) if rows else None

    def dispatch_once(self) -> dict[str, Any]:
        lease = self._read_supervisor_lease()
        spec, paths, detail = self._load_spec()
        db_path = self.run_dir / "p0-control.sqlite"
        cp: ControlPlane | None = None
        executor: ProcessExecutor | None = None
        try:
            cp = ControlPlane(db_path, clock=self.clock)
            spec = self._persisted_or_new_spec(cp, spec, lease)
            existing = self._snapshot_dispatch(cp, str(spec["run_id"]))
            if existing is not None:
                state = str(existing["state"])
                if state == "RUNNING":
                    pid = int(existing["pid"] or 0)
                    identity_live = False
                    if pid > 0 and _process_alive(pid):
                        try:
                            identity_live = (
                                _proc_starttime(pid) == str(existing["process_starttime"])
                                and _boot_id() == str(existing["boot_id"])
                            )
                        except P0DispatchError:
                            identity_live = False
                    if not identity_live:
                        raise P0DispatchError("dispatch_blocked", "persisted RUNNING worker identity is no longer live")
                    return {
                        "dispatch_status": "IDEMPOTENT_REPLAY",
                        "dispatch_id": existing["dispatch_id"],
                        "attempt_id": existing["attempt_id"],
                        "dispatch_state": state,
                        "worker_pid": existing["pid"],
                        "spawn_count": 1,
                        "ack_status": "EXECUTOR_ACKED",
                    }
                if state in {"EXECUTOR_ACKED"}:
                    raise P0DispatchError("recovery_required", "C4 is committed but RUNNING is not; resume requires explicit reconciliation")
                if state in {"SPAWN_REQUESTED", "DISPATCH_UNCONFIRMED", "RECONCILING", "BLOCKED", "FAILED", "CANCELLED"}:
                    raise P0DispatchError("dispatch_blocked", f"existing dispatch is fail-closed: {state}")
                raise P0DispatchError("dispatch_conflict", f"existing dispatch is not replayable: {state}")

            cp.create_project(spec)
            cp._ensure_run_and_card(spec)
            cp._dispatch_intent(spec)
            cp._claim_lease(spec)
            cp._spawn_request(spec)
            dispatch = self._snapshot_dispatch(cp, str(spec["run_id"]))
            if dispatch is None or dispatch["state"] != "SPAWN_REQUESTED":
                raise P0DispatchError("dispatch_conflict", "C3 did not leave SPAWN_REQUESTED")
            try:
                self._revalidate_provenance(spec, paths)
            except P0DispatchError as exc:
                if exc.code != "provenance_drift":
                    raise
                cp.quarantine_dispatch(str(spec["run_id"]), str(dispatch["dispatch_id"]), reason=exc.code)
                return {
                    "dispatch_status": "PROVENANCE_DRIFT",
                    "dispatch_id": dispatch["dispatch_id"],
                    "attempt_id": dispatch["attempt_id"],
                    "dispatch_state": "BLOCKED",
                    "ack_status": "NOT_STARTED",
                    "spawn_count": 0,
                    "error": str(exc),
                }
            try:
                executor = ProcessExecutor(
                    worker_script=self.worker_script,
                    sandbox=detail["sandbox"],
                    ack_path=detail["ack_path"],
                    ack_timeout=float(spec["worker"]["ack_timeout_seconds"]),
                    hold_seconds=float(spec["worker"]["hold_seconds"]),
                    behavior=str(spec["worker"]["behavior"]),
                    use_bwrap=self.use_bwrap,
                )
                # C3 has committed before this call.  This is intentionally
                # the only process-spawn call and is outside every SQLite
                # transaction.
                executor.spawn(
                    dispatch_id=str(dispatch["dispatch_id"]),
                    run_token=str(dispatch["run_token"]),
                    fencing_epoch=int(dispatch["fencing_epoch"]),
                    command_hash=str(dispatch["command_hash"]),
                )
            except P0DispatchError as exc:
                if executor is not None:
                    executor.terminate(str(dispatch["dispatch_id"]))
                cp.quarantine_dispatch(str(spec["run_id"]), str(dispatch["dispatch_id"]), reason=exc.code)
                return {
                    "dispatch_status": "DISPATCH_UNCONFIRMED",
                    "dispatch_id": dispatch["dispatch_id"],
                    "attempt_id": dispatch["attempt_id"],
                    "dispatch_state": "BLOCKED",
                    "ack_status": "DISPATCH_UNCONFIRMED",
                    "spawn_count": executor.spawn_count(str(dispatch["dispatch_id"])) if executor is not None else 0,
                    "error": str(exc),
                }
            try:
                identity = executor.wait_for_ack(str(dispatch["dispatch_id"]))
            except P0DispatchError as exc:
                if exc.code in {"dispatch_unconfirmed", "invalid_executor_ack"}:
                    executor.terminate(str(dispatch["dispatch_id"]))
                    cp.quarantine_dispatch(str(spec["run_id"]), str(dispatch["dispatch_id"]), reason=exc.code)
                    return {
                        "dispatch_status": "DISPATCH_UNCONFIRMED",
                        "dispatch_id": dispatch["dispatch_id"],
                        "attempt_id": dispatch["attempt_id"],
                        "dispatch_state": "BLOCKED",
                        "ack_status": "DISPATCH_UNCONFIRMED",
                        "spawn_count": executor.spawn_count(str(dispatch["dispatch_id"])),
                        "error": str(exc),
                    }
                raise
            # C4 and C5 are each atomic SQLite transitions after the real Ack.
            cp.executor = executor
            cp._executor_ack(spec)
            cp._checkpoint(spec)
            snapshot = cp.snapshot(str(spec["run_id"]))
            final_dispatch = snapshot["dispatches"][0]
            return {
                "dispatch_status": "RUNNING",
                "dispatch_id": final_dispatch["dispatch_id"],
                "attempt_id": final_dispatch["attempt_id"],
                "dispatch_state": final_dispatch["state"],
                "attempt_state": snapshot["attempts"][0]["state"],
                "card_state": snapshot["cards"][0]["state"],
                "run_state": snapshot["run"]["state"],
                "ack_status": "EXECUTOR_ACKED",
                "worker_pid": final_dispatch["pid"],
                "worker_starttime": final_dispatch["process_starttime"],
                "worker_boot_id": final_dispatch["boot_id"],
                "command_hash": final_dispatch["command_hash"],
                "lease_expires_at": final_dispatch["lease_expires_at"],
                "spawn_count": executor.spawn_count(str(final_dispatch["dispatch_id"])),
            }
        finally:
            if cp is not None:
                cp.close()

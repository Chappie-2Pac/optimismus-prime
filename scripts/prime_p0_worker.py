#!/usr/bin/env python3
"""Minimal P0 executor used by the real dispatch bridge.

The worker has one responsibility in Packages 1–2: publish a verifiable Ack
and remain alive as the claimed single-card process.  It does not read or
write the Queue, policy, main branch, or SQLite database.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import time


def proc_starttime(pid: int) -> str:
    text = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
    closing = text.rfind(")")
    return text[closing + 2 :].split()[19]


def boot_id() -> str:
    return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()


def atomic_json(path: Path, value: dict) -> None:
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


def main() -> int:
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--ack-path", required=True, type=Path)
    parser.add_argument("--dispatch-id", required=True)
    parser.add_argument("--attempt-id", required=True)
    parser.add_argument("--run-token", required=True)
    parser.add_argument("--fencing-epoch", required=True, type=int)
    parser.add_argument("--hold-seconds", required=True, type=float)
    parser.add_argument("--behavior", choices=("ack", "no_ack"), default="ack")
    args = parser.parse_args()

    if os.geteuid() == 0:
        return 73
    if os.environ.get("P0_DISPATCH_SANDBOX") != "1" or os.environ.get("P0_NETWORK") != "none":
        return 74
    if args.behavior == "no_ack":
        time.sleep(min(max(args.hold_seconds, 0.0), 30.0))
        return 42

    pid = os.getpid()
    ack = {
        "schema": "prime-p0-executor-ack.v1",
        "dispatch_id": args.dispatch_id,
        "attempt_id": args.attempt_id,
        "pid": pid,
        "starttime": proc_starttime(pid),
        "boot_id": boot_id(),
        "pidfd_ref": f"/proc/{pid}",
        "cgroup_ref": f"p0-dispatch/{args.dispatch_id}",
        "run_token": args.run_token,
        "fencing_epoch": args.fencing_epoch,
        "command_hash": os.environ.get("P0_COMMAND_HASH", ""),
        "started_at_epoch": int(time.time()),
        "expires_at_epoch": int(time.time()) + max(1, int(args.hold_seconds)),
        "uid": os.geteuid(),
        "network": "none",
        "writable_root": "sandbox-only",
    }
    if not ack["command_hash"]:
        return 75
    atomic_json(args.ack_path, ack)

    stopping = False

    def stop(_signum: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    deadline = time.monotonic() + max(0.0, args.hold_seconds)
    while not stopping and (args.hold_seconds < 0 or time.monotonic() < deadline):
        time.sleep(0.1)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, IndexError, KeyError):
        raise SystemExit(76)

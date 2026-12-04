#!/usr/bin/env python3
"""CLI entry point for the real, bounded P0 single-card dispatcher."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from modules.p0_dispatch.runtime import P0Dispatcher, P0DispatchError  # noqa: E402
from control_plane import StateConflict  # noqa: E402


def emit(result: dict[str, object]) -> None:
    for key, value in result.items():
        if value is None:
            continue
        print(f"{key}={value}")


def main() -> int:
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("--project-root", type=Path, default=ROOT)
    args = parser.parse_args()
    try:
        result = P0Dispatcher(args.run_dir, project_root=args.project_root).dispatch_once()
        emit(result)
        return 0
    except P0DispatchError as exc:
        status = {
            "provenance_drift": "PROVENANCE_DRIFT",
            "dispatch_blocked": "DISPATCH_BLOCKED",
            "supervisor_lease_invalid": "SUPERVISOR_LEASE_INVALID",
            "supervisor_lease_expired": "SUPERVISOR_LEASE_EXPIRED",
            "invalid_spec": "P0_SPEC_INVALID",
        }.get(exc.code, exc.code.upper())
        emit({"dispatch_status": status, "error_code": exc.code, "error": str(exc)})
        # These are deterministic, fail-closed outcomes, not shell/parser
        # failures.  The resume loop consumes the status and stops cleanly.
        return 0
    except StateConflict as exc:
        emit({"dispatch_status": "IDEMPOTENCY_CONFLICT", "error_code": "state_conflict", "error": str(exc)})
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        emit({"dispatch_status": "DISPATCH_ERROR", "error_code": "internal", "error": str(exc)})
        return 111


if __name__ == "__main__":
    raise SystemExit(main())

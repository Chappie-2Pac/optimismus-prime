#!/usr/bin/env python3
"""Run the public, offline Optimismus Prime proof and print one receipt."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import time
from typing import Any


ROOT = Path(__file__).resolve().parents[1]


def _run(script: str, *arguments: str) -> dict[str, Any]:
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / script), *arguments],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "no diagnostic output"
        raise RuntimeError(f"{script} failed with exit code {result.returncode}: {detail}")
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{script} did not emit JSON: {result.stdout!r}") from exc
    if not isinstance(payload, dict):
        raise RuntimeError(f"{script} emitted a non-object JSON value")
    return payload


def main() -> int:
    started = time.perf_counter()
    audit = _run("prime_public_release_audit.py", "--json")
    layers = _run("prime_verify_16_layers.py", "--json", "--require-complete")
    checks = {
        "public_release_audit": audit.get("status"),
        "sixteen_layer_contract": layers.get("status"),
        "supervisor_state": layers.get("smoke", {}).get("supervisor_state"),
        "acceptance_state": layers.get("smoke", {}).get("acceptance_state"),
    }
    passed = (
        audit.get("status") == "PASS"
        and layers.get("status") == "PASS"
        and layers.get("complete") is True
        and checks["supervisor_state"] == "ADVANCING"
        and checks["acceptance_state"] == "COMMITTED"
    )
    receipt = {
        "demo": "optimismus-prime-offline-proof",
        "status": "PASS" if passed else "FAIL",
        "checks": checks,
        "audit_file_count": audit.get("file_count"),
        "imported_module_count": layers.get("imported_module_count"),
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
    }
    print(json.dumps(receipt, ensure_ascii=False, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())

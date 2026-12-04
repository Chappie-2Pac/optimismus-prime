from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "prime_verify_16_layers.py"


def test_prime_integration_verifier_runs_read_only_smoke() -> None:
    result = subprocess.run([sys.executable, str(SCRIPT), "--json"], cwd=ROOT, text=True, capture_output=True, check=False)
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["status"] == "PASS"
    assert payload["complete"] is True
    assert payload["smoke"]["supervisor_state"] == "ADVANCING"
    assert payload["smoke"]["acceptance_state"] == "COMMITTED"


def test_prime_integration_verifier_does_not_hide_incomplete_layers() -> None:
    result = subprocess.run([sys.executable, str(SCRIPT), "--json", "--require-complete"], cwd=ROOT, text=True, capture_output=True, check=False)
    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert payload["status"] == "PASS"
    assert payload["complete"] is True

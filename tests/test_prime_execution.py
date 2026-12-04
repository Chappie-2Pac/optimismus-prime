from __future__ import annotations

from pathlib import Path

import pytest

from modules.prime_execution import ExecutionSpec, validate_execution


def test_execution_preflight_allows_only_bounded_non_privileged_command(tmp_path: Path) -> None:
    spec = ExecutionSpec("exec-1", "python3", ("-m", "pytest"), str(tmp_path), str(tmp_path), ("read_only_tests",))
    decision = validate_execution(spec, available_capabilities=("read_only_tests",))
    assert decision.state == "ADMITTED"


def test_execution_preflight_rejects_escape_shell_network_and_secret_access(tmp_path: Path) -> None:
    outside = tmp_path.parent / "outside"
    outside.mkdir()
    with pytest.raises(ValueError, match="free-form shell"):
        ExecutionSpec("exec-shell", "bash", ("-c", "touch x"), str(tmp_path), str(tmp_path), ("read_only_tests",))
    spec = ExecutionSpec("exec-2", "python3", ("-m", "pytest"), str(outside), str(tmp_path), ("network_access", "system_write"), ("API_KEY",))
    decision = validate_execution(spec, available_capabilities=("network_access", "system_write"))
    assert decision.state == "DENIED"
    assert {"path_outside_workspace", "forbidden_capability", "secret_environment_denied"}.issubset(set(decision.reasons))

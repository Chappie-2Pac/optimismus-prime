"""Bounded L14 negative matrix for execution admission.

This matrix exercises the policy boundary only.  It intentionally does not
start a worker, touch P1/L13 state, or claim that a static preflight replaces
the OS sandbox.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from modules.prime_execution import ExecutionSpec, capture_execution_binding, validate_execution


def _spec(
    root: Path,
    *,
    executable: str = "python3",
    args: tuple[str, ...] = ("-V",),
    capabilities: tuple[str, ...] = (),
    environment_keys: tuple[str, ...] = (),
    cwd: Path | None = None,
) -> ExecutionSpec:
    selected_cwd = cwd or root
    return ExecutionSpec(
        "l14-negative-001",
        executable,
        args,
        str(selected_cwd),
        str(root),
        capabilities,
        environment_keys,
    )


@pytest.mark.parametrize(
    ("negative_class", "kwargs", "available", "expected_reasons"),
    (
        ("network", {"executable": "curl", "args": ("https://example.invalid",), "capabilities": ("network_access",)}, ("read_only_tests", "network_access"), {"network_command_denied", "forbidden_capability"}),
        ("secrets", {"environment_keys": ("SERVICE_API_TOKEN",), "capabilities": ("read_secrets",)}, ("read_secrets",), {"secret_environment_denied", "forbidden_capability"}),
        ("system/privileged", {"executable": "sudo", "args": ("true",), "capabilities": ("system_write",)}, ("read_only_tests", "system_write"), {"privileged_command_denied", "forbidden_capability"}),
        ("main worktree", {"executable": "git", "args": ("commit", "-m", "test"), "capabilities": ("main_worktree_write",)}, ("read_only_tests", "main_worktree_write"), {"main_worktree_command_denied", "forbidden_capability"}),
        ("sockets", {"executable": "nc", "args": ("example.invalid", "443"), "capabilities": ("socket_access",)}, ("read_only_tests", "socket_access"), {"socket_command_denied", "forbidden_capability"}),
        ("package/publish", {"executable": "cargo", "args": ("publish",), "capabilities": ("package_install", "publish")}, ("read_only_tests", "package_install", "publish"), {"package_publish_command_denied", "forbidden_capability"}),
    ),
)
def test_l14_negative_matrix_denies_obvious_effect_class(
    tmp_path: Path,
    negative_class: str,
    kwargs: dict[str, object],
    available: tuple[str, ...],
    expected_reasons: set[str],
) -> None:
    spec = _spec(tmp_path, **kwargs)
    decision = validate_execution(spec, available_capabilities=available)

    assert decision.state == "DENIED", negative_class
    assert expected_reasons.issubset(set(decision.reasons)), (negative_class, decision.reasons)


def test_l14_secrets_cannot_be_enabled_by_a_broad_available_capability_set(tmp_path: Path) -> None:
    spec = _spec(tmp_path, environment_keys=("AWS_SECRET_ACCESS_KEY", "SSH_AUTH_SOCK"))

    decision = validate_execution(
        spec,
        available_capabilities=("read_only_tests", "read_secrets", "network_access", "system_write"),
    )

    assert decision.state == "DENIED"
    assert "secret_environment_denied" in decision.reasons


@pytest.mark.parametrize(
    "capability",
    (
        "network_access", "dns", "ipv4_egress", "ipv6_egress", "loopback",
        "credential_access", "keyring_access", "inherited_fd", "privileged",
        "device_access", "mount", "main_worktree_write", "merge", "unix_socket",
        "external_message",
    ),
)
def test_l14_default_capability_denylist_is_fail_closed(tmp_path: Path, capability: str) -> None:
    decision = validate_execution(
        _spec(tmp_path, capabilities=(capability,)),
        available_capabilities=(capability,),
    )

    assert decision.state == "DENIED"
    assert "forbidden_capability" in decision.reasons


def test_l14_free_form_interpreter_and_publish_commands_are_denied(tmp_path: Path) -> None:
    interpreter = _spec(tmp_path, args=("-c", "import socket; socket.socket()"))
    publish = _spec(tmp_path, executable="git", args=("push", "origin", "main"))

    interpreter_decision = validate_execution(interpreter, available_capabilities=("read_only_tests",))
    publish_decision = validate_execution(publish, available_capabilities=("read_only_tests",))

    assert interpreter_decision.state == "DENIED"
    assert "free_form_command_denied" in interpreter_decision.reasons
    assert publish_decision.state == "DENIED"
    assert "publish_command_denied" in publish_decision.reasons


def test_l14_path_cwd_race_is_denied_after_directory_replacement(tmp_path: Path) -> None:
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    spec = _spec(tmp_path, cwd=cwd)
    binding = capture_execution_binding(spec)

    cwd.rename(tmp_path / "old-cwd")
    cwd.mkdir()
    decision = validate_execution(
        spec,
        available_capabilities=("read_only_tests",),
        expected_path_binding=binding,
    )

    assert decision.state == "DENIED"
    assert "path_identity_changed" in decision.reasons


def test_l14_path_policy_denies_outside_and_missing_cwds(tmp_path: Path) -> None:
    outside = tmp_path.parent
    outside_decision = validate_execution(
        _spec(tmp_path, cwd=outside),
        available_capabilities=("read_only_tests",),
    )
    missing_decision = validate_execution(
        _spec(tmp_path, cwd=tmp_path / "does-not-exist"),
        available_capabilities=("read_only_tests",),
    )

    assert outside_decision.state == "DENIED"
    assert "path_outside_workspace" in outside_decision.reasons
    assert missing_decision.state == "DENIED"
    assert "cwd_missing" in missing_decision.reasons

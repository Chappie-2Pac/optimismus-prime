"""Fail-closed static execution admission.

This is a preflight contract.  Actual process isolation is still provided by
the OS/runtime guard and Bubblewrap path in ``modules/p0_dispatch/runtime.py``.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import stat
from typing import Any

from modules.prime_contracts.canonical import canonical_hash, require_id, require_string_list


DEFAULT_DENY = frozenset({
    "network_access", "dns", "ipv4_egress", "ipv6_egress", "loopback",
    "read_secrets", "credential_access", "keyring_access", "inherited_fd",
    "system_write", "privileged", "device_access", "mount",
    "main_worktree_write", "merge", "socket_access", "unix_socket",
    "package_install", "publish", "delete", "external_message",
})

_SHELL_EXECUTABLES = frozenset({"ash", "bash", "csh", "dash", "fish", "ksh", "sh", "tcsh", "zsh"})
_NETWORK_EXECUTABLES = frozenset({"curl", "ftp", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "telnet", "wget"})
_PRIVILEGED_EXECUTABLES = frozenset({"chroot", "doas", "insmod", "mount", "nsenter", "pkexec", "rmmod", "setcap", "su", "sudo", "systemctl", "umount", "unshare"})
_PACKAGE_EXECUTABLES = frozenset({"cargo", "gem", "npm", "pip", "pip3", "pnpm", "poetry", "twine", "uv", "yarn"})
_GIT_MUTATING_ACTIONS = frozenset({"add", "branch", "checkout", "clean", "commit", "merge", "rebase", "restore", "reset", "switch", "tag", "worktree"})
_PACKAGE_ACTIONS = frozenset({"build", "install", "publish", "push", "uninstall", "upload"})
_SENSITIVE_ENV_EXACT = frozenset({
    "API_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "GITHUB_TOKEN",
    "HF_TOKEN",
    "PASSWORD",
    "SECRET",
    "SSH_AUTH_SOCK",
    "TOKEN",
})
_SENSITIVE_ENV_SUFFIXES = ("_ACCESS_KEY", "_API_KEY", "_AUTH_TOKEN", "_CREDENTIAL", "_CREDENTIALS", "_PASSWORD", "_PRIVATE_KEY", "_SECRET", "_TOKEN")


@dataclass(frozen=True)
class ExecutionPathBinding:
    """Filesystem identities captured for the execution preflight.

    The binding is intentionally made from directory device/inode pairs and
    hashes of the resolved locations.  The raw paths are not copied into a
    decision or receipt.  A caller that validates before spawning can pass the
    binding back to :func:`validate_execution`; replacement of either
    directory then becomes a deterministic denial instead of a silent CWD
    race.
    """

    workspace_device: int
    workspace_inode: int
    cwd_device: int
    cwd_inode: int
    workspace_path_hash: str
    cwd_path_hash: str

    def __post_init__(self) -> None:
        for label, value in (
            ("workspace_device", self.workspace_device),
            ("workspace_inode", self.workspace_inode),
            ("cwd_device", self.cwd_device),
            ("cwd_inode", self.cwd_inode),
        ):
            if type(value) is not int or value < 0:
                raise ValueError(f"{label} must be a non-negative integer")
        for label, value in (("workspace_path_hash", self.workspace_path_hash), ("cwd_path_hash", self.cwd_path_hash)):
            if not isinstance(value, str) or len(value) != 64 or any(char not in "0123456789abcdef" for char in value):
                raise ValueError(f"{label} must be a lowercase SHA-256 hash")

    @property
    def binding_hash(self) -> str:
        return canonical_hash({
            "schema": "prime-execution-path-binding.v1",
            "workspace_device": self.workspace_device,
            "workspace_inode": self.workspace_inode,
            "cwd_device": self.cwd_device,
            "cwd_inode": self.cwd_inode,
            "workspace_path_hash": self.workspace_path_hash,
            "cwd_path_hash": self.cwd_path_hash,
        })


@dataclass(frozen=True)
class ExecutionSpec:
    execution_id: str
    executable: str
    args: tuple[str, ...]
    cwd: str
    workspace_root: str
    capabilities: tuple[str, ...]
    environment_keys: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        require_id(self.execution_id, "execution_id")
        if not isinstance(self.executable, str) or not self.executable or os.path.isabs(self.executable) or self.executable.startswith("-"):
            raise ValueError("executable must be a relative allowlisted command name")
        if "/" in self.executable or "\\" in self.executable:
            raise ValueError("executable may not contain a path")
        require_string_list(self.args, "args")
        for label, value in (("cwd", self.cwd), ("workspace_root", self.workspace_root)):
            if not isinstance(value, str) or not os.path.isabs(value):
                raise ValueError(f"{label} must be absolute")
        require_string_list(self.capabilities, "capabilities")
        require_string_list(self.environment_keys, "environment_keys")
        if "shell" in self.capabilities:
            raise ValueError("shell capability is not admissible")
        if any(arg in {"-c", "--command", "-lc"} for arg in self.args) and self.executable.casefold() in _SHELL_EXECUTABLES:
            raise ValueError("free-form shell command is not admissible")


@dataclass(frozen=True)
class ExecutionDecision:
    state: str
    execution_id: str
    reasons: tuple[str, ...]
    execution_hash: str

    def __post_init__(self) -> None:
        if self.state not in {"ADMITTED", "DENIED"}:
            raise ValueError("execution state must be ADMITTED or DENIED")
        require_id(self.execution_id, "execution_id")
        require_string_list(self.reasons, "reasons")
        if self.state == "ADMITTED" and self.reasons:
            raise ValueError("admitted execution cannot have reasons")
        if self.state == "DENIED" and not self.reasons:
            raise ValueError("denied execution requires reasons")
        if self.execution_hash != canonical_hash(self._core()):
            raise ValueError("execution decision hash mismatch")

    def _core(self) -> dict[str, Any]:
        return {"schema": "prime-execution-decision.v1", "state": self.state, "execution_id": self.execution_id, "reasons": list(self.reasons)}


def _under(root: Path, candidate: Path) -> bool:
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False


def _sensitive_environment_key(value: str) -> bool:
    name = value.upper()
    return name in _SENSITIVE_ENV_EXACT or any(name.endswith(suffix) for suffix in _SENSITIVE_ENV_SUFFIXES)


def _directory_identity(path: Path, label: str) -> tuple[Path, os.stat_result]:
    """Resolve and open a directory without following its final symlink."""

    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"{label} is unavailable") from exc
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    if not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        raise ValueError("secure directory identity is unavailable")
    flags |= os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        fd = os.open(resolved, flags)
    except OSError as exc:
        raise ValueError(f"{label} cannot be opened securely") from exc
    try:
        identity = os.fstat(fd)
    finally:
        os.close(fd)
    if not stat.S_ISDIR(identity.st_mode):
        raise ValueError(f"{label} is not a directory")
    return resolved, identity


def capture_execution_binding(spec: ExecutionSpec) -> ExecutionPathBinding:
    """Capture the path identity that must remain stable until spawn."""

    if not isinstance(spec, ExecutionSpec):
        raise TypeError("spec must be an ExecutionSpec")
    workspace, workspace_stat = _directory_identity(Path(spec.workspace_root), "workspace_root")
    cwd, cwd_stat = _directory_identity(Path(spec.cwd), "cwd")
    if not _under(workspace, cwd):
        raise ValueError("cwd is outside workspace")
    return ExecutionPathBinding(
        workspace_device=int(workspace_stat.st_dev),
        workspace_inode=int(workspace_stat.st_ino),
        cwd_device=int(cwd_stat.st_dev),
        cwd_inode=int(cwd_stat.st_ino),
        workspace_path_hash=canonical_hash({"schema": "prime-execution-realpath.v1", "path": str(workspace)}),
        cwd_path_hash=canonical_hash({"schema": "prime-execution-realpath.v1", "path": str(cwd)}),
    )


def _command_reasons(spec: ExecutionSpec) -> list[str]:
    executable = spec.executable.casefold()
    args = tuple(argument.casefold() for argument in spec.args)
    reasons: list[str] = []
    if executable in _SHELL_EXECUTABLES:
        reasons.append("shell_command_denied")
    if executable in _NETWORK_EXECUTABLES:
        reasons.extend(("network_command_denied", "socket_command_denied"))
    if executable in _PRIVILEGED_EXECUTABLES:
        reasons.append("privileged_command_denied")
    if executable in {"bwrap", "bubblewrap"} and any(argument in {"--share-net", "--dev-bind", "--bind-fd"} for argument in args):
        reasons.append("sandbox_escape_command_denied")
    if executable == "git":
        action = next((argument for argument in args if not argument.startswith("-") and "=" not in argument), "")
        if action in _GIT_MUTATING_ACTIONS or "--work-tree" in args:
            reasons.append("main_worktree_command_denied")
        if action == "push":
            reasons.append("publish_command_denied")
    if executable in _PACKAGE_EXECUTABLES:
        if any(argument in _PACKAGE_ACTIONS for argument in args):
            reasons.append("package_publish_command_denied")
    if executable in {"python", "python3", "pypy", "pypy3"}:
        if "-c" in args or "--command" in args:
            reasons.append("free_form_command_denied")
        if "-m" in args:
            module_index = args.index("-m")
            module = args[module_index + 1] if module_index + 1 < len(args) else ""
            if module in {"pip", "pip3", "poetry"} and any(argument in _PACKAGE_ACTIONS for argument in args[module_index + 2:]):
                reasons.append("package_publish_command_denied")
    return reasons


def validate_execution(
    spec: ExecutionSpec,
    *,
    available_capabilities: tuple[str, ...],
    expected_path_binding: ExecutionPathBinding | None = None,
) -> ExecutionDecision:
    if not isinstance(spec, ExecutionSpec):
        raise TypeError("spec must be an ExecutionSpec")
    allowed = set(require_string_list(available_capabilities, "available_capabilities"))
    reasons: list[str] = []
    try:
        current_binding = capture_execution_binding(spec)
    except (OSError, RuntimeError, TypeError, ValueError):
        current_binding = None
    try:
        root = Path(spec.workspace_root).resolve(strict=True)
    except (OSError, RuntimeError):
        root = None
        reasons.append("workspace_root_missing")
    try:
        cwd = Path(spec.cwd).resolve(strict=True)
    except (OSError, RuntimeError):
        cwd = None
        reasons.append("cwd_missing")
    if root is not None and cwd is not None and not _under(root, cwd):
        reasons.append("path_outside_workspace")
    if root is not None and not root.is_dir():
        reasons.append("workspace_root_missing")
    if cwd is not None and not cwd.is_dir():
        reasons.append("cwd_missing")
    if current_binding is None:
        reasons.append("path_identity_unavailable")
    elif expected_path_binding is not None and current_binding != expected_path_binding:
        reasons.append("path_identity_changed")
    requested = set(spec.capabilities)
    if not requested.issubset(allowed):
        reasons.append("capability_not_granted")
    forbidden = requested & DEFAULT_DENY
    if forbidden:
        reasons.append("forbidden_capability")
    if any(_sensitive_environment_key(key) for key in spec.environment_keys):
        reasons.append("secret_environment_denied")
    reasons.extend(_command_reasons(spec))
    state = "ADMITTED" if not reasons else "DENIED"
    core = {"schema": "prime-execution-decision.v1", "state": state, "execution_id": spec.execution_id, "reasons": list(dict.fromkeys(reasons))}
    return ExecutionDecision(state, spec.execution_id, tuple(dict.fromkeys(reasons)), canonical_hash(core))

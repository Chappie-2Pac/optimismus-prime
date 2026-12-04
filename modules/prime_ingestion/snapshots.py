"""Immutable ingestion projections for raw files and Git provenance.

The W3 scanner owns the descriptor-safe read.  These records make the
result explicit for later layers without reopening source files or silently
turning a partial scan into an absence claim.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Mapping

from modules.prime_contracts.canonical import canonical_hash, require_hash, require_id, require_text
from modules.understanding_s0.model import SourceManifest


GIT_OBJECT_HASH = re.compile(r"^[0-9a-f]{40,64}$")


@dataclass(frozen=True)
class FileSnapshot:
    relative_path: str
    realpath_hash: str
    size: int
    mtime_ns: int
    sha256: str
    sensitivity: str
    mount_id: int
    snapshot_hash: str

    def __post_init__(self) -> None:
        require_text(self.relative_path, "relative_path", max_length=4096)
        require_hash(self.realpath_hash, "realpath_hash")
        require_hash(self.sha256, "sha256")
        if type(self.size) is not int or self.size < 0 or type(self.mtime_ns) is not int or self.mtime_ns < 0:
            raise ValueError("file metadata must be non-negative integers")
        if self.sensitivity not in {"normal", "sensitive", "unknown"}:
            raise ValueError("unknown file sensitivity")
        if type(self.mount_id) is not int or self.mount_id < 0:
            raise ValueError("mount_id must be a non-negative integer")
        require_hash(self.snapshot_hash, "snapshot_hash")
        if self.snapshot_hash != canonical_hash(self._core()):
            raise ValueError("file snapshot hash mismatch")

    def _core(self) -> dict[str, Any]:
        return {
            "schema": "prime-file-snapshot.v1", "relative_path": self.relative_path,
            "realpath_hash": self.realpath_hash, "size": self.size, "mtime_ns": self.mtime_ns,
            "sha256": self.sha256, "sensitivity": self.sensitivity, "mount_id": self.mount_id,
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self._core(), "snapshot_hash": self.snapshot_hash}


@dataclass(frozen=True)
class RawSource:
    raw_source_id: str
    project_id: str
    source_id: str
    manifest_hash: str
    coverage_complete: bool
    unknown_remainder: bool
    files: tuple[FileSnapshot, ...]
    raw_source_hash: str

    def __post_init__(self) -> None:
        require_id(self.raw_source_id, "raw_source_id")
        require_id(self.project_id, "project_id")
        require_id(self.source_id, "source_id")
        require_hash(self.manifest_hash, "manifest_hash")
        if self.coverage_complete and self.unknown_remainder:
            raise ValueError("complete raw source cannot have unknown remainder")
        if self.raw_source_hash != canonical_hash(self._core()):
            raise ValueError("raw source hash mismatch")
        paths = tuple(item.relative_path for item in self.files)
        if paths != tuple(sorted(paths)) or len(paths) != len(set(paths)):
            raise ValueError("raw source files must be sorted and unique")

    def _core(self) -> dict[str, Any]:
        return {
            "schema": "prime-raw-source.v1", "raw_source_id": self.raw_source_id,
            "project_id": self.project_id, "source_id": self.source_id,
            "manifest_hash": self.manifest_hash, "coverage_complete": self.coverage_complete,
            "unknown_remainder": self.unknown_remainder,
            "files": [item.to_dict() for item in self.files],
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self._core(), "raw_source_hash": self.raw_source_hash}

    @classmethod
    def from_manifest(cls, manifest: SourceManifest) -> "RawSource":
        if not isinstance(manifest, SourceManifest):
            raise TypeError("manifest must be a SourceManifest")
        files: list[FileSnapshot] = []
        for item in manifest.files:
            core = {
                "schema": "prime-file-snapshot.v1", "relative_path": item.relative_path,
                "realpath_hash": item.realpath_hash, "size": item.size, "mtime_ns": item.mtime_ns,
                "sha256": item.sha256, "sensitivity": item.sensitivity, "mount_id": item.mount_id,
            }
            files.append(
                FileSnapshot(
                    relative_path=item.relative_path,
                    realpath_hash=item.realpath_hash,
                    size=item.size,
                    mtime_ns=item.mtime_ns,
                    sha256=item.sha256,
                    sensitivity=item.sensitivity,
                    mount_id=item.mount_id,
                    snapshot_hash=canonical_hash(core),
                )
            )
        core = {
            "schema": "prime-raw-source.v1", "raw_source_id": f"raw-{manifest.manifest_hash}",
            "project_id": manifest.project_id, "source_id": manifest.source_id,
            "manifest_hash": manifest.manifest_hash, "coverage_complete": manifest.coverage.complete,
            "unknown_remainder": manifest.coverage.unknown_remainder,
            "files": [item.to_dict() for item in files],
        }
        return cls(
            raw_source_id=core["raw_source_id"], project_id=manifest.project_id, source_id=manifest.source_id,
            manifest_hash=manifest.manifest_hash, coverage_complete=manifest.coverage.complete,
            unknown_remainder=manifest.coverage.unknown_remainder, files=tuple(files),
            raw_source_hash=canonical_hash(core),
        )


@dataclass(frozen=True)
class GitSnapshot:
    snapshot_id: str
    root_hash: str
    status: str
    head_hash: str | None
    branch: str | None
    dirty: bool | None
    tree_hash: str | None
    error_code: str | None
    captured_at: str
    snapshot_hash: str

    def __post_init__(self) -> None:
        require_id(self.snapshot_id, "snapshot_id")
        require_hash(self.root_hash, "root_hash")
        if self.status not in {"AVAILABLE", "NOT_GIT", "UNAVAILABLE", "ERROR"}:
            raise ValueError("unknown Git snapshot status")
        for label, value in (("head_hash", self.head_hash), ("tree_hash", self.tree_hash)):
            if value is not None and (not isinstance(value, str) or not GIT_OBJECT_HASH.fullmatch(value)):
                raise ValueError(f"{label} must be a lowercase Git object hash")
        if self.status == "AVAILABLE" and (self.head_hash is None or self.tree_hash is None or self.dirty is None):
            raise ValueError("available Git snapshot is incomplete")
        if self.status != "AVAILABLE" and self.error_code is None:
            raise ValueError("unavailable Git snapshot needs an error code")
        require_text(self.captured_at, "captured_at", max_length=128)
        require_hash(self.snapshot_hash, "snapshot_hash")
        if self.snapshot_hash != canonical_hash(self._core()):
            raise ValueError("Git snapshot hash mismatch")

    def _core(self) -> dict[str, Any]:
        return {
            "schema": "prime-git-snapshot.v1", "snapshot_id": self.snapshot_id,
            "root_hash": self.root_hash, "status": self.status, "head_hash": self.head_hash,
            "branch": self.branch, "dirty": self.dirty, "tree_hash": self.tree_hash,
            "error_code": self.error_code, "captured_at": self.captured_at,
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self._core(), "snapshot_hash": self.snapshot_hash}


def _git(root: Path, *args: str) -> tuple[int, str]:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
            timeout=15,
            env={**os.environ, "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError):
        return 127, "git_unavailable"
    return result.returncode, (result.stdout.strip() or result.stderr.strip())[:512]


def capture_git_snapshot(root: os.PathLike[str] | str, *, captured_at: str = "1970-01-01T00:00:00Z") -> GitSnapshot:
    """Capture Git identity without network, checkout, or source mutation."""

    path = Path(root)
    if not path.is_absolute() or not path.is_dir() or path.is_symlink():
        raise ValueError("Git root must be an absolute real directory")
    root_hash = canonical_hash({"root": str(path.resolve())})
    snapshot_id = f"git-{root_hash}"
    code, detail = _git(path, "rev-parse", "--is-inside-work-tree")
    if code == 127:
        status, error = "UNAVAILABLE", "git_unavailable"
    elif code != 0 or detail != "true":
        status, error = "NOT_GIT", "not_a_git_worktree"
    else:
        head_code, head = _git(path, "rev-parse", "--verify", "HEAD")
        tree_code, tree = _git(path, "rev-parse", "HEAD^{tree}")
        branch_code, branch = _git(path, "symbolic-ref", "--short", "-q", "HEAD")
        dirty_code, dirty_detail = _git(path, "status", "--porcelain=v1", "--untracked-files=all")
        if head_code or tree_code or dirty_code:
            status, error = "ERROR", "git_metadata_unavailable"
            head = tree = None
            branch = None
            dirty = None
        else:
            status, error = "AVAILABLE", None
            dirty = bool(dirty_detail)
            if branch_code:
                branch = None
    core = {
        "schema": "prime-git-snapshot.v1", "snapshot_id": snapshot_id, "root_hash": root_hash,
        "status": status, "head_hash": head if status == "AVAILABLE" else None,
        "branch": branch if status == "AVAILABLE" and branch else None,
        "dirty": dirty if status == "AVAILABLE" else None,
        "tree_hash": tree if status == "AVAILABLE" else None, "error_code": error,
        "captured_at": captured_at,
    }
    return GitSnapshot(
        snapshot_id=snapshot_id,
        root_hash=root_hash,
        status=status,
        head_hash=core["head_hash"],
        branch=core["branch"],
        dirty=core["dirty"],
        tree_hash=core["tree_hash"],
        error_code=error,
        captured_at=captured_at,
        snapshot_hash=canonical_hash(core),
    )

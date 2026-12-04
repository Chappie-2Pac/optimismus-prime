"""Deterministic delta computation over sealed source manifests.

The scanner remains responsible for the actual read-only filesystem walk.
This layer avoids rescanning unchanged records and refuses to claim removals
when either input manifest is partial or has unknown coverage.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from modules.prime_contracts.canonical import canonical_hash, require_hash, require_id, require_text
from modules.understanding_s0.model import SourceManifest


@dataclass(frozen=True)
class FileDelta:
    relative_path: str
    change: str
    previous_hash: str | None
    current_hash: str | None

    def __post_init__(self) -> None:
        require_text(self.relative_path, "relative_path", max_length=4096)
        if self.change not in {"added", "modified", "removed", "unchanged"}:
            raise ValueError("unknown file delta")
        if self.change in {"added", "modified", "unchanged"} and self.current_hash is None:
            raise ValueError("current hash required for present file")
        if self.change in {"modified", "removed", "unchanged"} and self.previous_hash is None:
            raise ValueError("previous hash required for existing file")


@dataclass(frozen=True)
class IncrementalScan:
    project_id: str
    source_id: str
    previous_manifest_hash: str
    current_manifest_hash: str
    complete: bool
    deltas: tuple[FileDelta, ...]
    unknown_remainder: bool
    scan_hash: str

    def __post_init__(self) -> None:
        require_id(self.project_id, "project_id")
        require_id(self.source_id, "source_id")
        require_hash(self.previous_manifest_hash, "previous_manifest_hash")
        require_hash(self.current_manifest_hash, "current_manifest_hash")
        if self.complete and self.unknown_remainder:
            raise ValueError("complete incremental scan cannot have unknown remainder")
        if self.scan_hash != canonical_hash(self._core()):
            raise ValueError("incremental scan hash mismatch")

    def _core(self) -> dict[str, Any]:
        return {
            "schema": "prime-incremental-scan.v1", "project_id": self.project_id, "source_id": self.source_id,
            "previous_manifest_hash": self.previous_manifest_hash, "current_manifest_hash": self.current_manifest_hash,
            "complete": self.complete, "deltas": [delta.__dict__ for delta in self.deltas],
            "unknown_remainder": self.unknown_remainder,
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self._core(), "scan_hash": self.scan_hash}


def build_incremental_scan(previous: SourceManifest, current: SourceManifest) -> IncrementalScan:
    if not isinstance(previous, SourceManifest) or not isinstance(current, SourceManifest):
        raise TypeError("incremental scan requires SourceManifest objects")
    if previous.project_id != current.project_id or previous.source_id != current.source_id:
        raise ValueError("manifest scope binding mismatch")
    if previous.path_policy_hash != current.path_policy_hash or previous.registry_snapshot_hash != current.registry_snapshot_hash:
        raise ValueError("manifest policy or registry binding drift")
    previous_files = {item.relative_path: item for item in previous.files}
    current_files = {item.relative_path: item for item in current.files}
    deltas: list[FileDelta] = []
    for path in sorted(set(previous_files) | set(current_files)):
        old = previous_files.get(path)
        new = current_files.get(path)
        if old is None:
            change = "added"
        elif new is None:
            change = "removed"
        elif old.sha256 != new.sha256 or old.size != new.size or old.mode != new.mode:
            change = "modified"
        else:
            change = "unchanged"
        deltas.append(FileDelta(path, change, None if old is None else old.sha256, None if new is None else new.sha256))
    unknown = not previous.coverage.complete or not current.coverage.complete or previous.coverage.unknown_remainder or current.coverage.unknown_remainder
    complete = not unknown
    if unknown:
        # A partial scan may still expose additions/modifications, but a
        # missing current path is not a proven removal.
        deltas = [delta for delta in deltas if delta.change != "removed"]
    core = {
        "schema": "prime-incremental-scan.v1", "project_id": current.project_id, "source_id": current.source_id,
        "previous_manifest_hash": previous.manifest_hash, "current_manifest_hash": current.manifest_hash,
        "complete": complete, "deltas": [delta.__dict__ for delta in deltas], "unknown_remainder": unknown,
    }
    return IncrementalScan(current.project_id, current.source_id, previous.manifest_hash, current.manifest_hash, complete, tuple(deltas), unknown, canonical_hash(core))

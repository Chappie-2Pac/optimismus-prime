"""Hash-bound build provenance; never executes model/tool supplied values."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from modules.prime_contracts.canonical import canonical_hash, require_hash, require_id, require_string_list, require_text


def _version_map(value: Mapping[str, str], label: str) -> tuple[tuple[str, str], ...]:
    if not isinstance(value, Mapping) or not value:
        raise ValueError(f"{label} must be a non-empty map")
    pairs: list[tuple[str, str]] = []
    for key, version in value.items():
        pairs.append((require_id(key, f"{label}.key"), require_text(version, f"{label}[{key}]", max_length=256)))
    if len({key for key, _ in pairs}) != len(pairs):
        raise ValueError(f"{label} contains duplicate keys")
    return tuple(sorted(pairs))


@dataclass(frozen=True)
class BuildManifest:
    build_id: str
    source_snapshot_hash: str
    input_refs: tuple[str, ...]
    tool_versions: tuple[tuple[str, str], ...]
    model_versions: tuple[tuple[str, str], ...]
    prompt_versions: tuple[tuple[str, str], ...]
    policy_hash: str
    created_at: str
    valid_from: str
    valid_until: str | None

    def __post_init__(self) -> None:
        require_id(self.build_id, "build_id")
        require_hash(self.source_snapshot_hash, "source_snapshot_hash")
        require_string_list(self.input_refs, "input_refs", allow_empty=False)
        _version_map(dict(self.tool_versions), "tool_versions")
        _version_map(dict(self.model_versions), "model_versions")
        _version_map(dict(self.prompt_versions), "prompt_versions")
        require_hash(self.policy_hash, "policy_hash")
        require_text(self.created_at, "created_at", max_length=128)
        require_text(self.valid_from, "valid_from", max_length=128)
        if self.valid_until is not None:
            require_text(self.valid_until, "valid_until", max_length=128)

    def _core(self) -> dict[str, Any]:
        return {
            "schema": "prime-build-manifest.v1",
            "build_id": self.build_id,
            "source_snapshot_hash": self.source_snapshot_hash,
            "input_refs": list(self.input_refs),
            "tool_versions": {key: value for key, value in self.tool_versions},
            "model_versions": {key: value for key, value in self.model_versions},
            "prompt_versions": {key: value for key, value in self.prompt_versions},
            "policy_hash": self.policy_hash,
            "created_at": self.created_at,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
        }

    @property
    def manifest_hash(self) -> str:
        return canonical_hash(self._core())

    def to_dict(self) -> dict[str, Any]:
        return {**self._core(), "manifest_hash": self.manifest_hash}

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "BuildManifest":
        required = {
            "schema", "build_id", "source_snapshot_hash", "input_refs", "tool_versions", "model_versions",
            "prompt_versions", "policy_hash", "created_at", "valid_from", "valid_until", "manifest_hash",
        }
        if set(value) != required or value["schema"] != "prime-build-manifest.v1":
            raise ValueError("BuildManifest fields or schema are not exact")
        def map_pairs(field: str) -> tuple[tuple[str, str], ...]:
            if not isinstance(value[field], Mapping):
                raise ValueError(f"{field} must be a map")
            return _version_map(value[field], field)
        manifest = cls(
            build_id=require_id(value["build_id"], "build_id"),
            source_snapshot_hash=require_hash(value["source_snapshot_hash"], "source_snapshot_hash"),
            input_refs=require_string_list(value["input_refs"], "input_refs", allow_empty=False),
            tool_versions=map_pairs("tool_versions"),
            model_versions=map_pairs("model_versions"),
            prompt_versions=map_pairs("prompt_versions"),
            policy_hash=require_hash(value["policy_hash"], "policy_hash"),
            created_at=require_text(value["created_at"], "created_at", max_length=128),
            valid_from=require_text(value["valid_from"], "valid_from", max_length=128),
            valid_until=(None if value["valid_until"] is None else require_text(value["valid_until"], "valid_until", max_length=128)),
        )
        if value["manifest_hash"] != manifest.manifest_hash:
            raise ValueError("BuildManifest hash mismatch")
        return manifest


def verify_manifest_binding(manifest: BuildManifest, *, source_snapshot_hash: str, policy_hash: str) -> None:
    """Raise on drift; callers must stop before dispatch when this fails."""

    if manifest.source_snapshot_hash != require_hash(source_snapshot_hash, "source_snapshot_hash"):
        raise ValueError("provenance_drift: source snapshot changed")
    if manifest.policy_hash != require_hash(policy_hash, "policy_hash"):
        raise ValueError("provenance_drift: policy changed")

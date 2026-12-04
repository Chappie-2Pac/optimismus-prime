"""Small dependency-free primitives shared by the Prime contract layers."""

from .canonical import canonical_hash, canonical_json, require_id, require_text

__all__ = ["canonical_hash", "canonical_json", "require_id", "require_text"]

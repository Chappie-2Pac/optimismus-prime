"""Strict deterministic serialization and scalar validation for Prime objects."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any


SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"))


def canonical_hash(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def require_id(value: Any, label: str) -> str:
    if not isinstance(value, str) or not SAFE_ID.fullmatch(value):
        raise ValueError(f"{label} must be a safe non-empty identifier")
    return value


def require_text(value: Any, label: str, *, max_length: int = 16384) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_length or "\x00" in value:
        raise ValueError(f"{label} must be bounded non-empty text")
    return value


def require_hash(value: Any, label: str) -> str:
    if not isinstance(value, str) or not HEX64.fullmatch(value):
        raise ValueError(f"{label} must be a lowercase SHA-256 hash")
    return value


def require_string_list(value: Any, label: str, *, allow_empty: bool = True, max_items: int = 4096) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)) or len(value) > max_items:
        raise ValueError(f"{label} must be a bounded string list")
    items = tuple(require_text(item, f"{label}[]", max_length=1024) for item in value)
    if not allow_empty and not items:
        raise ValueError(f"{label} must not be empty")
    if len(set(items)) != len(items):
        raise ValueError(f"{label} must not contain duplicates")
    return items


def require_unit_interval(value: Any, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0.0 <= float(value) <= 1.0:
        raise ValueError(f"{label} must be a number in [0,1]")
    return float(value)

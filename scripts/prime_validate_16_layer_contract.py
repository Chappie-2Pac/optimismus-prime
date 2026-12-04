#!/usr/bin/env python3
"""Validate the machine-readable Prime L0--L15 acceptance contract."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any


EXPECTED_IDS = tuple(f"L{index}" for index in range(16))
ALLOWED_STATUS = {"implemented", "partial", "unimplemented", "blocked"}
REQUIRED_FIELDS = {
    "id",
    "name",
    "input",
    "output",
    "authority",
    "failure_state",
    "failure_codes",
    "acceptance_id",
    "wave",
    "status",
    "implementation_paths",
    "verification",
    "metric",
}


class ContractError(ValueError):
    """The acceptance contract is malformed or incomplete."""


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ContractError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def load_contract(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_no_duplicate_keys)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ContractError(f"cannot read contract: {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ContractError("contract root must be an object")
    if value.get("schema") != "prime-16-layer-contract.v1":
        raise ContractError("unsupported contract schema")
    layers = value.get("layers")
    if not isinstance(layers, list) or len(layers) != 16:
        raise ContractError("contract must contain exactly 16 layers")
    ids: list[str] = []
    for index, layer in enumerate(layers):
        if not isinstance(layer, dict):
            raise ContractError(f"layer {index} must be an object")
        missing = REQUIRED_FIELDS - set(layer)
        if missing:
            raise ContractError(f"layer {index} misses: {', '.join(sorted(missing))}")
        layer_id = layer["id"]
        if not isinstance(layer_id, str):
            raise ContractError(f"layer {index} id must be text")
        ids.append(layer_id)
        if layer["acceptance_id"] != f"AC-{layer_id}":
            raise ContractError(f"{layer_id} acceptance id is not bound")
        if layer["status"] not in ALLOWED_STATUS:
            raise ContractError(f"{layer_id} has unknown status: {layer['status']}")
        for field in ("input", "output", "failure_codes", "implementation_paths", "verification"):
            values = layer[field]
            if not isinstance(values, list) or not values or any(not isinstance(item, str) or not item for item in values):
                raise ContractError(f"{layer_id}.{field} must be a non-empty string list")
        if not isinstance(layer["metric"], str) or not layer["metric"].strip():
            raise ContractError(f"{layer_id}.metric must be non-empty text")
    if tuple(ids) != EXPECTED_IDS:
        raise ContractError(f"layer order must be {EXPECTED_IDS}, got {tuple(ids)}")
    return value


def validate_contract(path: Path, *, require_complete: bool = False) -> dict[str, Any]:
    contract = load_contract(path)
    project_root = path.parent.parent
    statuses = {layer["status"] for layer in contract["layers"]}
    for layer in contract["layers"]:
        for field in ("implementation_paths", "verification"):
            for relative in layer[field]:
                candidate = Path(relative)
                if candidate.is_absolute() or ".." in candidate.parts:
                    raise ContractError(f"{layer['id']}.{field} escapes project root: {relative}")
                if not (project_root / candidate).exists():
                    raise ContractError(f"{layer['id']}.{field} path is missing: {relative}")
    if require_complete and statuses != {"implemented"}:
        incomplete = [layer["id"] for layer in contract["layers"] if layer["status"] != "implemented"]
        raise ContractError(f"16-layer completion gate is not green: {','.join(incomplete)}")
    return {
        "schema": contract["schema"],
        "contract_id": contract.get("contract_id"),
        "layer_count": len(contract["layers"]),
        "statuses": {status: sum(layer["status"] == status for layer in contract["layers"]) for status in sorted(ALLOWED_STATUS)},
        "complete": statuses == {"implemented"},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    project_root = Path(__file__).resolve().parents[1]
    parser.add_argument("--contract", type=Path, default=project_root / "contracts" / "prime_16_layer_contract.json")
    parser.add_argument("--require-complete", action="store_true")
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)
    try:
        result = validate_contract(args.contract.resolve(), require_complete=args.require_complete)
    except ContractError as exc:
        print(f"contract_status=invalid\nerror={exc}", file=sys.stderr)
        return 111
    if args.as_json:
        print(json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
    else:
        print(f"contract_status=valid\nlayer_count={result['layer_count']}\ncomplete={str(result['complete']).lower()}")
        for status, count in result["statuses"].items():
            print(f"status_{status}={count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

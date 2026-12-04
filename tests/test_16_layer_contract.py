from __future__ import annotations

from pathlib import Path

from scripts.prime_validate_16_layer_contract import load_contract, validate_contract


ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "contracts" / "prime_16_layer_contract.json"


def test_prime_contract_has_exactly_sixteen_traceable_layers() -> None:
    result = validate_contract(CONTRACT)
    assert result["layer_count"] == 16
    assert result["complete"] is True
    contract = load_contract(CONTRACT)
    assert [layer["id"] for layer in contract["layers"]] == [f"L{index}" for index in range(16)]
    assert [layer["acceptance_id"] for layer in contract["layers"]] == [f"AC-L{index}" for index in range(16)]


def test_prime_contract_has_no_unimplemented_or_partial_layers() -> None:
    contract = load_contract(CONTRACT)
    assert all(layer["status"] == "implemented" for layer in contract["layers"])
    assert validate_contract(CONTRACT)["complete"] is True

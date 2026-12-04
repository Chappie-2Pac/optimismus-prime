from __future__ import annotations

from pathlib import Path

from scripts.prime_public_release_audit import audit


def _write(root: Path, relative: str, text: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_public_checkout_has_no_private_planning_material(tmp_path: Path) -> None:
    _write(tmp_path, "README.md", "public\n")
    _write(tmp_path, "docs/architecture.md", "public architecture\n")
    _write(tmp_path, "docs/MASTERPLAN_INTERNAL.md", "private plan\n")
    findings = audit(tmp_path)
    assert any(item.category == "private_document" for item in findings)


def test_public_checkout_rejects_user_paths(tmp_path: Path) -> None:
    _write(tmp_path, "README.md", "do not publish /home/alice/private\n")
    findings = audit(tmp_path)
    assert any(item.category == "absolute_user_path" for item in findings)


def test_public_checkout_ignores_local_build_and_environment_artifacts(tmp_path: Path) -> None:
    _write(tmp_path, ".venv/bin/python", "local environment\n")
    _write(tmp_path, "build/lib/example.py", "local build\n")
    _write(tmp_path, "package.egg-info/PKG-INFO", "local metadata\n")
    _write(tmp_path, "__pycache__/example.cpython-313.pyc", "local bytecode\n")

    assert audit(tmp_path) == []

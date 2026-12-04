from __future__ import annotations

from pathlib import Path

from scripts.prime_release_opsec_audit import audit, classify_path


def _write(root: Path, relative: str, content: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def test_audit_separates_historical_notes_from_release_findings(tmp_path: Path) -> None:
    _write(tmp_path, "README.md", "portable release\n")
    _write(
        tmp_path,
        "packaging/bundles/fixture.env",
        "PRIME_BUNDLE_ID=fixture\nPRIME_BUNDLE_BASE_PROFILE=profiles/core.env\n",
    )
    _write(tmp_path, "docs/MASTERPLAN_OLD.md", "historical /home/alice/private-note\n")

    findings = audit(tmp_path)

    assert classify_path(tmp_path, tmp_path / "README.md") == "release"
    assert classify_path(tmp_path, tmp_path / "docs/MASTERPLAN_OLD.md") == "historical"
    assert any(item.category == "absolute_user_path" and item.classification == "historical" for item in findings)
    assert not any(item.severity == "error" for item in findings)

    release_findings = audit(tmp_path, include_historical=False)
    assert not any(item.path == "docs/MASTERPLAN_OLD.md" for item in release_findings)


def test_audit_rejects_release_secrets_and_executable_bundle_content(tmp_path: Path) -> None:
    _write(tmp_path, "README.md", "See /home/alice/project\nAPI_KEY=supersecretvalue123\n")
    _write(
        tmp_path,
        "packaging/bundles/malicious.env",
        "PRIME_BUNDLE_ID=fixture\nPRIME_BUNDLE_NOTES=$(touch pwned)\n",
    )
    _write(tmp_path, "packaging/install/run.sh", "source packaging/bundles/malicious.env\n")

    findings = audit(tmp_path, include_historical=False)
    categories = {item.category for item in findings}

    assert "absolute_user_path" in categories
    assert "secret_candidate" in categories
    assert "bundle_executable_content" in categories
    assert "bundle_source_execution" in categories
    assert all(item.severity == "error" for item in findings)

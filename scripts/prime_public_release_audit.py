#!/usr/bin/env python3
"""Fail closed when a public checkout contains private release material."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re


ROOT_FILES = {".gitignore", "LICENSE", "README.md", "SECURITY.md", "conftest.py", "pyproject.toml"}
PUBLIC_DOCS = {
    "docs/architecture.md",
    "docs/assets/optimismus-verification-proof.svg",
    "docs/release-boundaries.md",
    "docs/security-model.md",
    "docs/state-machine.md",
    "docs/verification.md",
}
PUBLIC_PACKAGING = {
    "packaging/README.md",
    "packaging/bundles/README.md",
    "packaging/bundles/core-minimal.env",
    "packaging/install/README.md",
    "packaging/install/prime-install.sh",
    "packaging/install/prime-materialize-rollout-skeleton.sh",
    "packaging/launchers/README.md",
    "packaging/launchers/prime-launch.sh",
}
PUBLIC_PROFILES = {"profiles/core-target-minimal.env"}
PUBLIC_CONTRACTS = {"contracts/prime_16_layer_contract.json"}
ALLOWED_TOP_LEVEL = {".github", "contracts", "docs", "lib", "mcp", "modules", "packaging", "profiles", "scripts", "tests"}
LOCAL_GENERATED_PARTS = {
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "__pycache__",
    "build",
    "dist",
    "env",
    "venv",
}
PRIVATE_PATH_PARTS = {".venv", "env", "runtime", "storage", "work", "Plan", "Wissensdatenbank"}
PRIVATE_NAME = re.compile(
    r"(?:" + "|".join(("chap" + "pie", "werk" + "statt", "local" + "-mother", "mother" + "-session", "workspace[_-]?reconcile")) + r")",
    re.IGNORECASE,
)
PRIVATE_DOC_NAME = re.compile(
    r"(?:" + "|".join(("master" + "plan", "blue" + "print", "road" + "map", "work" + "shop", "project[_-]?truth", "mani" + "fest", "context[_-]?capsule", "status[_-]?audit")) + r")",
    re.IGNORECASE,
)
PRIVATE_CONTENT = (
    "OPTIMISMUS_PRIME_MOTHERSYSTEM_" + "MASTER" + "PLAN",
    "CHAPPIE_10_10_" + "MANI" + "FEST",
    "DOMINANCE_" + "BLUE" + "PRINT",
    "SOURCE-BACKUP",
)
ABSOLUTE_USER_PATH = re.compile(r"(?<![A-Za-z0-9_])/(?:home|Users)/[A-Za-z0-9._-]+(?:/|$)")


@dataclass(frozen=True)
class Finding:
    severity: str
    category: str
    path: str
    message: str


def _relative(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _is_local_generated_path(root: Path, path: Path) -> bool:
    relative = _relative(root, path)
    parts = Path(relative).parts
    return any(
        part in LOCAL_GENERATED_PARTS
        or part == ".venv"
        or part.startswith(".venv-")
        or part.endswith(".egg-info")
        for part in parts
    )


def _files(root: Path) -> list[Path]:
    return sorted(
        path
        for path in root.rglob("*")
        if ".git" not in path.relative_to(root).parts
        and not _is_local_generated_path(root, path)
        and (path.is_file() or path.is_symlink())
    )


def _path_findings(root: Path, path: Path) -> list[Finding]:
    relative = _relative(root, path)
    parts = Path(relative).parts
    if path.is_symlink():
        return [Finding("error", "symlink", relative, "public release paths must not be symlinks")]
    if any(part == "__pycache__" or part.endswith((".pyc", ".pyo")) for part in parts):
        return [Finding("error", "runtime_artifact", relative, "runtime bytecode is not release material")]
    if any(part in PRIVATE_PATH_PARTS for part in parts):
        return [Finding("error", "private_runtime_path", relative, "private or runtime-only path is present")]
    if PRIVATE_NAME.search(relative):
        return [Finding("error", "private_project_path", relative, "project-specific integration or workspace path is not public material")]
    top = parts[0] if parts else ""
    if len(parts) == 1 and relative not in ROOT_FILES and top not in ALLOWED_TOP_LEVEL:
        return [Finding("error", "unexpected_root_file", relative, "root file is not allowlisted")]
    if top not in ALLOWED_TOP_LEVEL and relative not in ROOT_FILES:
        return [Finding("error", "unexpected_top_level", relative, "path is outside the public release roots")]
    if top == "docs" and relative not in PUBLIC_DOCS:
        message = "document is not part of the public documentation set"
        if PRIVATE_DOC_NAME.search(path.name):
            message = "private planning or work-history document is not public material"
        return [Finding("error", "private_document", relative, message)]
    if top == "packaging" and relative not in PUBLIC_PACKAGING:
        return [Finding("error", "private_packaging", relative, "only the public core packaging surface is released")]
    if top == "profiles" and relative not in PUBLIC_PROFILES:
        return [Finding("error", "private_profile", relative, "profile is not part of the public core bundle")]
    if top == "contracts" and relative not in PUBLIC_CONTRACTS:
        return [Finding("error", "private_contract", relative, "contract is not part of the public release")]
    return []


def _content_findings(root: Path, path: Path) -> list[Finding]:
    relative = _relative(root, path)
    if relative == "scripts/prime_public_release_audit.py" or relative.startswith("tests/") or not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
        return []
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return []
    findings: list[Finding] = []
    if ABSOLUTE_USER_PATH.search(text):
        findings.append(Finding("error", "absolute_user_path", relative, "public material contains a user-specific absolute path"))
    upper = text.upper()
    for token in PRIVATE_CONTENT:
        if token in upper:
            findings.append(Finding("error", "private_reference", relative, f"private release marker found: {token}"))
    return findings


def audit(root: Path) -> list[Finding]:
    root = root.resolve(strict=True)
    findings: list[Finding] = []
    for path in _files(root):
        findings.extend(_path_findings(root, path))
        findings.extend(_content_findings(root, path))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)
    try:
        root = args.root.resolve(strict=True)
        findings = audit(root)
        result = {"status": "PASS" if not findings else "FAIL", "file_count": len(_files(root)), "findings": [asdict(item) for item in findings]}
    except (OSError, ValueError) as exc:
        result = {"status": "FAIL", "file_count": 0, "findings": [asdict(Finding("error", "audit_error", str(args.root), str(exc)))]}
    if args.as_json:
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    else:
        print(f"status={result['status']}")
        print(f"file_count={result['file_count']}")
        for finding in result["findings"]:
            print(f"{finding['severity']}:{finding['category']}:{finding['path']}:{finding['message']}")
    return 0 if result["status"] == "PASS" else 111


if __name__ == "__main__":
    raise SystemExit(main())

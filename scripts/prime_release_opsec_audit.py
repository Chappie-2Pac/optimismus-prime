#!/usr/bin/env python3
"""Audit release-facing Prime files for portability and OPSEC hazards.

The audit is intentionally read-only.  It distinguishes release-facing files
from historical/internal notes so that old work records remain available and
visible as findings without being treated as release content automatically.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import sys
from typing import Iterable


TEXT_SUFFIXES = {
    ".env",
    ".json",
    ".md",
    ".mjs",
    ".ps1",
    ".py",
    ".sh",
    ".sql",
    ".tsv",
    ".txt",
    ".yaml",
    ".yml",
}

# These are deliberately conservative: they identify material that can be
# presented as user-facing documentation without treating every old workshop
# note as a public release document.
PUBLIC_DOC_NAMES = {
    name.upper()
    for name in {
        "BOUNDARY_MAP.md",
        "CORE_PROFILE_MODEL.md",
        "NO_PYTHON_PATH.md",
        "PORTABILITY_AND_INSTALL_MODEL.md",
        "PRIME_MCP_READONLY.md",
        "PRIME_RESUME_PACKET.md",
        "PROJECT_BOUNDARIES.md",
        "PRIMESHELL_LANGUAGE.md",
    }
}

HISTORICAL_NAME_MARKERS = (
    "ARCHITECTURE_DRAFT",
    "AUDIT",
    "BLUEPRINT",
    "DRAFT",
    "HANDOFF",
    "MASTERPLAN",
    "MATRIX",
    "NEXT_STACK",
    "ROADMAP",
    "SESSION",
    "SNAPSHOT",
    "STATUS",
    "WORKSHOP",
    "YOCTO",
)

AUDIT_SCRIPT_NAME = "scripts/prime_release_opsec_audit.py"

# The patterns are intentionally high-confidence.  Generic words such as
# "token" or "secret" are not enough to call a value a leaked credential.
ABSOLUTE_USER_PATH = re.compile(
    r"(?<![A-Za-z0-9_$])/(?:home|Users)/[A-Za-z0-9._-]+(?:/[^\s`\"'<>\]})]+)?"
)
WINDOWS_USER_PATH = re.compile(r"(?i)(?<![A-Za-z0-9_])(?:[A-Z]:\\Users\\[^\s\"'<>]+)")
ABSOLUTE_TMP_PATH = re.compile(r"(?<![A-Za-z0-9_$])/tmp/[A-Za-z0-9._${}/+-]+")
PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA |PGP )?PRIVATE KEY-----")
HIGH_CONFIDENCE_TOKEN = re.compile(
    r"(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|"
    r"AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{20,})"
)
BEARER_VALUE = re.compile(r"(?i)\b(?:authorization\s*:\s*)?bearer\s+[A-Za-z0-9._-]{20,}")
SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(?:api[_-]?key|access[_-]?token|secret|password|passwd)\s*[:=]\s*"
    r"(?![\"']?(?:$|<|>|\$|\{|your[_-]|example|placeholder|replace|unset|none|null|changeme))"
    r"[\"']?[A-Za-z0-9+/=_-]{12,}[\"']?"
)

BUNDLE_EXECUTION_MARKERS = re.compile(r"(?:\$\(|\$\{|`|\beval\b|\bsource\b|\bcommand\s+-v\b)")
BUNDLE_SOURCE = re.compile(
    r"(?i)(?:^|[;&|]\s*)(?:source|\.)\s+[^#\n]*(?:\.env|bundle)[^#\n]*"
)
PLANNED_INTERNAL = re.compile(
    r"(?i)\b(?:masterplan|blueprint|roadmap|planned|geplant|incubator|"
    r"not implemented|unimplemented|noch nicht|nicht abgeschlossen|"
    r"future field|coming soon|TODO|FIXME|TBD)\b"
)


@dataclass(frozen=True)
class Finding:
    category: str
    severity: str
    classification: str
    path: str
    line: int
    message: str
    excerpt: str


def _relative(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def classify_path(root: Path, path: Path) -> str:
    relative = _relative(root, path)
    if relative == "README.md" or relative.startswith(("packaging/", "contracts/", "modules/", "scripts/", "lib/")):
        return "release"
    if relative.startswith("docs/"):
        name = path.name.upper()
        if name in PUBLIC_DOC_NAMES:
            return "public-doc"
        if any(marker in name for marker in HISTORICAL_NAME_MARKERS):
            return "historical"
        return "internal-doc"
    return "out-of-scope"


def iter_files(root: Path) -> Iterable[Path]:
    roots = [root / "README.md", root / "packaging", root / "contracts", root / "modules", root / "scripts", root / "lib", root / "docs"]
    seen: set[Path] = set()
    for candidate_root in roots:
        candidates = [candidate_root] if candidate_root.is_file() else candidate_root.rglob("*") if candidate_root.exists() else []
        for path in candidates:
            if not path.is_file() or path.is_symlink() or path in seen:
                continue
            if path.name == "prime_release_opsec_audit.py" and _relative(root, path) == AUDIT_SCRIPT_NAME:
                continue
            if path.suffix.lower() not in TEXT_SUFFIXES:
                continue
            try:
                data = path.read_bytes()
            except OSError:
                continue
            if b"\x00" in data:
                continue
            seen.add(path)
            yield path


def _excerpt(line: str) -> str:
    return " ".join(line.strip().split())[:240]


def _add_match(
    findings: list[Finding],
    *,
    category: str,
    severity: str,
    classification: str,
    path: Path,
    root: Path,
    line_number: int,
    line: str,
    message: str,
) -> None:
    findings.append(
        Finding(
            category=category,
            severity=severity,
            classification=classification,
            path=_relative(root, path),
            line=line_number,
            message=message,
            excerpt=_excerpt(line),
        )
    )


def _severity_for_portability(classification: str) -> str:
    return "error" if classification in {"release", "public-doc"} else "warning"


def audit(root: Path, *, include_historical: bool = True) -> list[Finding]:
    root = root.resolve()
    findings: list[Finding] = []
    bundle_files: list[Path] = []

    for path in iter_files(root):
        classification = classify_path(root, path)
        if not include_historical and classification not in {"release", "public-doc"}:
            continue
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError) as exc:
            _add_match(
                findings,
                category="unreadable_text",
                severity="error" if classification in {"release", "public-doc"} else "warning",
                classification=classification,
                path=path,
                root=root,
                line_number=1,
                line="",
                message=f"text file cannot be read as UTF-8: {exc}",
            )
            continue

        if _relative(root, path).startswith("packaging/bundles/") and path.suffix == ".env":
            bundle_files.append(path)

        for line_number, line in enumerate(lines, start=1):
            if root.as_posix() in line:
                _add_match(
                    findings,
                    category="absolute_workspace_path",
                    severity=_severity_for_portability(classification),
                    classification=classification,
                    path=path,
                    root=root,
                    line_number=line_number,
                    line=line,
                    message="checkout-specific absolute workspace path",
                )
            for match in ABSOLUTE_USER_PATH.finditer(line):
                value = match.group(0)
                if value in {"/home/<user>", "/Users/<user>"}:
                    continue
                _add_match(
                    findings,
                    category="absolute_user_path",
                    severity=_severity_for_portability(classification),
                    classification=classification,
                    path=path,
                    root=root,
                    line_number=line_number,
                    line=line,
                    message=f"absolute user path: {value}",
                )
            for match in WINDOWS_USER_PATH.finditer(line):
                _add_match(
                    findings,
                    category="absolute_user_path",
                    severity=_severity_for_portability(classification),
                    classification=classification,
                    path=path,
                    root=root,
                    line_number=line_number,
                    line=line,
                    message=f"absolute Windows user path: {match.group(0)}",
                )
            for match in ABSOLUTE_TMP_PATH.finditer(line):
                _add_match(
                    findings,
                    category="absolute_temp_path",
                    severity="info",
                    classification=classification,
                    path=path,
                    root=root,
                    line_number=line_number,
                    line=line,
                    message=f"absolute temporary path (review for portability): {match.group(0)}",
                )
            if PRIVATE_KEY.search(line) or HIGH_CONFIDENCE_TOKEN.search(line) or BEARER_VALUE.search(line) or SECRET_ASSIGNMENT.search(line):
                _add_match(
                    findings,
                    category="secret_candidate",
                    severity="error",
                    classification=classification,
                    path=path,
                    root=root,
                    line_number=line_number,
                    line=line,
                    message="high-confidence credential or secret-shaped value",
                )
            # These are contract vocabulary rather than roadmap claims:
            # ``plan-only`` is an execution policy, the guard plugin hook is
            # a required API identifier, and ``unimplemented`` is one of the
            # validator's allowed input states.
            planning_line = line.replace("experimental.chat.messages.transform", "")
            if _relative(root, path) == "scripts/prime_validate_16_layer_contract.py":
                planning_line = planning_line.replace("unimplemented", "")
            if PLANNED_INTERNAL.search(planning_line):
                _add_match(
                    findings,
                    category="planned_internal",
                    severity="warning",
                    classification=classification,
                    path=path,
                    root=root,
                    line_number=line_number,
                    line=line,
                    message="planned/internal roadmap language is visible in this file",
                )

            relative = _relative(root, path)
            if relative.startswith(("packaging/", "lib/")) and BUNDLE_SOURCE.search(line):
                _add_match(
                    findings,
                    category="bundle_source_execution",
                    severity="error",
                    classification=classification,
                    path=path,
                    root=root,
                    line_number=line_number,
                    line=line,
                    message="bundle or .env content is sourced as shell code",
                )

    for bundle in bundle_files:
        classification = classify_path(root, bundle)
        try:
            lines = bundle.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError):
            continue
        seen_keys: set[str] = set()
        for line_number, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            if "=" not in line:
                _add_match(
                    findings,
                    category="bundle_format",
                    severity="error",
                    classification=classification,
                    path=bundle,
                    root=root,
                    line_number=line_number,
                    line=line,
                    message="bundle line is not a KEY=VALUE record",
                )
                continue
            key, value = line.split("=", 1)
            if not re.fullmatch(r"PRIME_BUNDLE_[A-Z0-9_]+", key):
                _add_match(
                    findings,
                    category="bundle_format",
                    severity="error",
                    classification=classification,
                    path=bundle,
                    root=root,
                    line_number=line_number,
                    line=line,
                    message=f"bundle key is outside PRIME_BUNDLE_* namespace: {key}",
                )
            if key in seen_keys:
                _add_match(
                    findings,
                    category="bundle_format",
                    severity="error",
                    classification=classification,
                    path=bundle,
                    root=root,
                    line_number=line_number,
                    line=line,
                    message=f"duplicate bundle key: {key}",
                )
            seen_keys.add(key)
            if BUNDLE_EXECUTION_MARKERS.search(value):
                _add_match(
                    findings,
                    category="bundle_executable_content",
                    severity="error",
                    classification=classification,
                    path=bundle,
                    root=root,
                    line_number=line_number,
                    line=line,
                    message="bundle value contains shell evaluation/source syntax",
                )

    return findings


def _render_text(findings: list[Finding], *, root: Path) -> str:
    errors = sum(f.severity == "error" for f in findings)
    warnings = sum(f.severity == "warning" for f in findings)
    infos = sum(f.severity == "info" for f in findings)
    lines = [
        f"release_opsec_audit_root={root}",
        f"findings={len(findings)} errors={errors} warnings={warnings} info={infos}",
    ]
    for finding in findings:
        lines.append(
            f"[{finding.severity.upper()}] {finding.category} "
            f"({finding.classification}) {finding.path}:{finding.line}: "
            f"{finding.message} :: {finding.excerpt}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--release-only", action="store_true", help="omit historical documentation findings")
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--fail-on-warning", action="store_true", help="return failure for warnings as well as errors")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    findings = audit(root, include_historical=not args.release_only)
    if args.as_json:
        print(json.dumps([asdict(finding) for finding in findings], ensure_ascii=False, sort_keys=True, indent=2))
    else:
        print(_render_text(findings, root=root))
    has_error = any(finding.severity == "error" for finding in findings)
    has_warning = any(finding.severity == "warning" for finding in findings)
    return 111 if has_error or (args.fail_on_warning and has_warning) else 0


if __name__ == "__main__":
    raise SystemExit(main())

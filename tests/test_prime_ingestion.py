from __future__ import annotations

from pathlib import Path

from modules.prime_ingestion import RawSource, build_incremental_scan, capture_git_snapshot
from modules.understanding_s0 import UnderstandingRegistry


def test_incremental_scan_reports_stable_changes_and_never_claims_partial_removals(tmp_path: Path) -> None:
    project = tmp_path / "project"
    output = tmp_path / "output"
    project.mkdir()
    output.mkdir()
    (project / "a.txt").write_text("one", encoding="utf-8")
    with UnderstandingRegistry(output, scan_id_factory=iter(("scan-1", "scan-2", "scan-3")).__next__) as registry:
        registry.register_project("project-1", project, (tmp_path,))
        registry.register_source("project-1", "source-1")
        previous = registry.scan("project-1", "source-1").manifest
        (project / "a.txt").write_text("two", encoding="utf-8")
        (project / "b.txt").write_text("new", encoding="utf-8")
        current = registry.scan("project-1", "source-1").manifest
        delta = build_incremental_scan(previous, current)
        assert delta.complete
        assert [(item.relative_path, item.change) for item in delta.deltas] == [("a.txt", "modified"), ("b.txt", "added")]
        partial = registry.scan("project-1", "source-1", max_files=1).manifest
        partial_delta = build_incremental_scan(current, partial)
        assert not partial_delta.complete
        assert partial_delta.unknown_remainder
        assert all(item.change != "removed" for item in partial_delta.deltas)


def test_raw_source_and_git_snapshot_are_hash_bound(tmp_path: Path) -> None:
    project = tmp_path / "project"
    output = tmp_path / "output"
    project.mkdir()
    output.mkdir()
    (project / "a.txt").write_text("one", encoding="utf-8")
    with UnderstandingRegistry(output, scan_id_factory=iter(("scan-1",)).__next__) as registry:
        registry.register_project("project-1", project, (tmp_path,))
        registry.register_source("project-1", "source-1")
        manifest = registry.scan("project-1", "source-1").manifest
        raw = RawSource.from_manifest(manifest)
        assert raw.raw_source_hash == RawSource.from_manifest(manifest).raw_source_hash
        assert raw.files[0].sensitivity == "normal"

    snapshot = capture_git_snapshot(Path(__file__).resolve().parents[1])
    assert snapshot.snapshot_hash == capture_git_snapshot(Path(__file__).resolve().parents[1]).snapshot_hash
    assert snapshot.status in {"AVAILABLE", "NOT_GIT", "UNAVAILABLE", "ERROR"}

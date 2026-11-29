"""Stat-cache identity (R's A1): edits that keep size, mtime and file ID.

BM-02's stat cache serves a file's digest when its size, mtime and file ID are unchanged. BM-06
re-hashes the cache-served grader, tests, task-definition and instruction files on every
inspection, so such an edit there is seen; for other files it is a documented residual that the
result always states (STAT_CACHE_NOTE) and that audits close with BM-02's ensure_current.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.inspection.service import STAT_CACHE_NOTE
from ontral_boundary.inspection.source import WorkspaceTreeSource
from ontral_boundary.workspace.safepath import SafePath


def _flip_keeping_stat(path: Path) -> None:
    """Change one byte; restore the mtime; the size and the file ID stay the same."""
    before = os.stat(path)
    data = bytearray(path.read_bytes())
    data[-2] = ord("X") if data[-2] != ord("X") else ord("Y")
    with path.open("r+b") as handle:  # rewrite in place: same file, same ID
        handle.write(bytes(data))
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    after = os.stat(path)
    assert (after.st_size, after.st_mtime_ns, after.st_ino) == (before.st_size, before.st_mtime_ns, before.st_ino)


@pytest.mark.case("MCP-TOOL-INSPECT-002")
def test_an_edit_of_the_grader_that_keeps_size_mtime_and_id_is_seen(kit: Any, evidence: Any) -> None:
    tree = kit.copy("lab-v18", "lab")
    first = kit.inspect("lab")
    _flip_keeping_stat(tree / "tests" / "test.sh")
    second = kit.inspect("lab")
    truth = kit.inspect("lab", use_stat_cache=False)
    assert second.result.environment_id == truth.result.environment_id != first.result.environment_id
    assert second.stats.stale_cache_entries == 1
    assert second.stats.verified is True, "a stale entry forces a full re-hash without the cache"
    third = kit.inspect("lab")
    assert third.result.environment_id == second.result.environment_id
    assert third.stats.stale_cache_entries == 0, "the stale cache row was replaced"
    assert third.stats.cache_hits == third.stats.files
    evidence(
        "A1-stat-cache-grader-edit.json",
        {
            "before_edit": first.result.environment_id,
            "after_edit_cached": second.result.environment_id,
            "after_edit_uncached": truth.result.environment_id,
            "stats_after_edit": second.stats.model_dump(mode="json"),
            "stats_next_run": third.stats.model_dump(mode="json"),
        },
    )


def test_other_files_are_a_stated_residual(kit: Any) -> None:
    tree = kit.copy("lab-v18", "lab")
    first = kit.inspect("lab")
    assert STAT_CACHE_NOTE in first.result.known_unknowns, "stated on every cached inspection, first one included"
    _flip_keeping_stat(tree / "environment" / "app" / "seed.json")
    second = kit.inspect("lab")
    assert second.result.environment_id == first.result.environment_id, "documented residual (BM-02 cache)"
    assert second.stats.stale_cache_entries == 0
    assert STAT_CACHE_NOTE in second.result.known_unknowns
    assert STAT_CACHE_NOTE in second.manifest.known_unknowns
    truth = kit.inspect("lab", use_stat_cache=False)
    assert truth.result.environment_id != first.result.environment_id
    assert STAT_CACHE_NOTE not in truth.result.known_unknowns, "without the cache there is nothing to state"
    assert truth.stats.verified is True


def test_the_reverified_classes_are_only_the_cache_served_ones(kit: Any) -> None:
    kit.copy("lab-v18", "lab")
    first = kit.inspect("lab")
    assert first.stats.reverified_files == 0, "nothing was cache-served on the first inspection"
    second = kit.inspect("lab")
    assert second.stats.reverified_files == 3, "task.toml, instruction.md and tests/test.sh"
    assert second.stats.digests_computed == 0
    assert second.stats.reverified_bytes * 2 < second.stats.bytes_total, "the rest still comes from the cache"
    assert len(STAT_CACHE_NOTE) <= 280


def test_a_cache_row_is_not_replaced_when_the_file_changes_while_it_is_rehashed(
    kit: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The stale row is replaced only when the file's stat held still during the re-hash."""
    tree = kit.copy("lab-v18", "lab")
    first = kit.inspect("lab")
    rows = kit.store.identities.get(first.result.environment_id).files
    old_digest = next(r[2] for r in rows if r[0] == "tests/test.sh")
    script = tree / "tests" / "test.sh"
    _flip_keeping_stat(script)
    original = WorkspaceTreeSource.reverify

    def racing(self: WorkspaceTreeSource, rel_path: str) -> tuple[str, int]:
        result = original(self, rel_path)
        if rel_path == "tests/test.sh":
            info = os.stat(script)
            os.utime(script, ns=(info.st_atime_ns, info.st_mtime_ns + 1_000_000_000))
        return result

    monkeypatch.setattr(WorkspaceTreeSource, "reverify", racing)
    second = kit.inspect("lab")
    assert second.stats.stale_cache_entries == 1
    assert second.stats.verified is True
    namespace = str(SafePath.resolve(kit.scope(), "lab").path)
    cached = kit.store.stat_cache.load(namespace)["tests/test.sh"]
    assert cached.sha256 == old_digest, "a row whose file moved under the re-hash is not rewritten"


def test_files_past_the_reverification_bound_are_stated(kit: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("ontral_boundary.inspection.service.MAX_REVERIFY_FILES", 1)
    kit.copy("lab-v18", "lab")
    first = kit.inspect("lab")
    second = kit.inspect("lab")
    notes = [u for u in first.result.known_unknowns if "past the re-verification bound" in u]
    assert len(notes) == 1
    assert notes[0].startswith("2 grader, tests, task-definition or instruction files")
    assert second.stats.reverified_files == 1
    assert second.manifest_bytes() == first.manifest_bytes(), "the note depends on the tree only"

"""Snapshots: verified copies (SNAPSHOT-VERIFY-001) and cleanup with orphans (SNAPSHOT-CLEAN-001)."""

from __future__ import annotations

import contextlib
import hashlib
import os
import stat
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.enums import ComponentClass
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import IdentityFile
from ontral_boundary.contracts.ports import SnapshotRef
from ontral_boundary.workspace.readers import open_regular, read_text
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.scope import RootScope, WalkLimits
from ontral_boundary.workspace.snapshot import CHANGED, Snapshot, SnapshotManifest, SnapshotState
from ontral_boundary.workspace.walk import bounded_walk

EvidenceWriter = Callable[[str, Any], None]
FILES = {
    "task.toml": b"version = '1.0'\n",
    "instruction.md": b"Fix the service.\n",
    "environment/Dockerfile": b"FROM python:3.12-slim\n",
    "environment/app/main.py": b"print('hi')\n",
    "tests/test.sh": b"#!/bin/sh\npytest -q\n",
    ".env": b"API_KEY=sk-test-123\n",
}


def _environment(tmp_path: Path, *, state_inside: bool = False) -> tuple[RootScope, Path, SnapshotManifest]:
    env = tmp_path / "env"
    for rel, data in FILES.items():
        (env / rel).parent.mkdir(parents=True, exist_ok=True)
        (env / rel).write_bytes(data)
    scope = RootScope.from_settings([env], state_dir=None if state_inside else tmp_path / "state")
    return scope, env, _manifest(scope)


def _manifest(scope: RootScope) -> SnapshotManifest:
    """What BM-02 would compute: identity rows for every regular file (hashed here, in the test)."""
    top = SafePath.resolve(scope, ".")
    rows = []
    for entry in bounded_walk(top):
        if entry.kind == "file":
            data = (top.path / entry.rel_path).read_bytes()
            rows.append(
                IdentityFile(
                    entry.rel_path, ComponentClass.DATA, "sha256:" + hashlib.sha256(data).hexdigest(), len(data)
                )
            )
    return SnapshotManifest("env_0123456789abcdef", top, tuple(rows))


def _listing(path: Path) -> list[str]:
    if not path.exists():
        return []
    return sorted(p.relative_to(path).as_posix() for p in path.rglob("*"))


def test_snapshot_copies_verified_read_only_files(tmp_path: Path, events: Any) -> None:
    scope, env, manifest = _environment(tmp_path, state_inside=True)
    assert scope.state_dir == Path(os.path.realpath(env)) / ".boundary"
    snap = Snapshot.create(manifest, scope.state_tmp, run_id="run-1")
    assert isinstance(snap, SnapshotRef)
    assert snap.state.value == "READY"
    assert snap.environment_id == "env_0123456789abcdef"
    assert snap.path == Path(os.path.realpath(scope.state_tmp)) / "run-1"
    assert snap.files == tuple(sorted(FILES))
    for rel, data in FILES.items():
        copied = snap.path / rel
        assert copied.read_bytes() == data
        assert not os.stat(copied).st_mode & stat.S_IWRITE, "snapshot files are read-only"
    assert events.named("snapshot.ready") == [{"run_id": "run-1", "files": len(FILES)}]
    with pytest.raises(BoundaryError) as caught:
        read_text(SafePath.resolve(scope, str(snap.path / ".env")))
    assert caught.value.code is ErrorCode.SCOPE_VIOLATION
    assert "credential files are never read" in caught.value.message
    snap.mark_in_use()
    assert snap.state is SnapshotState.IN_USE
    with pytest.raises(BoundaryError) as caught:
        snap.mark_in_use()
    assert caught.value.code is ErrorCode.CONFLICT
    assert snap.cleanup().removed


@pytest.mark.case("SNAPSHOT-VERIFY-001")
@pytest.mark.parametrize("change", ["modified", "same-size-modified", "deleted", "grown"])
def test_a_changed_file_raises_conflict_and_leaves_no_partial_snapshot(
    change: str, tmp_path: Path, write_evidence: EvidenceWriter
) -> None:
    scope, env, manifest = _environment(tmp_path)
    victim = env / "environment" / "app" / "main.py"
    if change == "modified":
        victim.write_bytes(b"print('tampered')\n")
    elif change == "same-size-modified":
        victim.write_bytes(b"print('HI')\n")
    elif change == "deleted":
        victim.unlink()
    else:
        victim.write_bytes(FILES["environment/app/main.py"] + b"# more\n")
    with pytest.raises(BoundaryError) as caught:
        Snapshot.create(manifest, scope.state_tmp, run_id="run-verify")
    error = caught.value
    assert error.code is ErrorCode.CONFLICT
    assert error.message == f"Conflict: environment/app/main.py: {CHANGED}"
    listing = _listing(Path(os.path.realpath(scope.state_tmp)))
    assert listing == [], "the partial snapshot directory is removed"
    write_evidence(f"snapshot_verify_001_{change}.json", {"error": error.to_payload(), "state_tmp_listing": listing})


def test_destination_run_id_and_limits_are_checked(tmp_path: Path) -> None:
    scope, _env, manifest = _environment(tmp_path)
    for bad in ("", "../x", "a/b", "x" * 65):
        with pytest.raises(BoundaryError) as caught:
            Snapshot.create(manifest, scope.state_tmp, run_id=bad)
        assert caught.value.code is ErrorCode.INVALID_ARGUMENT
    with pytest.raises(BoundaryError) as caught:
        Snapshot.create(manifest, tmp_path / "elsewhere")
    assert caught.value.code is ErrorCode.SCOPE_VIOLATION
    first = Snapshot.create(manifest, scope.state_tmp, run_id="dup")
    with pytest.raises(BoundaryError) as caught:
        Snapshot.create(manifest, scope.state_tmp, run_id="dup")
    assert caught.value.code is ErrorCode.CONFLICT
    first.cleanup()
    with pytest.raises(BoundaryError) as caught:
        Snapshot.create(manifest, scope.state_tmp, limits=WalkLimits(max_files=2))
    assert caught.value.code is ErrorCode.INPUT_TOO_LARGE
    with pytest.raises(BoundaryError) as caught:
        Snapshot.create(manifest, scope.state_tmp, limits=WalkLimits(max_total_bytes=10))
    assert caught.value.code is ErrorCode.INPUT_TOO_LARGE
    doubled = SnapshotManifest(manifest.environment_id, manifest.source, manifest.files + manifest.files[:1])
    with pytest.raises(BoundaryError) as caught:
        Snapshot.create(doubled, scope.state_tmp)
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT
    generated = Snapshot.create(manifest, scope.state_tmp)
    assert generated.run_id.startswith("run_")
    generated.cleanup()


def test_a_path_that_became_a_link_is_a_conflict(tmp_path: Path, fs_caps: Any) -> None:
    scope, env, manifest = _environment(tmp_path)
    app = env / "environment" / "app"
    app.rename(env / "environment" / "app-old")
    other = env / "other"
    other.mkdir()
    (other / "main.py").write_bytes(FILES["environment/app/main.py"])
    if fs_caps.is_windows:
        fs_caps.make_junction(other, app)
    else:
        app.symlink_to(other, target_is_directory=True)
    with pytest.raises(BoundaryError) as caught:
        Snapshot.create(manifest, scope.state_tmp, run_id="run-link")
    assert caught.value.code is ErrorCode.CONFLICT
    assert _listing(Path(os.path.realpath(scope.state_tmp))) == []


@pytest.mark.case("SNAPSHOT-CLEAN-001")
def test_three_snapshots_are_removed_and_a_locked_fourth_is_orphaned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, events: Any, write_evidence: EvidenceWriter
) -> None:
    scope, _env, manifest = _environment(tmp_path)
    state_tmp = Path(os.path.realpath(scope.state_tmp))
    reports = []
    for index in range(3):
        snap = Snapshot.create(manifest, scope.state_tmp, run_id=f"run-{index}")
        snap.mark_in_use()
        reports.append(snap.cleanup())
    assert [r.state for r in reports] == [SnapshotState.CLEANED] * 3
    assert all(r.removed and not r.residual for r in reports)
    assert _listing(state_tmp) == []
    fourth = Snapshot.create(manifest, scope.state_tmp, run_id="run-3")
    locked = fourth.path / "environment" / "app" / "main.py"
    if os.name == "nt":
        handle = locked.open("rb")  # an open handle without FILE_SHARE_DELETE blocks removal on Windows
        mechanism = "open file handle (real Windows lock)"
    else:
        real_remove = os.remove

        def locked_remove(path: Any, *args: Any, **kwargs: Any) -> None:
            if Path(path) == locked:
                raise PermissionError(13, "simulated lock", str(path))
            real_remove(path, *args, **kwargs)

        monkeypatch.setattr(os, "remove", locked_remove)
        handle = None
        mechanism = "os.remove patched to fail for one file (simulated lock on POSIX)"
    try:
        orphan = fourth.cleanup()
    finally:
        if handle is not None:
            handle.close()
        monkeypatch.undo()
    assert orphan.state is SnapshotState.ORPHANED
    assert not orphan.removed
    assert orphan.run_id == "run-3"
    assert orphan.residual == ("environment/app/main.py",)
    assert fourth.state is SnapshotState.ORPHANED
    assert events.named("snapshot.orphaned") == [{"run_id": "run-3", "residual": 1}]
    listing_with_orphan = _listing(state_tmp)
    assert listing_with_orphan[0] == "run-3"
    retried = fourth.cleanup()
    assert retried.state is SnapshotState.CLEANED
    assert fourth.cleanup().state is SnapshotState.CLEANED, "cleanup is idempotent"
    assert _listing(state_tmp) == []
    write_evidence(
        "snapshot_clean_001.json",
        {
            "cleaned": [r.run_id for r in reports],
            "orphan": {"run_id": orphan.run_id, "state": orphan.state.value, "residual": list(orphan.residual)},
            "lock_mechanism": mechanism,
            "listing_with_orphan": listing_with_orphan,
            "after_retry": _listing(state_tmp),
        },
    )


# ---------------------------------------------------------------- links planted in a snapshot (fix round 1)
def _canary(tmp_path: Path) -> Path:
    """An outside directory with a read-only canary file and a nested canary directory."""
    outside = tmp_path / "outside"
    (outside / "nested").mkdir(parents=True)
    (outside / "canary.txt").write_bytes(b"CANARY-1")
    (outside / "nested" / "canary2.txt").write_bytes(b"CANARY-2")
    os.chmod(outside / "canary.txt", stat.S_IREAD)
    return outside


def _canary_state(outside: Path) -> dict[str, object]:
    files: dict[str, object] = {}
    for rel in ("canary.txt", "nested/canary2.txt"):
        path = outside / rel
        if path.exists():  # JSON-safe: digest, size and read-only flag, never the bytes
            data = path.read_bytes()
            files[rel] = {
                "sha256": hashlib.sha256(data).hexdigest(),
                "size": len(data),
                "writable": bool(os.stat(path).st_mode & stat.S_IWRITE),
            }
        else:
            files[rel] = None
    names = sorted(os.listdir(outside))
    return {"files": files, "names": names}


def _plant(fs_caps: Any, kind: str, target: Path, link: Path) -> None:
    if kind == "junction":
        fs_caps.make_junction(target, link)
    else:
        fs_caps.require_symlinks()
        link.symlink_to(target, target_is_directory=True)


LINK_PLACES = ["inside-a-directory", "replacing-a-directory", "replacing-the-snapshot"]


@contextlib.contextmanager
def _writable(directory: Path) -> Iterator[None]:
    """Let the test add or remove an entry in a read-only snapshot directory, then restore its mode.

    POSIX needs the parent's write bit to create or unlink an entry (Windows only checks the
    entry's read-only flag), so cleanup still meets the snapshot's read-only protection.
    """
    mode = stat.S_IMODE(os.lstat(directory).st_mode)
    os.chmod(directory, mode | stat.S_IRWXU)
    try:
        yield
    finally:
        os.chmod(directory, mode)


def _plant_in_snapshot(fs_caps: Any, kind: str, place: str, snap: Snapshot, outside: Path) -> None:
    if place == "inside-a-directory":
        app = snap.path / "environment" / "app"
        with _writable(app):
            _plant(fs_caps, kind, outside, app / "j")
        return
    victim = snap.path / "environment" if place == "replacing-a-directory" else snap.path
    with _writable(victim.parent):
        entries = sorted(victim.rglob("*"), key=lambda p: len(p.parts))
        os.chmod(victim, stat.S_IRWXU)
        for path in entries:  # top down, so every parent is writable before its entries go
            os.chmod(path, stat.S_IRWXU)
        for path in reversed(entries):
            (path.rmdir if path.is_dir() else path.unlink)()
        victim.rmdir()
        _plant(fs_caps, kind, outside, victim)


def _cleanup_never_follows(kind: str, place: str, tmp_path: Path, fs_caps: Any) -> dict[str, object]:
    if kind == "junction":
        fs_caps.require_windows("an NTFS directory junction")
    else:
        fs_caps.require_symlinks()
    scope, _env, manifest = _environment(tmp_path)
    outside = _canary(tmp_path)
    before = _canary_state(outside)
    snap = Snapshot.create(manifest, scope.state_tmp, run_id=f"run-{place}")
    snap.mark_in_use()
    _plant_in_snapshot(fs_caps, kind, place, snap, outside)
    report = snap.cleanup()
    after = _canary_state(outside)
    assert after == before, "nothing outside the snapshot is removed or changed (read-only flag included)"
    assert report.state is SnapshotState.CLEANED
    assert report.residual == ()
    assert not os.path.lexists(snap.path)
    return {"kind": kind, "place": place, "state": report.state.value, "canary_before": before, "canary_after": after}


@pytest.mark.case("PATH-ESCAPE-002")
@pytest.mark.parametrize("place", LINK_PLACES)
def test_cleanup_removes_a_planted_junction_never_its_target(
    place: str, tmp_path: Path, fs_caps: Any, write_evidence: EvidenceWriter
) -> None:
    """R finding (fix round 1): cleanup must not enter a junction planted while the snapshot is in use."""
    evidence = _cleanup_never_follows("junction", place, tmp_path, fs_caps)
    write_evidence(f"snapshot_cleanup_junction_{place}.json", evidence)


@pytest.mark.case("PATH-ESCAPE-001")
@pytest.mark.parametrize("place", LINK_PLACES)
def test_cleanup_removes_a_planted_symlink_never_its_target(place: str, tmp_path: Path, fs_caps: Any) -> None:
    """POSIX twin of the junction test (NOT_RUN where symlinks cannot be created)."""
    _cleanup_never_follows("symlink", place, tmp_path, fs_caps)


@pytest.mark.case("PATH-ESCAPE-002")
def test_a_junction_that_cannot_be_removed_leaves_the_snapshot_orphaned(
    tmp_path: Path, fs_caps: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    fs_caps.require_windows("an NTFS directory junction")
    scope, _env, manifest = _environment(tmp_path)
    outside = _canary(tmp_path)
    before = _canary_state(outside)
    snap = Snapshot.create(manifest, scope.state_tmp, run_id="run-stuck-link")
    junction = snap.path / "environment" / "app" / "j"
    fs_caps.make_junction(outside, junction)
    real_rmdir = os.rmdir

    def stuck_rmdir(path: Any, *args: Any, **kwargs: Any) -> None:
        if Path(path) == junction:
            raise PermissionError(13, "simulated lock", str(path))
        real_rmdir(path, *args, **kwargs)

    monkeypatch.setattr(os, "rmdir", stuck_rmdir)
    report = snap.cleanup()
    monkeypatch.undo()
    assert report.state is SnapshotState.ORPHANED, "never CLEANED while the link remains"
    assert report.residual == ("environment/app/j",)
    assert _canary_state(outside) == before
    assert snap.cleanup().state is SnapshotState.CLEANED
    assert _canary_state(outside) == before


@pytest.mark.case("PATH-ESCAPE-002")
@pytest.mark.parametrize("moment", ["before-a-copy", "after-the-copies"])
def test_create_never_writes_or_removes_through_a_planted_junction(
    moment: str, tmp_path: Path, fs_caps: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``create`` refuses a link in the snapshot it is filling, and its failure path removes the
    partial snapshot without entering the link."""
    fs_caps.require_windows("an NTFS directory junction")
    from ontral_boundary.workspace import snapshot as snapshot_module

    scope, _env, manifest = _environment(tmp_path)
    outside = _canary(tmp_path)
    before = _canary_state(outside)
    tops: list[Path] = []
    if moment == "before-a-copy":
        real_open = open_regular

        def planting_open(path: SafePath) -> Any:
            top = Path(os.path.realpath(scope.state_tmp)) / "run-plant"
            if not (top / "environment").exists():
                fs_caps.make_junction(outside, top / "environment")
                tops.append(top)
            return real_open(path)

        monkeypatch.setattr(snapshot_module, "open_regular", planting_open)
        expected = ErrorCode.SCOPE_VIOLATION
    else:

        def planting_read_only(top: Path) -> None:
            fs_caps.make_junction(outside, top / "environment" / "j")
            tops.append(top)
            raise OSError("simulated failure after the copies")

        monkeypatch.setattr(snapshot_module, "_make_read_only", planting_read_only)
        expected = None
    with pytest.raises((BoundaryError, OSError)) as caught:
        Snapshot.create(manifest, scope.state_tmp, run_id="run-plant")
    monkeypatch.undo()
    if expected is not None:
        assert isinstance(caught.value, BoundaryError)
        assert caught.value.code is expected
    assert tops, "the junction was planted"
    assert _canary_state(outside) == before, "nothing was written into or removed from the junction target"
    assert not os.path.lexists(tops[0]), "the partial snapshot, junction included, is removed"

"""Copy-in and copy-out tar safety (EXEC-COPY-001).

Every hostile stream here is synthetic and bounded: the "2 GiB member" is a tar header that
*claims* 2 GiB followed by 4 KiB of payload; nothing close to that size is ever allocated.
"""

from __future__ import annotations

import hashlib
import io
import os
import tarfile
from pathlib import Path
from typing import Any

import pytest
from bm05_tars import GOOD_REWARD, TWO_GIB, hostile_stream, member, tar, tree

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.redaction import REDACTED
from ontral_boundary.execution import copy as copy_module
from ontral_boundary.execution.copy import (
    COPY_HEADROOM_BYTES,
    build_copy_in_tar,
    copy_out_cap,
    extract_tar_stream,
    member_problem,
)

IS_WINDOWS = os.name == "nt"
GH = "ghp_" + "SyntheticTestTokenNotReal" + "0" * 11  # synthetic


def _dest(tmp_path: Path) -> Path:
    run = tmp_path / "work" / "runs" / "bnd-run-x"
    run.mkdir(parents=True)
    return run / "copy-1"


@pytest.mark.case("EXEC-COPY-001")
def test_hostile_members_are_rejected_and_nothing_escapes_the_run_temp_area(
    tmp_path: Path, write_evidence: Any
) -> None:
    good = GOOD_REWARD
    stream = hostile_stream()
    assert len(stream) < 64 * 1024, "the 2 GiB member is a bounded synthetic header"
    dest = _dest(tmp_path)
    before = tree(tmp_path)
    extraction = extract_tar_stream(stream, dest_root=dest, max_bytes=1024 * 1024, container_dir="/logs")

    collected = extraction.files
    assert [f.path for f in collected.files] == ["/logs/verifier/reward.txt"]
    assert collected.files[0].sha256 == "sha256:" + hashlib.sha256(good).hexdigest()
    assert collected.files[0].data == good
    reasons = {r.name: r.reason for r in extraction.rejected}
    assert "traverses" in reasons["../../evil"]
    assert "absolute" in reasons["/abs/evil"]
    assert "outside" in reasons["etc"]
    assert "exceeds" in reasons["big.bin"], "the size cap is enforced before any payload is read"
    assert extraction.partial
    assert collected.truncated, "the BM-00 CollectedFiles marks the collection partial"

    added = tree(tmp_path) - before
    prefix = dest.relative_to(tmp_path).as_posix()
    assert all(path == prefix or path.startswith(prefix + "/") for path in added), added
    assert not any(p.name == "evil" for p in tmp_path.rglob("*"))
    assert not Path("/abs/evil").exists()
    assert sorted(tree(dest)) == ["verifier", "verifier/reward.txt"]
    write_evidence(
        "exec_copy_001.json",
        {
            "stream_bytes": len(stream),
            "claimed_member_bytes": TWO_GIB,
            "extraction_log": extraction.log(),
            "directory_listing": sorted(tree(dest)),
            "collected_files_truncated": collected.truncated,
            "note": "the receipt states collection_partial (OCR-BM05-2): see exec_copy_001_outcome.json",
        },
    )


def test_links_are_never_created_and_special_files_are_rejected(tmp_path: Path) -> None:
    stream = tar(
        member("data", type=tarfile.DIRTYPE),
        member("data/a.txt", b"a"),
        member("data/inside", type=tarfile.SYMTYPE, linkname="a.txt"),
        member("data/up", type=tarfile.SYMTYPE, linkname="../../.."),
        member("data/hard-in", type=tarfile.LNKTYPE, linkname="data/a.txt"),
        member("data/hard-out", type=tarfile.LNKTYPE, linkname="/etc/passwd"),
        member("data/fifo", type=tarfile.FIFOTYPE),
        member("data/tty", type=tarfile.CHRTYPE, devmajor=4, devminor=1),
        member("data/disk", type=tarfile.BLKTYPE, devmajor=8, devminor=0),
    )
    dest = _dest(tmp_path)
    extraction = extract_tar_stream(stream, dest_root=dest, max_bytes=1024, container_dir="/out")
    assert [f.path for f in extraction.files.files] == ["/out/data/a.txt"]
    assert {r.name for r in extraction.skipped} == {"data/inside", "data/hard-in"}
    assert {r.name for r in extraction.rejected} == {"data/up", "data/hard-out", "data/fifo", "data/tty", "data/disk"}
    assert sorted(tree(dest)) == ["data", "data/a.txt"], "no link or special file exists on the host"


def test_size_and_member_budgets_are_enforced(tmp_path: Path) -> None:
    stream = tar(member("a", b"x" * 600), member("b", b"y" * 600), member("c", b"z" * 10))
    extraction = extract_tar_stream(stream, dest_root=_dest(tmp_path), max_bytes=1000, container_dir="/o")
    assert [f.path for f in extraction.files.files] == ["/o/a", "/o/c"]
    assert extraction.budget_exhausted
    assert extraction.files.truncated
    many = tar(*(member(f"f{i}", b"1") for i in range(20)))
    capped = extract_tar_stream(many, dest_root=tmp_path / "many", max_bytes=10**6, container_dir="/o", max_members=5)
    assert len(capped.files.files) == 5
    assert capped.partial


def test_names_with_controls_and_windows_meanings_are_rejected(tmp_path: Path) -> None:
    for name in ("", "a\x00b", "a\\b", "x\x1b[2J", "C:/x", "a/../../b", "../x", "/x"):
        assert member_problem(name) is not None, repr(name)
    assert member_problem("ok/name.txt") is None
    if IS_WINDOWS:
        for name in ("CON", "logs/nul.txt", "a:stream", "trailing.", "space ", "COM1.log", 'q"uote'):
            assert member_problem(name) is not None, name
    stream = tar(member(f"{GH}/../../x", b"1"), member("fine", b"2"))
    extraction = extract_tar_stream(stream, dest_root=_dest(tmp_path), max_bytes=100, container_dir="/o")
    assert all(GH not in r.name for r in extraction.rejected), "rejected names are credential-masked"
    assert any(REDACTED in r.name for r in extraction.rejected)


def test_a_malformed_or_truncated_stream_is_partial_and_writes_nothing_bad(tmp_path: Path) -> None:
    garbage = extract_tar_stream(
        b"not a tar at all" * 100, dest_root=_dest(tmp_path), max_bytes=100, container_dir="/o"
    )
    assert garbage.stream_truncated
    assert garbage.files.truncated
    assert list(garbage.directory.iterdir()) == []
    capped = extract_tar_stream(
        tar(member("a", b"1")),
        dest_root=tmp_path / "capped",
        max_bytes=100,
        container_dir="/o",
        stream_truncated=True,
    )
    assert capped.partial, "a stdout cap hit marks the collection partial even when parsing succeeded"
    assert [f.path for f in capped.files.files] == ["/o/a"]


def test_extraction_needs_a_fresh_destination_and_bounded_caps(tmp_path: Path) -> None:
    dest = _dest(tmp_path)
    dest.mkdir()
    with pytest.raises(FileExistsError):
        extract_tar_stream(tar(), dest_root=dest, max_bytes=10, container_dir="/o")
    for bad in (-1, 10**12):
        with pytest.raises(BoundaryError):
            extract_tar_stream(tar(), dest_root=tmp_path / "x", max_bytes=bad, container_dir="/o")
        with pytest.raises(BoundaryError):
            copy_out_cap(bad)
    assert copy_out_cap(5) == 5 + COPY_HEADROOM_BYTES
    with pytest.raises(BoundaryError):
        extract_tar_stream(tar(), dest_root=tmp_path / "y", max_bytes=10, container_dir="relative")


# --------------------------------------------------------------------------------------------
# Copy-in
# --------------------------------------------------------------------------------------------
def _snapshot(tmp_path: Path) -> Path:
    root = tmp_path / "snapshot"
    (root / "tests" / "data").mkdir(parents=True)
    (root / "tests" / "test.sh").write_bytes(b"#!/bin/sh\necho ok\n")
    (root / "tests" / "data" / "fixture.json").write_bytes(b"{}")
    return root


def test_copy_in_builds_a_normalized_tar_for_the_destination(tmp_path: Path) -> None:
    root = _snapshot(tmp_path)
    single = build_copy_in_tar(root, "tests/test.sh", "/tests/run.sh")
    assert (single.directory, single.files) == ("/tests", 1)
    with tarfile.open(fileobj=io.BytesIO(single.archive)) as archive:
        (entry,) = archive.getmembers()
        assert (entry.name, entry.uid, entry.gid, entry.uname, entry.mtime) == ("run.sh", 0, 0, "", 0)
        assert entry.mode in (0o644, 0o755)
    nested = build_copy_in_tar(root, "tests", "/opt/tests")
    with tarfile.open(fileobj=io.BytesIO(nested.archive)) as archive:
        names = sorted(m.name for m in archive.getmembers())
    assert names == ["tests", "tests/data", "tests/data/fixture.json", "tests/test.sh"]
    assert nested.directory == "/opt"
    assert nested.bytes == len(b"#!/bin/sh\necho ok\n") + 2


def test_copy_in_never_leaves_the_snapshot(tmp_path: Path) -> None:
    root = _snapshot(tmp_path)
    for src, code in (
        ("../outside", ErrorCode.SCOPE_VIOLATION),
        ("/etc/passwd", ErrorCode.INVALID_ARGUMENT),
        ("C:/x", ErrorCode.INVALID_ARGUMENT),
    ):
        with pytest.raises(BoundaryError) as caught:
            build_copy_in_tar(root, src, "/x")
        assert caught.value.code is code
    for dest in ("relative", "/", "C:\\x"):
        with pytest.raises(BoundaryError):
            build_copy_in_tar(root, "tests/test.sh", dest)
    if IS_WINDOWS:
        import importlib

        winapi = importlib.import_module("_winapi")
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_bytes(b"host secret")
        winapi.CreateJunction(str(outside), str(root / "tests" / "escape"))
        with pytest.raises(BoundaryError) as caught:
            build_copy_in_tar(root, "tests", "/opt/tests")
        assert caught.value.code is ErrorCode.SCOPE_VIOLATION


def test_copy_in_is_bounded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _snapshot(tmp_path)
    monkeypatch.setattr(copy_module, "MAX_COPY_IN_BYTES", 10)
    with pytest.raises(BoundaryError) as caught:
        build_copy_in_tar(root, "tests", "/opt/tests")
    assert caught.value.code is ErrorCode.INPUT_TOO_LARGE
    monkeypatch.setattr(copy_module, "MAX_COPY_IN_BYTES", 10**6)
    monkeypatch.setattr(copy_module, "MAX_COPY_IN_FILES", 2)
    with pytest.raises(BoundaryError) as caught:
        build_copy_in_tar(root, "tests", "/opt/tests")
    assert caught.value.code is ErrorCode.INPUT_TOO_LARGE

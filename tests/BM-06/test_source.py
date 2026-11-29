"""WorkspaceTreeSource: BM-02's TreeSource on BM-01 (bounded, no-follow, contained)."""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.inspection.source import WorkspaceTreeSource
from ontral_boundary.store.identity import TreeSource
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.walk import bounded_walk

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="NOT_RUN: junctions exist only on Windows")


def _source(kit: Any, name: str, **kwargs: Any) -> WorkspaceTreeSource:
    return WorkspaceTreeSource(
        SafePath.resolve(kit.scope(), name), max_file_bytes=kwargs.pop("max_file_bytes", 1 << 20), **kwargs
    )


def test_it_satisfies_the_bm02_protocol_and_reads_through_bm01(kit: Any) -> None:
    tree = kit.write_tree("t", {"a.txt": b"alpha\n", "sub/b.bin": bytes(range(256))})
    source = _source(kit, "t")
    as_protocol: TreeSource = source  # BM-02's protocol is not runtime-checkable; mypy --strict checks this
    assert as_protocol.namespace == source.namespace
    assert source.namespace == str(SafePath.resolve(kit.scope(), "t").path)
    digest, size = source.digest("sub/b.bin")
    assert (digest, size) == ("sha256:" + hashlib.sha256(bytes(range(256))).hexdigest(), 256)
    info = os.lstat(tree / "a.txt")
    key = source.stat("a.txt")
    assert (key.size, key.mtime_ns, key.file_id) == (6, info.st_mtime_ns, f"{info.st_dev}:{info.st_ino}")
    assert (source.digests_computed, source.bytes_digested) == (1, 256)


def test_stat_and_digest_refuse_directories_and_missing_files(kit: Any) -> None:
    kit.write_tree("t", {"sub/b.txt": "b\n"})
    source = _source(kit, "t")
    with pytest.raises(BoundaryError) as caught:
        source.stat("sub")
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT
    with pytest.raises(BoundaryError) as caught:
        source.digest("missing.txt")
    assert caught.value.code is ErrorCode.NOT_FOUND
    with pytest.raises(BoundaryError) as caught:
        source.link_target("sub/b.txt")
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT


def test_file_size_cap_and_cancellation(kit: Any) -> None:
    kit.write_tree("t", {"big.bin": b"x" * 4096})
    with pytest.raises(BoundaryError) as caught:
        _source(kit, "t", max_file_bytes=1024).digest("big.bin")
    assert caught.value.code is ErrorCode.INPUT_TOO_LARGE
    with pytest.raises(BoundaryError) as caught:
        WorkspaceTreeSource(SafePath.resolve(kit.scope(), "t"), max_file_bytes=0)
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT
    token = CancelToken()
    token.cancel()
    with pytest.raises(BoundaryError) as caught:
        _source(kit, "t", cancel=token).digest("big.bin")
    assert caught.value.code is ErrorCode.AUDIT_CANCELLED


def test_denylisted_files_are_hashed_but_never_returned(kit: Any) -> None:
    kit.write_tree("t", {".env": "API_KEY=sk-test-123\n"})
    digest, size = _source(kit, "t").digest(".env")
    assert digest.startswith("sha256:")
    assert size == len("API_KEY=sk-test-123\n")


@windows_only
def test_a_junction_out_of_the_root_is_never_followed(kit: Any, tmp_path: Path, spy: Any) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("outside secret\n", encoding="utf-8")
    tree = kit.copy("lab-v19", "lab")
    if sys.platform == "win32":  # lets mypy check this on every platform
        import _winapi

        _winapi.CreateJunction(str(outside), str(tree / "environment" / "escape"))
    source = _source(kit, "lab")
    walk = list(bounded_walk(SafePath.resolve(kit.scope(), "lab")))
    entry = next(e for e in walk if e.rel_path == "environment/escape")
    assert (entry.kind, entry.escape) == ("junction", True)
    for call in (source.stat, source.digest):
        with pytest.raises(BoundaryError) as caught:
            call("environment/escape/secret.txt")
        assert caught.value.code is ErrorCode.SCOPE_VIOLATION
    assert os.path.normcase(source.link_target("environment/escape")).endswith(os.path.normcase(str(outside)))

    with spy(outside) as watched:
        report = kit.inspect("lab")
    assert watched.log.opens == [], "nothing outside the root was opened"
    assert watched.log.calls == watched.log.audit == []
    assert report.stats.files == 18  # the junction is hashed by its stored target text

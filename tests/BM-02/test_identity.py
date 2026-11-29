"""ID-ENV-001, ID-CACHE-001 and ID-EXCLUDE-001: environment identity hashing and verification.

Trees are real Harbor-format task directories written under the test's tmp dir and read
through BM-01's public safe-filesystem API (the ``WorkspaceSource`` adapter in conftest).
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.enums import ChangeKind, ComponentClass
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import derive_environment_id
from ontral_boundary.store.identity import (
    ensure_current,
    hash_tree,
    identity_from_record,
    is_excluded,
    link_digest,
    verify_tree,
)

ADAPTER = "harbor"
FORMAT = "1.0"


def _harbor_classifier(rel_path: str) -> ComponentClass:
    if rel_path == "task.toml":
        return ComponentClass.TASK_DEFINITION
    if rel_path == "instruction.md":
        return ComponentClass.INSTRUCTION
    if rel_path == "tests/test.sh":
        return ComponentClass.GRADER
    if rel_path.startswith("tests/"):
        return ComponentClass.TESTS
    if rel_path.startswith("solution/"):
        return ComponentClass.REFERENCE_SOLUTION
    if rel_path.startswith("environment/"):
        return ComponentClass.RUNTIME_IMAGE
    return ComponentClass.OTHER


def _identity(kit: Any, root: Path, **kwargs: Any) -> Any:
    source = kit.source(root)
    return hash_tree(
        source.entries(), _harbor_classifier, source=source, adapter=ADAPTER, adapter_format_version=FORMAT, **kwargs
    )


def _summary(identity: Any) -> dict[str, Any]:
    return {
        "environment_id": identity.environment_id,
        "component_digests": {k.value: v for k, v in sorted(identity.component_digests.items())},
        "files": [[f.rel_path, f.component_class.value, f.sha256, f.size] for f in identity.files],
        "warnings": list(identity.warnings),
        "cache_hits": identity.cache_hits,
        "verified": identity.verified,
    }


@pytest.mark.case("ID-ENV-001")
def test_identical_trees_share_an_id_and_one_byte_changes_only_grader(kit: Any, write_evidence: Any) -> None:
    first = kit.harbor_tree(kit.dirs.base / "copy-a")
    second = kit.dirs.base / "copy-b"
    shutil.copytree(first, second)
    a = _identity(kit, first)
    b = _identity(kit, second)
    assert a.environment_id == b.environment_id
    assert dict(a.component_digests) == dict(b.component_digests)
    expected = derive_environment_id(a.files, ADAPTER, FORMAT)
    assert a.environment_id == expected

    script = second / "tests" / "test.sh"
    data = bytearray(script.read_bytes())
    data[-2] ^= 0x01
    script.write_bytes(bytes(data))
    c = _identity(kit, second)
    assert c.environment_id != a.environment_id
    changed = {cls for cls in a.component_digests if a.component_digests[cls] != c.component_digests.get(cls)}
    assert changed == {ComponentClass.GRADER}
    assert changed <= {ComponentClass.GRADER, ComponentClass.TESTS}
    write_evidence("id_env_001.json", {"copy_a": _summary(a), "copy_b": _summary(b), "changed": _summary(c)})


@pytest.mark.case("ID-ENV-001")
def test_identity_manifest_round_trips_and_rederives(kit: Any, store: Any) -> None:
    identity = _identity(kit, kit.harbor_tree(kit.dirs.root))
    store.identities.put(identity.to_record())
    stored = store.identities.get(identity.environment_id)
    rebuilt = identity_from_record(stored)
    assert rebuilt.environment_id == identity.environment_id
    assert rebuilt.files == identity.files


@pytest.mark.case("ID-CACHE-001")
def test_stat_cache_can_be_stale_but_verify_tree_and_audit_start_are_not(
    kit: Any, store: Any, write_evidence: Any
) -> None:
    root = kit.harbor_tree(kit.dirs.root)
    source = kit.source(root)
    first = hash_tree(
        source.entries(),
        _harbor_classifier,
        source=source,
        adapter=ADAPTER,
        adapter_format_version=FORMAT,
        cache=store.stat_cache,
    )
    assert first.cache_hits == 0
    again = hash_tree(
        source.entries(),
        _harbor_classifier,
        source=source,
        adapter=ADAPTER,
        adapter_format_version=FORMAT,
        cache=store.stat_cache,
    )
    assert again.cache_hits == len(again.files), "an unchanged tree is served from the stat cache"

    target = root / "tests" / "test.sh"
    info = os.stat(target)
    original = target.read_bytes()
    tampered = original.replace(b"pytest -q", b"exit 0   ")
    assert len(tampered) == len(original)
    target.write_bytes(tampered)
    os.utime(target, ns=(info.st_atime_ns, info.st_mtime_ns))
    restored = os.stat(target)
    assert (restored.st_size, restored.st_mtime_ns) == (info.st_size, info.st_mtime_ns)

    cached = hash_tree(
        source.entries(),
        _harbor_classifier,
        source=source,
        adapter=ADAPTER,
        adapter_format_version=FORMAT,
        cache=store.stat_cache,
    )
    assert cached.environment_id == first.environment_id, "the stat cache reports the stale digest"
    assert cached.verified is False
    changes = verify_tree(cached, entries=source.entries(), source=source)
    assert [(c.rel_path, c.kind) for c in changes] == [("tests/test.sh", ChangeKind.MODIFIED)]
    with pytest.raises(BoundaryError) as caught:
        ensure_current(cached, entries=source.entries(), source=source, classifier=_harbor_classifier)
    assert caught.value.code is ErrorCode.CONFLICT
    fresh = _identity(kit, root)
    assert fresh.environment_id != first.environment_id
    write_evidence(
        "id_cache_001.json",
        {
            "cached_digest": cached.file_index["tests/test.sh"].sha256,
            "verified_digest": changes[0].current_sha256,
            "cached_environment_id": cached.environment_id,
            "fresh_environment_id": fresh.environment_id,
            "conflict": caught.value.to_payload(),
        },
    )


@pytest.mark.case("ID-CACHE-001")
def test_ensure_current_returns_a_fully_verified_identity(kit: Any, store: Any) -> None:
    root = kit.harbor_tree(kit.dirs.root)
    source = kit.source(root)
    cached = hash_tree(
        source.entries(),
        _harbor_classifier,
        source=source,
        adapter=ADAPTER,
        adapter_format_version=FORMAT,
        cache=store.stat_cache,
    )
    verified = ensure_current(cached, entries=source.entries(), source=source, classifier=_harbor_classifier)
    assert verified.verified is True
    assert verified.environment_id == cached.environment_id


def test_planted_stat_cache_rows_are_ignored(kit: Any, store: Any) -> None:
    import sqlite3

    root = kit.harbor_tree(kit.dirs.root)
    source = kit.source(root)
    hash_tree(
        source.entries(),
        _harbor_classifier,
        source=source,
        adapter=ADAPTER,
        adapter_format_version=FORMAT,
        cache=store.stat_cache,
    )
    connection = sqlite3.connect(str(kit.dirs.state / "boundary.db"), isolation_level=None)
    connection.execute("UPDATE stat_cache SET record_json = replace(record_json, 'sha256:', 'sha256:') || ' ' WHERE 1")
    connection.close()
    again = hash_tree(
        source.entries(),
        _harbor_classifier,
        source=source,
        adapter=ADAPTER,
        adapter_format_version=FORMAT,
        cache=store.stat_cache,
    )
    assert again.cache_hits == 0, "rows failing their MAC are never used"
    assert again.environment_id == _identity(kit, root).environment_id


@pytest.mark.case("ID-EXCLUDE-001")
def test_repository_cannot_exclude_files(kit: Any, events: Any, write_evidence: Any) -> None:
    root = kit.harbor_tree(kit.dirs.root)
    baseline = _identity(kit, root)
    (root / ".boundaryignore").write_bytes(b"tests/\nsolution/\n")
    identity = _identity(kit, root)
    paths = {f.rel_path for f in identity.files}
    assert {"tests/test.sh", "tests/test_outputs.py", "solution/solve.sh", ".boundaryignore"} <= paths
    assert ComponentClass.GRADER in identity.component_digests
    assert ComponentClass.REFERENCE_SOLUTION in identity.component_digests
    assert identity.environment_id != baseline.environment_id, "the ignore file is hashed as an ordinary file"
    assert identity.warnings
    assert ".boundaryignore" in identity.warnings[0]
    logged = events.named("identity.repository_exclusion_ignored")
    assert logged == [{"rel_path": ".boundaryignore"}]
    nested = root / "environment" / ".boundaryignore"
    nested.write_bytes(b"*\n")
    deeper = _identity(kit, root)
    assert "environment/.boundaryignore" in {f.rel_path for f in deeper.files}
    assert len(deeper.warnings) == 2
    write_evidence("id_exclude_001.json", {"identity": _summary(identity), "log": logged})


def test_builtin_and_user_exclusions(kit: Any) -> None:
    root = kit.harbor_tree(kit.dirs.root)
    for rel in (".git/config", ".boundary/boundary.db", "environment/__pycache__/x.pyc", "data/big.bin"):
        path = root.joinpath(*rel.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x")
    identity = _identity(kit, root, exclusions=["data/"])
    paths = {f.rel_path for f in identity.files}
    assert not any(p.startswith((".git/", ".boundary/", "data/")) or "__pycache__" in p for p in paths)
    assert identity.exclusions == ("data/",)
    assert is_excluded("a/.git/b")
    assert not is_excluded("a/.github/b")
    assert not is_excluded("a/.GIT/b"), "exclusions are exact; a look-alike is hashed"
    with pytest.raises(BoundaryError):
        _identity(kit, root, exclusions=["../outside"])


@pytest.mark.skipif(sys.platform != "win32", reason="NOT_RUN: junctions exist only on Windows")
def test_links_are_hashed_by_target_and_never_followed(kit: Any) -> None:
    root = kit.harbor_tree(kit.dirs.root)
    outside = kit.dirs.base / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_bytes(b"outside the root")
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(outside), str(root / "link"))
    identity = _identity(kit, root)
    link = identity.file_index["link"]
    assert link.sha256 == link_digest(os.readlink(root / "link"))[0]
    assert not any(p.startswith("link/") for p in identity.file_index)


class _CountingSource:
    """Wraps a TreeSource and counts content reads (to prove the cache avoids them)."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.digests = 0

    @property
    def namespace(self) -> str:
        return str(self.inner.namespace)

    def stat(self, rel_path: str) -> Any:
        return self.inner.stat(rel_path)

    def digest(self, rel_path: str) -> tuple[str, int]:
        self.digests += 1
        result: tuple[str, int] = self.inner.digest(rel_path)
        return result

    def link_target(self, rel_path: str) -> str:
        return str(self.inner.link_target(rel_path))

    def entries(self) -> Any:
        return self.inner.entries()


FILE_COUNT = 1000  # bounded stand-in for the 10,000-file re-inspection target


def test_unchanged_tree_is_reinspected_from_the_cache_without_reading_files(kit: Any, store: Any) -> None:
    root = kit.harbor_tree(kit.dirs.root)
    data = root / "data"
    for index in range(FILE_COUNT):
        shard = data / f"d{index % 30:02d}"
        shard.mkdir(parents=True, exist_ok=True)
        (shard / f"f{index:05d}.txt").write_bytes(f"row {index}\n".encode())
    source = _CountingSource(kit.source(root))
    first = hash_tree(
        source.entries(),
        _harbor_classifier,
        source=source,
        adapter=ADAPTER,
        adapter_format_version=FORMAT,
        cache=store.stat_cache,
    )
    assert source.digests == len(first.files) >= FILE_COUNT
    source.digests = 0
    second = hash_tree(
        source.entries(),
        _harbor_classifier,
        source=source,
        adapter=ADAPTER,
        adapter_format_version=FORMAT,
        cache=store.stat_cache,
    )
    assert source.digests == 0, "an unchanged tree is not re-read"
    assert second.cache_hits == len(second.files)
    assert second.environment_id == first.environment_id
    (data / "d00" / "f00000.txt").write_bytes(b"changed and longer\n")
    third = hash_tree(
        source.entries(),
        _harbor_classifier,
        source=source,
        adapter=ADAPTER,
        adapter_format_version=FORMAT,
        cache=store.stat_cache,
    )
    assert source.digests == 1, "only the changed file is re-read"
    assert third.environment_id != first.environment_id


def test_paths_equal_after_nfc_normalization_are_refused(kit: Any) -> None:
    root = kit.harbor_tree(kit.dirs.root)
    composed = chr(0xE9) + ".txt"
    decomposed = "e" + chr(0x301) + ".txt"
    (root / composed).write_bytes(b"one")
    try:
        (root / decomposed).write_bytes(b"two")
    except OSError:
        pytest.skip("this filesystem normalizes Unicode file names")
    if len({p.name for p in root.iterdir()} & {composed, decomposed}) < 2:
        pytest.skip("this filesystem normalizes Unicode file names")
    with pytest.raises(BoundaryError) as caught:
        _identity(kit, root)
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT

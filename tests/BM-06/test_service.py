"""InspectionService: composition, persistence, identity determinism, stat cache and failures."""

from __future__ import annotations

import os
import shutil
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.engine import CallContext, CancelToken
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.workspace.scope import WalkLimits

LAB = "lab-v18"


def _stats(report: Any) -> dict[str, Any]:
    stats: dict[str, Any] = report.stats.model_dump(mode="json")
    stats.pop("duration_ms")
    return stats


@pytest.mark.case("MCP-TOOL-INSPECT-002")
def test_same_tree_twice_and_a_copy_give_identical_ids_and_manifest_bytes(kit: Any, evidence: Any) -> None:
    kit.copy(LAB, "lab")
    first = kit.inspect("lab")
    second = kit.inspect("lab")
    elsewhere = kit.root / "elsewhere" / "nested"
    elsewhere.mkdir(parents=True)
    shutil.copytree(kit.root / "lab", elsewhere / "lab-copy")
    copied = kit.inspect("elsewhere/nested/lab-copy")

    assert first.result.environment_id == second.result.environment_id == copied.result.environment_id
    assert first.manifest_bytes() == second.manifest_bytes() == copied.manifest_bytes()
    assert first.result.model_dump(mode="json") == second.result.model_dump(mode="json")
    assert first.result.model_dump(mode="json") == copied.result.model_dump(mode="json")

    files = first.stats.files
    assert files == 17
    # First inspection of the tree: every file hashed through BM-01.
    assert (first.stats.cache_misses, first.stats.digests_computed) == (files, files)
    assert first.stats.bytes_hashed == first.stats.bytes_total > 0
    # Second inspection of the unchanged tree: served from the stat cache, nothing re-read.
    assert (second.stats.cache_hits, second.stats.cache_misses) == (files, 0)
    assert (second.stats.digests_computed, second.stats.bytes_hashed) == (0, 0)
    assert second.stats.cache_hit_ratio == "1.000"
    # A copy elsewhere is another stat-cache namespace: hashed again, same content identity.
    assert (copied.stats.cache_hits, copied.stats.digests_computed) == (0, files)
    evidence(
        "MCP-TOOL-INSPECT-002.json",
        {
            "environment_ids": [r.result.environment_id for r in (first, second, copied)],
            "manifest_sha256_equal": True,
            "manifest": first.manifest.model_dump(mode="json"),
            "cache_statistics": {"first": _stats(first), "second": _stats(second), "copy": _stats(copied)},
        },
    )


@pytest.mark.case("MCP-TOOL-INSPECT-002")
def test_identity_follows_content_not_metadata(kit: Any) -> None:
    tree = kit.copy(LAB, "lab")
    before = kit.inspect("lab")
    seed = tree / "environment" / "app" / "seed.json"
    stat = seed.stat()
    os.utime(seed, ns=(stat.st_atime_ns, stat.st_mtime_ns + 5_000_000_000))
    touched = kit.inspect("lab")
    assert touched.result.environment_id == before.result.environment_id
    assert touched.stats.digests_computed == 1, "only the touched file is re-hashed"
    seed.write_text('{"SKU-42": 101}\n', encoding="utf-8", newline="\n")
    changed = kit.inspect("lab")
    assert changed.result.environment_id != before.result.environment_id
    assert changed.manifest.components != before.manifest.components


def test_manifest_and_identity_are_persisted_and_get_is_mac_verified(kit: Any) -> None:
    kit.copy(LAB, "lab")
    report = kit.inspect("lab")
    env = report.result.environment_id
    service = kit.service()
    assert service.get(env, kit.ctx()) == report.manifest
    identity = kit.store.identities.get(env)
    assert len(identity.files) == report.stats.files
    assert report.result.resources == (f"boundary://environment/{env}",)

    db = sqlite3.connect(kit.store.layout.db_path)
    try:
        row = db.execute("SELECT record_json FROM environments WHERE id = ?", (env,)).fetchone()
        tampered = row[0].replace('"OBS-EXTVOL"', '"OBS-EXTVOX"')
        assert tampered != row[0]
        db.execute("UPDATE environments SET record_json = ? WHERE id = ?", (tampered, env))
        db.commit()
    finally:
        db.close()
    with pytest.raises(BoundaryError) as caught:
        service.get(env, kit.ctx())
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR


def test_get_refuses_malformed_and_unknown_ids(kit: Any) -> None:
    service = kit.service()
    for bad in ("env_123", "../env_0123456789abcdef", "spec_0123456789abcdef"):
        with pytest.raises(BoundaryError) as caught:
            service.get(bad, kit.ctx())
        assert caught.value.code is ErrorCode.INVALID_ARGUMENT
    with pytest.raises(BoundaryError) as caught:
        service.get("env_0123456789abcdef", kit.ctx())
    assert caught.value.code is ErrorCode.NOT_FOUND


def test_a_path_outside_the_approved_roots_is_a_scope_violation(kit: Any, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    shutil.copytree(Path(__file__).parent / "fixtures" / LAB, outside)
    for requested in (str(outside), "../outside", "lab/../../outside"):
        with pytest.raises(BoundaryError) as caught:
            kit.inspect(requested)
        assert caught.value.code is ErrorCode.SCOPE_VIOLATION, requested
    assert kit.store.doctor().record_counts.get("environments", 0) == 0


def test_no_matching_adapter_is_unsupported_and_says_what_was_looked_for(kit: Any) -> None:
    kit.write_tree("plain", {"README.md": "not a task\n", "src/app.txt": "x\n"})
    with pytest.raises(BoundaryError) as caught:
        kit.inspect("plain")
    assert caught.value.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
    assert "task.toml" in str(caught.value)
    with pytest.raises(BoundaryError) as caught:
        kit.inspect("plain", adapter="nosuch")
    assert caught.value.code is ErrorCode.UNSUPPORTED_ENVIRONMENT


def test_walk_limits_give_input_too_large_naming_the_limit(kit: Any) -> None:
    kit.copy(LAB, "lab")
    with pytest.raises(BoundaryError) as caught:
        kit.inspect("lab", limits=WalkLimits(max_files=5))
    assert caught.value.code is ErrorCode.INPUT_TOO_LARGE
    assert "max_files" in str(caught.value)
    with pytest.raises(BoundaryError) as caught:
        kit.inspect("lab", limits=WalkLimits(max_total_bytes=1000))
    assert caught.value.code is ErrorCode.INPUT_TOO_LARGE
    assert "max_total_bytes" in str(caught.value)


@pytest.mark.parametrize(
    "arguments",
    [{"max_items": 0}, {"max_items": 501}, {"adapter": "Harbor!"}, {"adapter": "x" * 40}],
)
def test_bad_arguments_are_invalid(kit: Any, arguments: dict[str, Any]) -> None:
    kit.copy(LAB, "lab")
    with pytest.raises(BoundaryError) as caught:
        kit.inspect("lab", **arguments)
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT


def test_a_file_is_not_an_environment(kit: Any) -> None:
    kit.copy(LAB, "lab")
    with pytest.raises(BoundaryError) as caught:
        kit.inspect("lab/task.toml")
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT


def test_cancellation_persists_nothing(kit: Any) -> None:
    kit.copy(LAB, "lab")
    token = CancelToken()
    token.cancel("user cancelled")
    with pytest.raises(BoundaryError) as caught:
        kit.inspect("lab", ctx=kit.ctx(token))
    assert caught.value.code is ErrorCode.AUDIT_CANCELLED
    counts = kit.store.doctor().record_counts
    assert counts.get("environments", 0) == 0
    assert counts.get("components", 0) == 0


def test_cancellation_during_hashing_persists_nothing(kit: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    from ontral_boundary.workspace.readers import digest_file as original

    kit.copy(LAB, "lab")
    token = CancelToken()
    calls = {"n": 0}

    def cancel_after_three(path: Any, max_bytes: int) -> tuple[str, int]:
        calls["n"] += 1
        if calls["n"] == 3:
            token.cancel("stop")
        return original(path, max_bytes)

    monkeypatch.setattr("ontral_boundary.inspection.source.digest_file", cancel_after_three)
    with pytest.raises(BoundaryError) as caught:
        kit.inspect("lab", ctx=kit.ctx(token))
    assert caught.value.code is ErrorCode.AUDIT_CANCELLED
    assert calls["n"] == 3, "hashing stopped at the next file"
    counts = kit.store.doctor().record_counts
    assert (counts.get("environments", 0), counts.get("components", 0)) == (0, 0)


def test_roots_must_be_a_bm01_root_scope(kit: Any) -> None:
    kit.copy(LAB, "lab")

    class Roots:
        roots = (kit.root,)

    ctx = CallContext(principal=kit.ctx().principal, roots=Roots(), authority=kit.ctx().authority)
    with pytest.raises(BoundaryError) as caught:
        kit.inspect("lab", ctx=ctx)
    assert caught.value.code is ErrorCode.INTERNAL_ERROR
    assert caught.value.correlation_id


def test_unexpected_failures_become_internal_errors_without_detail(kit: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    from ontral_boundary.inspection import service as service_module

    kit.copy(LAB, "lab")

    def broken(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("secret detail /etc/passwd")

    monkeypatch.setattr(service_module, "gather", broken)
    with pytest.raises(BoundaryError) as caught:
        kit.inspect("lab")
    assert caught.value.code is ErrorCode.INTERNAL_ERROR
    assert "secret" not in str(caught.value)
    assert "passwd" not in str(caught.value)


def test_inspect_done_is_logged_with_the_measured_statistics(kit: Any, caplog: pytest.LogCaptureFixture) -> None:
    kit.copy(LAB, "lab")
    caplog.set_level("INFO", logger="ontral_boundary.inspection")
    report = kit.inspect("lab")
    done = [r for r in caplog.records if getattr(r, "boundary_event", "") == "inspect.done"]
    assert len(done) == 1
    fields = done[0].boundary_fields  # type: ignore[attr-defined]
    assert fields["environment_id"] == report.result.environment_id
    assert fields["adapter"] == "harbor"
    assert fields["files"] == report.stats.files
    assert fields["bytes_hashed"] == report.stats.bytes_hashed
    assert fields["cache_hit_ratio"] == report.stats.cache_hit_ratio
    assert isinstance(fields["duration_ms"], int)
    assert done[0].getMessage().isascii()

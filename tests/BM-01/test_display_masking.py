"""Phase D A9 (S5b): BM-01 masks credential-shaped paths over their full length before any cut.

``workspace._events.display`` renders every path and name BM-01 puts into an error detail or a log
event. It used to escape and then cut at 240 characters, so a token straddling the cut reached
consumers only partly, where no later mask could recognise it; ``walk.escape`` and ``walk.limit``
carried paths unmasked. Now the full text is masked with BM-00 ``mask_credentials`` first, then
escaped, then cut, and an over-long text is withheld. Resolution, walks, snapshots and digests keep
the exact paths. The credential-shaped names here are synthetic (assembled at run time, not real).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.enums import ComponentClass
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import IdentityFile
from ontral_boundary.contracts.redaction import REDACTED, mask_credentials
from ontral_boundary.workspace._events import MAX_DISPLAY_CHARS, MAX_MASKED_SOURCE, display
from ontral_boundary.workspace.readers import digest_file, read_bytes
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.scope import RootScope, WalkLimits
from ontral_boundary.workspace.snapshot import Snapshot, SnapshotManifest
from ontral_boundary.workspace.walk import bounded_walk

GH = "ghp_" + "SyntheticTestTokenNotReal" + "0" * 11  # GitHub-token-shaped
AWS = "AKIA" + "SYNTHETICTEST000"  # AWS-access-key-ID-shaped
SECRETS = (GH, AWS)


def _clean(*texts: str) -> None:
    for text in texts:
        for secret in SECRETS:
            assert secret not in text
        assert "ghp_" not in text, "no partial token either"
        assert "AKIASYN" not in text


def _scope(tmp_path: Path) -> tuple[RootScope, Path]:
    env = tmp_path / "env"
    env.mkdir()
    return RootScope.from_settings([env], state_dir=tmp_path / "state"), env


def _error(call: Any) -> BoundaryError:
    with pytest.raises(BoundaryError) as caught:
        call()
    return caught.value


def test_display_masks_the_full_text_before_the_cut() -> None:
    straddling = "a" * 230 + "/" + GH
    old_cut = straddling[: MAX_DISPLAY_CHARS - 3]
    assert "ghp_" in mask_credentials(old_cut).text, "precondition: clip-then-mask leaves a partial token"
    shown = display(straddling)
    assert len(shown) <= MAX_DISPLAY_CHARS
    _clean(shown)
    assert shown.startswith("a" * 230 + "/[REDA")


def test_display_keeps_ordinary_paths_and_its_escaping() -> None:
    for plain in ("environment/app/service.py", "tests/test.sh", "données/été.txt"):
        assert display(plain) == plain, "a plain path is shown unchanged"
    assert display(f"{AWS}/x.txt") == f"{REDACTED}/x.txt"
    assert display(f"dir/{GH}") == f"dir/{REDACTED}"
    assert display("new\nline") == "new" + chr(0x5C) + "u000aline", "escaping still applies after masking"
    too_long = "x" * (MAX_MASKED_SOURCE + 1)
    assert display(too_long) == f"[WITHHELD {MAX_MASKED_SOURCE + 1} characters]", "withheld, never partly shown"


def test_walk_escape_event_masks_the_link_name_and_keeps_the_entry_exact(
    tmp_path: Path, fs_caps: Any, events: Any
) -> None:
    scope, env = _scope(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    fs_caps.make_junction(outside, env / GH)
    entries = {e.rel_path: e for e in bounded_walk(SafePath.resolve(scope, "."))}
    assert entries[GH].escape, "the walk still reports the exact entry"
    assert events.named("walk.escape") == [{"rel_path": REDACTED, "kind": "junction"}]
    _clean(*events.lines)


def test_walk_limit_event_and_error_mask_the_requested_path(tmp_path: Path, events: Any) -> None:
    scope, env = _scope(tmp_path)
    (env / AWS).mkdir()
    for name in ("a.txt", "b.txt", "c.txt"):
        (env / AWS / name).write_text("x", encoding="utf-8")
    error = _error(lambda: list(bounded_walk(SafePath.resolve(scope, AWS), WalkLimits(max_files=1))))
    assert error.code is ErrorCode.INPUT_TOO_LARGE
    limit = events.named("walk.limit")
    assert len(limit) == 1
    assert limit[0]["requested"] == REDACTED
    _clean(json.dumps(error.to_payload()), *events.lines)


def test_resolution_and_reader_errors_mask_paths(tmp_path: Path, events: Any) -> None:
    scope, env = _scope(tmp_path)
    escape = _error(lambda: SafePath.resolve(scope, f"../{GH}/x"))
    assert escape.code is ErrorCode.SCOPE_VIOLATION
    missing = _error(lambda: SafePath.resolve(scope, f"{AWS}/missing.txt"))
    assert missing.code is ErrorCode.NOT_FOUND
    straddling = _error(lambda: SafePath.resolve(scope, "a" * 150 + "/" + GH))
    (env / AWS).mkdir()
    not_regular = _error(lambda: read_bytes(SafePath.resolve(scope, AWS), 100))
    assert not_regular.code is ErrorCode.INVALID_ARGUMENT
    for error in (escape, missing, straddling, not_regular):
        _clean(error.message, json.dumps(error.to_payload()))
    assert events.named("scope.violation")
    _clean(*events.lines)


def test_identity_uses_of_a_credential_shaped_name_stay_exact(tmp_path: Path) -> None:
    scope, env = _scope(tmp_path)
    (env / GH).mkdir()
    (env / GH / f"{AWS}.txt").write_bytes(b"synthetic\n")
    path = SafePath.resolve(scope, f"{GH}/{AWS}.txt")
    assert path.path.name == f"{AWS}.txt"
    assert path.path.parent.name == GH
    assert digest_file(path, 1024) == ("sha256:" + hashlib.sha256(b"synthetic\n").hexdigest(), 10)
    rel_paths = {e.rel_path for e in bounded_walk(SafePath.resolve(scope, "."))}
    assert f"{GH}/{AWS}.txt" in rel_paths


def test_snapshot_run_ids_are_masked_in_events_and_errors(tmp_path: Path, events: Any) -> None:
    scope, env = _scope(tmp_path)
    (env / "task.toml").write_bytes(b"version = '1.0'\n")
    top = SafePath.resolve(scope, ".")
    data = (env / "task.toml").read_bytes()
    row = IdentityFile("task.toml", ComponentClass.TASK_DEFINITION, "sha256:" + hashlib.sha256(data).hexdigest(), 16)
    manifest = SnapshotManifest("env_0123456789abcdef", top, (row,))
    snap = Snapshot.create(manifest, scope.state_tmp, run_id=GH)
    try:
        assert snap.run_id == GH, "the run ID itself is exact"
        duplicate = _error(lambda: Snapshot.create(manifest, scope.state_tmp, run_id=GH))
        assert duplicate.code is ErrorCode.CONFLICT
        assert events.named("snapshot.ready") == [{"run_id": REDACTED, "files": 1}]
        _clean(json.dumps(duplicate.to_payload()), *events.lines)
    finally:
        assert snap.cleanup().removed

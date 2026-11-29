"""Phase D S5 (Phase C R6-9): credential-shaped file paths never leave BM-02 raw on a display surface.

Stored identity stays exact: identity manifests, components, the stat cache, CAS references and
records keep every path byte for byte, so ``environment_id``, component digests, change detection
and cache lookups are unchanged. What is masked (BM-00 ``mask_credentials`` on the **full** text,
before any clip) is every rendering: identity warnings, log events, error details, and the
``to_json`` of the doctor, sweep and gc reports. The credential-shaped names below are synthetic
(assembled at run time, not real credentials).
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.enums import AuditStatus, ComponentClass
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.fakes import canned_audit_running
from ontral_boundary.contracts.ids import derive_environment_id, mint_handle
from ontral_boundary.contracts.redaction import REDACTED
from ontral_boundary.store._platform import ProcessIdentity, _os_error, host_name, owner_state
from ontral_boundary.store.db import MAX_DISPLAY_SOURCE, RecordIntegrityError, display_id, now_ms
from ontral_boundary.store.identity import ensure_current, hash_tree, verify_tree
from ontral_boundary.store.models import RunRecord
from ontral_boundary.store.recovery import sweep
from ontral_boundary.store.retention import gc

# Synthetic credential-shaped names: GitHub-token-shaped and AWS-access-key-ID-shaped.
GH = "ghp_" + "SyntheticTestTokenNotReal" + "0" * 11
AWS = "AKIA" + "SYNTHETICTEST000"
SECRETS = (GH, AWS)
ADAPTER, FORMAT = "harbor", "1.0"


def _classify(rel_path: str) -> ComponentClass:
    if rel_path == "task.toml":
        return ComponentClass.TASK_DEFINITION
    if rel_path.startswith("tests/"):
        return ComponentClass.TESTS
    return ComponentClass.OTHER


def _assert_clean(*texts: str) -> None:
    for text in texts:
        for secret in SECRETS:
            assert secret not in text
        assert "ghp_Synthetic" not in text, "no partial token either"


def _identity(kit: Any, root: Path) -> Any:
    source = kit.source(root)
    return hash_tree(source.entries(), _classify, source=source, adapter=ADAPTER, adapter_format_version=FORMAT)


def test_identity_keeps_exact_paths_while_warnings_and_logs_are_masked(
    kit: Any, store: Any, events: Any, write_evidence: Any
) -> None:
    root = kit.harbor_tree(kit.dirs.root)
    (root / GH).mkdir()
    (root / GH / ".boundaryignore").write_bytes(b"tests/\n")
    (root / f"{AWS}.txt").write_bytes(b"synthetic\n")
    identity = _identity(kit, root)

    paths = {f.rel_path for f in identity.files}
    assert {f"{GH}/.boundaryignore", f"{AWS}.txt"} <= paths, "stored identity keeps exact paths"
    assert identity.environment_id == derive_environment_id(identity.files, ADAPTER, FORMAT)
    store.identities.put(identity.to_record())
    stored = {row[0] for row in store.identities.get(identity.environment_id).files}
    assert {f"{GH}/.boundaryignore", f"{AWS}.txt"} <= stored

    assert len(identity.warnings) == 1
    assert identity.warnings[0].startswith(f"{REDACTED}/.boundaryignore is ignored")
    logged = events.named("identity.repository_exclusion_ignored")
    assert logged == [{"rel_path": f"{REDACTED}/.boundaryignore"}]

    (root / f"{AWS}.txt").write_bytes(b"changed\n")
    source = kit.source(root)
    changes = verify_tree(identity, entries=source.entries(), source=source)
    assert [c.rel_path for c in changes] == [f"{AWS}.txt"], "change detection uses the exact path (internal)"
    with pytest.raises(BoundaryError) as caught:
        ensure_current(identity, entries=source.entries(), source=source, classifier=_classify)
    assert caught.value.code is ErrorCode.CONFLICT
    _assert_clean(*identity.warnings, *events.lines, json.dumps(caught.value.to_payload()))
    write_evidence(
        "s5_identity_paths.json",
        {"warnings": list(identity.warnings), "log": logged, "conflict": caught.value.to_payload()},
    )


def test_a_credential_shaped_state_dir_is_masked_in_events_and_the_doctor_rendering(kit: Any, events: Any) -> None:
    state = kit.dirs.base / AWS / "state"
    store = kit.open(state=state)
    created = events.named("store.layout_created")
    assert len(created) == 1
    assert REDACTED in str(created[0]["state_dir"])
    doctor = store.doctor()
    assert AWS in doctor.state_dir, "the field stays exact for programmatic use"
    rendered = json.dumps(doctor.to_json())
    assert REDACTED in rendered
    _assert_clean(rendered, *events.lines)


def test_orphaned_and_residual_snapshot_names_are_masked_when_rendered(kit: Any, store: Any, events: Any) -> None:
    (kit.dirs.state / "tmp" / GH).mkdir()
    # An owner that has exited on every OS: a child that ran and was reaped (as in test_crash's killed owner).
    child = subprocess.Popen([*kit.python_args(), "-c", "pass"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert child.wait(timeout=30) == 0
    audit_id = mint_handle("aud")
    stale = "win:1" if os.name == "nt" else "linux:x:1"
    owner = ProcessIdentity(child.pid, stale, host_name())
    assert owner_state(owner) == "exited"
    store.audits.create(canned_audit_running(audit_id), owner=owner)
    (kit.dirs.state / "tmp" / AWS).mkdir()
    store.runs.put(
        RunRecord(run_id="run_s5", audit_id=audit_id, snapshot_rel=f"tmp/{AWS}", container_labels=(GH,), started_ms=1)
    )
    report = sweep(store)
    assert [s.audit_id for s in report.swept] == [audit_id]
    assert store.audits.get(audit_id).status is AuditStatus.INCOMPLETE
    assert report.swept[0].residual_snapshots == (f"tmp/{AWS}",), "exact for cleanup"
    assert f"tmp/{GH}" in report.orphaned_snapshots
    sweep_json = json.dumps(report.to_json())
    assert f"tmp/{REDACTED}" in sweep_json
    doctor_json = json.dumps(store.doctor().to_json())
    assert f"tmp/{REDACTED}" in doctor_json
    _assert_clean(sweep_json, doctor_json, *events.lines)


def test_a_planted_row_with_a_credential_shaped_id_is_reported_masked(kit: Any, store: Any, events: Any) -> None:
    store.runs.put(RunRecord(run_id="run_genuine", audit_id=kit.completed_audit(store), started_ms=1))
    connection = sqlite3.connect(str(kit.dirs.state / "boundary.db"), isolation_level=None)
    try:
        columns = [row[1] for row in connection.execute("PRAGMA table_info(runs)")]
        rest = ", ".join(c for c in columns if c != "id")
        connection.execute(f"INSERT INTO runs (id, {rest}) SELECT ?, {rest} FROM runs", (GH,))  # noqa: S608
    finally:
        connection.close()
    doctor = store.doctor()
    assert [(f.table, f.reason) for f in doctor.integrity_failures] == [("runs", "MAC_MISMATCH")]
    assert doctor.integrity_failures[0].record_id == REDACTED
    with pytest.raises(RecordIntegrityError) as caught:
        store.runs.query()
    _assert_clean(json.dumps(doctor.to_json()), str(caught.value), json.dumps(caught.value.to_payload()), *events.lines)


def test_gc_renders_deleted_temporary_names_masked(kit: Any, store: Any, events: Any) -> None:
    planted = store.layout.objects_tmp / GH
    planted.write_bytes(b"leftover")
    old = time.time() - 10 * 86_400
    os.utime(planted, (old, old))
    report = gc(store, retention_days=1, now=now_ms())
    assert report.deleted_temporaries == (GH,), "exact in the report fields"
    assert not planted.exists()
    rendered = json.dumps(report.to_json())
    assert REDACTED in rendered
    _assert_clean(rendered, *events.lines)


def test_display_id_masks_the_full_value_before_clipping() -> None:
    """A token straddling the 80-character clip is masked whole; the old clip-then-show leaked a prefix."""
    straddling = "a" * 59 + "/" + GH
    shown = display_id(straddling)
    assert len(shown) <= 80
    _assert_clean(shown)
    assert shown == "a" * 59 + "/" + REDACTED
    assert display_id("env_0123456789abcdef") == "env_0123456789abcdef", "ordinary IDs are unchanged"
    assert display_id(12) == "12"
    huge = "x" * (MAX_DISPLAY_SOURCE + 1)
    assert display_id(huge) == f"[WITHHELD {MAX_DISPLAY_SOURCE + 1} characters]", "never partly shown"


def test_platform_errors_carry_a_masked_filename(tmp_path: Path) -> None:
    class FakeWinError:
        winerror = 5

    target = tmp_path / GH / "store.key"
    for code in (5, 2, 183):
        FakeWinError.winerror = code
        error = _os_error(FakeWinError(), target)
        _assert_clean(str(error), str(error.filename))
        assert REDACTED in str(error.filename)

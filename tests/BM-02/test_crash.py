"""STORE-CRASH-001: a crash mid-audit yields INCOMPLETE (OWNER_EXITED), never COMPLETED.

A real ``python -I`` owner process creates a RUNNING audit, registers a run with a snapshot
directory and a container label, opens the write transaction that would mark the audit
COMPLETED, and is killed while that transaction is uncommitted: with SIGKILL on POSIX and
with TerminateProcess (``Popen.kill``) on Windows, the platform's uncatchable kill. The next
startup sweep must make the audit INCOMPLETE with reason OWNER_EXITED and list the residue.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from typing import Any

import pytest

from ontral_boundary.contracts.enums import AuditStatus, OverallVerdict
from ontral_boundary.contracts.fakes import canned_audit_running
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.store._platform import ProcessIdentity, current_process, host_name, owner_state
from ontral_boundary.store.recovery import sweep

READY_WAIT_S = 60.0


def _kill(process: subprocess.Popen[bytes]) -> str:
    if sys.platform == "win32":
        process.kill()  # TerminateProcess: no handlers, no atexit, no flush
        return "TerminateProcess (Windows hard kill; SIGKILL does not exist on Windows)"
    else:
        os.kill(process.pid, signal.SIGKILL)
        return "SIGKILL"


@pytest.mark.case("STORE-CRASH-001")
def test_killed_owner_mid_transaction_is_swept_incomplete(kit: Any, write_evidence: Any) -> None:
    kit.open()
    kit.close_all()
    ready = kit.dirs.base / "ready.json"
    command = [
        *kit.python_args(), str(kit.helpers / "crasher.py"), "--state", str(kit.dirs.state),
        "--keyhome", str(kit.dirs.keyhome), "--root", str(kit.dirs.root), "--ready", str(ready),
    ]  # fmt: skip
    process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, cwd=kit.dirs.base)
    try:
        deadline = time.monotonic() + READY_WAIT_S
        while not ready.exists():
            assert process.poll() is None, (process.stderr.read() if process.stderr else b"")[-2000:]
            assert time.monotonic() < deadline, "the owner never reached its final write"
            time.sleep(0.05)
        info = json.loads(ready.read_text())
        mechanism = _kill(process)
        process.wait(timeout=30)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=30)
        if process.stderr:
            process.stderr.close()
    audit_id = info["audit_id"]

    store = kit.open()
    before = store.audits.stored(audit_id)
    assert before.status is AuditStatus.RUNNING, "the uncommitted COMPLETED write is not visible"
    assert before.owner.pid == info["pid"]
    assert owner_state(before.owner) == "exited"
    report = sweep(store)
    swept = {s.audit_id: s for s in report.swept}
    assert set(swept) == {audit_id}
    entry = swept[audit_id]
    assert entry.reason == "OWNER_EXITED"
    assert entry.previous_status == "RUNNING"
    assert entry.residual_snapshots == (f"tmp/{info['snapshot']}",)
    assert entry.residual_containers == (f"ontral.boundary.audit={audit_id}",)
    assert f"tmp/{info['snapshot']}" in report.orphaned_snapshots
    assert report.orphaned_containers == (f"ontral.boundary.audit={audit_id}",)
    after = store.audits.stored(audit_id)
    assert after.status is AuditStatus.INCOMPLETE
    assert after.terminal_reason == "OWNER_EXITED"
    assert after.result.overall is not None
    assert after.result.overall.verdict is OverallVerdict.INCOMPLETE
    assert after.result.limits.may_claim is False
    assert store.lookup(audit_id).record.status is AuditStatus.INCOMPLETE  # what status tools report
    again = sweep(store)
    assert again.swept == (), "the sweep is idempotent"
    assert (kit.dirs.state / "tmp" / info["snapshot"]).is_dir(), "residue is reported, never deleted by the sweep"
    write_evidence(
        "store_crash_001.json",
        {
            "kill_mechanism": mechanism,
            "owner_exit_code": process.returncode,
            "status_before_sweep": before.status.value,
            "sweep_report": report.to_json(),
            "audit_after": after.result.model_dump(mode="json"),
            "terminal_reason": after.terminal_reason,
        },
    )


@pytest.mark.case("STORE-CRASH-001")
def test_live_and_unverifiable_owners_are_never_swept(store: Any) -> None:
    mine = mint_handle("aud")
    store.audits.create(canned_audit_running(mine))  # owned by this (live) process
    elsewhere = mint_handle("aud")
    store.audits.create(canned_audit_running(elsewhere), owner=ProcessIdentity(4242, "win:1", "another-host"))
    no_token = mint_handle("aud")
    me = current_process()
    store.audits.create(canned_audit_running(no_token), owner=ProcessIdentity(me.pid, None, host_name()))
    report = sweep(store)
    assert report.swept == ()
    if sys.platform == "darwin":
        # Documented (docs/modules/BM-02.md): macOS has no /proc start token, so every live
        # same-host owner is ``unknown``, including this process.
        assert report.running == ()
        assert set(report.unverifiable) == {mine, elsewhere, no_token}
    else:
        assert report.running == (mine,)
        assert set(report.unverifiable) == {elsewhere, no_token}
    for audit_id in (mine, elsewhere, no_token):
        assert store.audits.get(audit_id).status is AuditStatus.RUNNING


def test_reused_pid_is_treated_as_exited(store: Any) -> None:
    me = current_process()
    audit_id = mint_handle("aud")
    stale_token = "win:1" if sys.platform == "win32" else "linux:x:1"
    store.audits.create(canned_audit_running(audit_id), owner=ProcessIdentity(me.pid, stale_token, host_name()))
    report = sweep(store)
    if sys.platform == "darwin":
        # PID-reuse detection is not available on macOS (documented limitation, docs/modules/BM-02.md):
        # with no start token, a live PID cannot be told apart from its recorded owner, so it is never swept.
        assert report.swept == ()
        assert audit_id in report.unverifiable
        assert store.audits.get(audit_id).status is AuditStatus.RUNNING
    else:
        assert [s.audit_id for s in report.swept] == [audit_id]


def test_sweep_skips_tampered_audits(kit: Any, store: Any) -> None:
    import sqlite3

    audit_id = mint_handle("aud")
    store.audits.create(canned_audit_running(audit_id), owner=ProcessIdentity(999_999, "win:1", host_name()))
    connection = sqlite3.connect(str(kit.dirs.state / "boundary.db"), isolation_level=None)
    connection.execute("UPDATE audits SET record_json = record_json || ' ' WHERE id = ?", (audit_id,))
    connection.close()
    report = sweep(store)
    assert report.swept == ()
    assert [f.reason for f in report.integrity_failures] == ["MAC_MISMATCH"]

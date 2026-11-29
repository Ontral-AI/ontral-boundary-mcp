"""Phase D S2: real rollbacks of the store, and what BM-02 honestly does about them today.

Each test copies the **real** store database files at a moment T1, lets later genuine writes
happen (a revocation-shaped approvals row, an audit reaching COMPLETED), then restores the T1
files or deletes or substitutes rows. Today every restored row still MAC-verifies, ``doctor``
reports the store healthy and nothing in BM-02 makes any freshness claim: rollback is **not**
detected (adversary A1 in ``docs/modules/BM-02.md``, *Freshness threat model (Phase D)*).

The FRESH-1 proposal's future acceptance tests are ``xfail(strict=True)``: they must fail today,
are never counted as PASS, and fail the suite if they ever pass without FRESH-1 being
implemented and reviewed. No test here is case-marked; STORE-* classifications are unchanged.
"""

from __future__ import annotations

import shutil
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.engine import HumanApproval
from ontral_boundary.contracts.enums import AuditStatus
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.fakes import canned_audit_completed, canned_audit_running, fake_approval
from ontral_boundary.contracts.ids import mint_handle

DB_FILES = ("boundary.db", "boundary.db-wal", "boundary.db-shm")
FRESH1 = "FRESH-1 proposal not implemented"
SPEC_ID = "spec_0123456789abcdef"
APPROVAL_ID = "apr_" + "1" * 32
REVOCATION_ID = f"rev_{'1' * 32}_{'2' * 32}"


def _approval() -> HumanApproval:
    return fake_approval().model_copy(update={"spec_id": SPEC_ID})


def _revocation() -> HumanApproval:
    """A revocation-shaped row as BM-03 writes it: a decline of the same binding (BM-02 is agnostic)."""
    return HumanApproval.model_validate(
        {**_approval().model_dump(mode="json"), "decision": "decline", "approved_requirement_ids": []}
    )


def _copy_db(source: Path, target: Path) -> list[str]:
    target.mkdir(parents=True, exist_ok=True)
    copied = []
    for name in DB_FILES:
        if (source / name).exists():
            shutil.copy2(source / name, target / name)
            copied.append(name)
    return copied


def _restore_db(saved: Path, state: Path) -> None:
    for name in DB_FILES:
        (state / name).unlink(missing_ok=True)
    _copy_db(saved, state)


def _t1_then_revoke_and_complete(kit: Any) -> tuple[str, Path]:
    """T1: an approval and a RUNNING audit. Later: a revocation and the audit COMPLETED. Restore T1."""
    store = kit.open()
    store.approvals.put(_approval(), record_id=APPROVAL_ID)
    audit_id = mint_handle("aud")
    store.audits.create(canned_audit_running(audit_id))
    kit.close_all()
    saved = kit.dirs.base / "t1"
    assert "boundary.db" in _copy_db(kit.dirs.state, saved)
    store = kit.open()
    store.approvals.put(_revocation(), record_id=REVOCATION_ID)
    store.audits.update(canned_audit_completed(audit_id))
    assert store.approvals.find(REVOCATION_ID) is not None
    assert store.audits.get(audit_id).status is AuditStatus.COMPLETED
    kit.close_all()
    _restore_db(saved, kit.dirs.state)
    return audit_id, saved


def test_restoring_the_t1_database_is_not_detected_today(kit: Any, write_evidence: Any) -> None:
    audit_id, _ = _t1_then_revoke_and_complete(kit)
    store = kit.open()
    doctor = store.doctor()
    assert doctor.healthy, "every restored row MAC-verifies"
    assert doctor.integrity_failures == ()
    assert store.approvals.find(REVOCATION_ID) is None, "the revocation row is gone"
    assert store.approvals.get(APPROVAL_ID) == _approval(), "the approval it revoked is back"
    assert store.audits.get(audit_id).status is AuditStatus.RUNNING, "a COMPLETED audit is RUNNING again"
    rendered = doctor.to_json()
    assert not any("fresh" in key or "rollback" in key for key in rendered), "BM-02 claims no freshness at all"
    write_evidence(
        "s2_rollback_t1_restore.json",
        {
            "restored": "boundary.db (+ WAL/SHM if present) copied at T1",
            "doctor_healthy": doctor.healthy,
            "integrity_failures": len(doctor.integrity_failures),
            "revocation_row_present": False,
            "audit_status_after_restore": "RUNNING",
            "rollback_detected": False,
        },
    )


def test_deleting_a_revocation_row_is_not_detected_today(kit: Any) -> None:
    store = kit.open()
    store.approvals.put(_approval(), record_id=APPROVAL_ID)
    store.approvals.put(_revocation(), record_id=REVOCATION_ID)
    kit.close_all()
    connection = sqlite3.connect(str(kit.dirs.state / "boundary.db"), isolation_level=None)
    try:
        assert connection.execute("DELETE FROM approvals WHERE id = ?", (REVOCATION_ID,)).rowcount == 1
    finally:
        connection.close()
    store = kit.open()
    assert store.doctor().healthy
    rows, failures = store.approvals.table.check_all()
    assert failures == []
    assert [row.record_id for row in rows] == [APPROVAL_ID]


def test_another_genuine_store_of_the_same_user_verifies_when_copied_into_place(kit: Any) -> None:
    """Same key home, different state directory: its database copied over this one verifies (substitution)."""
    other_state = kit.dirs.base / "other-state"
    other = kit.open(state=other_state)
    other.approvals.put(_approval(), record_id=APPROVAL_ID)
    mine = kit.open()
    mine.approvals.put(_approval(), record_id=APPROVAL_ID)
    mine.approvals.put(_revocation(), record_id=REVOCATION_ID)
    kit.close_all()
    _restore_db(other_state, kit.dirs.state)
    store = kit.open()
    assert store.doctor().healthy
    assert store.approvals.find(REVOCATION_ID) is None
    assert store.approvals.find(APPROVAL_ID) is not None


def test_a_genuine_row_from_another_store_of_the_same_user_verifies(kit: Any) -> None:
    """Rows are MAC-bound to table, ID, schema version, key ID, time and meta, not to a store identity."""
    other_state = kit.dirs.base / "other-state"
    kit.open(state=other_state).approvals.put(_approval(), record_id=APPROVAL_ID)
    kit.open()
    kit.close_all()
    connection = sqlite3.connect(str(kit.dirs.state / "boundary.db"), isolation_level=None)
    try:
        connection.execute("ATTACH DATABASE ? AS other_db", (str(other_state / "boundary.db"),))
        connection.execute("INSERT INTO approvals SELECT * FROM other_db.approvals")
        connection.execute("DETACH DATABASE other_db")
    finally:
        connection.close()
    store = kit.open()
    assert store.approvals.get(APPROVAL_ID) == _approval()
    assert store.doctor().healthy


# --------------------------------------------------------------------------------------------
# FRESH-1 future acceptance tests (A1 only): strict xfail, never PASS
# --------------------------------------------------------------------------------------------
def _open_error(kit: Any) -> BoundaryError:
    with pytest.raises(BoundaryError) as caught:
        kit.open()
    return caught.value


@pytest.mark.xfail(strict=True, reason=FRESH1)
def test_fresh1_restoring_an_older_database_is_refused_at_open(kit: Any) -> None:
    _t1_then_revoke_and_complete(kit)
    assert _open_error(kit).code is ErrorCode.STORE_INTEGRITY_ERROR


@pytest.mark.xfail(strict=True, reason=FRESH1)
def test_fresh1_a_deleted_revocation_row_is_refused_at_open(kit: Any) -> None:
    store = kit.open()
    store.approvals.put(_approval(), record_id=APPROVAL_ID)
    store.approvals.put(_revocation(), record_id=REVOCATION_ID)
    kit.close_all()
    connection = sqlite3.connect(str(kit.dirs.state / "boundary.db"), isolation_level=None)
    try:
        connection.execute("DELETE FROM approvals WHERE id = ?", (REVOCATION_ID,))
    finally:
        connection.close()
    assert _open_error(kit).code is ErrorCode.STORE_INTEGRITY_ERROR


@pytest.mark.xfail(strict=True, reason=FRESH1)
def test_fresh1_another_store_copied_into_place_is_refused_at_open(kit: Any) -> None:
    other_state = kit.dirs.base / "other-state"
    kit.open(state=other_state).approvals.put(_approval(), record_id=APPROVAL_ID)
    kit.open().approvals.put(_revocation(), record_id=REVOCATION_ID)
    kit.close_all()
    _restore_db(other_state, kit.dirs.state)
    assert _open_error(kit).code is ErrorCode.STORE_INTEGRITY_ERROR


@pytest.mark.xfail(strict=True, reason=FRESH1)
def test_fresh1_a_store_without_its_anchor_reports_unverified_never_verified(kit: Any) -> None:
    """With records but its anchor deleted from the key home, freshness is UNVERIFIED until a human re-anchors."""
    kit.open().approvals.put(_approval(), record_id=APPROVAL_ID)
    kit.close_all()
    shutil.rmtree(kit.dirs.keyhome / "anchors", ignore_errors=True)  # FRESH-1's proposed anchor directory
    store = kit.open()
    assert getattr(store, "freshness", None) == "UNVERIFIED"

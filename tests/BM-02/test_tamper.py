"""STORE-TAMPER-001: edited audit records are detected; plus row-binding and history tampering.

The tamper is realistic: the attacker edits the SQLite file directly, drops the
immutability trigger that blocks the edit, and recreates it byte for byte, so the schema
check passes and only the record MAC can catch the change. The edited JSON is itself a
valid ``AuditResult`` (FAIL -> PASS with a consistent overall verdict), so pydantic alone
would not notice.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.canonical import canonical_json
from ontral_boundary.contracts.enums import EvidenceLevel
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.contracts.records import AuditResult, BoundarySpec, FindingEvent
from ontral_boundary.store.db import RecordIntegrityError

TRIGGER = "audits_terminal_immutable"


def _raw(state: Path) -> sqlite3.Connection:
    return sqlite3.connect(str(state / "boundary.db"), isolation_level=None)


def _edit_terminal_audit(state: Path, audit_id: str, new_json: str, *, restore_trigger: bool = True) -> None:
    """What an attacker with file access does: drop the trigger, edit, recreate the trigger."""
    connection = _raw(state)
    try:
        sql = connection.execute("SELECT sql FROM sqlite_master WHERE name = ?", (TRIGGER,)).fetchone()[0]
        connection.execute(f"DROP TRIGGER {TRIGGER}")
        connection.execute("UPDATE audits SET record_json = ? WHERE id = ?", (new_json, audit_id))
        if restore_trigger:
            connection.execute(sql)
    finally:
        connection.close()


def _fail_to_pass(record_json: str) -> str:
    data = json.loads(record_json)
    for prop in data["properties"]:
        if prop["verdict"] == "FAIL":
            prop["verdict"] = "PASS"
            prop.pop("evidence_level", None)
            prop["requirement_ids"] = []
            prop["reason"] = "planned checks finished with complete evidence and no finding"
    data["findings"] = []
    data["counts"] = {"confirmed": 0, "suspected": 0, "unknown_properties": 0}
    data["overall"]["verdict"] = "NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE"
    AuditResult.model_validate(data)  # the forgery is a well-formed record
    return canonical_json(data).decode("utf-8")


@pytest.mark.case("STORE-TAMPER-001")
def test_fail_to_pass_edit_is_detected(kit: Any, events: Any, write_evidence: Any) -> None:
    store = kit.open()
    audit_id = kit.completed_audit(store)
    original = store.audits.get(audit_id)
    assert any(p.verdict.value == "FAIL" for p in original.properties)
    kit.close_all()

    connection = _raw(kit.dirs.state)
    record_json = connection.execute("SELECT record_json FROM audits WHERE id = ?", (audit_id,)).fetchone()[0]
    connection.close()
    forged = _fail_to_pass(record_json)
    _edit_terminal_audit(kit.dirs.state, audit_id, forged)

    store = kit.open()
    with pytest.raises(BoundaryError) as caught:
        store.audits.get(audit_id)
    error = caught.value
    assert error.code is ErrorCode.STORE_INTEGRITY_ERROR
    payload = json.dumps(error.to_payload())
    assert "NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE" not in payload
    assert "PASS" not in payload
    assert audit_id in payload
    for read in (lambda: store.lookup(audit_id), store.audits.query, lambda: store.audits.stored(audit_id)):
        with pytest.raises(BoundaryError) as again:
            read()
        assert again.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    report = store.doctor()
    listed = [(f.table, f.record_id, f.reason) for f in report.integrity_failures]
    assert listed == [("audits", audit_id, "MAC_MISMATCH")]
    assert not report.healthy
    assert events.named("store.integrity_failure")
    with pytest.raises(BoundaryError) as update:
        store.audits.update(original)
    assert update.value.code is ErrorCode.STORE_INTEGRITY_ERROR, "a tampered row is never re-signed by an update"
    write_evidence(
        "store_tamper_001.json",
        {"audit_id": audit_id, "error_payload": error.to_payload(), "doctor": report.to_json()},
    )


@pytest.mark.case("STORE-TAMPER-001")
def test_edit_without_restoring_the_trigger_is_refused_at_open(kit: Any) -> None:
    store = kit.open()
    audit_id = kit.completed_audit(store)
    kit.close_all()
    connection = _raw(kit.dirs.state)
    record_json = connection.execute("SELECT record_json FROM audits WHERE id = ?", (audit_id,)).fetchone()[0]
    connection.close()
    _edit_terminal_audit(kit.dirs.state, audit_id, _fail_to_pass(record_json), restore_trigger=False)
    with pytest.raises(BoundaryError) as caught:
        kit.open()
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert "schema" in caught.value.message


@pytest.mark.case("STORE-TAMPER-001")
def test_status_column_edit_is_detected(kit: Any) -> None:
    store = kit.open()
    audit_id = kit.completed_audit(store)
    kit.close_all()
    connection = _raw(kit.dirs.state)
    sql = connection.execute("SELECT sql FROM sqlite_master WHERE name = ?", (TRIGGER,)).fetchone()[0]
    connection.execute(f"DROP TRIGGER {TRIGGER}")
    connection.execute("UPDATE audits SET status = 'RUNNING' WHERE id = ?", (audit_id,))
    connection.execute(sql)
    connection.close()
    store = kit.open()
    with pytest.raises(BoundaryError) as caught:
        store.audits.get(audit_id)
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR


def test_valid_row_copied_to_another_id_fails(kit: Any) -> None:
    store = kit.open()
    audit_id = kit.completed_audit(store)
    other = mint_handle("aud")
    kit.close_all()
    connection = _raw(kit.dirs.state)
    connection.execute(
        "INSERT INTO audits SELECT ?, schema_version, key_id, created_ms, record_json, record_mac, verify_state, "
        "status, owner_pid, owner_start, owner_host, terminal_reason, updated_ms FROM audits WHERE id = ?",
        (other, audit_id),
    )
    connection.close()
    store = kit.open()
    with pytest.raises(BoundaryError) as caught:
        store.audits.get(other)
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert store.audits.get(audit_id).audit_id == audit_id


def test_terminal_audit_cannot_be_updated_through_the_store(kit: Any) -> None:
    store = kit.open()
    audit_id = kit.completed_audit(store)
    completed = store.audits.get(audit_id)
    with pytest.raises(BoundaryError) as caught:
        store.audits.update(completed)
    assert caught.value.code is ErrorCode.CONFLICT
    connection = _raw(kit.dirs.state)
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        connection.execute("UPDATE audits SET record_json = record_json WHERE id = ?", (audit_id,))
    with pytest.raises(sqlite3.IntegrityError, match="never deleted"):
        connection.execute("DELETE FROM audits WHERE id = ?", (audit_id,))
    connection.close()


def test_finding_history_is_append_only(kit: Any) -> None:
    store = kit.open()
    finding = kit.finding()
    store.findings.record(finding)
    assert store.findings.get(finding.finding_id) == finding
    later = FindingEvent.model_validate(
        {"at": "2026-10-08T10:00:00Z", "event": "CONFIRMATION_REPEATED", "level": "CONFIRMED", "ref": "cnf_02"}
    )
    extended = finding.model_copy(update={"history": (*finding.history, later)})
    store.findings.record(extended)
    assert store.findings.events(finding.finding_id) == extended.history
    rewritten = list(extended.history)
    rewritten[0] = rewritten[0].model_copy(update={"level": EvidenceLevel.CONFIRMED})
    with pytest.raises(BoundaryError) as caught:
        store.findings.record(extended.model_copy(update={"history": tuple(rewritten)}))
    assert caught.value.code is ErrorCode.CONFLICT
    with pytest.raises(BoundaryError) as shortened:
        store.findings.record(finding)
    assert shortened.value.code is ErrorCode.CONFLICT


def test_deleted_or_edited_finding_event_is_detected(kit: Any) -> None:
    store = kit.open()
    finding = kit.finding()
    store.findings.record(finding)
    kit.close_all()
    connection = _raw(kit.dirs.state)
    connection.execute("DROP TRIGGER finding_events_never_deleted")
    connection.execute("DELETE FROM finding_events WHERE finding_id = ? AND seq = 2", (finding.finding_id,))
    connection.execute(
        "CREATE TRIGGER finding_events_never_deleted\nBEFORE DELETE ON finding_events\nBEGIN\n"
        "    SELECT RAISE(ABORT, 'finding events are never deleted');\nEND"
    )
    connection.close()
    store = kit.open()
    with pytest.raises(BoundaryError) as caught:
        store.findings.get(finding.finding_id)
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert "HISTORY_MISMATCH" in caught.value.message


# --------------------------------------------------------------------------------------------
# Fix round 1 (R2-3): the MAC header binds the meta columns, the table and the record ID.
# Each test below fails if one of them is dropped from the header (R's mutations T2, T3, T4).
# --------------------------------------------------------------------------------------------
SPEC_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "boundary_spec.json"


def _spec(store: Any, spec_id: str) -> None:
    spec = BoundarySpec.model_validate(json.loads(SPEC_FIXTURE.read_text("utf-8")))
    store.specs.put(spec, record_id=spec_id)


def _assert_mac_mismatch(store: Any, table: str, record_id: str) -> None:
    with pytest.raises(RecordIntegrityError) as caught:
        store.table(table).fetch(record_id)
    assert caught.value.failure.reason == "MAC_MISMATCH"
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR


@pytest.mark.case("STORE-TAMPER-001")
@pytest.mark.parametrize(
    "edit",
    [
        "UPDATE audits SET owner_pid = owner_pid + 1 WHERE id = ?",
        "UPDATE audits SET terminal_reason = 'OWNER_EXITED' WHERE id = ?",
        "UPDATE audits SET updated_ms = 1 WHERE id = ?",
    ],
)
def test_meta_column_edit_without_body_cross_check_is_detected(kit: Any, edit: str) -> None:
    """Columns the body does not repeat (owner, reason, timestamps) are bound by the MAC alone."""
    store = kit.open()
    audit_id = kit.completed_audit(store)
    kit.close_all()
    connection = _raw(kit.dirs.state)
    sql = connection.execute("SELECT sql FROM sqlite_master WHERE name = ?", (TRIGGER,)).fetchone()[0]
    connection.execute(f"DROP TRIGGER {TRIGGER}")
    connection.execute(edit, (audit_id,))
    connection.execute(sql)
    connection.close()
    store = kit.open()
    _assert_mac_mismatch(store, "audits", audit_id)
    with pytest.raises(BoundaryError) as caught:
        store.audits.stored(audit_id)
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR


@pytest.mark.case("STORE-TAMPER-001")
def test_reassigned_approval_meta_is_detected(kit: Any) -> None:
    """Moving an approval to another spec through its indexed column is refused."""
    from ontral_boundary.contracts.fakes import fake_approval

    store = kit.open()
    approval = fake_approval().model_copy(update={"spec_id": "spec_0123456789abcdef"})
    store.approvals.put(approval, record_id="apr_1")
    connection = _raw(kit.dirs.state)
    connection.execute("UPDATE approvals SET spec_id = 'spec_fedcba9876543210' WHERE id = 'apr_1'")
    connection.close()
    with pytest.raises(BoundaryError) as caught:
        store.approvals.query(spec_id="spec_fedcba9876543210")
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    _assert_mac_mismatch(store, "approvals", "apr_1")


@pytest.mark.case("STORE-TAMPER-001")
def test_row_replayed_into_another_table_fails_its_mac(kit: Any) -> None:
    """specs and components have identical columns and no meta: only the table name separates them."""
    store = kit.open()
    spec_id = "spec_0123456789abcdef"
    _spec(store, spec_id)
    connection = _raw(kit.dirs.state)
    connection.execute(
        "INSERT INTO components SELECT id, schema_version, key_id, created_ms, record_json, record_mac, "
        "verify_state FROM specs WHERE id = ?",
        (spec_id,),
    )
    connection.close()
    _assert_mac_mismatch(store, "components", spec_id)


@pytest.mark.case("STORE-TAMPER-001")
def test_row_copied_to_another_id_fails_its_mac(kit: Any) -> None:
    """A spec body carries no ID of its own, so only the MAC binds it to its row ID."""
    store = kit.open()
    original, forged = "spec_0123456789abcdef", "spec_fedcba9876543210"
    _spec(store, original)
    connection = _raw(kit.dirs.state)
    connection.execute(
        "INSERT INTO specs SELECT ?, schema_version, key_id, created_ms, record_json, record_mac, verify_state "
        "FROM specs WHERE id = ?",
        (forged, original),
    )
    connection.close()
    _assert_mac_mismatch(store, "specs", forged)
    with pytest.raises(BoundaryError) as caught:
        store.specs.get(forged)
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert store.specs.get(original) is not None

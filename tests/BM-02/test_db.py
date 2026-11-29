"""SQLite configuration, migrations, locking, layout and the typed repositories."""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.enums import AuditStatus
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.fakes import canned_audit_completed, canned_audit_running
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.contracts.records import ExecutionReceipt
from ontral_boundary.store import _platform
from ontral_boundary.store.db import SCHEMA_VERSION, Database, expected_schema
from ontral_boundary.store.layout import GITIGNORE_CONTENT, STATE_DIR_NAME, StateLayout, resolve_state_dir
from ontral_boundary.store.models import RunRecord

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_connection_uses_wal_busy_timeout_and_foreign_keys(kit: Any) -> None:
    store = kit.open()
    assert store.db.query_one("PRAGMA journal_mode")[0].lower() == "wal"
    assert store.db.query_one("PRAGMA foreign_keys")[0] == 1
    assert store.db.query_one("PRAGMA busy_timeout")[0] == 1000
    assert store.db.query_one("PRAGMA synchronous")[0] == 2  # FULL
    assert store.db.schema_version() == SCHEMA_VERSION
    run = RunRecord(run_id="run_orphan", audit_id=mint_handle("aud"), started_ms=1)
    with pytest.raises(BoundaryError) as caught:
        store.runs.put(run)
    assert caught.value.code is ErrorCode.CONFLICT, "a run must reference an existing audit (foreign key)"


def test_migrations_are_idempotent_and_logged(kit: Any, events: Any) -> None:
    kit.open()
    kit.close_all()
    kit.open()
    applied = events.named("store.migration_applied")
    assert applied == [{"version": 1, "name": "initial"}]
    store = kit.open()
    rows = store.db.query_all("SELECT version, name FROM schema_migrations")
    assert rows == [(1, "initial")]
    assert len(expected_schema()) > 20


def test_locked_database_waits_bounded_then_conflicts(kit: Any, events: Any) -> None:
    store = kit.open(busy_timeout_s=0.1, max_lock_wait_s=0.6)
    blocker = sqlite3.connect(str(kit.dirs.state / "boundary.db"), isolation_level=None, timeout=0.1)
    blocker.execute("BEGIN IMMEDIATE")
    try:
        started = time.monotonic()
        with pytest.raises(BoundaryError) as caught:
            store.audits.create(canned_audit_running(mint_handle("aud")))
        waited = time.monotonic() - started
    finally:
        blocker.execute("ROLLBACK")
        blocker.close()
    assert caught.value.code is ErrorCode.CONFLICT
    assert caught.value.retryable is True
    assert "locked" in caught.value.message
    assert "database is locked" not in caught.value.message
    assert 0.4 <= waited <= 5.0
    assert events.named("store.db_locked")
    store.audits.create(canned_audit_running(mint_handle("aud")))  # works once the lock is gone


def test_lock_wait_is_capped_at_five_seconds_by_default() -> None:
    from ontral_boundary.store.db import DEFAULT_MAX_LOCK_WAIT_S

    assert DEFAULT_MAX_LOCK_WAIT_S == 5.0
    with pytest.raises(ValueError, match="between"):
        Database.open(Path("unused.db"), busy_timeout_s=0)


def test_write_cannot_join_a_read_transaction(store: Any) -> None:
    with store.db.read(), pytest.raises(RuntimeError, match="read transaction"), store.db.write():
        pass


def test_failed_write_rolls_back(store: Any) -> None:
    audit_id = mint_handle("aud")

    def failing_write() -> None:
        with store.db.write():
            store.audits.create(canned_audit_running(audit_id))
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        failing_write()
    assert store.audits.find(audit_id) is None


def test_audit_lifecycle_transitions(store: Any) -> None:
    audit_id = mint_handle("aud")
    created = canned_audit_running(audit_id).model_copy(update={"status": AuditStatus.CREATED})
    store.audits.create(created)
    with pytest.raises(BoundaryError) as skipping:
        store.audits.update(canned_audit_completed(audit_id))
    assert skipping.value.code is ErrorCode.CONFLICT, "CREATED cannot jump to COMPLETED"
    store.audits.update(canned_audit_running(audit_id))
    store.audits.update(canned_audit_completed(audit_id))
    assert store.audits.get(audit_id).status.value == "COMPLETED"
    with pytest.raises(BoundaryError) as twice:
        store.audits.create(canned_audit_running(audit_id))
    assert twice.value.code is ErrorCode.CONFLICT
    with pytest.raises(BoundaryError) as terminal:
        store.audits.create(canned_audit_completed(mint_handle("aud")))
    assert terminal.value.code is ErrorCode.INVALID_ARGUMENT
    with pytest.raises(BoundaryError) as missing:
        store.audits.update(canned_audit_running(mint_handle("aud")))
    assert missing.value.code is ErrorCode.NOT_FOUND


def test_records_round_trip_through_typed_repositories(kit: Any, store: Any) -> None:
    audit_id = kit.completed_audit(store)
    manifest = kit.manifest()
    store.environments.put(manifest)
    store.environments.put(manifest)  # replace mode: idempotent
    assert store.lookup(manifest.environment_id).record == manifest
    witness = kit.witness()
    store.witnesses.put(witness)
    store.witnesses.put(witness)
    assert store.lookup(witness.witness_id).kind == "witness"
    diff = kit.diff()
    store.diffs.put(diff)
    assert store.lookup(diff.diff_id).record == diff
    packet = kit.packet(audit_id)
    store.packets.put(packet)
    assert store.packets.query(audit_id=audit_id) == [packet]
    assert store.lookup(audit_id).kind == "audit"
    with pytest.raises(BoundaryError) as unknown:
        store.lookup("aud_" + "0" * 26)
    assert unknown.value.code is ErrorCode.NOT_FOUND
    with pytest.raises(BoundaryError) as malformed:
        store.lookup("not-an-id")
    assert malformed.value.code is ErrorCode.NOT_FOUND


def test_content_addressed_records_must_match_their_ids(kit: Any, store: Any) -> None:
    witness = kit.witness()
    wrong = witness.model_copy(update={"witness_id": "wit_" + "0" * 16})
    with pytest.raises(BoundaryError) as caught:
        store.witnesses.put(wrong)
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT
    packet = kit.packet(mint_handle("aud"))
    edited = packet.model_copy(update={"limitations": (*packet.limitations, "edited after the ID was derived")})
    with pytest.raises(BoundaryError):
        store.packets.put(edited)
    receipt = ExecutionReceipt.model_validate(json.loads((FIXTURES / "execution_receipt.json").read_text("utf-8")))
    store.receipts.put(receipt)
    store.receipts.put(receipt)  # identical bytes: no-op
    changed = receipt.model_copy(update={"standins": ()}) if receipt.standins else None
    changed = changed or receipt.model_copy(update={"images": ()})
    assert changed != receipt
    with pytest.raises(BoundaryError) as conflict:
        store.receipts.put(changed)
    assert conflict.value.code is ErrorCode.CONFLICT
    assert store.receipts.get(receipt.run_id) == receipt


def test_layout_is_created_user_only_with_gitignore(kit: Any) -> None:
    store = kit.open()
    root = store.layout.root
    for sub in ("objects/sha256", "objects/tmp", "logs", "tmp"):
        assert (root / sub).is_dir()
    assert (root / ".gitignore").read_text(encoding="ascii") == GITIGNORE_CONTENT
    assert _platform.private_problems(root) == []
    if sys.platform == "win32":
        child = root / "boundary.db"
        acl = _platform.read_acl(child)
        assert [ace.sid for ace in acl.aces] == [_platform.current_user_sid()], "files inside inherit user-only"


def test_state_dir_flag_and_default(tmp_path: Path) -> None:
    assert resolve_state_dir(None, tmp_path) == tmp_path / STATE_DIR_NAME
    assert resolve_state_dir(tmp_path / "x", tmp_path / "ignored") == tmp_path / "x"


@pytest.mark.skipif(sys.platform != "win32", reason="NOT_RUN: junctions exist only on Windows")
def test_linked_state_dir_or_layout_entry_is_refused(kit: Any, tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(elsewhere), str(tmp_path / "linked-state"))
        with pytest.raises(BoundaryError) as caught:
            StateLayout.create(tmp_path / "linked-state")
        assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR
        state = tmp_path / "state2"
        StateLayout.create(state)
        os.rmdir(state / "logs")
        _winapi.CreateJunction(str(elsewhere), str(state / "logs"))
        with pytest.raises(BoundaryError, match="logs"):
            StateLayout.create(state)


def test_append_log_writes_bounded_ascii_jsonl(store: Any) -> None:
    from ontral_boundary.contracts.records import LogRecord

    audit_id = mint_handle("aud")
    fields = {"name": "caf\u00e9\nline"}
    record = LogRecord.model_validate(
        {
            "ts": "2026-11-12T00:00:00Z",
            "level": "INFO",
            "event": "audit.phase",
            "audit_id": audit_id,
            "module": "BM-08",
            "fields": fields,
        }
    )
    store.append_log(record)
    store.append_log(record)
    lines = store.log_path(audit_id).read_bytes().splitlines()
    assert len(lines) == 2
    assert all(line.isascii() for line in lines)
    with pytest.raises(BoundaryError):
        store.append_log(record.model_copy(update={"audit_id": None}))

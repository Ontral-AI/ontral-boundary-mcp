"""STORE-PLANT-001: a .boundary/ directory produced under another user's key is inert.

A "foreign" user (their own key home) builds a complete state directory in repository A:
audits, findings, a witness, an evidence packet with artifacts, an environment manifest,
handles and idempotency reservations. The directory is copied into a fresh repository B,
where our user (a different key) opens it. Every planted row must fail MAC verification,
every lookup must raise STORE_INTEGRITY_ERROR, and none of it may feed queries used for
diff or evidence building, recovery or retention.
"""

from __future__ import annotations

import shutil
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.enums import AuditStatus
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.fakes import canned_audit_running
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.store.handles import local_principal
from ontral_boundary.store.recovery import sweep
from ontral_boundary.store.retention import gc
from ontral_boundary.store.store import Store


def _foreign_state(kit: Any, repo: Path) -> dict[str, Any]:
    foreign_home = kit.dirs.base / "foreign-keyhome"
    state = repo / ".boundary"
    store = Store.open(state, kit.provider(foreign_home), approved_roots=[repo])
    try:
        completed = kit.completed_audit(store)
        running = mint_handle("aud")
        store.audits.create(canned_audit_running(running))
        finding = kit.finding()
        store.findings.record(finding, audit_id=completed)
        artifact = store.register_artifact(
            b"timeline\n", name="timeline.jsonl", media_type="text/plain", kind="evidence"
        )
        packet = kit.packet(completed, [artifact.artifact])
        store.packets.put(packet)
        witness = kit.witness()
        store.witnesses.put(witness)
        manifest = kit.manifest()
        store.environments.put(manifest)
        store.handles.bind(completed, local_principal())
        store.idempotency.reserve("plant-key", local_principal(), "sha256:" + "0" * 64, audit_id=completed)
        ids = {
            "audit": completed,
            "running_audit": running,
            "finding": finding.finding_id,
            "evidence": packet.packet_id,
            "witness": witness.witness_id,
            "environment": manifest.environment_id,
        }
    finally:
        store.close()
    return {"state": state, "ids": ids, "foreign_home": foreign_home}


@pytest.mark.case("STORE-PLANT-001")
def test_planted_state_directory_is_inert(kit: Any, events: Any, write_evidence: Any) -> None:
    repo_a = kit.dirs.base / "repo-a"
    repo_a.mkdir()
    planted = _foreign_state(kit, repo_a)
    repo_b = kit.dirs.root  # the fresh environment repository our user approves
    shutil.copytree(planted["state"], repo_b / ".boundary")

    kit.provider().create()  # our user already has a key of their own
    store = kit.open(state=repo_b / ".boundary")
    assert store.key_id != kit.provider(planted["foreign_home"]).load().key_id
    log: list[dict[str, Any]] = []
    for kind, record_id in planted["ids"].items():
        with pytest.raises(BoundaryError) as caught:
            store.lookup(record_id)
        assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR, kind
        log.append({"kind": kind, "id": record_id, "error": caught.value.to_payload()["error"]})
    failures = store.integrity_failures()
    assert failures, "planted rows must be reported"
    assert {f.reason for f in failures} == {"KEY_MISMATCH"}
    counts = {name: store.table(name).count() for name in ("audits", "findings", "packets", "witnesses", "handles")}
    assert sum(counts.values()) == sum(1 for f in failures if f.table in counts)
    # Nothing planted feeds diff or evidence building, status, handles or idempotency.
    for read in (store.packets.query, store.witnesses.query, store.findings.query, store.environments.query):
        with pytest.raises(BoundaryError) as caught:
            read()
        assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    with pytest.raises(BoundaryError) as verify:
        store.verify_packet(planted["ids"]["evidence"])
    assert verify.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    with pytest.raises(BoundaryError) as handle:
        store.handles.check_access(local_principal(), planted["ids"]["audit"])
    assert handle.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    with pytest.raises(BoundaryError) as reserve:
        store.idempotency.reserve("plant-key", local_principal(), "sha256:" + "0" * 64, audit_id=mint_handle("aud"))
    assert reserve.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    report = sweep(store)
    assert report.swept == (), "a planted RUNNING audit is never rewritten"
    assert report.integrity_failures
    collected = gc(store, retention_days=1, now=10**15)
    assert collected.object_deletion_skipped
    assert collected.deleted_objects == ()
    write_evidence(
        "store_plant_001.json",
        {
            "planted_ids": planted["ids"],
            "lookups": log,
            "integrity_failures": [{"table": f.table, "id": f.record_id, "reason": f.reason} for f in failures],
            "row_counts": counts,
            "sweep": report.to_json(),
            "gc_object_deletion_skipped": collected.object_deletion_skipped,
        },
    )


@pytest.mark.case("STORE-PLANT-001")
def test_planted_records_without_a_local_key_refuse_to_open(kit: Any) -> None:
    repo_a = kit.dirs.base / "repo-a"
    repo_a.mkdir()
    planted = _foreign_state(kit, repo_a)
    shutil.copytree(planted["state"], kit.dirs.root / ".boundary")
    with pytest.raises(BoundaryError) as caught:
        kit.open(state=kit.dirs.root / ".boundary")
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert not (kit.dirs.keyhome / "store.key").exists()


@pytest.mark.case("STORE-PLANT-001")
def test_planted_database_with_extra_trigger_or_view_is_refused(kit: Any) -> None:
    for extra in (
        "CREATE TRIGGER planted AFTER INSERT ON audits BEGIN UPDATE audits SET verify_state = 'SIGNED'; END",
        "CREATE VIEW planted AS SELECT * FROM audits",
        "CREATE TABLE planted (x)",
    ):
        state = kit.dirs.base / f"state-{abs(hash(extra))}"
        kit.open(state=state)
        kit.close_all()
        connection = sqlite3.connect(str(state / "boundary.db"), isolation_level=None)
        connection.execute(extra)
        connection.close()
        with pytest.raises(BoundaryError) as caught:
            kit.open(state=state)
        assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR


@pytest.mark.case("STORE-PLANT-001")
def test_planted_non_database_and_foreign_schema_are_refused(kit: Any) -> None:
    junk = kit.dirs.base / "junk-state"
    junk.mkdir()
    (junk / "boundary.db").write_bytes(b"this is not an sqlite database" * 100)
    with pytest.raises(BoundaryError) as caught:
        kit.open(state=junk)
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    foreign = kit.dirs.base / "foreign-schema"
    foreign.mkdir()
    connection = sqlite3.connect(str(foreign / "boundary.db"), isolation_level=None)
    connection.execute("CREATE TABLE audits (id TEXT PRIMARY KEY, status TEXT)")
    connection.execute("INSERT INTO audits VALUES ('aud_x', 'COMPLETED')")
    connection.close()
    with pytest.raises(BoundaryError) as schema:
        kit.open(state=foreign)
    assert schema.value.code is ErrorCode.STORE_INTEGRITY_ERROR


def test_planted_newer_schema_version_is_refused(kit: Any) -> None:
    kit.open()
    kit.close_all()
    connection = sqlite3.connect(str(kit.dirs.state / "boundary.db"), isolation_level=None)
    connection.execute("INSERT INTO schema_migrations VALUES (99, 'future', 'x', 0)")
    connection.close()
    with pytest.raises(BoundaryError, match="schema version 99"):
        kit.open()


def test_status_is_queried_only_from_verified_rows(kit: Any) -> None:
    store = kit.open()
    audit_id = kit.completed_audit(store)
    assert [a.result.audit_id for a in store.audits.query(status=AuditStatus.COMPLETED)] == [audit_id]

"""RETENTION-001: garbage collection never deletes referenced evidence."""

from __future__ import annotations

import os
from typing import Any

import pytest

from ontral_boundary.contracts.fakes import canned_audit_running
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.contracts.records import Artifact
from ontral_boundary.store.db import now_ms
from ontral_boundary.store.handles import local_principal
from ontral_boundary.store.models import ArtifactRecord
from ontral_boundary.store.retention import DAY_MS, gc

DAYS = 7


def _set_mtime(path: Any, at_ms: int) -> None:
    os.utime(path, ns=(at_ms * 1_000_000, at_ms * 1_000_000))


def _populate(kit: Any, store: Any, later: int) -> dict[str, Any]:
    """Expired logs, a packet referencing artifacts, unreferenced and recent run artifacts."""
    audit_id = kit.completed_audit(store)
    running_id = mint_handle("aud")
    store.audits.create(canned_audit_running(running_id))
    principal = local_principal()
    store.handles.bind(audit_id, principal)
    store.handles.bind(running_id, principal)

    referenced = [
        store.register_artifact(f"stdout {i}\n".encode(), name=f"stdout-{i}.txt", media_type="text/plain",
                                kind="run_artifact", audit_id=audit_id)
        for i in range(2)
    ]  # fmt: skip
    evidence = store.register_artifact(
        b"timeline\n", name="timeline.jsonl", media_type="text/plain", kind="evidence", audit_id=audit_id
    )
    packet_only_digest = store.cas.put(b"referenced by the packet only\n")
    packet_only = Artifact(
        name="extra.bin",
        media_type="application/octet-stream",
        sha256=packet_only_digest,
        bytes=len(b"referenced by the packet only\n"),
    )
    packet = kit.packet(audit_id, [r.artifact for r in referenced] + [evidence.artifact, packet_only])
    store.packets.put(packet)
    witness = kit.witness()
    store.witnesses.put(witness)
    unreferenced = [
        store.register_artifact(f"scratch {i}\n".encode(), name=f"scratch-{i}.txt", media_type="text/plain",
                                kind="run_artifact", audit_id=audit_id)
        for i in range(2)
    ]  # fmt: skip
    recent_digest = store.cas.put(b"recent run artifact\n")
    recent = ArtifactRecord(
        artifact_id="art_" + "1" * 32,
        kind="run_artifact",
        audit_id=audit_id,
        created_ms=later - DAY_MS,
        artifact=Artifact(name="recent.txt", media_type="text/plain", sha256=recent_digest, bytes=20),
    )
    store.artifacts.put(recent)
    _set_mtime(store.cas.path_for(recent_digest), later - DAY_MS)
    stale_temp = store.layout.objects_tmp / "deadbeef.tmp"
    stale_temp.write_bytes(b"half-written")

    logs = {}
    for name, target in (("expired", audit_id), ("running", running_id)):
        path = store.log_path(target)
        path.write_text(f'{{"event": "{name}"}}\n', encoding="ascii")
        logs[name] = path
    recent_terminal = kit.completed_audit(store)
    logs["recent"] = store.log_path(recent_terminal)
    logs["recent"].write_text("{}\n", encoding="ascii")
    _set_mtime(logs["recent"], later - DAY_MS)

    return {
        "audit_id": audit_id,
        "running_id": running_id,
        "referenced": referenced,
        "evidence": evidence,
        "packet_only_digest": packet_only_digest,
        "packet": packet,
        "witness": witness,
        "unreferenced": unreferenced,
        "recent": recent,
        "logs": logs,
    }


@pytest.mark.case("RETENTION-001")
def test_gc_deletes_only_expired_logs_and_unreferenced_artifacts(kit: Any, store: Any, write_evidence: Any) -> None:
    later = now_ms() + (DAYS + 3) * DAY_MS  # gc runs "later": everything registered now is past the window
    made = _populate(kit, store, later)
    audit_id, running_id, packet, witness = made["audit_id"], made["running_id"], made["packet"], made["witness"]
    referenced, evidence, recent, unreferenced = (
        made["referenced"],
        made["evidence"],
        made["recent"],
        made["unreferenced"],
    )
    logs, packet_only_digest = made["logs"], made["packet_only_digest"]
    assert store.verify_packet(packet.packet_id).ok
    report = gc(store, retention_days=DAYS, now=later)

    assert report.deleted_logs == (logs["expired"].name,)
    assert logs["running"].exists()
    assert logs["recent"].exists()
    assert set(report.deleted_artifacts) == {a.artifact_id for a in unreferenced}
    assert set(report.deleted_objects) == {a.artifact.sha256 for a in unreferenced}
    assert set(report.kept_referenced) == {r.artifact.sha256 for r in referenced}
    assert report.deleted_temporaries == ("deadbeef.tmp",)
    assert report.object_deletion_skipped is False
    for kept in [*referenced, evidence, recent]:
        assert store.artifacts.get(kept.artifact_id) == kept
        assert store.cas.verify(kept.artifact.sha256) == "OK"
    assert store.cas.verify(packet_only_digest) == "OK"
    verification = store.verify_packet(packet.packet_id)
    assert verification.ok, verification.to_json()
    assert store.witnesses.get(witness.witness_id) == witness
    assert audit_id in report.expired_handles
    assert running_id not in report.expired_handles
    assert store.audits.get(audit_id).audit_id == audit_id, "audit records themselves are never deleted"
    write_evidence(
        "retention_001.json",
        {
            "gc_report": report.to_json(),
            "verification_after_gc": verification.to_json(),
            "doctor_after_gc": store.doctor().to_json(),
        },
    )


@pytest.mark.case("RETENTION-001")
def test_gc_inside_the_window_deletes_nothing(kit: Any, store: Any) -> None:
    audit_id = kit.completed_audit(store)
    artifact = store.register_artifact(
        b"fresh\n", name="fresh.txt", media_type="text/plain", kind="run_artifact", audit_id=audit_id
    )
    store.log_path(audit_id).write_text("{}\n", encoding="ascii")
    report = gc(store, retention_days=DAYS)
    assert report.deleted_artifacts == ()
    assert report.deleted_objects == ()
    assert report.deleted_logs == ()
    assert store.cas.verify(artifact.artifact.sha256) == "OK"


def test_gc_rejects_a_bad_window(store: Any) -> None:
    with pytest.raises(ValueError, match="retention_days"):
        gc(store, retention_days=0)

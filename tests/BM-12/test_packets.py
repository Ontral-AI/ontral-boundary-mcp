"""Packet-based diffs (DIFF-PACKET-001, DIFF-PACKET-002), tampered bases (DIFF-TAMPER-001) and store integrity.

Packets are synthetic Boundary-owned fixtures (``bm12_lab``; BM-13 is not built). DIFF-PACKET-001's
setup names the CLI ``boundary diff report-a.json report-b.json``. The CLI is BM-15's and does not
exist in this build, so it is **not executed**: the same behaviour is exercised through
``DiffService`` with packet sources only and no store, under an audit hook that records every
``socket.*`` and ``sqlite3.*`` event and a spy on BM-02's public entry points.
"""

from __future__ import annotations

import json
import socket
import sqlite3
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
from bm12_lab import (
    AUDIT_V18,
    AUDIT_V19,
    RUNTIME_PROPERTIES,
    STATIC_IDS,
    Lab,
    as_json,
    decisions,
    packet_bytes,
    reasons,
    seal,
)

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import derive_content_id
from ontral_boundary.contracts.records import EvidencePacket
from ontral_boundary.diff.decide import STORED_TARGET_UNVERIFIED
from ontral_boundary.diff.service import PACKET_TARGET_NOTE, DiffService
from ontral_boundary.diff.sources import SIGNATURE_NOTE, PacketFile, StoreAudit, StoreEnvironment, TargetPath
from ontral_boundary.store import cas, db
from ontral_boundary.store import store as store_module

EvidenceWriter = Callable[[str, Any], None]
_AUDIT: dict[str, Any] = {"active": False, "events": []}


def _audit_hook(event: str, _args: tuple[Any, ...]) -> None:
    if _AUDIT["active"] and event.startswith(("socket.", "sqlite3.")):
        _AUDIT["events"].append(event)


sys.addaudithook(_audit_hook)  # process-wide and permanent; it records only while a test activates it


@contextmanager
def offline(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    """Record socket/sqlite3 audit events and every call of BM-02's public store entry points."""
    calls: list[str] = []

    def spy(name: str) -> Callable[..., Any]:
        def record(*_a: Any, **_k: Any) -> Any:
            calls.append(name)
            raise AssertionError(f"store access during an offline diff: {name}")

        return record

    monkeypatch.setattr(store_module.Store, "open", classmethod(spy("Store.open")))
    monkeypatch.setattr(store_module.Store, "verify_packet", spy("Store.verify_packet"))
    for method in ("get", "find", "query", "put", "count"):
        monkeypatch.setattr(db.Repository, method, spy(f"Repository.{method}"))
    monkeypatch.setattr(cas.ContentStore, "read", spy("ContentStore.read"))
    _AUDIT["events"] = []
    _AUDIT["active"] = True
    try:
        yield calls
    finally:
        _AUDIT["active"] = False


def _bundles(lab: Lab, **kw: Any) -> tuple[str, str, EvidencePacket, EvidencePacket, dict[str, bytes]]:
    v18 = lab.copy("lab-v18", "v18")
    v19 = lab.copy("lab-v19", "v19")
    p18, a18 = lab.packet(v18, audit_id=AUDIT_V18, **kw)
    p19, a19 = lab.packet(v19, audit_id=AUDIT_V19, **kw)
    return lab.write_bundle("report-a", p18, a18), lab.write_bundle("report-b", p19, a19), p18, p19, a18


V18_TO_V19 = {**{f"ev_{p.lower()}": "INVALID" for p in RUNTIME_PROPERTIES}, **dict.fromkeys(STATIC_IDS, "REUSE")}


@pytest.mark.case("DIFF-PACKET-001")
def test_two_packet_files_diff_offline_and_match_the_store_based_diff(
    lab: Lab, evidence: EvidenceWriter, monkeypatch: pytest.MonkeyPatch
) -> None:
    report_a, report_b, p18, p19, a18 = _bundles(lab)
    # The store-based diff of the same versions: the stored v18 audit against the content-verified
    # v19 directory (A8(4)). The stored v19 environment ID is diffed too, to show its difference.
    lab.store_packet(p18, a18)
    by_store_path = lab.service().diff(StoreAudit(AUDIT_V18), TargetPath("v19"), lab.ctx())
    by_store_env = lab.service().diff(StoreAudit(AUDIT_V18), StoreEnvironment(p19.subject.environment_id), lab.ctx())
    ctx = lab.ctx()
    lab.close()

    with offline(monkeypatch) as calls:
        outcome = DiffService().run(PacketFile(report_a), PacketFile(report_b), ctx)
    packet_result = outcome.result
    evidence("DIFF-PACKET-001.packet_diff_result.json", as_json(packet_result))
    evidence("DIFF-PACKET-001.store_path_diff_result.json", as_json(by_store_path))
    evidence("DIFF-PACKET-001.store_env_id_diff_result.json", as_json(by_store_env))
    evidence(
        "DIFF-PACKET-001.offline_proof.json",
        {
            "audit_events": list(_AUDIT["events"]),
            "store_calls": calls,
            "cli": "boundary diff report-a.json report-b.json NOT executed: the CLI is BM-15's and is not built",
        },
    )

    assert _AUDIT["events"] == []
    assert calls == []
    assert decisions(packet_result) == V18_TO_V19
    assert decisions(packet_result) == decisions(by_store_path)
    assert reasons(packet_result) == reasons(by_store_path)
    assert [c.path for c in packet_result.changed] == [c.path for c in by_store_path.changed]
    assert packet_result.rerun_plan == by_store_path.rerun_plan
    assert PACKET_TARGET_NOTE in outcome.record.limitations
    # A stored environment ID is not content-verified: what the packet diff reuses is UNKNOWN there.
    env_decisions = decisions(by_store_env)
    for evidence_id, decision in decisions(packet_result).items():
        if decision == "REUSE":
            assert env_decisions[evidence_id] == "UNKNOWN", evidence_id
            assert reasons(by_store_env)[evidence_id] == STORED_TARGET_UNVERIFIED
        else:
            assert env_decisions[evidence_id] == decision, evidence_id
    assert any(a.tool == "boundary_diff" for a in by_store_env.next_actions)
    assert outcome.record.granularity == "file"
    assert outcome.persisted is False
    assert packet_result.resources == ()
    assert SIGNATURE_NOTE in outcome.record.limitations
    assert outcome.record.base.id == p18.packet_id
    assert outcome.record.target.id == p19.packet_id


@pytest.mark.case("DIFF-PACKET-001")
def test_control_the_offline_guard_detects_store_and_socket_access(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    report_a, report_b, *_ = _bundles(lab)
    ctx = lab.ctx()
    lab.close()
    with offline(monkeypatch) as calls, pytest.raises(AssertionError):
        DiffService(store_module.Store.open(lab.state, None, approved_roots=[lab.root]))  # type: ignore[arg-type]
    assert calls == ["Store.open"]
    with offline(monkeypatch):
        socket.getaddrinfo("localhost", None)
        DiffService().diff(PacketFile(report_a), PacketFile(report_b), ctx)
    assert "socket.getaddrinfo" in _AUDIT["events"]


@pytest.mark.case("DIFF-PACKET-002")
def test_packets_without_file_manifests_give_component_level_conservative_results(
    lab: Lab, evidence: EvidenceWriter
) -> None:
    report_a, report_b, *_ = _bundles(lab, file_manifest=False)
    outcome = DiffService().run(PacketFile(report_a), PacketFile(report_b), lab.ctx())
    result = outcome.result
    evidence("DIFF-PACKET-002.diff_result.json", as_json(result))
    evidence("DIFF-PACKET-002.boundary_diff.json", as_json(outcome.record))
    got = decisions(result)

    assert outcome.record.granularity == "component"
    assert result.changed == ()
    assert "changed component classes: GRADER, RUNTIME_IMAGE, RUNTIME_TOPOLOGY, TESTS" in outcome.record.limitations
    for prop in RUNTIME_PROPERTIES:  # every runtime row has a determining runtime-image or topology class
        assert got[f"ev_{prop.lower()}"] == "INVALID", prop
    for eid in STATIC_IDS:
        assert got[eid] == "UNKNOWN"
        assert reasons(result)[eid] == "file manifest unavailable"
    assert "REUSE" not in got.values()


@pytest.mark.case("DIFF-PACKET-002")
def test_identical_packets_without_file_manifests_reuse_nothing(lab: Lab) -> None:
    tree = lab.copy("lab-v19", "v19")
    packet, artifacts = lab.packet(tree, file_manifest=False)
    a = lab.write_bundle("a", packet, artifacts)
    b = lab.write_bundle("b", packet, artifacts)
    result = DiffService().diff(PacketFile(a), PacketFile(b), lab.ctx())
    assert set(decisions(result).values()) == {"UNKNOWN"}
    assert set(reasons(result).values()) == {"file manifest unavailable"}


@pytest.mark.case("DIFF-PACKET-002")
def test_a_declared_but_absent_file_manifest_artifact_is_component_level(lab: Lab) -> None:
    report_a, report_b, p18, *_ = _bundles(lab)
    artifact = next(a for a in p18.artifacts if a.name == "file_manifest.json")
    assert artifact.path is not None
    (lab.root / "report-a" / artifact.path).unlink()
    outcome = DiffService().run(PacketFile(report_a), PacketFile(report_b), lab.ctx())
    assert outcome.record.granularity == "component"
    assert any("file-manifest artifact is absent" in note for note in outcome.record.limitations)
    assert "REUSE" not in decisions(outcome.result).values()


# ------------------------------------------------------------------------------ tampering
def _edit_json(path: Path, edit: Callable[[dict[str, Any]], None]) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    edit(data)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def _set_verdict(data: dict[str, Any]) -> None:
    prop = next(p for p in data["properties"] if p["property"] == "UNDECLARED_EGRESS")
    assert prop["verdict"] == "NOT_RUN"
    prop["verdict"] = "UNKNOWN"  # still a valid packet: only the digests can tell


def _weaken_dependency(data: dict[str, Any]) -> None:
    item = next(i for i in data["evidence_items"] if i["evidence_id"] == "ev_persistence")
    item["depends_on"] = [d for d in item["depends_on"] if d["class"] != "RUNTIME_TOPOLOGY"]


def _unknown_key(data: dict[str, Any]) -> None:
    data["approved"] = True


TAMPERS: dict[str, Callable[[dict[str, Any]], None]] = {
    "verdict_edited": _set_verdict,
    "dependency_removed": _weaken_dependency,
    "unknown_field": _unknown_key,
}


@pytest.mark.case("DIFF-TAMPER-001")
@pytest.mark.parametrize("tamper", sorted(TAMPERS))
def test_a_tampered_base_packet_is_never_used(lab: Lab, evidence: EvidenceWriter, tamper: str) -> None:
    report_a, report_b, *_ = _bundles(lab)
    _edit_json(lab.root / report_a, TAMPERS[tamper])
    service = lab.service()
    with pytest.raises(BoundaryError) as caught:
        service.run(PacketFile(report_a), PacketFile(report_b), lab.ctx())
    payload = caught.value.to_payload()
    evidence(f"DIFF-TAMPER-001.{tamper}.error.json", payload)
    assert caught.value.code is ErrorCode.EVIDENCE_INCOMPLETE
    assert "nothing was reused" in caught.value.detail
    assert lab.store.diffs.count() == 0  # no decision was computed or persisted
    error = payload["error"]
    assert isinstance(error, dict)
    assert error.get("fields", []) == []


@pytest.mark.case("DIFF-TAMPER-001")
def test_a_reidentified_packet_with_a_stale_integrity_digest_is_never_used(lab: Lab) -> None:
    """An edit whose ``packet_id`` was re-derived but whose integrity block was not: only the content
    digest check can catch it (the packet_id check alone is covered by test_sources)."""
    report_a, report_b, p18, *_ = _bundles(lab)
    data = as_json(p18)
    _set_verdict(data)
    edited = EvidencePacket.model_validate(data)
    reidentified = edited.model_copy(update={"packet_id": derive_content_id("evp", edited, "packet_id")})
    (lab.root / report_a).write_bytes(packet_bytes(reidentified))
    with pytest.raises(BoundaryError) as caught:
        DiffService().run(PacketFile(report_a), PacketFile(report_b), lab.ctx())
    assert caught.value.code is ErrorCode.EVIDENCE_INCOMPLETE
    assert "content digest mismatch" in caught.value.detail


@pytest.mark.case("DIFF-TAMPER-001")
def test_a_tampered_target_packet_is_never_used(lab: Lab) -> None:
    report_a, report_b, *_ = _bundles(lab)
    _edit_json(lab.root / report_b, _set_verdict)
    with pytest.raises(BoundaryError) as caught:
        DiffService().run(PacketFile(report_a), PacketFile(report_b), lab.ctx())
    assert caught.value.code is ErrorCode.EVIDENCE_INCOMPLETE


@pytest.mark.case("DIFF-TAMPER-001")
def test_a_tampered_file_manifest_artifact_is_never_used(lab: Lab) -> None:
    report_a, report_b, p18, *_ = _bundles(lab)
    artifact = next(a for a in p18.artifacts if a.name == "file_manifest.json")
    assert artifact.path is not None
    path = lab.root / "report-a" / artifact.path
    path.write_bytes(path.read_bytes().replace(b"tests/test.sh", b"tests/tost.sh"))
    with pytest.raises(BoundaryError) as caught:
        DiffService().run(PacketFile(report_a), PacketFile(report_b), lab.ctx())
    assert caught.value.code is ErrorCode.EVIDENCE_INCOMPLETE
    assert "file-manifest artifact" in caught.value.detail


@pytest.mark.case("DIFF-TAMPER-001")
def test_a_resealed_packet_with_a_foreign_file_manifest_is_never_used(lab: Lab) -> None:
    """An attacker who recomputes every digest still cannot pair a packet with another tree's manifest."""
    _report_a, report_b, p18, p19, _ = _bundles(lab)
    foreign = next(a for a in p19.artifacts if a.name == "file_manifest.json")
    swapped = p18.model_copy(
        update={
            "artifacts": tuple(foreign if a.name == "file_manifest.json" else a for a in p18.artifacts),
            "file_manifest": p19.file_manifest,
        }
    )
    resealed = seal(swapped)
    v19_bundle = lab.root / "report-b"
    artifacts = {foreign.path or "": (v19_bundle / (foreign.path or "")).read_bytes()}
    forged = lab.write_bundle("forged", resealed, artifacts)
    with pytest.raises(BoundaryError) as caught:
        DiffService().run(PacketFile(forged), PacketFile(report_b), lab.ctx())
    assert caught.value.code is ErrorCode.EVIDENCE_INCOMPLETE
    assert "re-derive" in caught.value.detail


@pytest.mark.case("DIFF-TAMPER-001")
def test_an_artifact_path_outside_the_bundle_is_refused(lab: Lab) -> None:
    _report_a, report_b, p18, *_ = _bundles(lab)
    escaped = p18.model_copy(
        update={
            "artifacts": tuple(
                a.model_copy(update={"path": "../report-b/" + (a.path or "")}) if a.name == "file_manifest.json" else a
                for a in p18.artifacts
            )
        }
    )
    forged = lab.write_bundle("escape", seal(escaped), {})
    with pytest.raises(BoundaryError) as caught:
        DiffService().run(PacketFile(forged), PacketFile(report_b), lab.ctx())
    assert caught.value.code is ErrorCode.EVIDENCE_INCOMPLETE
    assert "leaves the packet bundle" in caught.value.detail


@pytest.mark.case("DIFF-TAMPER-001")
def test_control_a_consistently_resealed_edit_is_accepted_and_signature_is_reported_unchecked(lab: Lab) -> None:
    """Digests prove integrity, not provenance: a packet re-sealed after an edit verifies. Signatures
    (BM-13) would be needed to tell; BM-12 reports their status as not checked and never assumes it."""
    report_a, report_b, p18, *_ = _bundles(lab)
    data = as_json(p18)
    _set_verdict(data)
    resealed = seal(EvidencePacket.model_validate(data))
    lab.write_bundle("report-a", resealed, {})  # same bundle: its artifacts are unchanged
    outcome = DiffService().run(PacketFile(report_a), PacketFile(report_b), lab.ctx())
    assert decisions(outcome.result) == V18_TO_V19
    assert SIGNATURE_NOTE in outcome.record.limitations


# ------------------------------------------------------------------------------ store integrity
def _tamper_row(lab: Lab, table: str, old: str, new: str) -> None:
    db_path = lab.store.layout.db_path
    lab.close()
    connection = sqlite3.connect(db_path)
    try:
        changed = connection.execute(
            f"UPDATE {table} SET record_json = replace(record_json, ?, ?)",  # noqa: S608 - fixed table names
            (old, new),
        ).rowcount
        connection.commit()
    finally:
        connection.close()
    assert changed >= 1


@pytest.mark.parametrize(
    ("table", "old", "new"),
    [
        ("packets", '"tracking":"COMPLETE"', '"tracking":"PARTIAL"'),
        ("components", "tests/test.sh", "tests/tost.sh"),
        ("environments", '"pinned_by_digest":true', '"pinned_by_digest":false'),
    ],
)
def test_a_mac_failure_in_a_stored_base_gives_store_integrity_error(lab: Lab, table: str, old: str, new: str) -> None:
    tree = lab.copy("lab-v18", "v18")
    packet, artifacts = lab.packet(tree)
    lab.store_packet(packet, artifacts)
    target = lab.copy("lab-v18", "copy")
    _tamper_row(lab, table, old, new)
    with pytest.raises(BoundaryError) as caught:
        lab.service().run(StoreAudit(AUDIT_V18), TargetPath(lab.rel(target)), lab.ctx())
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert lab.store.diffs.count() == 0


def test_a_corrupt_stored_artifact_gives_store_integrity_error(lab: Lab) -> None:
    tree = lab.copy("lab-v18", "v18")
    packet, artifacts = lab.packet(tree)
    lab.store_packet(packet, artifacts)
    assert packet.file_manifest is not None
    hexd = packet.file_manifest.sha256.removeprefix("sha256:")
    obj = lab.state / "objects" / "sha256" / hexd[:2] / hexd
    obj.write_bytes(obj.read_bytes()[:-1] + b"X")
    with pytest.raises(BoundaryError) as caught:
        lab.service().run(StoreAudit(AUDIT_V18), TargetPath(lab.rel(tree)), lab.ctx())
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR

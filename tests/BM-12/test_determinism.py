"""Determinism, immutability and content-derived identity (Phase D condition 7, amendment A5).

* The same inputs give the same ``diff_id``, decisions and record bytes, in the same store and in an
  independent store under another key.
* Results are immutable and a diff never modifies, upgrades or downgrades base evidence: the stored
  packet, audit and identity rows and the packet files are byte-identical afterwards.
* ``diff_id`` is derived over the masked persisted record (BM-02 re-derives it on every read), and it
  still distinguishes inputs that differ only inside masked text, because the record binds the exact
  inputs through environment and packet IDs (A5 distinctness test).
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from bm12_lab import AUDIT_V18, Lab, decisions
from pydantic import ValidationError

from ontral_boundary.contracts.canonical import canonical_json
from ontral_boundary.contracts.ids import derive_content_id
from ontral_boundary.contracts.records import BoundaryDiff
from ontral_boundary.diff.service import DiffService
from ontral_boundary.diff.sources import PacketFile, StoreAudit, TargetPath

TOKEN_A = "ghp_SYNTHETICAAAAAAAAAAAAAAAAAAAAAAAAAAA"  # noqa: S105 - synthetic shape: ghp_ + 36
TOKEN_B = "ghp_SYNTHETICBBBBBBBBBBBBBBBBBBBBBBBBBBB"  # noqa: S105 - synthetic shape: ghp_ + 36


def _setup(lab: Lab) -> tuple[Path, Path]:
    base = lab.copy("lab-v18", "v18")
    packet, artifacts = lab.packet(base)
    lab.store_packet(packet, artifacts)
    target = lab.copy("lab-v19", "v19")
    return base, target


def test_same_inputs_same_id_decisions_and_bytes_across_independent_stores(tmp_path: Path) -> None:
    labs = [Lab(tmp_path / "one"), Lab(tmp_path / "two")]
    try:
        records: list[BoundaryDiff] = []
        for lab in labs:
            _setup(lab)
            first = lab.service().run(StoreAudit(AUDIT_V18), TargetPath("v19"), lab.ctx())
            again = lab.service().run(StoreAudit(AUDIT_V18), TargetPath("v19"), lab.ctx())
            assert first.record == again.record
            assert lab.store.diffs.count() == 1  # an identical re-run is an idempotent put
            records.append(first.record)
        assert records[0].diff_id == records[1].diff_id
        assert canonical_json(records[0]) == canonical_json(records[1])
    finally:
        for lab in labs:
            lab.close()


def test_the_persisted_record_round_trips_and_its_id_is_content_derived(lab: Lab) -> None:
    _setup(lab)
    outcome = lab.service().run(StoreAudit(AUDIT_V18), TargetPath("v19"), lab.ctx())
    stored = lab.store.lookup(outcome.record.diff_id)
    assert stored.kind == "diff"
    assert stored.record == outcome.record
    assert derive_content_id("dif", outcome.record, "diff_id") == outcome.record.diff_id


def test_results_are_immutable(lab: Lab) -> None:
    _setup(lab)
    outcome = lab.service().run(StoreAudit(AUDIT_V18), TargetPath("v19"), lab.ctx())
    with pytest.raises(ValidationError):
        outcome.result.evidence[0].decision = outcome.result.evidence[0].decision  # type: ignore[misc]
    with pytest.raises(ValidationError):
        outcome.record.limitations = ()  # type: ignore[misc]


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_a_diff_never_modifies_base_evidence(lab: Lab) -> None:
    base, _ = _setup(lab)
    packet = lab.store.packets.query(audit_id=AUDIT_V18)[0]
    audit_before = canonical_json(lab.store.audits.get(AUDIT_V18))
    packet_before = canonical_json(lab.store.packets.get(packet.packet_id))
    identity_before = canonical_json(lab.store.identities.get(packet.subject.environment_id))
    manifest_before = canonical_json(lab.store.environments.get(packet.subject.environment_id))
    tree_before = {p: _digest(p) for p in base.rglob("*") if p.is_file()}
    audits = lab.store.audits.query()

    lab.service().diff(StoreAudit(AUDIT_V18), TargetPath("v19"), lab.ctx())

    assert canonical_json(lab.store.audits.get(AUDIT_V18)) == audit_before
    assert canonical_json(lab.store.packets.get(packet.packet_id)) == packet_before
    assert canonical_json(lab.store.identities.get(packet.subject.environment_id)) == identity_before
    assert canonical_json(lab.store.environments.get(packet.subject.environment_id)) == manifest_before
    assert {p: _digest(p) for p in base.rglob("*") if p.is_file()} == tree_before
    assert len(lab.store.audits.query()) == len(audits)  # nothing was re-audited


def test_packet_files_are_unchanged_by_a_packet_diff(lab: Lab) -> None:
    v18 = lab.copy("lab-v18", "v18")
    v19 = lab.copy("lab-v19", "v19")
    a = lab.write_bundle("a", *lab.packet(v18))
    b = lab.write_bundle("b", *lab.packet(v19, audit_id="aud_01JD7N5W0000000000000000V9"))
    before = {p: _digest(p) for p in lab.root.joinpath("a").rglob("*") if p.is_file()}
    DiffService().diff(PacketFile(a), PacketFile(b), lab.ctx())
    assert {p: _digest(p) for p in lab.root.joinpath("a").rglob("*") if p.is_file()} == before


def test_diff_ids_are_distinct_for_inputs_that_differ_only_inside_masked_text(lab: Lab) -> None:
    """A5: the record is masked, yet two targets that differ only in which (synthetic) token a file
    name holds get different IDs, because each target's environment ID covers its exact paths."""
    _setup(lab)
    outcomes = []
    for name, token in (("ta", TOKEN_A), ("tb", TOKEN_B)):
        tree = lab.copy("lab-v18", name)
        lab.write(tree, f"environment/{token}.txt", "SYNTHETIC\n")
        outcomes.append(lab.service().run(StoreAudit(AUDIT_V18), TargetPath(name), lab.ctx()))
    first, second = (o.record for o in outcomes)
    assert [c.path for c in first.changed] == [c.path for c in second.changed]  # identical once masked
    assert first.target.environment_id != second.target.environment_id
    assert first.diff_id != second.diff_id
    assert decisions(outcomes[0].result) == decisions(outcomes[1].result)
    assert lab.store.diffs.count() == 2


def test_diff_ids_differ_when_only_the_named_target_differs(lab: Lab) -> None:
    _setup(lab)
    lab.copy("lab-v19", "v19-again")
    one = lab.service().run(StoreAudit(AUDIT_V18), TargetPath("v19"), lab.ctx()).record
    two = lab.service().run(StoreAudit(AUDIT_V18), TargetPath("v19-again"), lab.ctx()).record
    assert one.target.environment_id == two.target.environment_id
    assert one.diff_id != two.diff_id

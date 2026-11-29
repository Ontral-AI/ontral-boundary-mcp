"""Phase D S2: freshness stays UNVERIFIED, results say so, and a real store rollback is honest.

* Every BM-03 result that presents an approval as current carries the qualification (the
  fail-closed / UNVERIFIED consumer audit in ``docs/modules/BM-03.md``).
* R3-1: revocation rows that name a missing approval, an approval of another binding, or an
  approval decided after them are written **through the store with the test key** and make the
  status fail closed (STORE_INTEGRITY_ERROR).
* A real rollback: the store database is copied at T1, a revocation is recorded, the T1 copy is
  restored. Today the revoked approval counts again, every row still MAC-verifies, ``doctor``
  reports nothing, and the status says ``freshness = UNVERIFIED``. Nothing claims rollback
  protection. The FRESH-1 proposal's future acceptance test is a strict xfail and is never PASS.

No test here is case-marked: they do not change any acceptance-case classification.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.engine import HumanApproval, Principal
from ontral_boundary.contracts.enums import ApprovalChannel, SpecStatus
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.spec.approval import record_id_for
from ontral_boundary.spec.model import FRESHNESS_NOTE, FRESHNESS_UNVERIFIED
from ontral_boundary.spec.service import SpecService
from ontral_boundary.store.mac import FileKeyProvider
from ontral_boundary.store.store import Store

DB_FILES = ("boundary.db", "boundary.db-wal", "boundary.db-shm")
FRESH1_XFAIL = "FRESH-1 proposal not implemented"


def _approve(lab: Any, approved: tuple[str, ...] | None = None) -> tuple[str, Any]:
    manifest = lab.manifest()
    spec_id = lab.service.load().spec_id
    request = lab.service.approval_request(spec_id, manifest=manifest)
    return spec_id, lab.service.record_approval(lab.decide(request, approved), manifest=manifest)


def _error(call: Any) -> BoundaryError:
    with pytest.raises(BoundaryError) as caught:
        call()
    return caught.value


# --------------------------------------------------------------------------------------------
# The qualification on every result that presents an approval as current
# --------------------------------------------------------------------------------------------
def test_every_result_presenting_an_approval_carries_the_freshness_qualification(lab: Any) -> None:
    spec_id, outcome = _approve(lab)
    manifest = lab.manifest()
    assert outcome.freshness == FRESHNESS_UNVERIFIED
    assert "freshness unverified" in outcome.result.next_actions[0].why
    report = lab.service.status_report(spec_id, manifest)
    assert report.status is SpecStatus.APPROVED
    assert report.freshness == FRESHNESS_UNVERIFIED
    assert not report.freshness_verified
    assert report.may_claim, "may_claim is unchanged; a freshness-dependent claim needs freshness_verified too"
    assert FRESHNESS_NOTE in report.scoped_statement()
    assert "freshness unverified" in report.next_actions[0].why
    result = lab.service.validate(lab.service.load(), manifest)
    notes = [i for i in result.issues if i.code == "APPROVAL-FRESHNESS"]
    assert [(i.severity, i.message) for i in notes] == [("INFO", FRESHNESS_NOTE)]
    assert [i for i in result.issues if i.severity == "ERROR"] == []


def test_a_partial_approval_carries_it_and_a_draft_does_not_need_it(lab: Any) -> None:
    manifest = lab.manifest()
    spec_id = lab.service.load().spec_id
    draft = lab.service.validate(lab.service.load(), manifest)
    assert draft.status is SpecStatus.DRAFT
    assert [i for i in draft.issues if i.code == "APPROVAL-FRESHNESS"] == [], "nothing approved is presented"
    assert FRESHNESS_NOTE not in lab.service.status_report(spec_id, manifest).scoped_statement()
    _approve(lab, ("R1", "R2"))
    partial = lab.service.status_report(spec_id, manifest)
    assert partial.status is SpecStatus.PARTIALLY_APPROVED
    assert FRESHNESS_NOTE in partial.scoped_statement()
    assert [i.code for i in lab.service.validate(lab.service.load(), manifest).issues].count("APPROVAL-FRESHNESS") == 1


# --------------------------------------------------------------------------------------------
# R3-1: revocation targets, written through the store with the test key
# --------------------------------------------------------------------------------------------
def _plant_revocation(lab: Any, *, spec_id: str, binding: str, target: str, minutes: float) -> str:
    """A revocation row as only someone holding the key could write it, naming ``target``."""
    revocation = HumanApproval(
        spec_id=spec_id,
        binding_digest=binding,
        decision="decline",
        channel=ApprovalChannel.CLI_TTY,
        principal=Principal(kind="local", subject="S-1-5-21-1000"),
        decided_at=lab.clock.now + timedelta(minutes=minutes),
    )
    record_id = record_id_for("rev", revocation, revokes=target)
    lab.store.approvals.put(revocation, record_id=record_id)
    return record_id


def test_r3_1_a_stored_revocation_naming_a_missing_approval_fails_closed(lab: Any) -> None:
    spec_id, outcome = _approve(lab)
    _plant_revocation(lab, spec_id=spec_id, binding=outcome.record.binding_digest, target="apr_" + "0" * 32, minutes=1)
    error = _error(lambda: lab.service.status_report(spec_id, lab.manifest()))
    assert error.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert "does not match the approval it names" in error.message


def test_r3_1_a_stored_revocation_naming_an_approval_of_another_binding_fails_closed(lab: Any) -> None:
    spec_id, first = _approve(lab)
    lab.write("task.toml", (lab.root / "task.toml").read_text("utf-8") + "# a new task definition\n")
    lab.clock.advance(seconds=5)
    _, second = _approve(lab)
    assert second.record.binding_digest != first.record.binding_digest
    _plant_revocation(
        lab, spec_id=spec_id, binding=second.record.binding_digest, target=first.record.record_id, minutes=1
    )
    error = _error(lambda: lab.service.status_report(spec_id, lab.manifest()))
    assert error.code is ErrorCode.STORE_INTEGRITY_ERROR


def test_r3_1_a_stored_revocation_older_than_its_named_approval_fails_closed(lab: Any) -> None:
    spec_id, outcome = _approve(lab)
    record = outcome.record
    _plant_revocation(lab, spec_id=spec_id, binding=record.binding_digest, target=record.record_id, minutes=-5)
    error = _error(lambda: lab.service.status_report(spec_id, lab.manifest()))
    assert error.code is ErrorCode.STORE_INTEGRITY_ERROR


def test_r3_1_control_a_matching_stored_revocation_is_accepted(lab: Any) -> None:
    spec_id, outcome = _approve(lab)
    record = outcome.record
    _plant_revocation(lab, spec_id=spec_id, binding=record.binding_digest, target=record.record_id, minutes=1)
    assert lab.service.status(spec_id, lab.manifest()) is SpecStatus.DRAFT


# --------------------------------------------------------------------------------------------
# A real rollback of the store database
# --------------------------------------------------------------------------------------------
@dataclass
class Rollback:
    spec_id: str
    approval_id: str
    revocation_id: str
    status_after_revocation: SpecStatus


def _copy_db(source: Path, target: Path) -> list[str]:
    target.mkdir(parents=True, exist_ok=True)
    copied = []
    for name in DB_FILES:
        if (source / name).exists():
            shutil.copy2(source / name, target / name)
            copied.append(name)
    return copied


def _rollback_after_revocation(lab: Any, tmp_path: Path) -> Rollback:
    """Approve; copy the closed DB at T1; revoke; restore the T1 copy. The fixture store stays closed."""
    spec_id, outcome = _approve(lab)
    lab.store.close()
    saved = _copy_db(lab.state, tmp_path / "t1")
    assert "boundary.db" in saved
    with Store.open(lab.state, FileKeyProvider(lab.keyhome), approved_roots=[lab.root]) as store:
        service = SpecService(store, lab.service._files, clock=lab.clock)
        lab.clock.advance(minutes=1)
        revocation = service.revoke(outcome.record.record_id, channel="cli_tty", principal=outcome.record.principal)
        after = service.status(spec_id, lab.manifest())
    for name in DB_FILES:
        (lab.state / name).unlink(missing_ok=True)
    _copy_db(tmp_path / "t1", lab.state)
    return Rollback(spec_id, outcome.record.record_id, revocation.record_id, after)


def test_a_real_rollback_resurrects_a_revoked_approval_and_nothing_claims_protection(
    lab: Any, tmp_path: Path, write_evidence: Any
) -> None:
    """Today's honest behavior after restoring the T1 database file (documented in BM-02.md and BM-03.md)."""
    rolled = _rollback_after_revocation(lab, tmp_path)
    assert rolled.status_after_revocation is SpecStatus.DRAFT, "the revocation worked before the rollback"
    with Store.open(lab.state, FileKeyProvider(lab.keyhome), approved_roots=[lab.root]) as store:
        doctor = store.doctor()
        assert doctor.integrity_failures == (), "every restored row still MAC-verifies"
        assert doctor.healthy, "doctor reports the rolled-back store healthy"
        service = SpecService(store, lab.service._files, clock=lab.clock)
        service.load()
        report = service.status_report(rolled.spec_id, lab.manifest())
        records = service.records(rolled.spec_id)
    assert rolled.revocation_id not in {r.record_id for r in records}, "the revocation row is gone"
    assert report.status is SpecStatus.APPROVED, "the revoked approval counts again: not detected today"
    assert report.freshness == FRESHNESS_UNVERIFIED
    assert not report.freshness_verified, "nothing claims rollback protection"
    assert FRESHNESS_NOTE in report.scoped_statement()
    write_evidence(
        "s2_real_rollback.json",
        {
            "approval": rolled.approval_id,
            "revocation_lost_by_rollback": rolled.revocation_id,
            "status_after_revocation": rolled.status_after_revocation.value,
            "status_after_restoring_t1": report.status.value,
            "doctor_integrity_failures": len(doctor.integrity_failures),
            "freshness": report.freshness,
            "rollback_detected": False,
        },
    )


@pytest.mark.xfail(strict=True, reason=FRESH1_XFAIL)
def test_fresh1_future_a_revocation_lost_by_rollback_is_detected(lab: Any, tmp_path: Path) -> None:
    """FRESH-1 acceptance (BM-02.md proposal, A1 only): the restored T1 store is refused, never APPROVED.

    Strict xfail: it must fail today. If it ever passes without FRESH-1 being implemented and
    reviewed, the suite fails. It is never counted as PASS.
    """
    rolled = _rollback_after_revocation(lab, tmp_path)

    def reopen_and_compute_status() -> SpecStatus:
        with Store.open(lab.state, FileKeyProvider(lab.keyhome), approved_roots=[lab.root]) as store:
            service = SpecService(store, lab.service._files, clock=lab.clock)
            return service.status_report(rolled.spec_id, lab.manifest()).status

    assert _error(reopen_and_compute_status).code is ErrorCode.STORE_INTEGRITY_ERROR

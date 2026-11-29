"""``confirm_start`` seam tests on the fake backend (FIXTURE; the DOCKER cases are in test_docker.py).

A confirmation run is an audit of kind ``confirmation``: QUEUED -> RUNNING -> COMPLETED, CANCELLED
or INCOMPLETE, mapped to ``boundary_confirm`` by BM-00's ``confirm_result_from``. The witness half
of WITNESS-TAMPER-001 is also exercised through ``confirm_start``: a tampered bundle raises before
anything is queued, so the audit table and the run table stay empty.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from pathlib import Path, PurePath

import pytest
from bm11_fakes import (
    ENV_V18,
    FakeBackend,
    FakeEnvironment,
    FakeResolver,
    FakeStore,
    RunState,
    Scenario,
    make_finding,
    service,
)

from ontral_boundary.confirmation.runs import ConfirmationRuns
from ontral_boundary.contracts.engine import (
    AuthorityConfig,
    CallContext,
    ConfirmRequest,
    Principal,
    confirm_result_from,
)
from ontral_boundary.contracts.enums import AuditKind, AuditStatus, ConfirmationOutcome, EvidenceLevel
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import Budget


@dataclass(frozen=True)
class Roots:
    roots: tuple[PurePath, ...]


def _ctx(root: Path) -> CallContext:
    return CallContext(
        principal=Principal(kind="local", subject="bm11-test"), roots=Roots((root,)), authority=AuthorityConfig()
    )


def _runs(tmp_path: Path, scenario: Scenario) -> tuple[FakeBackend, FakeStore, ConfirmationRuns]:
    backend = FakeBackend(scenario)
    env = FakeEnvironment(backend)
    resolver = FakeResolver({ENV_V18: env})
    store = FakeStore(tmp_path / "state")
    runs = ConfirmationRuns(
        service=service(backend, resolver, store), store=store, resolver=resolver, boundary_version="0.1.0.dev0"
    )
    return backend, store, runs


def test_confirm_start_runs_an_audit_of_kind_confirmation(tmp_path: Path) -> None:
    backend, store, runs = _runs(tmp_path, Scenario())
    finding = make_finding()
    store.record_finding(finding)
    ctx = _ctx(tmp_path)
    handle = runs.confirm_start(ConfirmRequest(finding_id=finding.finding_id), ctx)
    assert handle.kind is AuditKind.CONFIRMATION
    assert handle.status is AuditStatus.QUEUED
    audit = runs.wait(handle.audit_id, 30, ctx)
    assert audit.status is AuditStatus.COMPLETED
    assert [w.status for w in store.audit_writes][:2] == [AuditStatus.QUEUED, AuditStatus.RUNNING]
    result = confirm_result_from(audit)
    assert result.outcome is ConfirmationOutcome.CONFIRMED
    assert result.evidence_level is EvidenceLevel.CONFIRMED
    assert result.witness_id is not None
    assert f"boundary://witness/{result.witness_id}/markdown" in result.resources
    stored = store.findings[finding.finding_id]
    assert stored.evidence_level is EvidenceLevel.CONFIRMED
    assert [e.event for e in stored.history][-1] == "OUTCOME"
    assert len(backend.run_ids()) == 5


def test_cancel_after_the_first_reproduction_keeps_the_level(tmp_path: Path) -> None:
    backend, store, runs = _runs(tmp_path, Scenario())
    first_done = threading.Event()

    def hold(state: RunState) -> None:
        if state.attempt == 0:
            first_done.set()
            backend.tokens[state.run_id].wait(10)  # resume only once the cancel has been requested

    backend.after_run_end = hold
    finding = make_finding(level=EvidenceLevel.SUSPICION)
    store.record_finding(finding)
    ctx = _ctx(tmp_path)
    handle = runs.confirm_start(ConfirmRequest(finding_id=finding.finding_id), ctx)
    assert first_done.wait(10)
    cancelled = runs.cancel(handle.audit_id, "stop", ctx)
    assert cancelled.status == "CANCELLED"
    audit = runs.status(handle.audit_id, ctx)
    assert audit.status is AuditStatus.CANCELLED
    assert confirm_result_from(audit).outcome is None
    assert len(backend.run_ids()) == 1
    assert all(state.ended for state in backend.runs.values())
    stored = store.findings[finding.finding_id]
    assert stored.evidence_level is EvidenceLevel.SUSPICION
    assert [e.event for e in stored.history][-1] == "CONFIRMATION_CANCELLED"
    assert runs.cancel(handle.audit_id, None, ctx).status == "ALREADY_TERMINAL"


def test_budget_exhaustion_ends_incomplete(tmp_path: Path) -> None:
    backend = FakeBackend(Scenario())
    env = FakeEnvironment(backend)
    resolver = FakeResolver({ENV_V18: env})
    store = FakeStore(tmp_path / "state")
    runs = ConfirmationRuns(
        service=service(backend, resolver, store),
        store=store,
        resolver=resolver,
        boundary_version="0.1.0.dev0",
        budget=Budget(max_executions=2),
    )
    finding = make_finding()
    store.record_finding(finding)
    ctx = _ctx(tmp_path)
    handle = runs.confirm_start(ConfirmRequest(finding_id=finding.finding_id), ctx)
    audit = runs.wait(handle.audit_id, 30, ctx)
    assert audit.status is AuditStatus.INCOMPLETE
    assert store.findings[finding.finding_id].evidence_level is EvidenceLevel.SUSPICION


@pytest.mark.case("WITNESS-TAMPER-001")
def test_tampered_witness_path_is_refused_before_anything_is_queued(tmp_path: Path) -> None:
    backend, store, runs = _runs(tmp_path, Scenario())
    finding = make_finding()
    store.record_finding(finding)
    ctx = _ctx(tmp_path)
    handle = runs.confirm_start(ConfirmRequest(finding_id=finding.finding_id), ctx)
    witness_id = confirm_result_from(runs.wait(handle.audit_id, 30, ctx)).witness_id
    assert witness_id is not None
    bundle = store.witness_dir() / witness_id
    raw = (bundle / "witness.json").read_bytes()
    (bundle / "witness.json").write_bytes(raw.replace(b"strip_idempotency", b"strip_idempotencX", 1))
    audits_before, calls_before = dict(store.audits), list(backend.calls)
    with pytest.raises(BoundaryError) as caught:
        runs.confirm_start(ConfirmRequest(witness_path=str(bundle / "witness.json")), ctx)
    assert caught.value.code is ErrorCode.EVIDENCE_INCOMPLETE
    assert "sha256:" in caught.value.detail
    assert store.audits == audits_before
    assert backend.calls == calls_before


def test_witness_path_outside_the_roots_is_a_scope_violation(tmp_path: Path) -> None:
    _backend, _store, runs = _runs(tmp_path, Scenario())
    outside = tmp_path.parent / "elsewhere" / "witness.json"
    with pytest.raises(BoundaryError) as caught:
        runs.confirm_start(ConfirmRequest(witness_path=str(outside)), _ctx(tmp_path / "root"))
    assert caught.value.code is ErrorCode.SCOPE_VIOLATION


def test_unknown_finding_is_not_found(tmp_path: Path) -> None:
    _backend, _store, runs = _runs(tmp_path, Scenario())
    with pytest.raises(BoundaryError) as caught:
        runs.confirm_start(ConfirmRequest(finding_id=make_finding().finding_id), _ctx(tmp_path))
    assert caught.value.code is ErrorCode.NOT_FOUND

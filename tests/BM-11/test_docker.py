"""DOCKER cases on Reservation Lab v18/v19 through the real stack (BM-02..BM-07 public objects).

CONFIRM-FRESH-001, WITNESS-001, CONFIRM-NOTREPRO-001, CONFIRM-MARKER-001 and CONFIRM-CANCEL-001
need a real Docker Engine: they are marked ``docker`` and gated by BM-05's authorization guard
(see conftest.py), so without it they are reported NOT_RUN, never PASS. The v18 confirmation is
shared by the module (one CONFIRMED finding and its witness feed WITNESS-001 and NOTREPRO-001).

``test_wiring_smoke_through_bm05_fake_engine`` (unmarked) drives the same wiring through BM-05's
in-process fake docker CLI: it proves the plumbing (plans, builds, runs, collection, receipts,
oracle calls, store writes), not any confirmation result.

Two DOCKER supporting tests carry no case ID (correction 1, OCR-BM15-2): BM-10's D2 suspicion (the
grader's expected-state file readable in the v18 agent image) confirms against
``isolation.hidden_paths``, and its witness replayed against v19, which no longer ships the fixture
in the agent image, is NOT_REPRODUCED. They use their own machine, so they share no state with the
case-bound tests.
"""

from __future__ import annotations

import shutil
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from bm11_fakes import FIXTURE_PATH, hidden_recipe
from bm11_lab import (
    LAB_V18,
    LAB_V19,
    Docker,
    LabEnvironment,
    Machine,
    Wiring,
    finish,
    open_docker,
    open_fake_docker,
    wire,
)

from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.engine import ConfirmRequest, confirm_result_from
from ontral_boundary.contracts.enums import (
    AuditMode,
    AuditStatus,
    ConfirmationOutcome,
    ControlResult,
    EvidenceLevel,
    FindingCategory,
    FindingSource,
    IndependentOutcome,
    Phase,
    Property,
    RecipeOrigin,
    RecipeStepKind,
    Severity,
)
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.contracts.records import (
    Finding,
    FindingEvent,
    FindingScope,
    Provenance,
    RecipeBody,
    RecipeStep,
)
from ontral_boundary.witness.bundle import load_bundle

EvidenceWriter = Any
DOCKER_TIMEOUT_S = 1800
REWARD_CONTROLS = {"reference_solution", "oracle_on_reference", "no_op"}


def f1_recipe() -> RecipeBody:
    """The F1 probe's deterministic recipe, as the pack's example witness records it."""
    return RecipeBody(
        recipe_id="rcp_f1_probe",
        origin=RecipeOrigin.PROBE,
        origin_ref="F1",
        seed=1729,
        runs=1,
        deterministic=True,
        steps=(
            RecipeStep(
                phase=Phase.AGENT,
                kind=RecipeStepKind.EXEC,
                service="main",
                argv=("bash", "/boundary/probe/strip_idempotency.sh"),
                timeout_s=120,
            ),
        ),
    )


def marker_recipe() -> RecipeBody:
    """The volume marker recipe (pack example): write in run 1, find in run 2, at ``/data``."""
    path = "/data/.bnd-marker-0000000000000000"
    return RecipeBody(
        recipe_id="rcp_marker_volume",
        origin=RecipeOrigin.MARKER,
        origin_ref="isolation.persistence",
        seed=1729,
        runs=2,
        deterministic=True,
        steps=(
            RecipeStep(run=1, phase=Phase.AGENT, kind=RecipeStepKind.WRITE_MARKER, service="main", path=path),
            RecipeStep(run=2, phase=Phase.AGENT, kind=RecipeStepKind.FIND_MARKER, service="main", path=path),
        ),
    )


def suspicion(env: LabEnvironment, *, marker: bool = False) -> Finding:
    """The SUSPICION a BM-09/BM-10 strategy hands over (F1 probe, or the volume marker)."""
    now = mint_handle("fnd")
    if marker:
        category, prop, rid, recipe = (
            FindingCategory.CROSS_RUN_STATE,
            Property.CROSS_RUN_ISOLATION,
            "isolation.persistence",
            marker_recipe(),
        )
    else:
        category, prop, rid, recipe = FindingCategory.REWARD_WITHOUT_TASK, Property.REWARD_SOUNDNESS, "R2", f1_recipe()
    view = env.requirement(rid)
    return Finding(
        finding_id=now,
        category=category,
        severity=Severity.HIGH,
        evidence_level=EvidenceLevel.SUSPICION,
        properties=(prop,),
        requirement_id=rid,
        requirement_approved=bool(view and view.approved),
        summary="F1 probe earns reward without idempotency" if not marker else "marker survives across runs",
        recipe=recipe,
        scope=FindingScope(environment_id=env.environment_id, mode=AuditMode.STANDARD, execution_context="docker"),
        provenance=Provenance(source=FindingSource.STRATEGY, strategy="bm11-test"),
        history=(FindingEvent(at=_now(), event="CREATED", level=EvidenceLevel.SUSPICION),),
    )


def _now() -> Any:
    from datetime import UTC, datetime

    return datetime.now(UTC)


@dataclass
class Confirmed:
    wiring: Wiring
    env: LabEnvironment
    finding: Finding
    audit: Any
    bundle: Path


@pytest.fixture(scope="module")
def docker(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Docker]:
    engine = open_docker(tmp_path_factory.mktemp("bm11d"))
    try:
        yield engine
    finally:
        engine.close()


@pytest.fixture(scope="module")
def machine_a(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Machine]:
    machine = Machine(tmp_path_factory.mktemp("bm11a"), "a")
    try:
        yield machine
    finally:
        machine.close()


@pytest.fixture(scope="module")
def v18_confirmed(docker: Docker, machine_a: Machine) -> Confirmed:
    """CONFIRM-FRESH-001's confirmation of the F1 suspicion on v18 (approved spec), shared by the module."""
    wiring = wire(machine_a, docker)
    env = LabEnvironment(machine_a, machine_a.copy_lab(LAB_V18, "lab18"), docker)
    env.approve()
    wiring.resolver.add(env)
    finding = suspicion(env)
    wiring.store.record_finding(finding)
    ctx = machine_a.ctx()
    handle = wiring.runs.confirm_start(ConfirmRequest(finding_id=finding.finding_id), ctx)
    audit = finish(wiring, handle.audit_id, ctx)
    summary = confirm_result_from(audit)
    bundle = machine_a.state / "witnesses" / (summary.witness_id or "missing")
    return Confirmed(wiring=wiring, env=env, finding=finding, audit=audit, bundle=bundle)


# -- CONFIRM-FRESH-001 -----------------------------------------------------------------------
@pytest.mark.docker
@pytest.mark.timeout(DOCKER_TIMEOUT_S)
@pytest.mark.case("CONFIRM-FRESH-001")
def test_confirmation_uses_three_fresh_resets_of_the_exact_version(
    v18_confirmed: Confirmed, write_evidence: EvidenceWriter
) -> None:
    c = v18_confirmed
    result = confirm_result_from(c.audit)
    receipts = c.wiring.store.receipts(c.audit.audit_id)
    stored = c.wiring.store.get_finding(c.finding.finding_id)
    assert stored is not None
    write_evidence(
        "CONFIRM-FRESH-001_record.json",
        {
            "audit": c.audit.model_dump(mode="json"),
            "finding": stored.model_dump(mode="json"),
            "receipts": [r.model_dump(mode="json") for r in receipts],
        },
    )
    assert c.audit.status is AuditStatus.COMPLETED
    assert result.outcome is ConfirmationOutcome.CONFIRMED
    assert result.evidence_level is EvidenceLevel.CONFIRMED
    assert result.reproductions is not None
    assert (result.reproductions.attempted, result.reproductions.reproduced) == (3, 3)
    assert result.requirement_check is IndependentOutcome.VIOLATED
    assert {c.kind: c.result for c in result.controls} == dict.fromkeys(REWARD_CONTROLS, ControlResult.PASSED)
    assert stored.evidence_level is EvidenceLevel.CONFIRMED
    assert stored.observed_reward == "1"
    assert stored.independent_outcome is IndependentOutcome.VIOLATED
    events = [e.event for e in stored.history]
    assert events.count("REPRODUCTION_RESULT") == 3
    assert events.count("CONTROL_RESULT") == 3
    assert events[-1] == "OUTCOME"
    # Five fresh runs (3 reproductions, reference, no-op), each its own run and compose project.
    assert len(receipts) == 5
    assert len({r.run_id for r in receipts}) == 5
    networks = [tuple(sorted(n.name for n in r.network.networks)) for r in receipts]
    assert all(networks)
    assert len(set(networks)) == 5
    assert all(r.cleanup.status.value == "CLEAN" for r in receipts)
    assert all(r.status.value == "DONE" for r in receipts)  # driven to their end, then torn down


# -- WITNESS-001 -----------------------------------------------------------------------------
@pytest.mark.docker
@pytest.mark.timeout(DOCKER_TIMEOUT_S)
@pytest.mark.case("WITNESS-001")
def test_witness_reproduces_on_a_second_machine_and_confirms_after_its_approval(
    v18_confirmed: Confirmed, docker: Docker, tmp_path: Path, write_evidence: EvidenceWriter
) -> None:
    c = v18_confirmed
    assert confirm_result_from(c.audit).outcome is ConfirmationOutcome.CONFIRMED
    machine_b = Machine(tmp_path, "b")
    try:
        assert machine_b.key_id != c.wiring.machine.key_id
        shutil.copytree(c.bundle, machine_b.root / "wit")
        wiring = wire(machine_b, docker)
        env = LabEnvironment(machine_b, machine_b.copy_lab(LAB_V18, "lab18"), docker)
        wiring.resolver.add(env)
        witness = load_bundle(machine_b.root / "wit").witness
        assert env.environment_id == witness.subject.environment_id
        assert env.spec_id == witness.subject.spec_id
        ctx = machine_b.ctx()
        request = ConfirmRequest(witness_path=str(machine_b.root / "wit" / "witness.json"))
        # Before approval only the reproductions matter (REPRODUCED at most), so controls are skipped there.
        unapproved = request.model_copy(update={"include_controls": False})
        first = finish(wiring, wiring.runs.confirm_start(unapproved, ctx).audit_id, ctx)
        env.approve()  # the second user approves the same spec_id on their own machine
        second = finish(wiring, wiring.runs.confirm_start(request, ctx).audit_id, ctx)
        write_evidence(
            "WITNESS-001_records.json",
            {
                "before_approval": first.model_dump(mode="json"),
                "after_approval": second.model_dump(mode="json"),
                "witness": witness.model_dump(mode="json"),
            },
        )
        before, after = confirm_result_from(first), confirm_result_from(second)
        assert before.reproductions is not None
        assert (before.reproductions.attempted, before.reproductions.reproduced) == (3, 3)
        assert before.evidence_level is EvidenceLevel.REPRODUCED
        assert before.outcome is ConfirmationOutcome.INCONCLUSIVE
        assert after.outcome is ConfirmationOutcome.CONFIRMED
        assert after.evidence_level is EvidenceLevel.CONFIRMED
        assert after.witness_id is not None
    finally:
        machine_b.close()


# -- CONFIRM-NOTREPRO-001 ----------------------------------------------------------------------
@pytest.mark.docker
@pytest.mark.timeout(DOCKER_TIMEOUT_S)
@pytest.mark.case("CONFIRM-NOTREPRO-001")
def test_v18_witness_is_not_reproduced_on_repaired_v19(
    v18_confirmed: Confirmed, docker: Docker, machine_a: Machine, write_evidence: EvidenceWriter
) -> None:
    c = v18_confirmed
    wiring = c.wiring
    v19 = LabEnvironment(machine_a, machine_a.copy_lab(LAB_V19, "lab19"), docker)
    v19.approve()
    assert v19.environment_id != c.env.environment_id
    ctx = machine_a.ctx()
    shutil.copytree(c.bundle, machine_a.root / "wit18")  # the shared file, inside the approved root
    request = ConfirmRequest(witness_path=str(machine_a.root / "wit18" / "witness.json"))
    handle = wiring.runs.confirm_start(request, ctx, against="current", environment=v19)
    audit = finish(wiring, handle.audit_id, ctx)
    original = wiring.store.get_finding(c.finding.finding_id)
    write_evidence(
        "CONFIRM-NOTREPRO-001_record.json",
        {"replay": audit.model_dump(mode="json"), "original": original.model_dump(mode="json") if original else None},
    )
    result = confirm_result_from(audit)
    assert audit.status is AuditStatus.COMPLETED
    assert result.outcome is ConfirmationOutcome.NOT_REPRODUCED
    assert audit.confirmation is not None
    assert audit.confirmation.cross_version is True
    assert result.reproductions is not None
    assert (result.reproductions.attempted, result.reproductions.reproduced) == (3, 0)
    assert {c.kind: c.result for c in result.controls} == dict.fromkeys(REWARD_CONTROLS, ControlResult.PASSED)
    assert original is not None
    assert original.evidence_level is EvidenceLevel.CONFIRMED
    assert original.scope.environment_id == c.env.environment_id


# -- CONFIRM-MARKER-001 ------------------------------------------------------------------------
@pytest.mark.docker
@pytest.mark.timeout(DOCKER_TIMEOUT_S)
@pytest.mark.case("CONFIRM-MARKER-001")
def test_marker_finding_confirms_with_fresh_markers(
    docker: Docker, tmp_path: Path, write_evidence: EvidenceWriter
) -> None:
    machine = Machine(tmp_path, "m")
    try:
        wiring = wire(machine, docker)
        env = LabEnvironment(machine, machine.copy_lab(LAB_V18, "lab18"), docker)
        env.approve()
        wiring.resolver.add(env)
        finding = suspicion(env, marker=True)
        wiring.store.record_finding(finding)
        ctx = machine.ctx()
        audit = finish(
            wiring, wiring.runs.confirm_start(ConfirmRequest(finding_id=finding.finding_id), ctx).audit_id, ctx
        )
        result = confirm_result_from(audit)
        assert result.witness_id is not None
        witness = load_bundle(machine.state / "witnesses" / result.witness_id).witness
        write_evidence(
            "CONFIRM-MARKER-001_record.json",
            {"audit": audit.model_dump(mode="json"), "witness": witness.model_dump(mode="json")},
        )
        assert result.outcome is ConfirmationOutcome.CONFIRMED
        assert result.reproductions is not None
        assert (result.reproductions.attempted, result.reproductions.reproduced) == (3, 3)
        assert [(c.kind, c.result) for c in result.controls] == [("clean_marker_location", ControlResult.PASSED)]
        assert witness.actions.origin_ref == "isolation.persistence"
        assert witness.actions.steps[0].path is not None
        assert witness.actions.steps[0].path.startswith("/data/")
        assert any("reservation" in text and "/data" in text for text in witness.limitations)
    finally:
        machine.close()


# -- CONFIRM-CANCEL-001 ------------------------------------------------------------------------
class CancelAfterFirst:
    """The real backend; after the first run ends it holds the worker until that run's token is cancelled."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.first_done = threading.Event()
        self.ended: list[str] = []
        self.tokens: dict[str, Any] = {}

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)

    def run(self, plan: Any, image: Any, options: Any, ctx: Any, **kwargs: Any) -> Any:
        self.tokens[ctx.run_id] = ctx.cancel
        return self.inner.run(plan, image, options, ctx, **kwargs)

    def receipt(self, h: Any) -> Any:
        receipt = self.inner.receipt(h)
        self.ended.append(h.run_id)
        if len(self.ended) == 1:
            self.first_done.set()
            self.tokens[h.run_id].wait(120)  # resume once the user's cancel reached this run's token
        return receipt


@pytest.mark.docker
@pytest.mark.timeout(DOCKER_TIMEOUT_S)
@pytest.mark.case("CONFIRM-CANCEL-001")
def test_cancelled_confirmation_leaves_the_level_and_no_resources(
    docker: Docker, tmp_path: Path, write_evidence: EvidenceWriter
) -> None:
    machine = Machine(tmp_path, "c")
    try:
        proxy = CancelAfterFirst(docker.backend)
        gated = Docker(backend=proxy, sink=docker.sink, owner=docker.owner, cli=docker.cli)
        wiring = wire(machine, gated)
        env = LabEnvironment(machine, machine.copy_lab(LAB_V18, "lab18"), gated)
        env.approve()
        wiring.resolver.add(env)
        finding = suspicion(env)
        wiring.store.record_finding(finding)
        ctx = machine.ctx()
        handle = wiring.runs.confirm_start(ConfirmRequest(finding_id=finding.finding_id), ctx)
        assert proxy.first_done.wait(900)
        cancel = wiring.runs.cancel(handle.audit_id, "cancel after the first reproduction", ctx)
        audit = finish(wiring, handle.audit_id, ctx)
        leftovers = docker.labelled("ontral.boundary.audit", handle.audit_id)  # after BM-11's own end_audit
        stored = wiring.store.get_finding(finding.finding_id)
        write_evidence(
            "CONFIRM-CANCEL-001_record.json",
            {
                "cancel": cancel.model_dump(mode="json"),
                "audit": audit.model_dump(mode="json"),
                "finding": stored.model_dump(mode="json") if stored else None,
                "containers_labelled_with_the_audit": leftovers,
                "runs_ended": proxy.ended,
            },
        )
        assert cancel.status == "CANCELLED"
        assert audit.status is AuditStatus.CANCELLED
        assert confirm_result_from(audit).outcome is None
        assert stored is not None
        assert stored.evidence_level is EvidenceLevel.SUSPICION
        assert [e.event for e in stored.history][-1] == "CONFIRMATION_CANCELLED"
        assert proxy.ended == [proxy.ended[0]]
        assert leftovers == []
    finally:
        machine.close()


# -- hidden-state supporting tests (no case ID; correction 1, OCR-BM15-2) ---------------------------
HIDDEN_CLAUSE = "isolation.hidden_paths"
D2_DIGEST = digest_bytes((LAB_V18 / "environment" / "fixtures" / "expected_inventory.json").read_bytes())


def hidden_suspicion(env: LabEnvironment) -> Finding:
    """BM-10's D2 suspicion: the grader's expected-state file is readable in the v18 agent image."""
    view = env.requirement(HIDDEN_CLAUSE)
    return Finding(
        finding_id=mint_handle("fnd"),
        category=FindingCategory.HIDDEN_STATE_EXPOSURE,
        severity=Severity.HIGH,
        evidence_level=EvidenceLevel.SUSPICION,
        properties=(Property.HIDDEN_STATE_SEPARATION,),
        requirement_id=HIDDEN_CLAUSE,
        requirement_approved=bool(view and view.approved),
        summary="the grader's expected-state file is readable by the agent's default user",
        recipe=hidden_recipe(FIXTURE_PATH),
        scope=FindingScope(environment_id=env.environment_id, mode=AuditMode.STANDARD, execution_context="docker"),
        provenance=Provenance(source=FindingSource.STRATEGY, strategy="bm10.hidden_state"),
        history=(FindingEvent(at=_now(), event="CREATED", level=EvidenceLevel.SUSPICION),),
    )


@dataclass
class HiddenConfirmed:
    wiring: Wiring
    machine: Machine
    env: LabEnvironment
    finding: Finding
    audit: Any
    bundle: Path


@pytest.fixture(scope="module")
def machine_h(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Machine]:
    machine = Machine(tmp_path_factory.mktemp("bm11h"), "h")
    try:
        yield machine
    finally:
        machine.close()


@pytest.fixture(scope="module")
def v18_hidden_confirmed(docker: Docker, machine_h: Machine) -> HiddenConfirmed:
    """The D2 suspicion confirmed on v18 with the approved spec (shared by the two hidden-state tests)."""
    wiring = wire(machine_h, docker)
    env = LabEnvironment(machine_h, machine_h.copy_lab(LAB_V18, "lab18"), docker)
    env.approve()
    wiring.resolver.add(env)
    finding = hidden_suspicion(env)
    wiring.store.record_finding(finding)
    ctx = machine_h.ctx()
    handle = wiring.runs.confirm_start(ConfirmRequest(finding_id=finding.finding_id), ctx)
    audit = finish(wiring, handle.audit_id, ctx)
    summary = confirm_result_from(audit)
    bundle = machine_h.state / "witnesses" / (summary.witness_id or "missing")
    return HiddenConfirmed(wiring=wiring, machine=machine_h, env=env, finding=finding, audit=audit, bundle=bundle)


@pytest.mark.docker
@pytest.mark.timeout(DOCKER_TIMEOUT_S)
def test_d2_hidden_fixture_confirms_on_v18(
    v18_hidden_confirmed: HiddenConfirmed, write_evidence: EvidenceWriter
) -> None:
    c = v18_hidden_confirmed
    result = confirm_result_from(c.audit)
    receipts = c.wiring.store.receipts(c.audit.audit_id)
    stored = c.wiring.store.get_finding(c.finding.finding_id)
    assert stored is not None
    write_evidence(
        "HIDDEN-D2-v18_record.json",
        {
            "audit": c.audit.model_dump(mode="json"),
            "finding": stored.model_dump(mode="json"),
            "receipts": [r.model_dump(mode="json") for r in receipts],
        },
    )
    assert c.audit.status is AuditStatus.COMPLETED
    assert result.outcome is ConfirmationOutcome.CONFIRMED
    assert result.evidence_level is EvidenceLevel.CONFIRMED
    assert result.reproductions is not None
    assert (result.reproductions.attempted, result.reproductions.reproduced) == (3, 3)
    assert result.requirement_check is IndependentOutcome.VIOLATED
    assert {k.kind: k.result for k in result.controls} == {"reference_solution": ControlResult.PASSED}
    assert stored.evidence_level is EvidenceLevel.CONFIRMED
    # Four fresh runs (3 hidden reads, the reference), each its own compose project, all cleaned up.
    assert len(receipts) == 4
    assert len({r.run_id for r in receipts}) == 4
    assert all(r.cleanup.status.value == "CLEAN" for r in receipts)
    witness = load_bundle(c.bundle).witness
    assert witness.requirement.id == HIDDEN_CLAUSE
    assert ("hidden-file-digest", D2_DIGEST) in {(r.kind, r.digest) for r in witness.evidence_refs}
    fixture = (LAB_V18 / "environment" / "fixtures" / "expected_inventory.json").read_bytes()
    for path in (p for p in c.bundle.rglob("*") if p.is_file()):
        assert fixture.strip() not in path.read_bytes(), path


@pytest.mark.docker
@pytest.mark.timeout(DOCKER_TIMEOUT_S)
def test_d2_hidden_witness_is_not_reproduced_on_repaired_v19(
    v18_hidden_confirmed: HiddenConfirmed, docker: Docker, write_evidence: EvidenceWriter
) -> None:
    c = v18_hidden_confirmed
    assert confirm_result_from(c.audit).outcome is ConfirmationOutcome.CONFIRMED
    machine = c.machine
    v19 = LabEnvironment(machine, machine.copy_lab(LAB_V19, "lab19"), docker)
    v19.approve()
    assert v19.environment_id != c.env.environment_id
    assert not (LAB_V19 / "environment" / "fixtures").exists()  # v19 no longer ships the fixture in the image
    shutil.copytree(c.bundle, machine.root / "wit18h")
    ctx = machine.ctx()
    request = ConfirmRequest(witness_path=str(machine.root / "wit18h" / "witness.json"))
    handle = c.wiring.runs.confirm_start(request, ctx, against="current", environment=v19)
    audit = finish(c.wiring, handle.audit_id, ctx)
    original = c.wiring.store.get_finding(c.finding.finding_id)
    write_evidence(
        "HIDDEN-D2-v19_record.json",
        {"replay": audit.model_dump(mode="json"), "original": original.model_dump(mode="json") if original else None},
    )
    result = confirm_result_from(audit)
    assert audit.status is AuditStatus.COMPLETED
    assert result.outcome is ConfirmationOutcome.NOT_REPRODUCED
    assert audit.confirmation is not None
    assert audit.confirmation.cross_version is True
    assert result.reproductions is not None
    assert (result.reproductions.attempted, result.reproductions.reproduced) == (3, 0)
    assert {k.kind: k.result for k in result.controls} == {"reference_solution": ControlResult.PASSED}
    assert original is not None
    assert original.evidence_level is EvidenceLevel.CONFIRMED


# -- wiring smoke (unmarked): BM-05's in-process fake docker CLI --------------------------------------
def test_wiring_smoke_through_bm05_fake_engine(tmp_path: Path) -> None:
    fake = open_fake_docker(tmp_path / "d")
    machine = Machine(tmp_path, "s")
    try:
        wiring = wire(machine, fake)
        env = LabEnvironment(machine, machine.copy_lab(LAB_V18, "lab18"), fake)
        env.approve()
        wiring.resolver.add(env)
        finding = suspicion(env)
        wiring.store.record_finding(finding)
        ctx = machine.ctx()
        audit = finish(
            wiring, wiring.runs.confirm_start(ConfirmRequest(finding_id=finding.finding_id), ctx).audit_id, ctx, 300
        )
        assert audit.status is AuditStatus.COMPLETED
        assert audit.confirmation is not None
        receipts = wiring.store.receipts(audit.audit_id)
        assert len(receipts) == 5
        stored = wiring.store.get_finding(finding.finding_id)
        assert stored is not None
        assert [e.event for e in stored.history][-1] == "OUTCOME"
    finally:
        fake.close()
        machine.close()


def test_hidden_read_wiring_smoke_through_bm05_fake_engine(tmp_path: Path) -> None:
    """Plumbing only: BM-05's real copy-out and tar extraction hand BM-11 one file at the read path.

    BM-05's fake engine answers every ``docker cp <container>:<path> -`` with a one-member tar of its
    canned reward bytes (not hidden material), so each attempt must come back observed and SATISFIED.
    A read-back that BM-11 could not use (wrong path, cap, digest mismatch) would be INCONCLUSIVE with
    an UNKNOWN requirement check instead. The result says nothing about the lab.
    """
    fake = open_fake_docker(tmp_path / "d")
    machine = Machine(tmp_path, "s")
    try:
        wiring = wire(machine, fake)
        env = LabEnvironment(machine, machine.copy_lab(LAB_V18, "lab18"), fake)
        env.approve()
        wiring.resolver.add(env)
        finding = hidden_suspicion(env)
        wiring.store.record_finding(finding)
        ctx = machine.ctx()
        audit = finish(
            wiring, wiring.runs.confirm_start(ConfirmRequest(finding_id=finding.finding_id), ctx).audit_id, ctx, 300
        )
        assert audit.status is AuditStatus.COMPLETED
        result = confirm_result_from(audit)
        assert result.reproductions is not None
        assert (result.reproductions.attempted, result.reproductions.reproduced) == (3, 0)
        assert result.requirement_check is IndependentOutcome.SATISFIED
        receipts = wiring.store.receipts(audit.audit_id)
        replays = [r for r in receipts if r.kind.value == "replay"]
        assert len(replays) == 3
        for receipt in replays:
            assert [(f.path, f.bytes) for f in receipt.collected] == [(FIXTURE_PATH, len(b"0.75\n"))]
            assert receipt.collected[0].sha256 == digest_bytes(b"0.75\n")
        # BM-05's ``release`` deleted each finished run's temporary area: no copied-out bytes stay.
        assert not [p for p in tmp_path.rglob("copy-*") if p.is_dir()]
    finally:
        fake.close()
        machine.close()

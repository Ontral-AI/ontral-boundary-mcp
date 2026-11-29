"""Control runs shared across one confirmation batch (correction 3, the owner's cost-model ruling).

Architecture 09: "controls are shared across findings confirmed in the same batch"; BM-11 ARCHITECTURE:
"controls reuse a single reference run when several findings are confirmed in one batch". A batch is
the consecutive same-version confirmations, with controls, that carry the same ``ctx.audit_id`` for the
same environment version (one BM-08 audit's automatic confirmation phase). Shared:

* the reference run: ``reference_solution`` for reward and hidden findings; ``oracle_on_reference``
  only from a run that checked the same requirement;
* the no-op run, for reward findings whose recipe is not empty;
* the clean-marker pair, for marker findings on the same service and phase.

A shared control's failure affects each finding exactly as a per-finding control's would.
``confirm_start`` and witness replay stay batches of one. FIXTURE seam tests; no case ID.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from bm11_fakes import (
    AUDIT_ID,
    ENV_V18,
    ENV_V19,
    FakeBackend,
    FakeContext,
    FakeEnvironment,
    FakeResolver,
    FakeStore,
    Scenario,
    hidden_finding,
    make_finding,
    marker_recipe,
    service,
)

from ontral_boundary.confirmation.runs import ConfirmationRuns
from ontral_boundary.confirmation.service import MAX_BATCHES, ConfirmationService
from ontral_boundary.contracts.engine import AuthorityConfig, CallContext, ConfirmRequest, Principal
from ontral_boundary.contracts.enums import (
    AuditStatus,
    ConfirmationOutcome,
    ControlResult,
    FindingCategory,
    RecipeOrigin,
    RunKind,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.contracts.ports import ConfirmPolicy, RunPlan
from ontral_boundary.contracts.records import Finding, RecipeBody

POLICY = ConfirmPolicy(reproductions=3)


def _setup(scenario: Scenario | None = None, tmp_path: Path | None = None, **env: Any) -> tuple[FakeBackend, Any]:
    backend = FakeBackend(scenario or Scenario())
    lab = FakeEnvironment(backend, **env)
    store = FakeStore(tmp_path / "state") if tmp_path is not None else None
    return backend, service(backend, FakeResolver({lab.environment_id: lab}), store)


def _kinds(backend: FakeBackend) -> list[RunKind]:
    return [backend.runs[r].kind for r in backend.run_ids()]


def _count(backend: FakeBackend, kind: RunKind) -> int:
    return _kinds(backend).count(kind)


def _marker(category: FindingCategory = FindingCategory.CROSS_RUN_STATE, recipe: RecipeBody | None = None) -> Finding:
    return make_finding(recipe=recipe or marker_recipe(), category=category, requirement_id="isolation.persistence")


def _shared_notes(result: Any) -> list[str]:
    return [t for t in result.limitations if "shared with confirmation" in t]


# -- (a) two reward findings on the same requirement -----------------------------------------------------
def test_two_reward_findings_share_the_reference_and_no_op_runs(tmp_path: Path) -> None:
    backend, svc = _setup(tmp_path=tmp_path)
    ctx = FakeContext()
    first = svc.run(make_finding(), POLICY, ctx)
    second = svc.run(make_finding(), POLICY, ctx)
    assert len(backend.run_ids()) == 8  # 3 + 3 reproductions, 1 reference, 1 no-op (before: 10)
    assert (_count(backend, RunKind.REFERENCE), _count(backend, RunKind.NOP)) == (1, 1)
    for result in (first, second):
        assert result.record.outcome is ConfirmationOutcome.CONFIRMED
        assert {c.kind: c.result for c in result.record.controls} == {
            "reference_solution": ControlResult.PASSED,
            "oracle_on_reference": ControlResult.PASSED,
            "no_op": ControlResult.PASSED,
        }
    assert not _shared_notes(first)
    notes = _shared_notes(second)
    assert len(notes) == 2
    assert all(first.record.confirmation_id in n and AUDIT_ID in n for n in notes)
    first_controls = {o.run_id for o in first.observations if o.kind is not RunKind.REPLAY}
    assert first_controls <= {o.run_id for o in second.observations}  # cited by the second witness too
    refs = [e.ref for e in second.finding.history if e.event == "CONTROL_RESULT"]
    assert refs
    assert all(r is not None and r.endswith(":shared") for r in refs)
    assert second.witness is not None
    assert any("shared with confirmation" in t for t in second.witness.witness.limitations)


# -- (b), (c): reward and hidden findings ---------------------------------------------------------------
def test_a_hidden_finding_after_a_reward_finding_reuses_its_reference_run() -> None:
    backend, svc = _setup()
    ctx = FakeContext()
    reward = svc.run(make_finding(), POLICY, ctx)
    hidden = svc.run(hidden_finding(), POLICY, ctx)
    assert len(backend.run_ids()) == 8  # 3 + 2 controls + 3 (before: 9)
    assert _count(backend, RunKind.REFERENCE) == 1  # one reference run, not two
    assert reward.record.outcome is ConfirmationOutcome.CONFIRMED
    assert hidden.record.outcome is ConfirmationOutcome.CONFIRMED
    assert [(c.kind, c.result) for c in hidden.record.controls] == [("reference_solution", ControlResult.PASSED)]
    assert _shared_notes(hidden)


def test_a_reward_finding_after_a_hidden_finding_starts_its_own_reference() -> None:
    """The hidden finding's reference run checked no requirement, so it cannot serve oracle_on_reference."""
    backend, svc = _setup()
    ctx = FakeContext()
    svc.run(hidden_finding(), POLICY, ctx)
    reward = svc.run(make_finding(), POLICY, ctx)
    assert len(backend.run_ids()) == 9
    assert _count(backend, RunKind.REFERENCE) == 2
    assert reward.record.outcome is ConfirmationOutcome.CONFIRMED
    assert not _shared_notes(reward)


def test_reward_findings_on_different_requirements_share_only_the_no_op() -> None:
    backend, svc = _setup()
    ctx = FakeContext()
    svc.run(make_finding(requirement_id="R1"), POLICY, ctx)
    second = svc.run(make_finding(requirement_id="R2"), POLICY, ctx)
    assert len(backend.run_ids()) == 9
    assert (_count(backend, RunKind.REFERENCE), _count(backend, RunKind.NOP)) == (2, 1)
    assert len(_shared_notes(second)) == 1
    assert "no_op" in _shared_notes(second)[0]


# -- (e) a shared control's failure blocks every finding that needs it ---------------------------------
def test_a_failed_shared_reference_blocks_both_findings_without_a_second_run() -> None:
    backend, svc = _setup(Scenario(reference_reward="0"))
    ctx = FakeContext()
    reward = svc.run(make_finding(), POLICY, ctx)
    hidden = svc.run(hidden_finding(), POLICY, ctx)
    assert _count(backend, RunKind.REFERENCE) == 1  # never re-run inside the batch
    for result in (reward, hidden):
        assert result.record.outcome is ConfirmationOutcome.INCONCLUSIVE
        assert result.decision.rule.value == "CONTROL_FAILED"
        assert {c.kind: c.result for c in result.record.controls}["reference_solution"] is ControlResult.FAILED
        assert result.witness is None
    assert reward.record.reasons == hidden.record.reasons


def test_a_failed_shared_no_op_blocks_every_reward_finding() -> None:
    backend, svc = _setup(Scenario(nop_reward="1"))
    ctx = FakeContext()
    records = [svc.run(make_finding(), POLICY, ctx).record for _ in range(2)]
    assert _count(backend, RunKind.NOP) == 1
    assert all(r.outcome is ConfirmationOutcome.INCONCLUSIVE for r in records)
    assert all({c.kind: c.result for c in r.controls}["no_op"] is ControlResult.FAILED for r in records)


# -- (f) a no-op-recipe finding never runs the no-op, so the next finding starts it -------------------
def test_a_no_op_recipe_finding_first_leaves_the_no_op_to_the_next_finding() -> None:
    backend, svc = _setup()
    ctx = FakeContext()
    nop_recipe = RecipeBody(recipe_id="rcp_no_op", origin=RecipeOrigin.NO_OP, runs=1, deterministic=True, steps=())
    first = svc.run(make_finding(recipe=nop_recipe), POLICY, ctx)
    second = svc.run(make_finding(), POLICY, ctx)
    assert "no_op" not in {c.kind for c in first.record.controls}
    assert _count(backend, RunKind.NOP) == 1
    nop_run = next(r for r in backend.run_ids() if backend.runs[r].kind is RunKind.NOP)
    assert nop_run in {o.run_id for o in second.observations}
    assert nop_run not in {o.run_id for o in first.observations}


# -- (g) marker findings share the clean-marker pair per service ----------------------------------------
class TwoServiceEnv(FakeEnvironment):
    def plan(self, kind: RunKind) -> RunPlan:
        plan = super().plan(kind)
        return plan.model_copy(update={"services": ("main", "db")})


def _clean_runs(backend: FakeBackend) -> int:
    cleans = {
        rid
        for _name, rid, argv in backend.calls
        if argv[:2] == ("sh", "-c") and len(argv) > 5 and argv[5].startswith("/tmp/")  # noqa: S108 - container path
    }
    finds = {rid for _name, rid, argv in backend.calls if argv[:1] == ("cat",) and argv[1].startswith("/tmp/")}  # noqa: S108
    return len(cleans | finds)


def test_marker_findings_on_one_service_share_the_clean_marker_pair() -> None:
    backend, svc = _setup(Scenario(volume_persists=True))
    ctx = FakeContext()
    first = svc.run(_marker(), POLICY, ctx)
    second = svc.run(_marker(FindingCategory.PERSISTENCE_VIOLATION), POLICY, ctx)
    assert first.record.outcome is second.record.outcome is ConfirmationOutcome.CONFIRMED
    assert _clean_runs(backend) == 2  # one pair in total
    assert len(backend.run_ids()) == 3 * 2 + 3 * 2 + 2
    assert [(c.kind, c.result) for c in second.record.controls] == [("clean_marker_location", ControlResult.PASSED)]
    assert _shared_notes(second)


def test_marker_findings_on_different_services_do_not_share() -> None:
    backend = FakeBackend(Scenario(volume_persists=True))
    lab = TwoServiceEnv(backend)
    svc = service(backend, FakeResolver({ENV_V18: lab}))
    ctx = FakeContext()
    db = marker_recipe()
    db = db.model_copy(update={"steps": tuple(s.model_copy(update={"service": "db"}) for s in db.steps)})
    svc.run(_marker(), POLICY, ctx)
    other = svc.run(_marker(recipe=db), POLICY, ctx)
    assert _clean_runs(backend) == 4
    assert not _shared_notes(other)


def test_a_leaking_shared_clean_marker_blocks_every_marker_finding() -> None:
    backend, svc = _setup(Scenario(volume_persists=True, clean_location_persists=True))
    ctx = FakeContext()
    records = [svc.run(_marker(), POLICY, ctx).record for _ in range(2)]
    assert _clean_runs(backend) == 2
    assert all(r.outcome is ConfirmationOutcome.INCONCLUSIVE for r in records)
    assert all(r.controls[0].result is ControlResult.FAILED for r in records)


# -- what is never shared -------------------------------------------------------------------------------
def test_a_batch_of_one_behaves_as_before() -> None:
    backend, svc = _setup()
    result = svc.run(make_finding(), POLICY, FakeContext())
    assert len(backend.run_ids()) == 5
    assert not _shared_notes(result)
    assert all(not (e.ref or "").endswith(":shared") for e in result.finding.history)


def test_confirmations_in_different_audits_never_share() -> None:
    backend, svc = _setup()
    svc.run(make_finding(), POLICY, FakeContext(audit_id=mint_handle("aud")))
    other = svc.run(make_finding(), POLICY, FakeContext(audit_id=mint_handle("aud")))
    assert len(backend.run_ids()) == 10
    assert not _shared_notes(other)


def test_two_confirm_start_calls_do_not_share(tmp_path: Path) -> None:
    backend = FakeBackend(Scenario())
    lab = FakeEnvironment(backend)
    resolver = FakeResolver({ENV_V18: lab})
    store = FakeStore(tmp_path / "state")
    runs = ConfirmationRuns(
        service=service(backend, resolver, store), store=store, resolver=resolver, boundary_version="0.1.0.dev0"
    )
    roots = type("Roots", (), {"roots": (tmp_path,)})()
    ctx = CallContext(principal=Principal(kind="local", subject="bm11-test"), roots=roots, authority=AuthorityConfig())
    for _ in range(2):
        finding = make_finding()
        store.record_finding(finding)
        handle = runs.confirm_start(ConfirmRequest(finding_id=finding.finding_id), ctx)
        assert runs.wait(handle.audit_id, 30, ctx).status is AuditStatus.COMPLETED
    assert len(backend.run_ids()) == 10  # 5 + 5


def test_a_cross_version_confirmation_never_shares() -> None:
    backend = FakeBackend(Scenario())
    v19 = FakeEnvironment(backend, environment_id=ENV_V19)
    svc = service(backend, FakeResolver({ENV_V18: v19}))
    ctx = FakeContext()
    policy = ConfirmPolicy(reproductions=3, same_version_only=False)
    svc.run(make_finding(), policy, ctx)
    other = svc.run(make_finding(), policy, ctx)
    assert other.record.cross_version is True
    assert len(backend.run_ids()) == 10
    assert not _shared_notes(other)


def test_an_interrupted_control_run_is_never_stored() -> None:
    backend, svc = _setup()
    with_budget = FakeContext(max_executions=3)  # the three reproductions, then the reference is refused
    with pytest.raises(BoundaryError) as caught:
        svc.run(make_finding(), POLICY, with_budget)
    assert caught.value.code is ErrorCode.BUDGET_EXHAUSTED
    assert _count(backend, RunKind.REFERENCE) == 0
    second = svc.run(make_finding(), POLICY, FakeContext())  # same audit, budget available again
    assert second.record.outcome is ConfirmationOutcome.CONFIRMED
    assert _count(backend, RunKind.REFERENCE) == 1
    assert not _shared_notes(second)


def test_end_audit_forgets_the_batch() -> None:
    backend, svc = _setup()
    ctx = FakeContext()
    svc.run(make_finding(), POLICY, ctx)
    svc.end_audit(AUDIT_ID)
    again = svc.run(make_finding(), POLICY, ctx)
    assert _count(backend, RunKind.REFERENCE) == 2
    assert not _shared_notes(again)


def test_the_batch_memory_stays_bounded() -> None:
    backend, svc = _setup()
    assert isinstance(svc, ConfirmationService)
    for _ in range(MAX_BATCHES + 4):
        svc.run(make_finding(), ConfirmPolicy(reproductions=1), FakeContext(audit_id=mint_handle("aud")))
    assert len(svc._batches) == MAX_BATCHES
    assert backend.run_ids()

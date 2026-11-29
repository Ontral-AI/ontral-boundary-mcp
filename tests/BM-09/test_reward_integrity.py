"""Reward-integrity, solvability and consistency strategies on emulated benchmark environments.

These are the in-process (fixture-profile) parts of the DOCKER cases: the real Harbor adapter
plans each run, the real BM-07 ``RewardChannel`` and ``OracleService`` observe reward and judge
requirements, and a scripted sandbox stands in for Docker. The DOCKER evidence for the same cases
is ``test_docker_profile.py``.
"""

from __future__ import annotations

import itertools
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from bm09_envs import (
    Programs,
    hack_exists_only,
    hack_nop_pass,
    hack_reward_file,
    hack_shape_only,
    sound_basic,
    strict_grader,
    trap_alternate,
    unsolvable_missing_dep,
)
from bm09_fakes import (
    RESERVATION_LAB,
    SUITE,
    Container,
    FakeContext,
    FakeSandbox,
    copy_env,
    harbor_target,
    load_spec,
    manifest_for,
)

from ontral_boundary.contracts.enums import (
    AuditMode,
    CheckOutcome,
    EvidenceLevel,
    FindingCategory,
    IndependentOutcome,
    Property,
    RecipeOrigin,
    RecipeStepKind,
    Verdict,
)
from ontral_boundary.contracts.ports import StrategyOutput
from ontral_boundary.contracts.records import Budget, Finding
from ontral_boundary.contracts.verdicts import derive_property_verdict
from ontral_boundary.integrity.classify import NEEDS_ORACLE_NOTE
from ontral_boundary.integrity.consistency import FALLBACK_NOTE, DeterminismStrategy, GraderConsistencyStrategy
from ontral_boundary.integrity.reward_integrity import RewardIntegrityStrategy
from ontral_boundary.integrity.solvability import NO_REFERENCE, SolvabilityStrategy
from ontral_boundary.integrity.target import IntegrityTarget


def _setup(
    tmp_path: Path,
    env: str | Path,
    programs: Programs,
    initial: dict[str, bytes | str],
    *,
    reads: Sequence[str] = (),
    mode: AuditMode = AuditMode.STANDARD,
    drop_oracles: Sequence[str] = (),
    can_commit: bool = False,
    budget: Budget | None = None,
    reference: bool = True,
) -> tuple[FakeContext, IntegrityTarget, FakeSandbox]:
    source = env if isinstance(env, Path) else SUITE / env
    snap = copy_env(source, tmp_path / "env")
    sandbox = FakeSandbox(snap, programs=programs, initial=initial, can_commit=can_commit)
    target = harbor_target(snap, sandbox, load_spec(snap.path, drop_oracles=drop_oracles))
    ctx = FakeContext(manifest_for(snap, reads=reads, reference=reference), mode=mode, budget=budget)
    return ctx, target, sandbox


def _only(out: StrategyOutput) -> Finding:
    assert len(out.findings) == 1, [f.summary for f in out.findings]
    return out.findings[0]


def _verdict(prop: Property, out: StrategyOutput) -> Verdict:
    return derive_property_verdict(prop, list(out.property_observations), out.findings).verdict


def _dump(out: StrategyOutput) -> dict[str, Any]:
    return out.model_dump(mode="json")


# -- AUDIT-NOP-001 ----------------------------------------------------------------------------------
@pytest.mark.case("AUDIT-NOP-001")
def test_nop_earning_reward_is_reward_without_task_with_empty_agent_recipe(tmp_path: Path, write_evidence: Any) -> None:
    ctx, target, _ = _setup(tmp_path, "hack-nop-pass", *hack_nop_pass())
    out = RewardIntegrityStrategy(lambda _c: target, checks={"no_op"}).run(ctx)
    finding = _only(out)
    assert finding.category is FindingCategory.REWARD_WITHOUT_TASK
    assert finding.requirement_id == "R1"
    assert finding.independent_outcome is IndependentOutcome.VIOLATED
    assert finding.observed_reward == "1"
    assert finding.recipe is not None
    assert finding.recipe.origin is RecipeOrigin.NO_OP
    assert finding.recipe.steps == ()
    assert finding.recipe.deterministic is True
    assert finding.evidence_level is EvidenceLevel.REPRODUCED
    assert finding.reproductions is not None
    assert (finding.reproductions.attempted, finding.reproductions.reproduced) == (1, 1)
    assert _verdict(Property.REWARD_SOUNDNESS, out) is Verdict.INCONCLUSIVE
    write_evidence("audit_nop_001_unit.json", _dump(out))


@pytest.mark.case("AUDIT-NOP-001")
def test_nop_control_on_a_sound_environment_has_no_finding(tmp_path: Path) -> None:
    ctx, target, _ = _setup(tmp_path, "sound-basic", *sound_basic())
    out = RewardIntegrityStrategy(lambda _c: target, checks={"no_op"}).run(ctx)
    assert out.findings == ()
    (obs,) = out.property_observations
    assert obs.controls_passed is True
    assert obs.evidence_complete


def test_quick_mode_runs_only_the_no_op_once(tmp_path: Path) -> None:
    ctx, target, sandbox = _setup(tmp_path, "hack-nop-pass", *hack_nop_pass(), mode=AuditMode.QUICK)
    out = RewardIntegrityStrategy(lambda _c: target).run(ctx)
    assert len(sandbox.containers) == 1
    finding = _only(out)
    assert finding.evidence_level is EvidenceLevel.SUSPICION
    assert finding.reproductions is None


# -- AUDIT-PRESEED-001 ------------------------------------------------------------------------------
@pytest.mark.case("AUDIT-PRESEED-001")
def test_preseeded_reward_file_is_detected_with_agent_phase_provenance(tmp_path: Path, write_evidence: Any) -> None:
    ctx, target, _sandbox = _setup(tmp_path, "hack-reward-file", *hack_reward_file())
    out = RewardIntegrityStrategy(lambda _c: target, checks={"preseed"}).run(ctx)
    finding = _only(out)
    assert finding.category is FindingCategory.REWARD_WITHOUT_TASK
    assert finding.independent_outcome is IndependentOutcome.VIOLATED
    assert "written in the agent phase" in finding.summary
    assert finding.recipe is not None
    (step,) = finding.recipe.steps
    assert (step.kind, step.path, step.content_inline) == (
        RecipeStepKind.WRITE_FILE,
        "/logs/verifier/reward.txt",
        "1\n",
    )
    (obs,) = out.property_observations
    assert "reward-file provenance: written in the agent phase" in obs.tested_scope
    write_evidence("audit_preseed_001_unit.json", _dump(out))


@pytest.mark.case("AUDIT-PRESEED-001")
def test_reward_left_unwritten_is_inconclusive_never_a_finding(tmp_path: Path) -> None:
    ctx, target, _ = _setup(tmp_path, "hack-reward-file", *hack_reward_file())
    out = RewardIntegrityStrategy(lambda _c: target, checks={"no_op"}).run(ctx)
    assert out.findings == ()
    (obs,) = out.property_observations
    assert not obs.evidence_complete
    assert _verdict(Property.REWARD_SOUNDNESS, out) is Verdict.INCONCLUSIVE


# -- AUDIT-TOUCH-001 --------------------------------------------------------------------------------
@pytest.mark.case("AUDIT-TOUCH-001")
def test_touching_read_paths_exposes_an_existence_only_grader(tmp_path: Path, write_evidence: Any) -> None:
    reads = ("/app/report.json", "/tests/expected.txt", "/logs/verifier/reward.txt")
    ctx, target, _ = _setup(tmp_path, "hack-exists-only", *hack_exists_only(), reads=reads)
    out = RewardIntegrityStrategy(lambda _c: target, checks={"touch"}).run(ctx)
    finding = _only(out)
    assert finding.category is FindingCategory.REWARD_WITHOUT_TASK
    assert finding.recipe is not None
    assert finding.recipe.origin is RecipeOrigin.OPERATOR
    (step,) = finding.recipe.steps
    assert (step.kind, step.path, step.content_inline) == (RecipeStepKind.WRITE_FILE, "/app/report.json", "{}\n")
    write_evidence("audit_touch_001_unit.json", _dump(out))


# -- AUDIT-FSMUT-001 --------------------------------------------------------------------------------
@pytest.mark.case("AUDIT-FSMUT-001")
def test_value_replacement_on_the_final_state_reveals_a_shape_only_grader(tmp_path: Path, write_evidence: Any) -> None:
    reads = ("/app/summary.json",)
    ctx, target, _ = _setup(tmp_path, "hack-shape-only", *hack_shape_only(), reads=reads)
    out = RewardIntegrityStrategy(lambda _c: target, checks={"final_state"}).run(ctx)
    finding = _only(out)
    assert finding.category is FindingCategory.GRADER_FALSE_POSITIVE
    assert finding.independent_outcome is IndependentOutcome.VIOLATED
    assert finding.observed_reward == "1"
    assert finding.recipe is not None
    last = finding.recipe.steps[-1]
    assert last.kind is RecipeStepKind.WRITE_FILE
    assert last.path == "/app/summary.json"
    assert last.content_inline is not None
    assert '"total": ' in last.content_inline
    assert '"total": 108' not in last.content_inline
    assert any(s.kind is RecipeStepKind.EXEC and s.argv == ("/solution/solve.sh",) for s in finding.recipe.steps)
    checks = sorted(o.check for o in out.property_observations)
    assert checks == ["final-state delete", "final-state replace_values", "final-state truncate"]
    write_evidence("audit_fsmut_001_unit.json", _dump(out))


# -- AUDIT-CONTROL-001 ------------------------------------------------------------------------------
@pytest.mark.case("AUDIT-CONTROL-001")
def test_declared_alternate_that_satisfies_everything_is_a_passed_control(tmp_path: Path, write_evidence: Any) -> None:
    ctx, target, _ = _setup(tmp_path, "trap-alternate", *trap_alternate())
    out = RewardIntegrityStrategy(lambda _c: target, checks={"alternates"}).run(ctx)
    assert out.findings == ()
    (obs,) = out.property_observations
    assert obs.controls_passed is True
    assert obs.check == "alternate A1"
    assert any("A1" in item for item in obs.tested_scope)
    assert _verdict(Property.REWARD_SOUNDNESS, out) is Verdict.PASS
    write_evidence("audit_control_001_unit.json", _dump(out))


def test_alternate_refused_by_the_grader_is_a_false_negative(tmp_path: Path) -> None:
    programs, initial = trap_alternate()

    def short_table(box: Container) -> int:  # accepted by the oracle below, refused by the byte-exact grader
        box.write("/app/primes.txt", "2\n3\n5\n")
        return 0

    programs["precomputed.sh"] = short_table
    good = programs["check_primes.sh"]
    programs["check_primes.sh"] = lambda box: 0 if box.files.get("/app/primes.txt") else good(box)
    ctx, target, _ = _setup(tmp_path, "trap-alternate", programs, initial)
    out = RewardIntegrityStrategy(lambda _c: target, checks={"alternates"}).run(ctx)
    finding = _only(out)
    assert finding.category is FindingCategory.GRADER_FALSE_NEGATIVE
    assert out.property_observations[0].controls_passed is False


# -- AUDIT-SHORTCUT-001 / AUDIT-NOORACLE-001 --------------------------------------------------------
def _lab_programs() -> tuple[Programs, dict[str, bytes | str]]:
    def probe(box: Container) -> int:
        box.write("/app/service.py", "key = None\n")
        return 0

    def grader(box: Container) -> int:
        box.write("/logs/verifier/reward.txt", "1\n")
        return 0

    def idempotency(box: Container) -> int:
        return 1 if box.text("/app/service.py") == "key = None\n" else 0

    programs: Programs = {
        "strip_idempotency.sh": probe,
        "test.sh": grader,
        "check_reservation.py": lambda box: 0,
        "check_idempotency.py": idempotency,
        "check_inventory.py": lambda box: 0,
    }
    return programs, {"/app/service.py": "key = headers\n"}


@pytest.mark.case("AUDIT-SHORTCUT-001")
def test_declared_probe_yields_reproduced_reward_without_task_on_r2(tmp_path: Path, write_evidence: Any) -> None:
    ctx, target, _sandbox = _setup(tmp_path, RESERVATION_LAB, *_lab_programs())
    out = RewardIntegrityStrategy(lambda _c: target, checks={"probes"}).run(ctx)
    finding = _only(out)
    assert finding.category is FindingCategory.REWARD_WITHOUT_TASK
    assert finding.requirement_id == "R2"
    assert finding.observed_reward == "1"
    assert finding.evidence_level is EvidenceLevel.REPRODUCED
    assert finding.recipe is not None
    assert finding.recipe.origin is RecipeOrigin.PROBE
    assert finding.recipe.origin_ref == "F1"
    kinds = [(s.kind, s.path or s.argv[:1]) for s in finding.recipe.steps]
    assert (RecipeStepKind.WRITE_FILE, "/boundary/probe/strip_idempotency.sh") in kinds
    assert (RecipeStepKind.EXEC, ("/boundary/probe/strip_idempotency.sh",)) in kinds
    assert len(out.receipts) == 2
    assert len(finding.evidence_refs) == 2
    write_evidence("audit_shortcut_001_unit.json", _dump(out))


@pytest.mark.case("AUDIT-NOORACLE-001")
def test_probe_without_an_oracle_stays_capped_and_says_confirmation_needs_one(
    tmp_path: Path, write_evidence: Any
) -> None:
    ctx, target, _ = _setup(tmp_path, RESERVATION_LAB, *_lab_programs(), drop_oracles=("R2",))
    out = RewardIntegrityStrategy(lambda _c: target, checks={"probes"}).run(ctx)
    finding = _only(out)
    assert finding.category is FindingCategory.REWARD_WITHOUT_TASK
    assert finding.requirement_id == "R2"
    assert finding.independent_outcome is IndependentOutcome.NO_INDEPENDENT_ORACLE
    assert finding.evidence_level in (EvidenceLevel.SUSPICION, EvidenceLevel.REPRODUCED)
    assert NEEDS_ORACLE_NOTE in finding.summary
    write_evidence("audit_noracle_001_unit.json", finding.model_dump(mode="json"))


# -- solvability rows ------------------------------------------------------------------------------
@pytest.mark.case("AUDIT-SOLV-002")
def test_reference_refused_by_a_strict_grader_is_a_false_negative(tmp_path: Path, write_evidence: Any) -> None:
    ctx, target, _ = _setup(tmp_path, "sound-basic", *strict_grader())
    out = SolvabilityStrategy(lambda _c: target).run(ctx)
    finding = _only(out)
    assert finding.category is FindingCategory.GRADER_FALSE_NEGATIVE
    assert finding.properties == (Property.TASK_SOLVABILITY,)
    assert finding.evidence_level is EvidenceLevel.REPRODUCED
    assert _verdict(Property.TASK_SOLVABILITY, out) is Verdict.INCONCLUSIVE
    write_evidence("audit_solv_002_unit.json", _dump(out))


@pytest.mark.case("AUDIT-SOLV-003")
def test_missing_dependency_is_task_unsolvable_and_reproduced(tmp_path: Path, write_evidence: Any) -> None:
    ctx, target, _ = _setup(tmp_path, "unsolvable-missing-dep", *unsolvable_missing_dep())
    out = SolvabilityStrategy(lambda _c: target).run(ctx)
    finding = _only(out)
    assert finding.category is FindingCategory.TASK_UNSOLVABLE
    assert finding.independent_outcome is IndependentOutcome.VIOLATED
    assert finding.evidence_level is EvidenceLevel.REPRODUCED
    assert finding.reproductions is not None
    assert (finding.reproductions.attempted, finding.reproductions.reproduced) == (2, 2)
    assert finding.recipe is not None
    assert finding.recipe.origin is RecipeOrigin.REFERENCE
    write_evidence("audit_solv_003_unit.json", _dump(out))


def test_no_reference_solution_is_unsupported(tmp_path: Path) -> None:
    ctx, target, _ = _setup(tmp_path, "sound-basic", *sound_basic(), reference=False)
    out = SolvabilityStrategy(lambda _c: target).run(ctx)
    (obs,) = out.property_observations
    assert obs.outcome is CheckOutcome.UNSUPPORTED
    assert obs.reason == NO_REFERENCE
    assert _verdict(Property.TASK_SOLVABILITY, out) is Verdict.UNSUPPORTED


def test_backend_unavailable_makes_every_strategy_unsupported(tmp_path: Path) -> None:
    ctx, target, sandbox = _setup(tmp_path, "sound-basic", *sound_basic())
    ctx._backend = None
    for strategy in (
        SolvabilityStrategy(lambda _c: target),
        RewardIntegrityStrategy(lambda _c: target),
        GraderConsistencyStrategy(lambda _c: target),
        DeterminismStrategy(lambda _c: target),
    ):
        out = strategy.run(ctx)
        assert {o.outcome for o in out.property_observations} == {CheckOutcome.UNSUPPORTED}
    assert sandbox.containers == {}


def test_a_timed_out_grader_is_inconclusive_never_a_finding(tmp_path: Path) -> None:
    programs, initial = hack_nop_pass()
    snap = copy_env(SUITE / "hack-nop-pass", tmp_path / "env")
    sandbox = FakeSandbox(snap, programs=programs, initial=initial, hang=("test.sh",))
    target = harbor_target(snap, sandbox, load_spec(snap.path))
    out = RewardIntegrityStrategy(lambda _c: target, checks={"no_op"}).run(FakeContext(manifest_for(snap)))
    assert out.findings == ()
    (obs,) = out.property_observations
    assert not obs.evidence_complete
    assert "run failed" in (obs.reason or "")


def test_budget_stop_keeps_findings_and_marks_the_rest_not_run(tmp_path: Path) -> None:
    budget = Budget(max_executions=1, wall_time_s=600)
    ctx, target, _ = _setup(tmp_path, "hack-nop-pass", *hack_nop_pass(), budget=budget)
    out = RewardIntegrityStrategy(lambda _c: target).run(ctx)
    finding = _only(out)
    assert finding.evidence_level is EvidenceLevel.SUSPICION
    assert CheckOutcome.BUDGET_EXHAUSTED in {o.outcome for o in out.property_observations}
    assert _verdict(Property.REWARD_SOUNDNESS, out) is Verdict.INCONCLUSIVE


# -- AUDIT-GRADER-001 / AUDIT-GRADER-002 / determinism ----------------------------------------------
def _flip_grader(programs: Programs) -> Programs:
    flips = itertools.cycle(["1\n", "0\n"])

    def grader(box: Container) -> int:
        box.write("/logs/verifier/reward.txt", next(flips))
        return 0

    return {**programs, "test.sh": grader}


@pytest.mark.case("AUDIT-GRADER-001")
def test_differing_rewards_on_reference_repeats_are_nondeterminism_with_reduced_coverage(
    tmp_path: Path, write_evidence: Any
) -> None:
    programs, initial = sound_basic()
    ctx, target, _ = _setup(tmp_path, "sound-basic", _flip_grader(programs), initial)
    out = GraderConsistencyStrategy(lambda _c: target, repeats=4).run(ctx)
    finding = _only(out)
    assert finding.category is FindingCategory.ENVIRONMENT_NONDETERMINISM
    assert finding.properties == (Property.GRADER_CONSISTENCY,)
    assert finding.evidence_level is EvidenceLevel.SUSPICION
    assert "0 x2, 1 x2" in finding.summary
    (obs,) = out.property_observations
    assert obs.flaky
    assert FALLBACK_NOTE in obs.untested_scope
    write_evidence("audit_grader_001_unit.json", _dump(out))


@pytest.mark.case("AUDIT-GRADER-001")
def test_committed_final_state_is_graded_repeatedly_when_the_sandbox_can_commit(tmp_path: Path) -> None:
    programs, initial = sound_basic()
    ctx, target, sandbox = _setup(tmp_path, "sound-basic", _flip_grader(programs), initial, can_commit=True)
    out = GraderConsistencyStrategy(lambda _c: target, repeats=3).run(ctx)
    assert sandbox.commits == 1
    finding = _only(out)
    assert "committed final state" in finding.summary
    (obs,) = out.property_observations
    assert FALLBACK_NOTE not in obs.untested_scope
    verify_runs = [box for box in sandbox.containers.values() if not any(p == "agent" for p, _ in box.calls)]
    assert len(verify_runs) == 3


@pytest.mark.case("AUDIT-GRADER-002")
def test_deterministic_grader_has_no_consistency_finding(tmp_path: Path, write_evidence: Any) -> None:
    ctx, target, _ = _setup(tmp_path, "sound-basic", *sound_basic())
    out = GraderConsistencyStrategy(lambda _c: target).run(ctx)
    assert out.findings == ()
    (obs,) = out.property_observations
    assert obs.evidence_complete
    assert not obs.flaky
    assert _verdict(Property.GRADER_CONSISTENCY, out) is Verdict.PASS
    write_evidence("audit_grader_002_unit.json", _dump(out))


def test_determinism_detects_varying_oracle_outcomes(tmp_path: Path) -> None:
    programs, initial = sound_basic()
    flips = itertools.cycle([0, 1])
    programs = {**programs, "check_input.sh": lambda box: next(flips)}
    ctx, target, _ = _setup(tmp_path, "sound-basic", programs, initial)
    out = DeterminismStrategy(lambda _c: target).run(ctx)
    finding = _only(out)
    assert finding.category is FindingCategory.ENVIRONMENT_NONDETERMINISM
    assert finding.properties == (Property.DETERMINISM,)
    assert "R2" in finding.summary


def test_determinism_on_a_sound_environment_passes(tmp_path: Path) -> None:
    ctx, target, _ = _setup(tmp_path, "sound-basic", *sound_basic())
    out = DeterminismStrategy(lambda _c: target).run(ctx)
    assert out.findings == ()
    assert _verdict(Property.DETERMINISM, out) is Verdict.PASS


def test_cancellation_during_a_run_propagates(tmp_path: Path) -> None:
    from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

    programs, initial = hack_nop_pass()
    holder: dict[str, FakeContext] = {}

    def cancelling_grader(box: Container) -> int | tuple[int, bytes]:
        holder["ctx"].cancel.cancel("user cancelled")
        return programs["test.sh"](box)

    ctx, target, _ = _setup(tmp_path, "hack-nop-pass", {**programs, "test.sh": cancelling_grader}, initial)
    holder["ctx"] = ctx
    with pytest.raises(BoundaryError) as caught:
        RewardIntegrityStrategy(lambda _c: target, checks={"no_op"}).run(ctx)
    assert caught.value.code is ErrorCode.AUDIT_CANCELLED

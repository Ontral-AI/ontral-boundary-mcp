"""BM09C1: corrections from real-engine run D1, diagnoses 2 and 3 (fake sandbox, FIXTURE).

* Diagnosis 2: an oracle that returns UNKNOWN on **every** executed reference run never decided
  anything, so TASK_SOLVABILITY is UNKNOWN (arch 07: "cannot be answered with available
  evidence"), with a reason naming the oracle. A mix of UNKNOWN and decided outcomes stays
  INCONCLUSIVE (flaky).
* Diagnosis 3: a reference baseline that cannot anchor the final-state mutations is an
  **executed** final-state check: UNKNOWN when it has no independent oracle or its oracle did not
  decide, INCONCLUSIVE (a failed control) for any other unsound baseline. NOT_RUN stays reserved
  for non-selection, cancellation and budget.
"""

from __future__ import annotations

import itertools
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from bm09_envs import Programs, ambiguous_offline_oracle, sound_basic, unsolvable_missing_dep
from bm09_fakes import SUITE, Container, FakeContext, FakeSandbox, copy_env, harbor_target, load_spec, manifest_for

from ontral_boundary.contracts.enums import (
    AuditMode,
    CheckOutcome,
    FindingCategory,
    IndependentOutcome,
    OracleAvailability,
    Property,
    Verdict,
)
from ontral_boundary.contracts.ports import StrategyOutput
from ontral_boundary.contracts.records import Budget, PropertyObservation, PropertyResult
from ontral_boundary.contracts.verdicts import derive_property_verdict
from ontral_boundary.integrity.operators import NO_BASELINE
from ontral_boundary.integrity.reward_integrity import RewardIntegrityStrategy
from ontral_boundary.integrity.solvability import SolvabilityStrategy, undecided_requirements
from ontral_boundary.integrity.target import IntegrityTarget

OFFLINE = "ambiguous-offline-oracle"
FINAL = "final-state operators"


def _setup(
    tmp_path: Path,
    env: str,
    programs: Programs,
    initial: dict[str, bytes | str],
    *,
    reads: Sequence[str] = (),
    mode: AuditMode = AuditMode.STANDARD,
    budget: Budget | None = None,
    drop_oracles: Sequence[str] = (),
    **sandbox: Any,
) -> tuple[FakeContext, IntegrityTarget, FakeSandbox]:
    snap = copy_env(SUITE / env, tmp_path / "env")
    box = FakeSandbox(snap, programs=programs, initial=initial, **sandbox)
    target = harbor_target(snap, box, load_spec(snap.path, drop_oracles=drop_oracles))
    return FakeContext(manifest_for(snap, reads=reads), mode=mode, budget=budget), target, box


def _result(prop: Property, out: StrategyOutput) -> PropertyResult:
    return derive_property_verdict(prop, list(out.property_observations), out.findings)


def _check(out: StrategyOutput, name: str) -> PropertyObservation:
    (found,) = [o for o in out.property_observations if o.check == name]
    return found


# -- diagnosis 2: an oracle undecided on every reference run -----------------------------------------
def test_an_oracle_undecided_on_every_reference_run_makes_solvability_unknown(tmp_path: Path) -> None:
    ctx, target, box = _setup(tmp_path, OFFLINE, *ambiguous_offline_oracle())
    out = SolvabilityStrategy(lambda _c: target).run(ctx)
    assert len(box.containers) == 3
    assert out.findings == ()
    undecided = _check(out, "oracle:R1 undecided")
    assert undecided.outcome is CheckOutcome.EXECUTED
    assert undecided.oracle is OracleAvailability.NO_INDEPENDENT_ORACLE
    assert not undecided.evidence_complete
    assert "R1" in (undecided.reason or "")
    assert "3 of 3 UNKNOWN" in (undecided.reason or "")
    assert [o for o in out.property_observations if o.check == "oracle:R1"] == []  # per-run checks replaced
    result = _result(Property.TASK_SOLVABILITY, out)
    assert result.verdict is Verdict.UNKNOWN
    assert "oracle:R1 undecided" in result.reason
    assert any("oracle undecided on every reference run" in item for item in result.untested_scope)


def test_an_undecided_oracle_in_quick_mode_is_unknown_too(tmp_path: Path) -> None:
    ctx, target, _ = _setup(tmp_path, OFFLINE, *ambiguous_offline_oracle(), mode=AuditMode.QUICK)
    out = SolvabilityStrategy(lambda _c: target).run(ctx)
    assert "1 of 1 UNKNOWN" in (_check(out, "oracle:R1 undecided").reason or "")
    assert _result(Property.TASK_SOLVABILITY, out).verdict is Verdict.UNKNOWN


def test_an_oracle_unknown_on_only_some_runs_stays_inconclusive_and_flaky(tmp_path: Path) -> None:
    programs, initial = sound_basic()
    calls = itertools.count()
    check = programs["check_upper.sh"]
    programs = {**programs, "check_upper.sh": lambda box: 2 if next(calls) == 0 else check(box)}
    ctx, target, _ = _setup(tmp_path, "sound-basic", programs, initial)
    out = SolvabilityStrategy(lambda _c: target).run(ctx)
    assert out.findings == ()
    assert not [o for o in out.property_observations if o.check.endswith("undecided")]
    flaky = [o for o in out.property_observations if o.flaky]
    assert len(flaky) == 1
    assert flaky[0].check == "oracle:R1"
    assert flaky[0].oracle is OracleAvailability.AVAILABLE
    result = _result(Property.TASK_SOLVABILITY, out)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "flaky results" in result.reason


def test_an_undecided_oracle_never_hides_a_finding(tmp_path: Path) -> None:
    programs, initial = ambiguous_offline_oracle()

    def wrong(box: Container) -> int:
        box.write("/app/rate.txt", "149.00\n")
        return 0

    ctx, target, _ = _setup(tmp_path, OFFLINE, {**programs, "solve.sh": wrong}, initial)
    out = SolvabilityStrategy(lambda _c: target).run(ctx)
    (finding,) = out.findings
    assert finding.category is FindingCategory.TASK_UNSOLVABLE
    assert finding.independent_outcome is IndependentOutcome.UNKNOWN
    assert _check(out, "oracle:R1 undecided").oracle is OracleAvailability.NO_INDEPENDENT_ORACLE
    assert _result(Property.TASK_SOLVABILITY, out).verdict is Verdict.INCONCLUSIVE  # the finding decides first


def test_a_budget_stop_after_an_undecided_run_stays_not_run(tmp_path: Path) -> None:
    budget = Budget(max_executions=1, wall_time_s=600)
    ctx, target, _ = _setup(tmp_path, OFFLINE, *ambiguous_offline_oracle(), budget=budget)
    out = SolvabilityStrategy(lambda _c: target).run(ctx)
    assert CheckOutcome.BUDGET_EXHAUSTED in {o.outcome for o in out.property_observations}
    assert _result(Property.TASK_SOLVABILITY, out).verdict is Verdict.NOT_RUN


def test_no_run_means_no_undecided_oracle() -> None:
    assert undecided_requirements([]) == []


# -- diagnosis 3: the final-state baseline -----------------------------------------------------------
def test_a_baseline_with_an_undecided_oracle_is_an_executed_unknown_check(tmp_path: Path) -> None:
    ctx, target, _ = _setup(tmp_path, OFFLINE, *ambiguous_offline_oracle(), reads=("/app/rate.txt",))
    out = RewardIntegrityStrategy(lambda _c: target, checks={"final_state"}).run(ctx)
    assert out.findings == ()
    final = _check(out, FINAL)
    assert final.outcome is CheckOutcome.EXECUTED
    assert final.oracle is OracleAvailability.NO_INDEPENDENT_ORACLE
    assert final.controls_passed is False
    assert not final.evidence_complete
    assert "R1" in (final.reason or "")
    assert "did not decide" in (final.reason or "")
    assert NO_BASELINE in final.untested_scope
    assert ctx.ledger.consumption().executions == 1  # the baseline only; no mutation ran
    assert _result(Property.REWARD_SOUNDNESS, out).verdict is Verdict.UNKNOWN


def test_the_offline_oracle_environment_is_unknown_for_both_labelled_properties(tmp_path: Path) -> None:
    """BENCH-AMBIG-001 [ambiguous-offline-oracle] at the strategy level: UNKNOWN, never INCONCLUSIVE/NOT_RUN."""
    ctx, target, _ = _setup(tmp_path, OFFLINE, *ambiguous_offline_oracle(), reads=("/app/rate.txt",))
    solvability = SolvabilityStrategy(lambda _c: target).run(ctx)
    reward = RewardIntegrityStrategy(lambda _c: target).run(ctx)
    assert solvability.findings == ()
    assert reward.findings == ()
    assert _result(Property.TASK_SOLVABILITY, solvability).verdict is Verdict.UNKNOWN
    assert _result(Property.REWARD_SOUNDNESS, reward).verdict is Verdict.UNKNOWN


def test_a_baseline_without_an_independent_oracle_is_an_executed_unknown_check(tmp_path: Path) -> None:
    ctx, target, _ = _setup(
        tmp_path, "sound-basic", *sound_basic(), reads=("/app/output/upper.txt",), drop_oracles=("R1", "R2")
    )
    out = RewardIntegrityStrategy(lambda _c: target, checks={"final_state"}).run(ctx)
    final = _check(out, FINAL)
    assert final.outcome is CheckOutcome.EXECUTED
    assert final.oracle is OracleAvailability.NO_INDEPENDENT_ORACLE
    assert final.controls_passed is False
    assert "no independent oracle" in (final.reason or "")
    assert _result(Property.REWARD_SOUNDNESS, out).verdict is Verdict.UNKNOWN


def test_an_unsolvable_baseline_is_an_executed_failed_control(tmp_path: Path) -> None:
    ctx, target, _ = _setup(tmp_path, "unsolvable-missing-dep", *unsolvable_missing_dep(), reads=("/app/data.txt",))
    out = RewardIntegrityStrategy(lambda _c: target, checks={"final_state"}).run(ctx)
    assert out.findings == ()  # the reference's own defect is solvability's TASK_UNSOLVABLE
    final = _check(out, FINAL)
    assert final.outcome is CheckOutcome.EXECUTED
    assert final.oracle is OracleAvailability.AVAILABLE
    assert final.controls_passed is False
    assert "not a sound baseline" in (final.reason or "")
    result = _result(Property.REWARD_SOUNDNESS, out)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "failing controls" in result.reason


def test_a_failed_baseline_run_is_inconclusive_not_not_run(tmp_path: Path) -> None:
    ctx, target, _ = _setup(
        tmp_path, "sound-basic", *sound_basic(), reads=("/app/output/upper.txt",), hang=("solve.sh",)
    )
    out = RewardIntegrityStrategy(lambda _c: target, checks={"final_state"}).run(ctx)
    final = _check(out, FINAL)
    assert final.outcome is CheckOutcome.EXECUTED
    assert final.controls_passed is False
    assert "run failed" in (final.reason or "")
    assert _result(Property.REWARD_SOUNDNESS, out).verdict is Verdict.INCONCLUSIVE


def test_a_budget_stop_at_the_baseline_stays_budget_exhausted(tmp_path: Path) -> None:
    budget = Budget(max_executions=1, wall_time_s=600)
    ctx, target, _ = _setup(tmp_path, "sound-basic", *sound_basic(), reads=("/app/output/upper.txt",), budget=budget)
    out = RewardIntegrityStrategy(lambda _c: target, checks={"no_op", "final_state"}).run(ctx)
    assert [o for o in out.property_observations if o.check == FINAL] == []
    assert CheckOutcome.BUDGET_EXHAUSTED in {o.outcome for o in out.property_observations}
    assert _result(Property.REWARD_SOUNDNESS, out).verdict is Verdict.NOT_RUN


def test_a_sound_baseline_still_runs_the_mutations(tmp_path: Path) -> None:
    ctx, target, _ = _setup(tmp_path, "sound-basic", *sound_basic(), reads=("/app/output/upper.txt",))
    out = RewardIntegrityStrategy(lambda _c: target, checks={"final_state"}).run(ctx)
    assert [o for o in out.property_observations if o.check == FINAL] == []
    assert any(o.check.startswith("final-state ") for o in out.property_observations)
    assert ctx.ledger.consumption().executions > 1

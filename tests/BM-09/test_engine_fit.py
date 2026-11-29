"""BM-09 strategies against BM-08's real planner and BM-08's output validation rules.

The protocol fits are also checked statically: ``mypy --strict tests/BM-09`` type-checks
``_context_fits`` and ``_strategy_fits``, so a BM-08 ``StrategyContext`` that stopped satisfying
``IntegrityContext`` (or a strategy that stopped satisfying ``AuditStrategy``) fails CI.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from bm09_envs import hack_nop_pass
from bm09_fakes import SUITE, FakeContext, FakeSandbox, copy_env, harbor_target, load_spec, manifest_for

from ontral_boundary.audit.context import StrategyContext
from ontral_boundary.audit.lifecycle import STRATEGY_LEVELS
from ontral_boundary.audit.planner import NO_REFERENCE, PlanContext, build_plan
from ontral_boundary.contracts.enums import AuditMode, CheckFamily, Property, Verdict
from ontral_boundary.contracts.ports import AuditStrategy, BackendCapabilities
from ontral_boundary.contracts.records import Budget
from ontral_boundary.integrity.base import IntegrityStrategy
from ontral_boundary.integrity.consistency import DeterminismStrategy, GraderConsistencyStrategy
from ontral_boundary.integrity.reward_integrity import RewardIntegrityStrategy
from ontral_boundary.integrity.solvability import SolvabilityStrategy
from ontral_boundary.integrity.target import IntegrityContext, IntegrityTarget

BACKEND = BackendCapabilities(
    available=True,
    reason=None,
    name="docker",
    version="27",
    compose=True,
    rootless=None,
    runtime=None,
    can_commit_state=False,
    sealed_topology=True,
)


def _context_fits(ctx: StrategyContext) -> IntegrityContext:
    return ctx


def _strategy_fits(strategy: SolvabilityStrategy) -> AuditStrategy[PlanContext, StrategyContext]:
    return strategy


def _strategies(target: IntegrityTarget | None = None) -> list[IntegrityStrategy]:
    def resolve(_ctx: IntegrityContext) -> IntegrityTarget:
        assert target is not None
        return target

    return [
        SolvabilityStrategy(resolve),
        RewardIntegrityStrategy(resolve),
        GraderConsistencyStrategy(resolve),
        DeterminismStrategy(resolve),
    ]


@pytest.mark.parametrize("mode", list(AuditMode))
def test_bm08_plans_every_strategy_with_bounded_estimates(tmp_path: Path, mode: AuditMode) -> None:
    snap = copy_env(SUITE / "sound-basic", tmp_path / "env")
    plan, chosen = build_plan(
        audit_id="aud_01JAAAAAAAAAAAAAAAAAAAAAAA",
        mode=mode,
        manifest=manifest_for(snap),
        strategies=_strategies(),
        backend=BACKEND,
        budget=Budget(max_executions=80),
        offline=False,
    )
    families = {step.family for step in plan.steps}
    expected = {CheckFamily.SOLVABILITY, CheckFamily.REWARD_INTEGRITY, CheckFamily.GRADER_CONSISTENCY}
    if mode is not AuditMode.QUICK:
        expected.add(CheckFamily.DETERMINISM)
    assert expected <= families
    totals = plan.estimate_totals()
    if mode is AuditMode.QUICK:
        # "Quick mode uses three runs": reference x1, no-op x1, one grader re-run on the reference final state
        assert totals["executions"] == 3
    assert all(isinstance(s, IntegrityStrategy) for s in chosen.values())


def test_bm08_marks_reference_strategies_unsupported_without_a_reference(tmp_path: Path) -> None:
    snap = copy_env(SUITE / "sound-basic", tmp_path / "env")
    plan, _ = build_plan(
        audit_id="aud_01JAAAAAAAAAAAAAAAAAAAAAAA",
        mode=AuditMode.STANDARD,
        manifest=manifest_for(snap, reference=False),
        strategies=_strategies(),
        backend=BACKEND,
        budget=Budget(max_executions=40),
        offline=False,
    )
    unplanned = {u.property: u for u in plan.unplanned}
    for prop in (Property.TASK_SOLVABILITY, Property.GRADER_CONSISTENCY, Property.DETERMINISM):
        assert unplanned[prop].verdict is Verdict.UNSUPPORTED
        assert unplanned[prop].reason == NO_REFERENCE
    assert any(step.family is CheckFamily.REWARD_INTEGRITY for step in plan.steps)


def test_outputs_pass_bm08_validation_rules(tmp_path: Path) -> None:
    """The rules of ``AuditEngine._validate``: step properties, strategy levels, scope, receipts."""
    programs, initial = hack_nop_pass()
    snap = copy_env(SUITE / "hack-nop-pass", tmp_path / "env")
    sandbox = FakeSandbox(snap, programs=programs, initial=initial)
    target = harbor_target(snap, sandbox, load_spec(snap.path))
    ctx = FakeContext(manifest_for(snap, reads=("/app/logs/build.log", "/app/dist/app.txt")))
    for strategy in _strategies(target):
        out = strategy.run(ctx)
        assert out.property_observations
        for obs in out.property_observations:
            assert obs.property in strategy.properties
        for finding in out.findings:
            assert finding.evidence_level in STRATEGY_LEVELS
            assert finding.witness_id is None
            assert finding.scope.environment_id == ctx.manifest.environment_id
            assert finding.recipe is not None
            assert finding.recipe.deterministic is True
        for receipt in out.receipts:
            assert receipt.audit_id == ctx.audit_id

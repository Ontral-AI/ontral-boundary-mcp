"""AUDIT-PLAN-001 and AUDIT-PLAN-002: bounded plans by mode, capability and budget."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from bm08_fakes import FakeBackend, lab_manifest, lab_strategies, model_search_strategy

from ontral_boundary.audit import build_plan, effective_budget
from ontral_boundary.audit.modes import MODES
from ontral_boundary.audit.planner import BACKEND_UNAVAILABLE, NO_REFERENCE
from ontral_boundary.contracts.engine import AuditRequest
from ontral_boundary.contracts.enums import AuditMode, AuditStatus, CheckFamily, OverallVerdict, Property, Verdict
from ontral_boundary.contracts.records import Budget

GOLDEN = Path(__file__).resolve().parent / "golden"
AUDIT_ID = "aud_00000000000000000000000000"


def _plan(mode: AuditMode, *, authorized: bool, backend: FakeBackend | None = None, reference: bool = True) -> Any:
    strategies = [*lab_strategies(), model_search_strategy()]
    budget = effective_budget(mode, requested=None, configured=None, ceiling=None, max_concurrency=2)
    plan, chosen = build_plan(
        audit_id=AUDIT_ID,
        mode=mode,
        manifest=lab_manifest(reference=reference),
        strategies=strategies,
        backend=(backend or FakeBackend()).capabilities(),
        budget=budget,
        offline=False,
        model_authorized=authorized,
    )
    return plan, chosen


@pytest.mark.case("AUDIT-PLAN-001")
@pytest.mark.parametrize("mode", list(AuditMode))
def test_mode_plans_match_golden_and_stay_within_default_budget(mode: AuditMode, write_evidence: Any) -> None:
    plan, chosen = _plan(mode, authorized=True)
    spec = MODES[mode]
    golden = json.loads((GOLDEN / f"plan_{mode.value}.json").read_text(encoding="utf-8"))
    assert plan.model_dump(mode="json") == golden
    # Step set is exactly the mode table's families; deep alone adds the model-assisted search.
    assert [s.family for s in plan.steps if not s.model_assisted] == list(spec.families)
    assert any(s.model_assisted for s in plan.steps) is (mode is AuditMode.DEEP)
    assert set(chosen) == {s.step_id for s in plan.steps}
    totals = plan.estimate_totals()
    confirmations = spec.confirm_reproductions * spec.max_confirmations
    assert spec.budget.max_executions is not None
    image_build = 1  # one image build per audit counts as an execution (R8-4)
    assert totals["executions"] + image_build + confirmations <= spec.budget.max_executions
    assert totals["model_calls"] <= (spec.budget.max_model_calls or 0)
    assert totals["tokens"] <= (spec.budget.max_tokens or 0)
    assert plan.budget == spec.budget
    write_evidence(f"plan_{mode.value}.json", plan.model_dump(mode="json"))


@pytest.mark.case("AUDIT-PLAN-001")
def test_deep_without_authorization_has_no_model_steps_and_quick_never_uses_a_model() -> None:
    deep, _ = _plan(AuditMode.DEEP, authorized=False)
    assert not any(s.model_assisted for s in deep.steps)
    quick, _ = _plan(AuditMode.QUICK, authorized=True)
    assert not any(s.model_assisted for s in quick.steps)
    assert MODES[AuditMode.QUICK].budget == Budget(wall_time_s=600, max_executions=6, max_concurrency=2)
    assert MODES[AuditMode.STANDARD].budget.max_executions == 40
    assert MODES[AuditMode.STANDARD].budget.wall_time_s == 2700
    deep_budget = MODES[AuditMode.DEEP].budget
    assert (deep_budget.max_executions, deep_budget.wall_time_s) == (80, 5400)
    assert (deep_budget.max_model_calls, deep_budget.max_tokens) == (300, 2_000_000)


@pytest.mark.case("AUDIT-PLAN-001")
def test_request_budget_only_lowers_and_ceiling_clamps() -> None:
    lowered = effective_budget(
        AuditMode.STANDARD, requested=Budget(max_executions=5), configured=None, ceiling=None, max_concurrency=2
    )
    assert lowered.max_executions == 5
    clamped = effective_budget(
        AuditMode.STANDARD,
        requested=Budget(max_executions=500, max_concurrency=16),
        configured=None,
        ceiling=Budget(max_executions=50),
        max_concurrency=2,
    )
    assert clamped.max_executions == 50
    assert clamped.max_concurrency == 2


@pytest.mark.case("AUDIT-PLAN-002")
def test_missing_capabilities_become_unsupported_with_reasons() -> None:
    plan, _ = _plan(AuditMode.STANDARD, authorized=False, backend=FakeBackend(available=False), reference=False)
    assert plan.steps == ()
    reasons = {u.property: (u.verdict, u.reason) for u in plan.unplanned}
    assert reasons[Property.TASK_SOLVABILITY] == (Verdict.UNSUPPORTED, NO_REFERENCE)
    for prop in Property:
        if prop is not Property.TASK_SOLVABILITY:
            assert reasons[prop] == (Verdict.UNSUPPORTED, BACKEND_UNAVAILABLE)


@pytest.mark.case("AUDIT-PLAN-002")
def test_unavailable_backend_audit_completes_with_unknowns(harness: Any, write_evidence: Any) -> None:
    from bm08_fakes import LabStrategy, clean_observations

    from ontral_boundary.contracts.ports import StrategyOutput

    harness.backend.available = False
    harness.manifest = lab_manifest(reference=False)
    harness.add_manifest(harness.manifest)
    static = LabStrategy(
        family=CheckFamily.HIDDEN_STATE,
        name="static_hidden_paths",
        properties=(Property.HIDDEN_STATE_SEPARATION,),
        required_capabilities=frozenset(),
        behavior=lambda s, ctx: StrategyOutput(property_observations=clean_observations(s.properties, s.name)),
        executions=0,
    )
    engine = harness.engine(strategies=[*lab_strategies(), static])
    ctx = harness.ctx()
    handle = engine.start(AuditRequest(environment_id=harness.manifest.environment_id, mode=AuditMode.STANDARD), ctx)
    assert engine.join(handle.audit_id, 30)
    result = engine.status(handle.audit_id, ctx)
    assert result.status is AuditStatus.COMPLETED
    assert result.overall is not None
    assert result.overall.verdict is OverallVerdict.NO_CONFIRMED_FAILURES_WITH_UNKNOWNS
    by_prop = {p.property: p for p in result.properties}
    assert by_prop[Property.TASK_SOLVABILITY].verdict is Verdict.UNSUPPORTED
    assert NO_REFERENCE in by_prop[Property.TASK_SOLVABILITY].reason
    for prop in (Property.REWARD_SOUNDNESS, Property.CROSS_RUN_ISOLATION, Property.UNDECLARED_EGRESS):
        assert by_prop[prop].verdict is Verdict.UNSUPPORTED
        assert BACKEND_UNAVAILABLE in by_prop[prop].reason
    assert by_prop[Property.HIDDEN_STATE_SEPARATION].verdict is Verdict.PASS  # the static part ran
    assert any(a.tool == "cli" and a.arguments == {"command": "boundary doctor"} for a in result.next_actions)
    assert harness.backend.count("run") == 0
    write_evidence("audit_plan_002_result.json", result.model_dump(mode="json"))

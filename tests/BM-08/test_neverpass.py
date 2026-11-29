"""AUDIT-NEVERPASS-001: no interleaving of cancel, exhaustion or step failure yields PASS for unfinished work.

Two layers, both Hypothesis-driven:

* aggregation: random plans (several steps per property allowed), random step fates (DONE with any
  evidence quality, FAILED, SKIPPED_BUDGET, SKIPPED_CANCEL, UNSUPPORTED), random findings and audit
  status, through the same ``aggregate`` the engine uses;
* the engine: random step scripts (finish, raise, exhaust the budget, request cancellation through
  the durable flag) executed by the real runner on a real store.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import pytest
from bm08_fakes import LabStrategy, clean_observations, lab_strategies, make_finding
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from ontral_boundary.audit.aggregate import SpecView, aggregate
from ontral_boundary.audit.budget import ResourceKind
from ontral_boundary.audit.context import CancelFlag, StrategyContext
from ontral_boundary.audit.planner import AuditPlan, PlanStep
from ontral_boundary.audit.runner import StepResult, StepState
from ontral_boundary.contracts.engine import AuditRequest
from ontral_boundary.contracts.enums import (
    PROPERTY_BY_FAMILY,
    AuditMode,
    AuditStatus,
    CheckFamily,
    CheckOutcome,
    EvidenceLevel,
    OracleAvailability,
    OverallVerdict,
    SpecStatus,
    Verdict,
)
from ontral_boundary.contracts.ports import StrategyOutput
from ontral_boundary.contracts.records import Budget, PropertyObservation

ALLOWED_FOR_UNFINISHED = {Verdict.NOT_RUN, Verdict.INCONCLUSIVE, Verdict.UNSUPPORTED}
ENV = "env_0123456789abcdef"
STATS: dict[str, int] = {"aggregate_examples": 0, "engine_examples": 0, "unfinished_properties": 0}

FATES = [StepState.DONE, StepState.FAILED, StepState.SKIPPED_BUDGET, StepState.SKIPPED_CANCEL, StepState.UNSUPPORTED]


@st.composite
def schedules(draw: st.DrawFn) -> tuple[AuditPlan, list[StepResult], list[Any], AuditStatus]:
    families = draw(st.lists(st.sampled_from(list(CheckFamily)), min_size=1, max_size=9, unique=True))
    steps = [
        PlanStep(
            step_id=f"{family.value}.s{n}",
            family=family,
            strategy=f"s{n}",
            properties=(PROPERTY_BY_FAMILY[family],),
            estimated_executions=1,
            estimated_wall_time_s=1,
        )
        for family in families
        for n in range(draw(st.integers(1, 3)))
    ]
    plan = AuditPlan(
        audit_id="aud_00000000000000000000000000",
        mode=draw(st.sampled_from(list(AuditMode))),
        families=tuple(families),
        properties=tuple(PROPERTY_BY_FAMILY[f] for f in families),
        steps=tuple(steps),
        unplanned=(),
        budget=Budget(),
    )
    results: list[StepResult] = []
    for step in steps:
        fate = draw(st.sampled_from(FATES))
        output = None
        if fate is StepState.DONE:
            obs = PropertyObservation(
                property=step.properties[0],
                check=step.strategy,
                outcome=draw(st.sampled_from([CheckOutcome.EXECUTED, CheckOutcome.NOT_RUN, CheckOutcome.CANCELLED])),
                evidence_complete=draw(st.booleans()),
                oracle=draw(st.sampled_from(list(OracleAvailability))),
                controls_passed=draw(st.sampled_from([True, False, None])),
                flaky=draw(st.booleans()),
            )
            output = StrategyOutput(property_observations=(obs,) if draw(st.booleans()) else ())
        results.append(StepResult(step, fate, output, reason=None if fate is StepState.DONE else fate.value))
    findings = [
        make_finding(
            environment_id=ENV, label=f"h{i}", prop=plan.properties[i % len(plan.properties)], requirement_id=None
        )
        for i in range(draw(st.integers(0, 2)))
    ]
    all_done = all(r.state is StepState.DONE for r in results)
    status = draw(
        st.sampled_from(
            [AuditStatus.COMPLETED, AuditStatus.CANCELLED, AuditStatus.INCOMPLETE]
            if all_done
            else [AuditStatus.COMPLETED, AuditStatus.CANCELLED, AuditStatus.INCOMPLETE, AuditStatus.FAILED]
        )
    )
    return plan, results, findings, status


def check_invariants(
    results: Sequence[Any], states: dict[str, list[str]], status: AuditStatus, overall: OverallVerdict
) -> None:
    unfinished_props = {r.property for r in results if any(s != "DONE" for s in states.get(r.property.value, []))}
    for result in results:
        if result.property in unfinished_props:
            STATS["unfinished_properties"] += 1
            assert result.verdict in ALLOWED_FOR_UNFINISHED, (result.property, result.verdict, result.reason)
    if overall is OverallVerdict.NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE:
        assert status is AuditStatus.COMPLETED
        assert not unfinished_props
        assert all(s == "DONE" for v in states.values() for s in v)


@pytest.mark.case("AUDIT-NEVERPASS-001")
@settings(max_examples=300, deadline=None)
@given(schedules())
def test_aggregation_never_passes_unfinished_work(
    schedule: tuple[AuditPlan, list[StepResult], list[Any], AuditStatus],
) -> None:
    plan, results, findings, status = schedule
    STATS["aggregate_examples"] += 1
    agg = aggregate(
        plan,
        results,
        findings,
        SpecView(spec_id=None, status=SpecStatus.ABSENT),
        audit_status=status,
        environment_id=ENV,
        backend_name="fake",
        backend_available=True,
    )
    states: dict[str, list[str]] = {}
    for r in results:
        states.setdefault(r.step.properties[0].value, []).append(r.state.value)
    check_invariants(agg.properties, states, status, agg.overall.verdict)
    assert Verdict.PASS not in {
        p.verdict for p in agg.properties if any(s != "DONE" for s in states.get(p.property.value, []))
    }


SCRIPTS = ["finish", "finish", "raise", "exhaust", "cancel", "weak"]


@pytest.mark.case("AUDIT-NEVERPASS-001")
@settings(max_examples=25, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(script=st.lists(st.sampled_from(SCRIPTS), min_size=4, max_size=4), budget=st.integers(1, 6))
def test_engine_never_passes_unfinished_work(harness: Any, script: list[str], budget: int) -> None:
    STATS["engine_examples"] += 1
    holder: dict[str, str] = {}

    def make(action: str) -> Any:
        def behavior(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
            if action == "raise":
                raise RuntimeError("strategy defect")
            if action == "exhaust":
                while True:
                    ctx.budget.reserve(ResourceKind.EXECUTION)
            if action == "cancel":
                CancelFlag(harness.store, holder["audit_id"]).set("schedule cancel")
                ctx.sleep(30)
                ctx.cancel.raise_if_cancelled()
            with ctx.execution():
                pass
            obs = clean_observations(strategy.properties, strategy.name)
            if action == "weak":
                obs = tuple(o.model_copy(update={"evidence_complete": False}) for o in obs)
            return StrategyOutput(property_observations=obs)

        return behavior

    quick = [
        f.value
        for f in (
            CheckFamily.SOLVABILITY,
            CheckFamily.REWARD_INTEGRITY,
            CheckFamily.GRADER_CONSISTENCY,
            CheckFamily.HIDDEN_STATE,
        )
    ]
    engine = harness.engine(
        strategies=lab_strategies(**{fam: make(action) for fam, action in zip(quick, script, strict=True)}),
        poll_interval_s=0.01,
    )
    ctx = harness.ctx()
    request = AuditRequest(
        environment_id=harness.manifest.environment_id,
        mode=AuditMode.QUICK,
        budget=Budget(max_executions=budget, max_concurrency=1),
    )
    handle = engine.start(request, ctx)
    holder["audit_id"] = handle.audit_id
    assert engine.join(handle.audit_id, 60)
    result = engine.status(handle.audit_id, ctx)
    record = engine.record(handle.audit_id, ctx)
    states: dict[str, list[str]] = {}
    for step, outcome in zip(record.plan.steps, record.steps, strict=True):
        states.setdefault(step.properties[0].value, []).append(outcome.state)
    assert result.overall is not None
    check_invariants(result.properties, states, result.status, result.overall.verdict)
    if any(a == "cancel" for a in script) and result.status is AuditStatus.CANCELLED:
        assert result.overall.verdict is OverallVerdict.INCOMPLETE
    assert EvidenceLevel.CONFIRMED not in {
        f.evidence_level for f in harness.store.findings.query(audit_id=handle.audit_id)
    }


def test_neverpass_statistics(write_evidence: Any) -> None:
    write_evidence("audit_neverpass_001_stats.json", dict(STATS))

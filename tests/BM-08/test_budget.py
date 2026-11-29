"""AUDIT-BUDGET-001, AUDIT-BUDGET-002, AUDIT-CONSUMPTION-001 and ledger concurrency regressions."""

from __future__ import annotations

import threading
from typing import Any

import pytest
from bm08_fakes import (
    FakeClock,
    FakeGate,
    FakeProvider,
    LabStrategy,
    clean_observations,
    lab_strategies,
    model_search_strategy,
)

from ontral_boundary.audit import BudgetExhausted, BudgetLedger, ResourceKind
from ontral_boundary.audit.context import StrategyContext, Timeline
from ontral_boundary.contracts.engine import AuditRequest
from ontral_boundary.contracts.enums import AuditMode, AuditStatus, CostStatus, OverallVerdict, Verdict
from ontral_boundary.contracts.ports import StrategyOutput
from ontral_boundary.contracts.records import Budget

THIRTY = {
    "solvability": 6,
    "reward_integrity": 7,
    "grader_consistency": 3,
    "hidden_state": 1,
    "isolation": 3,
    "persistence": 2,
    "egress": 2,
    "reset": 3,
    "determinism": 3,
}


def events(harness: Any, audit_id: str) -> list[dict[str, Any]]:
    return Timeline(harness.store, audit_id).read()


@pytest.mark.case("AUDIT-BUDGET-001")
def test_execution_budget_is_enforced_before_work_starts(harness: Any, write_evidence: Any) -> None:
    strategies = lab_strategies()
    for s in strategies:
        s.executions = THIRTY[s.family.value]
    engine = harness.engine(strategies=strategies)
    ctx = harness.ctx()
    request = AuditRequest(
        environment_id=harness.manifest.environment_id, mode=AuditMode.STANDARD, budget=Budget(max_executions=5)
    )
    handle = engine.start(request, ctx)
    assert engine.join(handle.audit_id, 30)
    result = engine.status(handle.audit_id, ctx)
    stored = harness.store.audits.stored(handle.audit_id)
    record = engine.record(handle.audit_id, ctx)
    assert record.plan.estimate_totals()["executions"] == 30
    assert harness.backend.count("run") == 5  # exactly five executions happened
    budget_events = [e for e in events(harness, handle.audit_id) if e["event"].startswith("budget.")]
    order = [e["event"] for e in budget_events if e["event"] in ("budget.reserved", "budget.refused")]
    assert order.index("budget.refused") == 5  # the sixth reservation is the first refused one
    assert order.count("budget.reserved") == 5
    assert result.status is AuditStatus.INCOMPLETE
    assert stored.terminal_reason == "BUDGET_EXHAUSTED"
    assert result.overall is not None
    assert result.overall.verdict is OverallVerdict.INCOMPLETE
    assert result.consumption is not None
    assert result.consumption.executions == 5
    unrun = [u for u in result.limits.untested if "BUDGET_EXHAUSTED" in u]
    assert unrun, result.limits.untested  # the result lists the checks that did not run
    assert Verdict.PASS not in {p.verdict for p in result.properties if p.untested_scope}
    assert not result.limits.may_claim
    write_evidence("audit_budget_001.json", {"result": result.model_dump(mode="json"), "ledger": budget_events})


@pytest.mark.case("AUDIT-BUDGET-001")
def test_concurrent_reservations_never_exceed_the_limit() -> None:
    ledger = BudgetLedger(Budget(max_executions=10), FakeClock())
    barrier = threading.Barrier(40)
    won: list[int] = []
    lost: list[int] = []
    lock = threading.Lock()

    def take(i: int) -> None:
        barrier.wait(10)
        try:
            ledger.reserve(ResourceKind.EXECUTION)
        except BudgetExhausted:
            with lock:
                lost.append(i)
        else:
            with lock:
                won.append(i)

    threads = [threading.Thread(target=take, args=(i,)) for i in range(40)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert (len(won), len(lost)) == (10, 30)
    assert ledger.exhausted == "BUDGET_EXHAUSTED"


def test_commit_records_failures_and_unknown_cost() -> None:
    ledger = BudgetLedger(Budget(max_executions=2, max_model_calls=1, max_tokens=500), FakeClock())
    reservation = ledger.reserve(ResourceKind.EXECUTION)
    ledger.commit(reservation)  # a failed run still counts
    call = ledger.reserve(ResourceKind.MODEL_CALL, tokens=100)
    ledger.commit(call, tokens=80, cost_reported=False)
    with pytest.raises(BudgetExhausted):
        ledger.reserve(ResourceKind.MODEL_CALL, tokens=10)
    consumption = ledger.consumption()
    assert (consumption.executions, consumption.model_calls, consumption.tokens) == (1, 1, 80)
    assert consumption.cost_status is CostStatus.UNKNOWN
    assert consumption.cost_usd is None


@pytest.mark.case("AUDIT-BUDGET-002")
def test_wall_time_stops_in_flight_steps(harness: Any, fake_clock: FakeClock, write_evidence: Any) -> None:
    entered = [threading.Event() for _ in range(4)]
    order: list[str] = []

    def thirty_seconds(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
        order.append(ctx.step_id)
        entered[len(order) - 1].set()
        if ctx.sleep(30):
            ctx.cancel.raise_if_cancelled()
        return StrategyOutput(property_observations=clean_observations(strategy.properties, strategy.name))

    engine = harness.engine(strategies=lab_strategies(thirty_seconds), clock=fake_clock)
    ctx = harness.ctx()
    request = AuditRequest(
        environment_id=harness.manifest.environment_id,
        mode=AuditMode.QUICK,
        budget=Budget(wall_time_s=40, max_concurrency=1),
    )
    handle = engine.start(request, ctx)
    assert entered[0].wait(10)
    fake_clock.advance(30)  # the first step finishes at t=30
    assert entered[1].wait(10)
    fake_clock.advance(10)  # t=40: wall time spent while the second step is in flight
    assert engine.join(handle.audit_id, 30)
    result = engine.status(handle.audit_id, ctx)
    stored = harness.store.audits.stored(handle.audit_id)
    record = engine.record(handle.audit_id, ctx)
    states = {s.step_id: s.state for s in record.steps}
    assert states[order[0]] == "DONE"
    assert states[order[1]] == "SKIPPED_BUDGET"  # cancelled in flight
    assert set(states.values()) <= {"DONE", "SKIPPED_BUDGET"}
    assert result.status is AuditStatus.INCOMPLETE
    assert stored.terminal_reason == "WALL_TIME"
    assert result.consumption is not None
    assert result.consumption.wall_time_s == 40
    timeline = events(harness, handle.audit_id)
    assert any(e["event"] == "audit.stopping" and e["fields"].get("reason") == "WALL_TIME" for e in timeline)
    assert [p.verdict for p in result.properties].count(Verdict.PASS) == 1  # only the finished step's property
    write_evidence("audit_budget_002.json", {"result": result.model_dump(mode="json"), "timeline": timeline})


@pytest.mark.case("AUDIT-CONSUMPTION-001")
def test_consumption_reports_every_resource_class(harness: Any, fake_clock: FakeClock, write_evidence: Any) -> None:
    provider = FakeProvider()
    search = model_search_strategy()
    base = search.behavior

    def timed(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
        fake_clock.advance(12)  # the fake episode "takes" 12 s on the audit clock
        return base(strategy, ctx)

    search.behavior = timed
    engine = harness.engine(
        strategies=[*lab_strategies(), search], clock=fake_clock, provider=provider, consent=FakeGate(True)
    )
    ctx = harness.ctx(model_audit_enabled=True, model_provider="fake-provider")
    handle = engine.start(AuditRequest(environment_id=harness.manifest.environment_id, mode=AuditMode.DEEP), ctx)
    assert engine.join(handle.audit_id, 30)
    result = engine.status(handle.audit_id, ctx)
    consumption = result.consumption
    assert result.status is AuditStatus.COMPLETED
    assert consumption is not None
    assert consumption.wall_time_s == 12
    assert consumption.executions == 30 + 1  # lab deep estimates (30) + the search episode's run
    assert consumption.model_calls == 3
    assert len(provider.turns) == 3
    assert consumption.tokens == 300
    assert consumption.cost_status is CostStatus.UNKNOWN
    assert consumption.cost_usd is None
    write_evidence("audit_consumption_001.json", result.model_dump(mode="json")["consumption"])

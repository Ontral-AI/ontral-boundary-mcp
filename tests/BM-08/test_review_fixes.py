"""Regressions for review round R8 (each failed on 095c9f9 before its fix; see BM-08_COMPLETION.md).

* R8-1: a step abandoned after cancellation must not reserve budget, call the backend, register a run
  or write the timeline once the audit is terminal; consumption loses nothing.
* R8-2: the engine itself forces offline RunContext/RunOptions (build network denied) even when a
  strategy asks for network.
* R8-4: an image build is reserved against the execution budget and checks the step's cancel token.
* R8-5: a start that fails after the idempotency key would have been reserved leaves no orphaned key.
"""

from __future__ import annotations

import dataclasses
import threading
from dataclasses import dataclass
from typing import Any

import pytest
from bm08_fakes import LabStrategy, clean_observations, lab_strategies

from ontral_boundary.audit.budget import BudgetExhausted, ResourceKind
from ontral_boundary.audit.context import StrategyContext, Timeline
from ontral_boundary.contracts.engine import AuditRequest
from ontral_boundary.contracts.enums import AuditMode, AuditStatus
from ontral_boundary.contracts.errors import BoundaryError
from ontral_boundary.contracts.ports import RunOptions, StrategyOutput
from ontral_boundary.contracts.records import Budget, ResourceLimits


@dataclass
class _Plan:
    build: Any = None


def _join_step_threads(timeout_s: float = 20.0) -> None:
    for thread in threading.enumerate():
        if thread.name.startswith("bm08-step"):
            thread.join(timeout_s)


@pytest.mark.case("CANCEL-001")
def test_abandoned_step_cannot_act_after_the_audit_is_terminal(harness: Any, write_evidence: Any) -> None:
    release = threading.Event()
    entered = threading.Semaphore(0)
    effects: dict[str, list[str]] = {"reserved": [], "refused": [], "backend": [], "backend_refused": []}
    lock = threading.Lock()

    def ignores_cancel(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
        entered.release()
        release.wait(30)  # a stuck strategy that does not look at its token
        try:
            ctx.budget.commit(ctx.budget.reserve(ResourceKind.EXECUTION))
            outcome = "reserved"
        except BoundaryError:
            outcome = "refused"
        backend = ctx.backend
        assert backend is not None
        try:
            backend.run(None, None, _Opts(), ctx.run_context())  # type: ignore[arg-type]
            call = "backend"
        except BoundaryError:
            call = "backend_refused"
        with lock:
            effects[outcome].append(ctx.step_id)
            effects[call].append(ctx.step_id)
        ctx.record("late", note="after terminal")
        return StrategyOutput(property_observations=clean_observations(strategy.properties, strategy.name))

    engine = harness.engine(strategies=lab_strategies(ignores_cancel), grace_s=0.2)
    ctx = harness.ctx()
    handle = engine.start(AuditRequest(environment_id=harness.manifest.environment_id, mode=AuditMode.QUICK), ctx)
    assert entered.acquire(timeout=20)
    assert entered.acquire(timeout=20)
    assert engine.cancel(handle.audit_id, "review R8-1", ctx).status == "CANCELLED"
    terminal = harness.store.audits.get(handle.audit_id)
    runs_at_terminal = len(harness.runs(handle.audit_id))
    calls_at_terminal = harness.backend.count("run")
    release.set()
    _join_step_threads()
    events = Timeline(harness.store, handle.audit_id).read()
    names = [e["event"] for e in events]
    assert names[-1] == "audit.finished", names[names.index("audit.finished") :]
    assert effects["reserved"] == []
    assert len(effects["refused"]) == 2
    assert effects["backend"] == []
    assert len(effects["backend_refused"]) == 2
    assert harness.backend.count("run") == calls_at_terminal
    assert len(harness.runs(handle.audit_id)) == runs_at_terminal
    final = harness.store.audits.get(handle.audit_id)
    assert final == terminal  # terminal record unchanged
    write_evidence("r8_1_abandoned_step.json", {"effects": effects, "last_events": names[-5:]})


def test_closed_ledger_keeps_outstanding_reservations_in_consumption(harness: Any) -> None:
    from ontral_boundary.audit.budget import BudgetLedger
    from ontral_boundary.audit.clock import SystemClock

    ledger = BudgetLedger(Budget(max_executions=5), SystemClock())
    outstanding = ledger.reserve(ResourceKind.EXECUTION)
    ledger.close()
    with pytest.raises(BudgetExhausted):
        ledger.reserve(ResourceKind.EXECUTION)
    ledger.commit(outstanding)  # a late commit after close is already accounted for
    assert ledger.consumption().executions == 1


@pytest.mark.case("AUDIT-OFFLINE-001")
def test_engine_denies_build_network_even_when_a_strategy_asks_for_it(harness: Any, write_evidence: Any) -> None:
    limits = ResourceLimits(memory_mb=256, pids=64, timeout_s=60)

    def wants_network(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
        backend = ctx.backend
        assert backend is not None
        online = dataclasses.replace(ctx.run_context(), offline=False)  # the strategy requests network
        backend.build(_Plan(), None, online)  # type: ignore[arg-type]
        backend.run(None, None, RunOptions(network="internal", limits=limits, offline=False), online)  # type: ignore[arg-type]
        return StrategyOutput(property_observations=clean_observations(strategy.properties, strategy.name))

    engine = harness.engine(strategies=lab_strategies(wants_network))
    ctx = harness.ctx()
    request = AuditRequest(environment_id=harness.manifest.environment_id, mode=AuditMode.QUICK, offline=True)
    handle = engine.start(request, ctx)
    assert engine.join(handle.audit_id, 30)
    assert engine.status(handle.audit_id, ctx).status is AuditStatus.COMPLETED
    calls = harness.backend.calls
    assert [c for c, _ in calls].count("build") == 1  # built once per audit
    assert harness.backend.contexts
    assert all(c.offline for c in harness.backend.contexts)  # RunContext forced offline (build + run)
    run_options = [detail for name, detail in calls if name == "run"]
    assert run_options
    assert all(offline is True for offline in run_options)  # RunOptions forced offline
    write_evidence(
        "r8_2_offline_enforcement.json",
        {"contexts_offline": [c.offline for c in harness.backend.contexts], "run_options_offline": run_options},
    )


@pytest.mark.case("AUDIT-BUDGET-001")
def test_image_build_is_reserved_and_checks_cancel(harness: Any) -> None:
    outcome: dict[str, str] = {}

    def builds_then_cancelled(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
        backend = ctx.backend
        assert backend is not None
        backend.build(_Plan(), None, ctx.run_context())  # type: ignore[arg-type]
        backend.build(_Plan(), None, ctx.run_context())  # type: ignore[arg-type]  # cached: no new execution
        ctx.cancel.cancel("test")
        try:
            backend.build(_Plan(build=None), None, ctx.run_context())  # type: ignore[arg-type]
            outcome["after_cancel"] = "built"
        except BoundaryError as exc:
            outcome["after_cancel"] = exc.code.value
        return StrategyOutput(property_observations=clean_observations(strategy.properties, strategy.name))

    engine = harness.engine(strategies=lab_strategies(**{"solvability": builds_then_cancelled}))
    ctx = harness.ctx()
    request = AuditRequest(
        environment_id=harness.manifest.environment_id, mode=AuditMode.QUICK, budget=Budget(max_concurrency=1)
    )
    handle = engine.start(request, ctx)
    assert engine.join(handle.audit_id, 30)
    result = engine.status(handle.audit_id, ctx)
    assert harness.backend.count("build") == 1
    assert outcome["after_cancel"] == "AUDIT_CANCELLED"
    assert result.consumption is not None
    # 1 build + the other three quick steps' planned executions (1 + 1 + 0)
    assert result.consumption.executions == 1 + 1 + 1 + 0


@pytest.mark.case("AUDIT-IDEM-001")
def test_failed_start_leaves_no_orphaned_idempotency_key(harness: Any) -> None:
    broken = lab_strategies()
    broken[0].family = "not-a-family"  # type: ignore[assignment]  # planning raises
    request = AuditRequest(environment_id=harness.manifest.environment_id, mode=AuditMode.QUICK, idempotency_key="r85")
    ctx = harness.ctx()
    with pytest.raises(BoundaryError):
        harness.engine(strategies=broken).start(request, ctx)
    retry = harness.engine().start(request, ctx)
    assert retry.created is True
    assert harness.store.audits.find(retry.audit_id) is not None
    assert harness.engines[-1].join(retry.audit_id, 30)


class _Opts:
    offline = False

    def model_copy(self, update: dict[str, Any]) -> _Opts:
        return self

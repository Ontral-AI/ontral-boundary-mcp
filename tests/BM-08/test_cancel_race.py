"""CANCEL-001 race: a backend call admitted before the cancel and still in flight at the terminal cleanup.

The fake backend pauses inside ``run`` after the reservation was granted. The audit is cancelled and
finalization (ledger close, ``end_audit``, terminal write, timeline seal) runs to completion; only
then is the paused call released, and it creates its container and returns the handle. The engine
must not leave that container behind, must record the in-flight call as cleanup residue at the
terminal state, and must not write anything after the terminal state. Synchronization is by
events only (no sleeps). Failed on 823ec40 (see ``_ops/logs/BM-08/race/``).
"""

from __future__ import annotations

import threading
from typing import Any

import pytest
from bm08_fakes import FakeBackend, LabStrategy, clean_observations, lab_strategies

from ontral_boundary.audit.budget import BudgetLedger
from ontral_boundary.audit.context import StrategyContext, Timeline
from ontral_boundary.contracts.engine import AuditRequest
from ontral_boundary.contracts.enums import AuditMode, AuditStatus, CheckFamily
from ontral_boundary.contracts.ports import CleanupStatus, RunHandle, StrategyOutput

_WAIT_S = 20.0


class _Opts:
    offline = True

    def model_copy(self, update: dict[str, Any]) -> _Opts:
        return self


class PausingBackend(FakeBackend):
    """Pauses the first ``run`` after admission; records creation, teardown and cleanup in order."""

    def __init__(self) -> None:
        super().__init__()
        self.admitted = threading.Event()
        self.gate = threading.Event()
        self.returned = threading.Event()
        self.order: list[str] = []
        self._paused = False

    def mark(self, event: str) -> None:
        with self.lock:
            self.order.append(event)

    def run(self, plan: Any, image: Any, options: Any, ctx: Any) -> RunHandle:
        with self.lock:
            pause, self._paused = not self._paused, True
        if pause:
            self.mark(f"run.admitted {ctx.run_id}")
            self.admitted.set()
            assert self.gate.wait(_WAIT_S)
        handle = super().run(plan, image, options, ctx)
        self.mark(f"run.created {ctx.run_id}")
        if pause:
            self.returned.set()
        return handle

    def teardown(self, h: RunHandle) -> CleanupStatus:
        status = super().teardown(h)
        self.mark(f"teardown {h.run_id}")
        return status

    def end_audit(self, audit_id: str) -> CleanupStatus:
        status = super().end_audit(audit_id)
        self.mark(f"end_audit removed={status.removed}")
        return status


def _runs_once(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
    """One run; the container is left to the engine's terminal cleanup (``end_audit``)."""
    backend = ctx.backend
    assert backend is not None
    backend.run(None, None, _Opts(), ctx.run_context())  # type: ignore[arg-type]
    return StrategyOutput(property_observations=clean_observations(strategy.properties, strategy.name))


def _quiet(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
    return StrategyOutput(property_observations=clean_observations(strategy.properties, strategy.name))


def _join_step_threads() -> None:
    for thread in threading.enumerate():
        if thread.name.startswith("bm08-step"):
            thread.join(_WAIT_S)


@pytest.mark.case("CANCEL-001")
def test_execution_returning_after_terminal_cleanup_is_torn_down_and_recorded(
    harness: Any, write_evidence: Any
) -> None:
    backend = PausingBackend()
    strategies = lab_strategies(_quiet, **{CheckFamily.SOLVABILITY.value: _runs_once})
    engine = harness.engine(strategies=strategies, backend=backend, grace_s=0.2, cleanup_wait_s=2.0)
    ctx = harness.ctx()
    handle = engine.start(AuditRequest(environment_id=harness.manifest.environment_id, mode=AuditMode.QUICK), ctx)
    assert backend.admitted.wait(_WAIT_S)  # reservation granted, backend call started, now paused

    result = engine.cancel(handle.audit_id, "race repro", ctx)
    backend.mark("cancel.returned")
    assert result.status == "CANCELLED"
    terminal = harness.store.audits.get(handle.audit_id)
    timeline_at_terminal = Timeline(harness.store, handle.audit_id).read()
    runs_at_terminal = len(harness.runs(handle.audit_id))
    assert terminal.status is AuditStatus.CANCELLED
    assert backend.ended == [handle.audit_id]
    assert not backend.returned.is_set()  # the call is still in flight after the terminal cleanup

    backend.gate.set()  # the paused execution now creates its container and returns its handle
    assert backend.returned.wait(_WAIT_S)
    _join_step_threads()
    backend.mark("released.joined")

    order = list(backend.order)
    write_evidence(
        "race_late_execution.json",
        {
            "order": order,
            "active_after": sorted(backend.active),
            "cleanup_residual": list(result.cleanup.residual) if result.cleanup is not None else None,
        },
    )
    end_at = next(i for i, e in enumerate(order) if e.startswith("end_audit"))
    late = [e.split(" ", 1)[1] for e in order[end_at:] if e.startswith("run.created")]
    assert late, order  # the repro really exercised the window: creation after the terminal cleanup
    # (a) nothing the backend created after the cleanup is left alive: it is torn down on return.
    for run_id in late:
        assert f"teardown {run_id}" in order[order.index(f"run.created {run_id}") :], order
    assert backend.active == set(), order
    # (d) cancel returned while the call was in flight, so the residue is recorded at the terminal state.
    assert result.cleanup is not None
    assert {f"in_flight:{run_id}" for run_id in late} <= set(result.cleanup.residual), result.cleanup
    # (b)/(c) nothing is written after the terminal state; the terminal result and consumption stay.
    assert harness.store.audits.get(handle.audit_id) == terminal
    assert len(harness.runs(handle.audit_id)) == runs_at_terminal
    assert Timeline(harness.store, handle.audit_id).read() == timeline_at_terminal
    assert timeline_at_terminal[-1]["event"] == "audit.finished"


@pytest.mark.case("CANCEL-001")
def test_execution_returning_within_the_drain_is_committed_and_cleaned_before_terminal(
    harness: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    draining = threading.Event()
    real_drain = BudgetLedger.drain

    def drain(self: BudgetLedger, timeout_s: float) -> tuple[str, ...]:
        draining.set()
        return real_drain(self, timeout_s)

    monkeypatch.setattr(BudgetLedger, "drain", drain)
    backend = PausingBackend()
    strategies = lab_strategies(_quiet, **{CheckFamily.SOLVABILITY.value: _runs_once})
    engine = harness.engine(strategies=strategies, backend=backend, grace_s=0.2, cleanup_wait_s=10.0)
    ctx = harness.ctx()
    handle = engine.start(AuditRequest(environment_id=harness.manifest.environment_id, mode=AuditMode.QUICK), ctx)
    assert backend.admitted.wait(_WAIT_S)

    def release_once_draining() -> None:
        assert draining.wait(_WAIT_S)  # the step was abandoned; finalization now waits for the call
        backend.gate.set()

    releaser = threading.Thread(target=release_once_draining, daemon=True)
    releaser.start()
    result = engine.cancel(handle.audit_id, "race in time", ctx)
    releaser.join(_WAIT_S)
    _join_step_threads()
    assert result.status == "CANCELLED"
    order = list(backend.order)
    created = next(i for i, e in enumerate(order) if e.startswith("run.created"))
    ended = next(i for i, e in enumerate(order) if e.startswith("end_audit"))
    assert created < ended, order  # the container existed before the terminal cleanup, which removed it
    assert order[ended] == "end_audit removed=1", order
    assert backend.active == set()
    assert result.cleanup is not None
    assert result.cleanup.residual == ()
    names = [e["event"] for e in Timeline(harness.store, handle.audit_id).read()]
    assert "budget.committed" in names[: names.index("audit.finished")]  # actual use committed before terminal
    assert "audit.drain_timeout" not in names
    assert harness.store.audits.get(handle.audit_id).consumption.executions == 1

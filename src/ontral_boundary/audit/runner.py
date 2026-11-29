"""Runner: bounded concurrent workers over the plan's steps, with cancellation and budget stops.

The supervisor loop (the audit's own thread) schedules ready steps up to the concurrency limit,
harvests finished ones and, every ``poll_interval_s`` on the audit clock, polls the durable cancel
flag. It stops scheduling when:

* the audit is cancelled (in-process token or durable flag): in-flight steps are cancelled;
* the wall time is spent: in-flight steps are cancelled (reason WALL_TIME);
* the backend is lost: in-flight steps are cancelled (reason BACKEND_LOST);
* a reservation was refused (BUDGET_EXHAUSTED): in-flight steps finish or hit their own refusal.

In-flight steps get ``grace_s`` clock seconds to stop after a cancel; a step that does not stop is
abandoned and recorded as skipped (its late result is ignored). Steps that never started are
SKIPPED_CANCEL or SKIPPED_BUDGET. Step states: PENDING -> RUNNING -> {DONE, FAILED,
SKIPPED_BUDGET, SKIPPED_CANCEL, UNSUPPORTED}; a step's terminal state is never changed.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Mapping
from concurrent.futures import Future
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Final

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import new_correlation_id
from ontral_boundary.contracts.ports import StrategyOutput

from .budget import BUDGET_EXHAUSTED, WALL_TIME, BudgetExhausted, BudgetLedger
from .clock import Clock
from .context import CancelFlag, StepTracker, StrategyContext, Timeline
from .planner import AuditPlan, PlanStep

CANCELLED: Final = "CANCELLED"
BACKEND_LOST: Final = "BACKEND_LOST"
_LOG = logging.getLogger("ontral_boundary.audit")


class StepState(StrEnum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    DONE = "DONE"
    FAILED = "FAILED"
    SKIPPED_BUDGET = "SKIPPED_BUDGET"
    SKIPPED_CANCEL = "SKIPPED_CANCEL"
    UNSUPPORTED = "UNSUPPORTED"


TERMINAL_STEP_STATES: Final = frozenset(
    {StepState.DONE, StepState.FAILED, StepState.SKIPPED_BUDGET, StepState.SKIPPED_CANCEL, StepState.UNSUPPORTED}
)


@dataclass(frozen=True, slots=True)
class StepResult:
    """How one planned step ended."""

    step: PlanStep
    state: StepState
    output: StrategyOutput | None = None
    reason: str | None = None
    correlation_id: str | None = None
    started: float | None = None
    ended: float | None = None
    executions: int = 0


@dataclass(frozen=True, slots=True)
class RunnerOutcome:
    steps: tuple[StepResult, ...]
    stop: str | None
    """None when every step ran to its own end; else CANCELLED, WALL_TIME, BUDGET_EXHAUSTED or BACKEND_LOST."""


ContextFactory = Callable[[PlanStep, CancelToken, StepTracker], StrategyContext]
Validator = Callable[[PlanStep, Any], StrategyOutput]


def skipped_state(reason: str | None) -> StepState:
    """SKIPPED_BUDGET for budget and wall-time stops, SKIPPED_CANCEL for everything else."""
    return StepState.SKIPPED_BUDGET if reason in (BUDGET_EXHAUSTED, WALL_TIME) else StepState.SKIPPED_CANCEL


@dataclass
class AuditRunner:
    """Run one audit's plan; see the module docstring. ``run`` never raises for a step failure."""

    plan: AuditPlan
    strategies: Mapping[str, Any]
    ledger: BudgetLedger
    clock: Clock
    audit_cancel: CancelToken
    flag: CancelFlag
    timeline: Timeline
    context_factory: ContextFactory
    validate: Validator
    on_step_end: Callable[[StepResult], None]
    concurrency: int = 2
    poll_interval_s: float = 0.25
    grace_s: float = 30.0
    wake: threading.Event = field(default_factory=threading.Event)
    _backend_lost: bool = field(default=False, init=False)

    def run(self) -> RunnerOutcome:
        pending: list[PlanStep] = list(self.plan.steps)
        results: dict[str, StepResult] = {}
        inflight: dict[str, tuple[Future[StepResult], CancelToken, PlanStep]] = {}
        stop: str | None = None
        grace_until: float | None = None
        last_poll = self.clock.monotonic() - self.poll_interval_s
        try:
            while True:
                self.wake.clear()
                now = self.clock.monotonic()
                if now - last_poll >= self.poll_interval_s or self.audit_cancel.cancelled:
                    last_poll = now
                    if not self.audit_cancel.cancelled and self.flag.is_set():
                        reason = self.flag.reason() or "cancel requested"
                        self.audit_cancel.cancel(reason)
                        self.timeline.event("audit.cancel_observed", source="durable_flag", reason=reason)
                for sid, (future, _, step) in list(inflight.items()):
                    if future.done():
                        results[sid] = self._harvest(future, step)
                        del inflight[sid]
                if stop is None:
                    stop = self._stop_reason()
                    if stop in (CANCELLED, WALL_TIME, BACKEND_LOST):
                        for _, token, _ in inflight.values():
                            token.cancel(stop)
                        grace_until = self.clock.monotonic() + self.grace_s
                        self.timeline.event("audit.stopping", reason=stop, in_flight=len(inflight))
                    elif stop is not None:
                        self.timeline.event("audit.stopping", reason=stop, in_flight=len(inflight))
                if stop is None:
                    self._schedule(pending, results, inflight)
                if not inflight and (stop is not None or not pending):
                    break
                if inflight and grace_until is not None and self.clock.monotonic() >= grace_until:
                    for sid, (_, token, step) in list(inflight.items()):
                        results[sid] = StepResult(
                            step, skipped_state(token.reason), reason=f"did not stop within {self.grace_s:g} s"
                        )
                        self.timeline.event("step.abandoned", step_id=sid)
                        self.on_step_end(results[sid])
                    inflight.clear()
                    break
                self.clock.wait(self.wake, self._timeout(stop, grace_until))
            for step in pending:
                state = skipped_state(stop) if stop is not None else StepState.SKIPPED_CANCEL
                results[step.step_id] = StepResult(step, state, reason=stop or "not scheduled")
                self.timeline.event("step.skipped", step_id=step.step_id, state=state.value, reason=stop)
                self.on_step_end(results[step.step_id])
        finally:
            for _, token, _ in inflight.values():  # only abandoned steps can remain here
                token.cancel(stop or CANCELLED)
        return RunnerOutcome(steps=tuple(results[s.step_id] for s in self.plan.steps), stop=stop)

    # -- internals -------------------------------------------------------------------------------
    def _stop_reason(self) -> str | None:
        if self.audit_cancel.cancelled:
            return CANCELLED
        if self._backend_lost:
            return BACKEND_LOST
        if self.ledger.wall_time_spent():
            self.ledger.mark_exhausted(WALL_TIME)
            return WALL_TIME
        return self.ledger.exhausted

    def _timeout(self, stop: str | None, grace_until: float | None) -> float:
        timeout = self.poll_interval_s
        now = self.clock.monotonic()
        deadline = self.ledger.deadline
        if stop is None and deadline is not None:
            timeout = min(timeout, max(0.0, deadline - now))
        if grace_until is not None:
            timeout = min(timeout, max(0.0, grace_until - now))
        return timeout

    def _schedule(
        self,
        pending: list[PlanStep],
        results: dict[str, StepResult],
        inflight: dict[str, tuple[Future[StepResult], CancelToken, PlanStep]],
    ) -> None:
        for step in list(pending):
            if len(inflight) >= self.concurrency:
                return
            deps = [results.get(d) for d in step.depends_on]
            if any(d is None for d in deps):
                continue
            pending.remove(step)
            if any(d is not None and d.state is not StepState.DONE for d in deps):
                results[step.step_id] = StepResult(step, StepState.FAILED, reason="a step it depends on did not finish")
                self.timeline.event("step.ended", step_id=step.step_id, state="FAILED", reason="DEPENDENCY")
                self.on_step_end(results[step.step_id])
                continue
            token = CancelToken()
            future: Future[StepResult] = Future()
            # Wake the supervisor only once the future is done, so a wake is never consumed early.
            future.add_done_callback(lambda _f: self.wake.set())
            # One daemon thread per in-flight step (at most ``concurrency``): an abandoned step that
            # never returns cannot keep the process alive at exit, which a pool's threads would.
            worker = threading.Thread(
                target=self._work, args=(future, step, token), name=f"bm08-step-{step.step_id}"[:60], daemon=True
            )
            inflight[step.step_id] = (future, token, step)
            worker.start()

    def _work(self, future: Future[StepResult], step: PlanStep, token: CancelToken) -> None:
        try:
            result = self._run_step(step, token)
        except BaseException as exc:  # noqa: BLE001 - delivered to the supervisor as a FAILED step
            future.set_exception(exc)
        else:
            future.set_result(result)

    def _harvest(self, future: Future[StepResult], step: PlanStep) -> StepResult:
        try:
            result = future.result()
        except BaseException:  # noqa: BLE001 - _run_step catches everything; this is a backstop
            result = StepResult(step, StepState.FAILED, reason="INTERNAL_ERROR", correlation_id=new_correlation_id())
        self.on_step_end(result)
        return result

    def _run_step(self, step: PlanStep, token: CancelToken) -> StepResult:
        started = self.clock.monotonic()
        tracker = StepTracker()
        self.timeline.event("step.started", step_id=step.step_id, family=step.family.value, strategy=step.strategy)
        state: StepState
        output: StrategyOutput | None = None
        reason: str | None = None
        correlation: str | None = None
        try:
            ctx = self.context_factory(step, token, tracker)
            raw = self.strategies[step.step_id].run(ctx)
        except BudgetExhausted as exc:
            state, reason = StepState.SKIPPED_BUDGET, exc.reason
        except BoundaryError as exc:
            if exc.code is ErrorCode.AUDIT_CANCELLED or token.cancelled:
                state, reason = skipped_state(token.reason), token.reason or "cancelled"
            elif exc.code is ErrorCode.EXECUTION_BACKEND_UNAVAILABLE:
                self._backend_lost = True
                state, reason = StepState.FAILED, BACKEND_LOST
            elif exc.code is ErrorCode.BUDGET_EXHAUSTED:
                state, reason = StepState.SKIPPED_BUDGET, BUDGET_EXHAUSTED
            else:
                state, reason, correlation = StepState.FAILED, exc.code.value, exc.correlation_id
        except Exception as exc:  # noqa: BLE001 - a strategy defect fails its step, never the audit
            correlation = new_correlation_id()
            state, reason = StepState.FAILED, ErrorCode.INTERNAL_ERROR.value
            _LOG.error("bm08 step %s raised %s (correlation %s)", step.step_id, type(exc).__name__, correlation)
        else:
            try:
                output = self.validate(step, raw)
            except Exception:  # noqa: BLE001 - invalid output is never persisted
                state, reason = StepState.FAILED, "INVALID_OUTPUT"
                output = None
            else:
                if tracker.unsupported:
                    state, reason = StepState.UNSUPPORTED, tracker.unsupported[0]
                else:
                    state = StepState.DONE
        ended = self.clock.monotonic()
        self.timeline.event(
            "step.ended",
            step_id=step.step_id,
            state=state.value,
            reason=reason,
            correlation_id=correlation,
            executions=tracker.runs,
        )
        return StepResult(step, state, output, reason, correlation, started, ended, tracker.runs)


__all__ = [
    "BACKEND_LOST",
    "CANCELLED",
    "TERMINAL_STEP_STATES",
    "AuditRunner",
    "RunnerOutcome",
    "StepResult",
    "StepState",
    "skipped_state",
]

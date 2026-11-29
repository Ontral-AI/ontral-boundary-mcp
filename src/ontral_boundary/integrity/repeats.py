"""One set of reference repeats per standard audit, shared by the three reference-repeat checks.

Arch 07 budgets standard mode's "reference x3" once, and gives DETERMINISM no count of its own
("reward and oracle stability across reference repeats"); BM-09's grader-consistency fallback is
"reference repeats" too. So in **standard mode only**, TASK_SOLVABILITY, GRADER_CONSISTENCY (the
fallback for a backend that cannot commit state) and DETERMINISM judge one set of three fresh
reference runs per audit instead of three sets.

:class:`ReferencePool` semantics:

* **Key.** ``(audit ID, environment ID, mode)``. Nothing is shared across audits, environment
  versions or modes. At most 16 audits are remembered (least recently used first out); a later
  asker for a forgotten audit becomes a new producer, which costs runs but never shares wrongly.
* **Producer.** The first strategy step that asks runs the three fresh REFERENCE runs with its own
  plan, its own step seed and its own labels (``reference.N``, ``grader.reference.N`` or
  ``determinism.reference.N``), each reserved through its own ``ctx.execution()``, and publishes
  each run. Its step returns the receipts, so each is recorded exactly once.
* **Consumers.** Every later asker in the same audit waits until the producer is done. The wait
  raises on the consumer's own cancellation, refuses a closed ledger and stops at the ledger's
  wall-time deadline. The consumer then judges the shared runs with the producer's plan and seed,
  since those are what the runs were made with. It reserves nothing, runs nothing and returns no
  receipts.
* **Stops.** When the producer is stopped by the budget or by the wall-time limit, the stop is
  stored. A consumer judges the runs that were published, marks its judgement incomplete and
  raises the same stop as ``BudgetExhausted``, so the base records ``BUDGET_EXHAUSTED`` (never
  PASS).
* **Failures.** Any other producer failure (a crash, a lost backend, a cancellation, a closed
  ledger) marks the entry failed. Consumers then run their own repeats, as without a pool.

Quick mode (one reference run), deep mode (its own runs, "extra seeds") and explicitly configured
repeat counts never use the pool. Neither does the final-state operator baseline: the pack does
not describe sharing it.
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from ontral_boundary.audit.budget import LEDGER_CLOSED, WALL_TIME, BudgetExhausted
from ontral_boundary.contracts.enums import AuditMode
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import RunPlan

from .base import Session
from .classify import RunClass
from .runs import IntegrityRun, RunRequest

POOL_REPEATS: Final = 3
"""Reference repeats per standard audit (arch 07: "reference x3")."""
POOL_CAPACITY: Final = 16
WAIT_POLL_S: Final = 0.05
"""How often a waiting consumer re-checks its cancellation, the ledger and the deadline."""
WALL_TIME_DETAIL: Final = "audit wall-time budget exhausted"


@dataclass(frozen=True)
class PooledRuns:
    """The shared reference repeats as one step sees them.

    ``produced`` is true for the producer, whose step owns the runs' receipts. ``raised`` is the
    exception the step must raise after judging (the producer's own, or a consumer's
    ``BudgetExhausted``). ``stopped`` is true when that exception is a budget or wall-time stop,
    after which the runs are judged as incomplete evidence.
    """

    runs: tuple[IntegrityRun, ...]
    plan: RunPlan
    seed: int
    producer: str
    produced: bool
    raised: BaseException | None = None
    stopped: bool = False


class _Entry:
    def __init__(self, producer: str, plan: RunPlan, seed: int) -> None:
        self.producer = producer
        self.plan = plan
        self.seed = seed
        self.lock = threading.Lock()
        self.runs: list[IntegrityRun] = []
        self.stop: tuple[str, str] | None = None
        self.failed = False
        self.done = threading.Event()

    def snapshot(self) -> tuple[IntegrityRun, ...]:
        with self.lock:
            return tuple(self.runs)


def _wall_time(session: Session, exc: BoundaryError) -> bool:
    """True for BM-08's wall-time stop (a cancel with reason WALL_TIME); a user cancel is not."""
    return exc.code is ErrorCode.AUDIT_CANCELLED and session.ctx.cancel.reason == WALL_TIME


class ReferencePool:
    """A thread-safe registry of each standard audit's shared reference repeats (module docstring)."""

    def __init__(self, capacity: int = POOL_CAPACITY, *, enabled: bool = True) -> None:
        if capacity < 1:
            raise ValueError("a reference pool remembers at least one audit")
        self._capacity = capacity
        self._enabled = enabled
        self._lock = threading.Lock()
        self._entries: OrderedDict[tuple[str, str, str], _Entry] = OrderedDict()

    @classmethod
    def disabled(cls) -> ReferencePool:
        """A pool that never shares: every step runs its own repeats (the behaviour before pooling)."""
        return cls(enabled=False)

    def applies(self, mode: AuditMode) -> bool:
        """True when steps of an audit in ``mode`` share reference repeats (standard mode only)."""
        return self._enabled and AuditMode(mode) is AuditMode.STANDARD

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def reference_runs(self, session: Session, plan: RunPlan, label: str) -> PooledRuns | None:
        """The audit's shared reference repeats, or ``None`` when this step must run its own.

        ``plan`` and ``label`` are used only when this step becomes the producer. Raises
        ``BoundaryError(AUDIT_CANCELLED)`` when a waiting consumer is cancelled, and
        ``BudgetExhausted(LEDGER_CLOSED)`` when the audit ended while it waited.
        """
        ctx = session.ctx
        mode = AuditMode(ctx.mode)
        if not self.applies(mode):
            return None
        key = (ctx.audit_id, ctx.manifest.environment_id, mode.value)
        with self._lock:
            entry = self._entries.get(key)
            producer = entry is None
            if entry is None:
                entry = _Entry(ctx.step_id, plan, ctx.seed)
                self._entries[key] = entry
                while len(self._entries) > self._capacity:
                    self._entries.popitem(last=False)
            else:
                self._entries.move_to_end(key)
        if producer:
            return self._produce(session, entry, label)
        return self._consume(session, entry)

    def _produce(self, session: Session, entry: _Entry, label: str) -> PooledRuns:
        ctx = session.ctx
        ctx.record("reference_pool", role="producer", runs=POOL_REPEATS)
        raised: BaseException | None = None
        stopped = False
        try:
            for index in range(POOL_REPEATS):
                run = session.run(RunRequest(RunClass.REFERENCE, f"{label}.{index + 1}", entry.plan))
                with entry.lock:
                    entry.runs.append(run)
        except BudgetExhausted as exc:
            raised, stopped = exc, exc.reason != LEDGER_CLOSED
            if stopped:
                entry.stop = (exc.reason, exc.detail)
        except BoundaryError as exc:
            raised, stopped = exc, _wall_time(session, exc)
            if stopped:
                entry.stop = (WALL_TIME, WALL_TIME_DETAIL)
        except BaseException as exc:  # noqa: BLE001 - handed back to the step, which raises it after judging
            raised = exc
        finally:
            if raised is not None and not stopped:
                entry.failed = True  # consumers run their own repeats
            entry.done.set()
        runs = entry.snapshot()
        ctx.record("reference_pool", role="producer", state="done", run_ids=_ids(runs), stopped=stopped)
        return PooledRuns(runs, entry.plan, entry.seed, entry.producer, True, raised, stopped)

    def _consume(self, session: Session, entry: _Entry) -> PooledRuns | None:
        ctx = session.ctx
        if not entry.done.is_set():
            ctx.record("reference_pool", role="consumer", state="waiting", producer=entry.producer[:120])
        while not entry.done.wait(WAIT_POLL_S):
            if ctx.cancel.cancelled:
                if ctx.cancel.reason != WALL_TIME:
                    ctx.cancel.raise_if_cancelled()
                cancel = BoundaryError(ErrorCode.AUDIT_CANCELLED, ctx.cancel.reason or WALL_TIME)
                return self._shared(session, entry, cancel)  # BM-08's wall-time stop: judge what was published
            if ctx.budget.closed:
                raise BudgetExhausted(LEDGER_CLOSED, "the audit ended while this step waited for reference runs")
            if ctx.budget.wall_time_spent():
                return self._shared(session, entry, BudgetExhausted(WALL_TIME, WALL_TIME_DETAIL))
        ctx.cancel.raise_if_cancelled()
        if entry.failed:
            ctx.record("reference_pool", role="consumer", state="fallback", producer=entry.producer[:120])
            return None
        stop = BudgetExhausted(*entry.stop) if entry.stop is not None else None
        return self._shared(session, entry, stop)

    @staticmethod
    def _shared(session: Session, entry: _Entry, stop: BoundaryError | None) -> PooledRuns:
        runs = entry.snapshot()
        session.ctx.record(
            "reference_pool",
            role="consumer",
            state="shared",
            producer=entry.producer[:120],
            run_ids=_ids(runs),
            stopped=stop is not None,
        )
        return PooledRuns(runs, entry.plan, entry.seed, entry.producer, False, stop, stop is not None)


def _ids(runs: Sequence[IntegrityRun]) -> str:
    return ",".join(run.run_id for run in runs)[:600]


DEFAULT_POOL: Final = ReferencePool()
"""The process-wide pool the strategies use unless they are given one (keys are per audit)."""


__all__ = ["DEFAULT_POOL", "POOL_CAPACITY", "POOL_REPEATS", "PooledRuns", "ReferencePool"]

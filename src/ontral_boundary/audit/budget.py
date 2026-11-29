"""Budget ledger: reserve before every execution or model call, record actual consumption after.

A reservation is atomic (one lock): the sum of committed and outstanding reservations never
exceeds a limit, so two concurrent reservations can never both take the last unit. A refused
reservation raises :class:`BudgetExhausted` *before* the work starts and marks the ledger
exhausted, which stops the runner from scheduling further steps. Consumption is committed after
the work ends, failures included, and a cost the provider did not report is UNKNOWN, never a
number. Wall time is measured on the audit's clock; a reservation after the wall-time deadline is
refused with reason WALL_TIME.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass
from decimal import Decimal
from enum import StrEnum
from typing import Final

from ontral_boundary.contracts.enums import CostStatus
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import Budget, Consumption

from .clock import Clock

BUDGET_EXHAUSTED: Final = "BUDGET_EXHAUSTED"
WALL_TIME: Final = "WALL_TIME"
LEDGER_CLOSED: Final = "LEDGER_CLOSED"
MAX_LEDGER_ENTRIES: Final = 10_000


class ResourceKind(StrEnum):
    """What a reservation is for."""

    EXECUTION = "execution"
    MODEL_CALL = "model_call"


class BudgetExhausted(BoundaryError):  # noqa: N818 - the name the BM-08 interface table fixes
    """A reservation would exceed a limit (or the wall time is spent); nothing was started."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(ErrorCode.BUDGET_EXHAUSTED, detail)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class Reservation:
    """An outstanding reservation; pass it to :meth:`BudgetLedger.commit` exactly once."""

    reservation_id: int
    kind: ResourceKind
    executions: int
    model_calls: int
    tokens: int
    call: str | None = None
    """The backend call this reservation admits (its run ID), or ``None`` for budget-only work."""


@dataclass(frozen=True, slots=True)
class LedgerEntry:
    """One ledger event, kept for the timeline and the evidence (bounded)."""

    seq: int
    event: str  # "reserved" | "refused" | "committed"
    kind: ResourceKind
    executions: int = 0
    model_calls: int = 0
    tokens: int = 0
    cost_usd: str | None = None
    reason: str | None = None


class BudgetLedger:
    """Thread-safe ledger for one audit.

    ``on_entry`` is called (outside the lock) for every entry so the runner can write the timeline.
    """

    def __init__(self, budget: Budget, clock: Clock, *, on_entry: Callable[[LedgerEntry], None] | None = None) -> None:
        self.budget = budget
        self._clock = clock
        self._lock = threading.Lock()
        self._idle = threading.Condition(self._lock)
        self._started = clock.monotonic()
        self._deadline = self._started + budget.wall_time_s if budget.wall_time_s is not None else None
        self._on_entry = on_entry
        self._seq = 0
        self._next_id = 0
        self._outstanding: dict[int, Reservation] = {}
        self._executions = 0
        self._model_calls = 0
        self._tokens = 0
        self._cost = Decimal(0)
        self._cost_unknown = False
        self._exhausted: str | None = None
        self._frozen_wall: int | None = None
        self._closed = False
        self.entries: list[LedgerEntry] = []

    # -- state -------------------------------------------------------------------------------------
    @property
    def deadline(self) -> float | None:
        """Absolute wall-time deadline on the audit clock, or ``None`` without a wall-time limit."""
        return self._deadline

    @property
    def exhausted(self) -> str | None:
        """``BUDGET_EXHAUSTED`` or ``WALL_TIME`` once a reservation was refused, else ``None``."""
        with self._lock:
            return self._exhausted

    def mark_exhausted(self, reason: str) -> None:
        """Record exhaustion found outside a reservation (the runner's wall-time watch)."""
        with self._lock:
            self._exhausted = self._exhausted or reason

    def wall_time_spent(self) -> bool:
        """True when the wall-time deadline has passed on the audit clock."""
        return self._deadline is not None and self._clock.monotonic() >= self._deadline

    # -- reservations ----------------------------------------------------------------------------
    def reserve(self, kind: ResourceKind, amount: int = 1, *, tokens: int = 0, call: str | None = None) -> Reservation:
        """Reserve ``amount`` executions or model calls (plus ``tokens`` for a model call).

        ``call`` names the backend call the reservation admits; :meth:`drain` waits for such calls.
        Raises :class:`BudgetExhausted` (and marks the ledger exhausted) when the wall time is
        spent or the reservation would push committed plus outstanding use over a limit.
        """
        if amount < 1 or tokens < 0:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a reservation needs a positive amount")
        executions = amount if kind is ResourceKind.EXECUTION else 0
        calls = amount if kind is ResourceKind.MODEL_CALL else 0
        with self._lock:
            if self._closed:
                raise BudgetExhausted(LEDGER_CLOSED, "the audit has ended; no further work may start")
            reason = self._refusal(executions, calls, tokens)
            if reason is not None:
                self._exhausted = self._exhausted or (WALL_TIME if reason == WALL_TIME else BUDGET_EXHAUSTED)
                entry = self._entry("refused", kind, executions, calls, tokens, reason=reason)
                refused: BudgetExhausted | None = BudgetExhausted(
                    WALL_TIME if reason == WALL_TIME else BUDGET_EXHAUSTED,
                    f"budget reservation refused: {reason}",
                )
                reservation = None
            else:
                self._next_id += 1
                reservation = Reservation(self._next_id, kind, executions, calls, tokens, call)
                self._outstanding[reservation.reservation_id] = reservation
                entry = self._entry("reserved", kind, executions, calls, tokens)
                refused = None
        self._emit(entry)
        if refused is not None:
            raise refused
        assert reservation is not None  # noqa: S101 - narrowing only
        return reservation

    def _refusal(self, executions: int, calls: int, tokens: int) -> str | None:
        if self._deadline is not None and self._clock.monotonic() >= self._deadline:
            return WALL_TIME
        if self._exhausted == WALL_TIME:
            return WALL_TIME
        b = self.budget
        pending_exec = sum(r.executions for r in self._outstanding.values())
        pending_calls = sum(r.model_calls for r in self._outstanding.values())
        pending_tokens = sum(r.tokens for r in self._outstanding.values())
        if (
            executions
            and b.max_executions is not None
            and self._executions + pending_exec + executions > b.max_executions
        ):
            return f"max_executions {b.max_executions} reached"
        if calls and b.max_model_calls is not None and self._model_calls + pending_calls + calls > b.max_model_calls:
            return f"max_model_calls {b.max_model_calls} reached"
        if (calls or tokens) and b.max_tokens is not None and self._tokens + pending_tokens + tokens > b.max_tokens:
            return f"max_tokens {b.max_tokens} reached"
        if calls and b.max_cost_usd is not None and self._cost >= Decimal(b.max_cost_usd):
            return f"max_cost_usd {b.max_cost_usd} reached"
        return None

    def commit(
        self,
        reservation: Reservation,
        *,
        executions: int | None = None,
        model_calls: int | None = None,
        tokens: int | None = None,
        cost_usd: str | None = None,
        cost_reported: bool = True,
    ) -> None:
        """Record what the reserved work actually used (defaults: what was reserved).

        Call it after the work ended, also when it failed or was cancelled. A model call with
        ``cost_reported=False`` makes the audit's cost UNKNOWN. A second commit of the same
        reservation is ignored.
        """
        with self._lock:
            if self._outstanding.pop(reservation.reservation_id, None) is None:
                return
            self._idle.notify_all()
            used_exec = reservation.executions if executions is None else max(0, executions)
            used_calls = reservation.model_calls if model_calls is None else max(0, model_calls)
            used_tokens = reservation.tokens if tokens is None else max(0, tokens)
            self._executions += used_exec
            self._model_calls += used_calls
            self._tokens += used_tokens
            if reservation.kind is ResourceKind.MODEL_CALL:
                if cost_usd is not None and cost_reported:
                    self._cost += Decimal(cost_usd)
                else:
                    self._cost_unknown = True
            entry = self._entry(
                "committed",
                reservation.kind,
                used_exec,
                used_calls,
                used_tokens,
                cost=cost_usd if cost_reported else None,
            )
        self._emit(entry)

    # -- results ---------------------------------------------------------------------------------
    @property
    def closed(self) -> bool:
        """True once :meth:`close` ran (the audit reached its terminal state)."""
        with self._lock:
            return self._closed

    def drain(self, timeout_s: float) -> tuple[str, ...]:
        """Wait up to ``timeout_s`` (real time) for admitted backend calls to return (be committed).

        Returns the calls still in flight when the bound passed (empty when all returned), in
        admission order. The engine runs it before :meth:`close`, so work that returned in time is
        committed with its actual use before the terminal state.
        """

        def in_flight() -> tuple[str, ...]:
            return tuple(r.call for r in self._outstanding.values() if r.call is not None)

        with self._idle:
            self._idle.wait_for(lambda: not in_flight(), timeout=max(0.0, timeout_s))
            return in_flight()

    def close(self) -> Consumption:
        """Seal the ledger at the audit's terminal state and return the final consumption.

        Every later reservation is refused (``LEDGER_CLOSED``). Reservations still outstanding are
        counted as consumed in full (the work may have started; a model call's cost becomes UNKNOWN),
        so nothing is lost from the accounting; their later commits are ignored. Idempotent.
        """
        with self._lock:
            if not self._closed:
                self._closed = True
                for reservation in self._outstanding.values():
                    self._executions += reservation.executions
                    self._model_calls += reservation.model_calls
                    self._tokens += reservation.tokens
                    if reservation.kind is ResourceKind.MODEL_CALL:
                        self._cost_unknown = True
                self._outstanding.clear()
                if self._frozen_wall is None:
                    self._frozen_wall = max(0, int(self._clock.monotonic() - self._started))
        return self.consumption()

    def freeze_wall_time(self) -> int:
        """Fix the audit's elapsed wall time (whole seconds on the audit clock) and return it."""
        with self._lock:
            if self._frozen_wall is None:
                self._frozen_wall = max(0, int(self._clock.monotonic() - self._started))
            return self._frozen_wall

    def consumption(self) -> Consumption:
        """Actual consumption so far: wall time, executions, model calls, tokens and cost status."""
        with self._lock:
            wall = self._frozen_wall
            if wall is None:
                wall = max(0, int(self._clock.monotonic() - self._started))
            if self._model_calls == 0 and not self._cost_unknown:
                status, cost = CostStatus.NONE, None
            elif self._cost_unknown:
                status, cost = CostStatus.UNKNOWN, None
            else:
                status, cost = CostStatus.MEASURED, format(self._cost.normalize(), "f")
            return Consumption(
                wall_time_s=wall,
                executions=self._executions,
                model_calls=self._model_calls,
                tokens=self._tokens,
                cost_usd=cost,
                cost_status=status,
            )

    # -- internals -------------------------------------------------------------------------------
    def _entry(
        self,
        event: str,
        kind: ResourceKind,
        executions: int,
        calls: int,
        tokens: int,
        *,
        reason: str | None = None,
        cost: str | None = None,
    ) -> LedgerEntry:
        self._seq += 1
        entry = LedgerEntry(self._seq, event, kind, executions, calls, tokens, cost, reason)
        if len(self.entries) < MAX_LEDGER_ENTRIES:
            self.entries.append(entry)
        return entry

    def _emit(self, entry: LedgerEntry) -> None:
        if self._on_entry is not None:
            self._on_entry(entry)


__all__ = [
    "BUDGET_EXHAUSTED",
    "LEDGER_CLOSED",
    "WALL_TIME",
    "BudgetExhausted",
    "BudgetLedger",
    "LedgerEntry",
    "Reservation",
    "ResourceKind",
]

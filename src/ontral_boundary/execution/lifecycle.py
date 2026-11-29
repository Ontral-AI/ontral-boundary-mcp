"""The run state machine (frozen BM-05 "State" section).

``PLANNED -> BUILDING -> STARTING -> AGENT_PHASE -> VERIFY_PHASE -> COLLECTING -> TEARING_DOWN ->
{DONE, FAILED, TIMED_OUT, CANCELLED}``. Steps may be skipped forward (a run without a build goes
from PLANNED to STARTING; a run whose container exited early goes to COLLECTING), never backward.
Any non-terminal state may move to TEARING_DOWN, and **teardown always runs** before a terminal
state: a cancellation is recorded as ``-> TEARING_DOWN -> CANCELLED``. An illegal transition is a
programming error (``InvalidTransitionError``), never silently accepted.
"""

from __future__ import annotations

from enum import StrEnum, unique
from typing import Final

from ontral_boundary.contracts.enums import ReceiptStatus


@unique
class RunState(StrEnum):
    PLANNED = "PLANNED"
    BUILDING = "BUILDING"
    STARTING = "STARTING"
    AGENT_PHASE = "AGENT_PHASE"
    VERIFY_PHASE = "VERIFY_PHASE"
    COLLECTING = "COLLECTING"
    TEARING_DOWN = "TEARING_DOWN"
    DONE = "DONE"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
    CANCELLED = "CANCELLED"


ORDER: Final = (
    RunState.PLANNED,
    RunState.BUILDING,
    RunState.STARTING,
    RunState.AGENT_PHASE,
    RunState.VERIFY_PHASE,
    RunState.COLLECTING,
    RunState.TEARING_DOWN,
)
TERMINAL: Final = frozenset({RunState.DONE, RunState.FAILED, RunState.TIMED_OUT, RunState.CANCELLED})
RECEIPT_STATUS: Final = {
    RunState.DONE: ReceiptStatus.DONE,
    RunState.FAILED: ReceiptStatus.FAILED,
    RunState.TIMED_OUT: ReceiptStatus.TIMED_OUT,
    RunState.CANCELLED: ReceiptStatus.CANCELLED,
}


class InvalidTransitionError(RuntimeError):
    """A transition the state machine does not allow (a BM-05 bug, never a user error)."""


class RunLifecycle:
    """The state of one run and the history of its transitions."""

    def __init__(self) -> None:
        self._state = RunState.PLANNED
        self._history: list[RunState] = [RunState.PLANNED]

    @property
    def state(self) -> RunState:
        return self._state

    @property
    def history(self) -> tuple[RunState, ...]:
        return tuple(self._history)

    @property
    def terminal(self) -> bool:
        return self._state in TERMINAL

    def move(self, target: RunState) -> None:
        """Advance to ``target`` (forward along the order, or to a terminal state after teardown)."""
        current = self._state
        if current in TERMINAL:
            raise InvalidTransitionError(f"{current} is terminal")
        if target in TERMINAL:
            if current is not RunState.TEARING_DOWN:
                raise InvalidTransitionError("a terminal state is reached only after teardown")
        elif ORDER.index(target) <= ORDER.index(current):
            raise InvalidTransitionError(f"{current} cannot move back to {target}")
        self._state = target
        self._history.append(target)

    def advance(self, target: RunState) -> None:
        """Move forward to the non-terminal ``target`` if it lies ahead; no-op if already there or past."""
        if target in TERMINAL:
            raise InvalidTransitionError("advance() never ends a run; use move() after teardown")
        if self._state in TERMINAL:
            raise InvalidTransitionError(f"{self._state} is terminal")
        if ORDER.index(target) > ORDER.index(self._state):
            self.move(target)

    def receipt_status(self) -> ReceiptStatus:
        if self._state not in TERMINAL:
            raise InvalidTransitionError("a receipt status exists only for a terminal run")
        return RECEIPT_STATUS[self._state]


def phase_state(phase_name: str) -> RunState:
    """VERIFY_PHASE for ``verify``/``verify.*`` phases (BM-04's names), AGENT_PHASE otherwise."""
    return RunState.VERIFY_PHASE if phase_name == "verify" or phase_name.startswith("verify.") else RunState.AGENT_PHASE

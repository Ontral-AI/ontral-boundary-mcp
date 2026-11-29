"""Shutdown semantics: SIGINT/SIGTERM (and stdin close while serving) cancel the audits this process owns.

Process lifecycle: STARTING -> SERVING or RUNNING_COMMAND -> SHUTTING_DOWN -> EXITED.

The first SIGINT or SIGTERM does not raise inside whatever the main thread is doing. It only sets
:attr:`ShutdownController.requested`; the CLI's bounded wait loop checks it between wait slices
(at most :data:`WAIT_SLICE_S` seconds apart) and then calls :meth:`ShutdownController.shutdown`:
every audit this process started and that is not terminal is cancelled through the engine (BM-08
``cancel`` waits up to 30 s, stops the steps, runs the backend's ``end_audit`` cleanup and writes a
CANCELLED record with the partial evidence kept). The command then exits with code 3. A second
signal while shutting down raises ``KeyboardInterrupt`` (the user insists); audits still not
terminal are then left to the next startup's recovery sweep (INCOMPLETE, OWNER_EXITED), never
RUNNING without an owner for longer than one restart.
"""

from __future__ import annotations

import contextlib
import signal
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from types import FrameType
from typing import Any, Final

from ontral_boundary.contracts.engine import CallContext, CancelResult
from ontral_boundary.contracts.errors import BoundaryError

WAIT_SLICE_S: Final = 2.0
SETTLE_S: Final = 90.0
EXIT_INCOMPLETE: Final = 3


@dataclass
class ShutdownReport:
    """What shutdown did: one cancel result per owned audit, and audits whose cancel failed."""

    reason: str
    cancelled: list[CancelResult] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)


def settle_terminal(engine: Any, audit_ids: tuple[str, ...] | list[str], ctx: CallContext) -> list[str]:
    """Wait (at most :data:`SETTLE_S` in total) until each audit is terminal; returns those still not.

    BM-08's ``cancel`` returns ``CANCEL_REQUESTED`` when steps need their grace period to stop; the
    process must not exit (killing the daemon driver threads) before the terminal record is written.
    """
    from ontral_boundary.contracts.enums import TERMINAL_AUDIT_STATUSES  # noqa: PLC0415

    deadline = time.monotonic() + SETTLE_S
    pending: list[str] = []
    for audit_id in audit_ids:
        while True:
            remaining = deadline - time.monotonic()
            try:
                status = engine.audit_wait(audit_id, max(0.0, min(WAIT_SLICE_S, remaining)), ctx).status
            except BoundaryError:
                break
            if status in TERMINAL_AUDIT_STATUSES:
                break
            if remaining <= 0:
                pending.append(audit_id)
                break
    return pending


class ShutdownController:
    """Tracks shutdown requests and cancels the engine's owned audits exactly once."""

    def __init__(self, engine: Any, ctx_factory: Callable[[], CallContext]) -> None:
        self._engine = engine
        self._ctx = ctx_factory
        self._event = threading.Event()
        self._reason = "shutdown requested"
        self._lock = threading.Lock()
        self._report: ShutdownReport | None = None

    @property
    def requested(self) -> bool:
        return self._event.is_set()

    @property
    def reason(self) -> str:
        return self._reason

    def request(self, reason: str) -> None:
        """Ask for shutdown (idempotent; the first reason is kept)."""
        if not self._event.is_set():
            self._reason = reason[:200]
            self._event.set()

    def wait(self, timeout_s: float) -> bool:
        """Sleep up to ``timeout_s`` (clamped to [0, 60]); True when shutdown was requested."""
        return self._event.wait(min(max(timeout_s, 0.0), 60.0))

    def shutdown(self) -> ShutdownReport:
        """Cancel every owned, non-terminal audit (once); later calls return the same report."""
        with self._lock:
            if self._report is not None:
                return self._report
            report = ShutdownReport(reason=self._reason)
            ctx = self._ctx()
            owned = self._engine.owned_running(ctx)
            for audit_id in owned:
                try:
                    report.cancelled.append(self._engine.cancel(audit_id, self._reason, ctx))
                except BoundaryError:
                    report.failed.append(audit_id)
            settle_terminal(self._engine, owned, ctx)
            self._report = report
            return report

    def _handler(self, signum: int, frame: FrameType | None) -> None:
        if self._event.is_set():
            raise KeyboardInterrupt
        name = signal.Signals(signum).name
        self.request(f"interrupted by {name}")

    @contextlib.contextmanager
    def installed(self) -> Iterator[ShutdownController]:
        """Install the SIGINT (and, where it exists, SIGTERM) handlers for the block's duration.

        Only the main thread can install handlers; elsewhere this is a no-op.
        """
        if threading.current_thread() is not threading.main_thread():
            yield self
            return
        previous: dict[int, Any] = {}
        for sig in (signal.SIGINT, getattr(signal, "SIGTERM", None)):
            if sig is None:
                continue
            with contextlib.suppress(ValueError, OSError):
                previous[sig] = signal.signal(sig, self._handler)
        try:
            yield self
        finally:
            for sig, handler in previous.items():
                with contextlib.suppress(ValueError, OSError, TypeError):
                    signal.signal(sig, handler)


__all__ = ["EXIT_INCOMPLETE", "SETTLE_S", "WAIT_SLICE_S", "ShutdownController", "ShutdownReport", "settle_terminal"]

"""The audit clock: monotonic time plus a bounded wait on an event or a cancel token.

Production uses :class:`SystemClock`. Tests inject a fake clock with the same two methods, so
wall-time budgets and step durations are driven by the test instead of by real sleeps.
"""

from __future__ import annotations

import threading
import time
from typing import Protocol, runtime_checkable

from ontral_boundary.contracts.engine import CancelToken

Waitable = threading.Event | CancelToken
MAX_WAIT_S = 3600.0


@runtime_checkable
class Clock(Protocol):
    """Monotonic seconds and a wait that returns early when ``waitable`` is set."""

    def monotonic(self) -> float: ...

    def wait(self, waitable: Waitable, timeout_s: float) -> bool:
        """Wait at most ``timeout_s`` clock seconds; True when ``waitable`` is set."""
        ...


def is_set(waitable: Waitable) -> bool:
    """Whether an event is set or a cancel token is cancelled."""
    return waitable.cancelled if isinstance(waitable, CancelToken) else waitable.is_set()


class SystemClock:
    """Real monotonic time; waits are ``Event.wait`` / ``CancelToken.wait`` (clamped to an hour)."""

    def monotonic(self) -> float:
        return time.monotonic()

    def wait(self, waitable: Waitable, timeout_s: float) -> bool:
        return bool(waitable.wait(min(max(timeout_s, 0.0), MAX_WAIT_S)))


__all__ = ["Clock", "SystemClock", "Waitable", "is_set"]

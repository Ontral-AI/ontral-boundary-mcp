"""Long-audit lifecycle on every host: bounded waits, progress notifications and poll hints.

``boundary_audit``, ``boundary_confirm`` and ``boundary_status`` wait at most ``wait_s`` seconds
(default 25, maximum 110) in short steps of ``ServerSettings.wait_step_s``. Each step calls the
engine's ``audit_wait`` off the event loop, so a host cancellation (stdio
``notifications/cancelled`` or a closed HTTP stream) interrupts the wait within one step. Waiting
never cancels the audit: the handler simply stops waiting and the SDK sends nothing for the
cancelled request. Only ``boundary_cancel`` ends an audit.

Progress notifications are sent only when the request carried a progress token. They carry the
phase name and step counts from the audit timeline (``boundary://audit/{audit_id}/timeline``)
and a strictly increasing ``progress`` value, as the protocol requires.
"""

from __future__ import annotations

import json
import logging
import math
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final

import anyio

from ontral_boundary.contracts.enums import TERMINAL_AUDIT_STATUSES
from ontral_boundary.contracts.errors import BoundaryError, sanitize_text
from ontral_boundary.contracts.records import AuditResult
from ontral_boundary.contracts.redaction import mask_credentials

logger = logging.getLogger("ontral_boundary.mcp_server")

MAX_TIMELINE_PAGES: Final = 20
MAX_TIMELINE_EVENTS: Final = 2000
MAX_PHASE_CHARS: Final = 64
_CURSOR_ALPHABET: Final = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")

WaitStep = Callable[[float], Awaitable[AuditResult]]
"""One engine wait of at most the given seconds (``audit_wait``); ``0`` means no waiting."""
TimelineReader = Callable[[str], Awaitable[str | None]]
"""Reads a timeline resource URI and returns its JSON text, or ``None`` when unavailable."""
ProgressSender = Callable[[float, float | None, str | None], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class TimelineView:
    """What the timeline says about progress: the event count and the latest phase."""

    events: int
    phase: str | None
    step: int | None
    steps: int | None

    def message(self, status: str) -> str:
        parts = [f"status {status}"]
        if self.phase:
            parts.insert(0, f"phase {self.phase}")
        if self.step is not None and self.steps is not None:
            parts.insert(1 if self.phase else 0, f"step {self.step}/{self.steps}")
        return "; ".join(parts)


def _clean_phase(value: object) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    text = mask_credentials("".join(ch if ch.isprintable() else "?" for ch in value)).text
    return sanitize_text(text, MAX_PHASE_CHARS)


def _as_count(value: object) -> int | None:
    if type(value) is int and 0 <= value <= 1_000_000:
        return value
    return None


def parse_timeline_page(text: str) -> tuple[list[Mapping[str, Any]], str | None]:
    """Events and next cursor from one timeline page; tolerant of a bare event list.

    Accepted shapes: ``{"events": [...], "next_cursor": "..."}`` or ``[...]``. Each event is an
    object; ``phase`` (or ``event``), ``step`` and ``steps`` (or ``total``) are read when present.
    Raises ``ValueError`` for invalid JSON and ``TypeError`` for any other shape.
    """
    data = json.loads(text)
    if isinstance(data, list):
        events, cursor = data, None
    elif isinstance(data, dict) and isinstance(data.get("events"), list):
        events = data["events"]
        raw_cursor = data.get("next_cursor")
        cursor = raw_cursor if isinstance(raw_cursor, str) and raw_cursor else None
    else:
        raise TypeError("unrecognized timeline shape")
    return [e for e in events if isinstance(e, Mapping)], cursor


def summarize_timeline(events: list[Mapping[str, Any]]) -> TimelineView:
    """The latest phase and step counts from ``events`` (most recent last)."""
    phase: str | None = None
    step: int | None = None
    steps: int | None = None
    for event in events:
        candidate = _clean_phase(event.get("phase")) or _clean_phase(event.get("event"))
        if candidate is not None:
            phase = candidate
        event_step = _as_count(event.get("step"))
        event_steps = _as_count(event.get("steps")) or _as_count(event.get("total"))
        if event_step is not None:
            step = event_step
        if event_steps is not None:
            steps = event_steps
    return TimelineView(len(events), phase, step, steps)


class ProgressReporter:
    """Emits ``notifications/progress`` for one request, only when the request carried a token."""

    def __init__(self, *, audit_id: str, send: ProgressSender, read_timeline: TimelineReader) -> None:
        self._audit_id = audit_id
        self._send = send
        self._read = read_timeline
        self._last: float | None = None
        self._polls = 0

    async def _timeline(self) -> TimelineView | None:
        events: list[Mapping[str, Any]] = []
        cursor: str | None = None
        base = f"boundary://audit/{self._audit_id}/timeline"
        for _ in range(MAX_TIMELINE_PAGES):
            uri = base if cursor is None else f"{base}?cursor={cursor}"
            text = await self._read(uri)
            if text is None:
                return None
            try:
                page, cursor = parse_timeline_page(text)
            except (ValueError, TypeError):
                return None
            events.extend(page)
            if cursor is None or not set(cursor) <= _CURSOR_ALPHABET or len(events) >= MAX_TIMELINE_EVENTS:
                break
        return summarize_timeline(events[:MAX_TIMELINE_EVENTS])

    async def update(self, result: AuditResult) -> None:
        """Send one notification if progress advanced (the first update always sends)."""
        self._polls += 1
        view = await self._timeline()
        status = result.status.value
        if view is None:
            progress = float(self._polls)
            message = f"status {status}; timeline unavailable"
        else:
            # The timeline only grows, so its event count is a strictly increasing progress value.
            progress = float(view.events)
            message = view.message(status)
        if self._last is not None and progress <= self._last:
            return
        self._last = progress
        await self._send(progress, None, message)


async def bounded_wait(
    *,
    wait_s: float,
    step_s: float,
    first: AuditResult,
    wait_step: WaitStep,
    progress: ProgressReporter | None,
) -> AuditResult:
    """Wait up to ``wait_s`` seconds for ``first``'s audit to finish; return the latest result.

    Returns immediately when ``first`` is terminal or ``wait_s`` is zero. Otherwise calls
    ``wait_step`` with at most ``step_s`` seconds per step until the audit is terminal or the
    deadline passes, emitting progress after each step when ``progress`` is given. The number of
    steps is bounded by ``ceil(wait_s / step_s) + 2``. Cancellation of the surrounding task stops
    the wait (and only the wait). Engine errors propagate as ``BoundaryError``.
    """
    result = first
    if progress is not None:
        await progress.update(result)
    if result.status in TERMINAL_AUDIT_STATUSES or wait_s <= 0:
        return result
    deadline = time.monotonic() + wait_s
    max_steps = math.ceil(wait_s / step_s) + 2
    for _ in range(max_steps):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        chunk = min(step_s, remaining)
        started = time.monotonic()
        result = await wait_step(chunk)
        if progress is not None:
            await progress.update(result)
        if result.status in TERMINAL_AUDIT_STATUSES:
            return result
        spare = chunk - (time.monotonic() - started)
        if spare > 0:
            await anyio.sleep(spare)
    return result


async def guarded(call: Callable[[], Awaitable[str | None]]) -> str | None:
    """Run a best-effort read; any ``BoundaryError`` reads as unavailable (logged at DEBUG)."""
    try:
        return await call()
    except BoundaryError as exc:
        logger.debug("timeline unavailable: %s", exc.code.value)
        return None


__all__ = [
    "ProgressReporter",
    "TimelineView",
    "bounded_wait",
    "guarded",
    "parse_timeline_page",
    "summarize_timeline",
]

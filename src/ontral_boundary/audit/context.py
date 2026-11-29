"""What a strategy run sees: the concrete ``StrategyContextRef`` and its budget-enforcing proxies.

* :class:`StrategyContext` carries the audit and step IDs, mode, manifest, per-step seed, the
  step's cancel token, the budget ledger, the audit clock, the timeline recorder and the
  budgeted backend and model provider (``None`` when not available or not authorized).
* :class:`BudgetedBackend` wraps the injected ``ExecutionBackend``: every ``run`` and
  ``execute`` reserves one execution *before* it starts and commits it after it ends (failures
  included); offline audits force ``RunContext.offline`` and ``RunOptions.offline`` (build
  network denied); images are built once per audit (cached by build inputs); a BM-05
  ``RunOutcome.unsupported_reason`` (for example EXEC-OFFLINE-001's missing local image) is
  recorded so the step becomes UNSUPPORTED instead of a pass or a crash.
* :class:`BudgetedProvider` wraps the injected ``ModelProvider``: every turn reserves one model
  call and its output tokens first and commits actual tokens and the reported cost after
  (an unreported cost makes the audit's cost UNKNOWN).
* :class:`Timeline` appends JSON lines to ``.boundary/logs/<audit_id>.jsonl`` (BM-02
  ``Store.append_log``), serialized by a lock so concurrent steps never interleave writes.
* :class:`CancelFlag` is the durable cancel flag: ``logs/<audit_id>.cancel`` next to the
  timeline, created exclusively and never followed through a link. Any process with the state
  directory can set it; the owning runner polls it.
"""

from __future__ import annotations

import contextlib
import dataclasses
import json
import logging
import os
import re
import stat
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from ontral_boundary.contracts.canonical import canonical_json, digest_bytes
from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import AuditMode, LogLevel
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import (
    BackendCapabilities,
    BuiltImage,
    CleanupStatus,
    CollectedFiles,
    ExecResult,
    Message,
    ModelParams,
    ModelProvider,
    ModelTurn,
    ProviderCapabilities,
    ProviderIdentity,
    RunContext,
    RunHandle,
    RunOptions,
    RunPlan,
    SnapshotRef,
    ToolSpec,
    TurnLimits,
)
from ontral_boundary.contracts.records import EnvironmentManifest, LogRecord
from ontral_boundary.store.db import now_ms
from ontral_boundary.store.models import RunRecord
from ontral_boundary.store.store import Store

from .budget import LEDGER_CLOSED, BudgetExhausted, BudgetLedger, Reservation, ResourceKind
from .clock import Clock, SystemClock

AUDIT_LABEL: Final = "ontral.boundary.audit"
"""Container label key BM-05 puts on every audit resource (recorded on run registrations)."""
_FIELD_MAX: Final = 2000
_RUN_SAFE: Final = re.compile(r"[^A-Za-z0-9_.-]")
_LOG = logging.getLogger("ontral_boundary.audit")


# --------------------------------------------------------------------------------------------
class Timeline:
    """Per-audit JSONL timeline (plan, steps, reservations, commits, cancellations, hand-offs)."""

    def __init__(self, store: Store, audit_id: str) -> None:
        self._store = store
        self.audit_id = audit_id
        self._lock = threading.Lock()
        self.failures = 0
        self.late_events = 0
        self._sealed = False

    def seal(self) -> None:
        """Refuse every later event (the audit is terminal; late writers are only counted)."""
        with self._lock:
            self._sealed = True

    @property
    def path(self) -> Path:
        return self._store.log_path(self.audit_id)

    def event(self, name: str, **fields: str | int | bool | None) -> None:
        """Append one INFO event; values are scalars (strings capped at 2,000 characters)."""
        self.event_at(LogLevel.INFO, name, **fields)

    def event_at(self, log_level: LogLevel, name: str, **fields: str | int | bool | None) -> None:
        """Append one event at ``log_level``; a failing write is counted in ``failures``, never raised."""
        clean = {k[:64]: (v[:_FIELD_MAX] if isinstance(v, str) else v) for k, v in list(fields.items())[:64]}
        try:
            record = LogRecord(
                ts=datetime.now(UTC), level=log_level, event=name, audit_id=self.audit_id, module="BM-08", fields=clean
            )
            with self._lock:
                if self._sealed:
                    self.late_events += 1
                    return
                self._store.append_log(record)
        except (BoundaryError, OSError, ValueError):
            self.failures += 1

    def read(self, max_bytes: int = 4 * 1024 * 1024) -> list[dict[str, Any]]:
        """The recorded events (oldest first), at most ``max_bytes`` of the file."""
        try:
            with open(self.path, "rb") as handle:
                data = handle.read(max_bytes)
        except FileNotFoundError:
            return []
        events: list[dict[str, Any]] = []
        for line in data.splitlines():
            with contextlib.suppress(ValueError):
                events.append(json.loads(line))
        return events


# --------------------------------------------------------------------------------------------
class CancelFlag:
    """The durable cancel flag of one audit (a small JSON file beside its timeline)."""

    def __init__(self, store: Store, audit_id: str) -> None:
        self.path = store.log_path(audit_id).with_suffix(".cancel")

    def set(self, reason: str) -> bool:
        """Create the flag; True when this call created it, False when it already existed.

        Refuses (STORE_INTEGRITY_ERROR) when the path is a link or not a regular file.
        """
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        body = json.dumps({"reason": reason[:280], "at_ms": now_ms()}, ensure_ascii=True).encode("ascii")
        try:
            descriptor = os.open(self.path, flags, 0o600)
        except FileExistsError:
            if not self.is_set():
                raise BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, "the cancel flag is not a regular file") from None
            return False
        try:
            os.write(descriptor, body)
        finally:
            os.close(descriptor)
        return True

    def is_set(self) -> bool:
        """True when the flag exists as a regular file (a link is never followed or trusted)."""
        try:
            info = os.lstat(self.path)
        except FileNotFoundError:
            return False
        return stat.S_ISREG(info.st_mode)

    def reason(self) -> str | None:
        """The recorded reason, or ``None`` when absent or unreadable."""
        if not self.is_set():
            return None
        try:
            with open(self.path, "rb") as handle:
                data = json.loads(handle.read(4096))
        except (OSError, ValueError):
            return "cancel requested"
        value = data.get("reason") if isinstance(data, dict) else None
        return str(value)[:280] if value else "cancel requested"


# --------------------------------------------------------------------------------------------
@dataclasses.dataclass
class StepTracker:
    """What the budgeted proxies observed during one step."""

    unsupported: list[str] = dataclasses.field(default_factory=list)
    runs: int = 0


class BudgetedBackend:
    """``ExecutionBackend`` proxy that reserves executions and enforces the offline rules."""

    def __init__(
        self,
        inner: Any,
        ledger: BudgetLedger,
        *,
        offline: bool,
        tracker: StepTracker,
        images: dict[str, BuiltImage],
        images_lock: threading.Lock,
        cancel: CancelToken,
    ) -> None:
        self._cancel = cancel
        self._inner = inner
        self._ledger = ledger
        self._offline = offline
        self._tracker = tracker
        self._images = images
        self._images_lock = images_lock

    def _ctx(self, ctx: RunContext) -> RunContext:
        return dataclasses.replace(ctx, offline=True) if self._offline and not ctx.offline else ctx

    def _options(self, options: RunOptions) -> RunOptions:
        if self._offline and not options.offline:
            return options.model_copy(update={"offline": True})
        return options

    def capabilities(self) -> BackendCapabilities:
        caps: BackendCapabilities = self._inner.capabilities()
        return caps

    def _reserve(self, call: str) -> Reservation:
        """Check the step's token, reserve one execution, check the token again (refuses after the audit ended).

        The reservation admits the backend call ``call``: the engine's finalization drains admitted
        calls (bounded) before the ledger is closed and the terminal cleanup runs.
        """
        self._cancel.raise_if_cancelled()
        reservation = self._ledger.reserve(ResourceKind.EXECUTION, call=call)
        if self._cancel.cancelled:
            self._ledger.commit(reservation, executions=0)
            self._cancel.raise_if_cancelled()
        return reservation

    def _refuse_late(self, call: str, handle: RunHandle | None) -> None:
        """Raise if the audit ended (ledger closed) while ``call`` was in flight; tear down what it created.

        The engine recorded the call as cleanup residue at the terminal state; here its resources are
        removed immediately and its result is refused, so nothing it returns is written afterwards.
        """
        if not self._ledger.closed:
            return
        state = "none"
        if handle is not None:
            try:
                state = self._inner.teardown(handle).state.value
            except Exception as exc:  # noqa: BLE001 - logged below; the result is refused either way
                state = f"teardown failed: {type(exc).__name__}"
        _LOG.warning("bm08 backend call %s returned after the audit ended; teardown %s", call, state)
        raise BudgetExhausted(LEDGER_CLOSED, "the audit ended while this call was in flight; its result is refused")

    def build(self, plan: RunPlan, snapshot: SnapshotRef, ctx: RunContext) -> BuiltImage:
        """Build once per audit: identical build inputs return the image built earlier.

        A build that actually runs counts as one execution (reserved first, committed after, also
        on failure); a cached image costs nothing. The step's cancel token is checked first.
        """
        self._cancel.raise_if_cancelled()
        key = digest_bytes(canonical_json(plan.build.model_dump(mode="json") if plan.build else {}))
        with self._images_lock:
            cached = self._images.get(key)
            if cached is not None:
                return cached
            call = f"build:{ctx.run_id}"
            reservation = self._reserve(call)
            try:
                image: BuiltImage = self._inner.build(plan, snapshot, self._ctx(ctx))
            finally:
                self._ledger.commit(reservation)
            self._refuse_late(call, None)
            self._images[key] = image
            return image

    def run(self, plan: RunPlan, image: BuiltImage, options: RunOptions, ctx: RunContext) -> RunHandle:
        reservation = self._reserve(ctx.run_id)
        try:
            self._tracker.runs += 1
            handle: RunHandle = self._inner.run(plan, image, self._options(options), self._ctx(ctx))
        finally:
            self._ledger.commit(reservation)
        self._refuse_late(ctx.run_id, handle)
        return handle

    def execute(self, plan: RunPlan, snapshot: SnapshotRef, options: RunOptions, ctx: RunContext, **kwargs: Any) -> Any:
        """BM-05's ``DockerBackend.execute`` under a reservation; maps ``unsupported_reason``."""
        method = getattr(self._inner, "execute", None)
        if method is None:
            raise BoundaryError(ErrorCode.UNSUPPORTED_CAPABILITY, "the backend cannot drive a whole run")
        reservation = self._reserve(ctx.run_id)
        try:
            self._tracker.runs += 1
            outcome = method(plan, snapshot, self._options(options), self._ctx(ctx), **kwargs)
        finally:
            self._ledger.commit(reservation)
        self._refuse_late(ctx.run_id, None)  # ``execute`` tears its own run down before it returns
        reason = getattr(outcome, "unsupported_reason", None)
        if isinstance(reason, str) and reason:
            self._tracker.unsupported.append(reason[:200])
        return outcome

    def exec_in(self, h: RunHandle, service: str, argv: Sequence[str], timeout_s: float) -> ExecResult:
        result: ExecResult = self._inner.exec_in(h, service, argv, timeout_s)
        return result

    def copy_in(self, h: RunHandle, service: str, src: str, dest: str) -> None:
        self._inner.copy_in(h, service, src, dest)

    def copy_out(self, h: RunHandle, service: str, src: str, max_bytes: int) -> CollectedFiles:
        files: CollectedFiles = self._inner.copy_out(h, service, src, max_bytes)
        return files

    def teardown(self, h: RunHandle) -> CleanupStatus:
        status: CleanupStatus = self._inner.teardown(h)
        return status

    def cleanup_by_label(self, selector: Mapping[str, str]) -> CleanupStatus:
        status: CleanupStatus = self._inner.cleanup_by_label(selector)
        return status

    def record_unsupported(self, reason: str) -> None:
        """Let a strategy report an unsupported run outcome it obtained another way."""
        self._tracker.unsupported.append(reason[:200])


class BudgetedProvider:
    """``ModelProvider`` proxy: reserve a call and its output tokens first, commit actual use after."""

    def __init__(self, inner: ModelProvider, ledger: BudgetLedger, cancel: CancelToken) -> None:
        self._inner = inner
        self._ledger = ledger
        self._cancel = cancel

    def describe(self) -> ProviderIdentity:
        return self._inner.describe()

    def capabilities(self) -> ProviderCapabilities:
        return self._inner.capabilities()

    def turn(
        self, messages: Sequence[Message], tools: Sequence[ToolSpec], params: ModelParams, limits: TurnLimits
    ) -> ModelTurn:
        self._cancel.raise_if_cancelled()
        reservation = self._ledger.reserve(ResourceKind.MODEL_CALL, 1, tokens=limits.max_output_tokens)
        try:
            turn = self._inner.turn(messages, tools, params, limits)
        except BaseException:
            self._ledger.commit(reservation, tokens=0, cost_reported=False)
            raise
        used = turn.usage.input_tokens + turn.usage.output_tokens
        self._ledger.commit(reservation, tokens=used, cost_usd=turn.cost_usd, cost_reported=turn.cost_usd is not None)
        return turn


# --------------------------------------------------------------------------------------------
class StrategyContext:
    """The concrete context BM-09/BM-10 strategies and the BM-11 confirmer run with."""

    def __init__(
        self,
        *,
        audit_id: str,
        step_id: str,
        mode: AuditMode,
        manifest: EnvironmentManifest,
        seed: int,
        cancel: CancelToken,
        ledger: BudgetLedger,
        backend: BudgetedBackend | None,
        model: BudgetedProvider | None,
        timeline: Timeline,
        clock: Clock,
        offline: bool,
        register_run: Callable[[RunRecord], None],
        tracker: StepTracker,
    ) -> None:
        self._audit_id = audit_id
        self._step_id = step_id
        self._mode = mode
        self._manifest = manifest
        self._seed = seed
        self._cancel = cancel
        self._ledger = ledger
        self._backend = backend
        self._model = model
        self._timeline = timeline
        self._clock = clock
        self._offline = offline
        self._register_run = register_run
        self._tracker = tracker
        self._runs = 0
        self._lock = threading.Lock()

    # StrategyContextRef / PlanContextRef
    @property
    def cancel(self) -> CancelToken:
        return self._cancel

    @property
    def seed(self) -> int:
        return self._seed

    @property
    def manifest(self) -> EnvironmentManifest:
        return self._manifest

    @property
    def mode(self) -> AuditMode:
        return self._mode

    # extras
    @property
    def audit_id(self) -> str:
        return self._audit_id

    @property
    def step_id(self) -> str:
        return self._step_id

    @property
    def budget(self) -> BudgetLedger:
        return self._ledger

    @property
    def backend(self) -> BudgetedBackend | None:
        return self._backend

    @property
    def model(self) -> BudgetedProvider | None:
        return self._model

    @property
    def offline(self) -> bool:
        return self._offline

    @property
    def clock(self) -> Clock:
        return self._clock

    @property
    def tracker(self) -> StepTracker:
        return self._tracker

    def sleep(self, seconds: float) -> bool:
        """Wait ``seconds`` on the audit clock; True (early) when the step was cancelled."""
        return self._clock.wait(self._cancel, seconds)

    @contextlib.contextmanager
    def execution(self) -> Iterator[None]:
        """Reserve one execution for work the strategy drives itself; commit it when the block ends."""
        self._cancel.raise_if_cancelled()
        reservation = self._ledger.reserve(ResourceKind.EXECUTION)
        try:
            self._tracker.runs += 1
            yield
        finally:
            self._ledger.commit(reservation)

    def run_context(self, *, labels: Mapping[str, str] | None = None) -> RunContext:
        """A fresh ``RunContext`` for one backend run, registered for crash recovery (BM-02 runs)."""
        self._cancel.raise_if_cancelled()  # no run is registered or started for a cancelled step
        with self._lock:
            self._runs += 1
            number = self._runs
        step = _RUN_SAFE.sub("-", self._step_id)[:48]
        run_id = f"run_{self._audit_id}.{step}.{number}"[:100]
        self._register_run(
            RunRecord(
                run_id=run_id,
                audit_id=self._audit_id,
                container_labels=(f"{AUDIT_LABEL}={self._audit_id}",),
                started_ms=now_ms(),
            )
        )
        deadline = self._ledger.deadline if isinstance(self._clock, SystemClock) else None
        return RunContext(
            audit_id=self._audit_id,
            run_id=run_id,
            cancel=self._cancel,
            deadline=deadline,
            offline=self._offline,
            labels=dict(labels or {}),
        )

    def record(self, event: str, **fields: str | int | bool | None) -> None:
        """Add a strategy event to the audit timeline (prefixed ``strategy.``)."""
        safe = re.sub(r"[^a-z0-9_.]", "_", event.lower())[:50] or "event"
        self._timeline.event(f"strategy.{safe}", step_id=self._step_id, **fields)


__all__ = [
    "AUDIT_LABEL",
    "BudgetedBackend",
    "BudgetedProvider",
    "CancelFlag",
    "StepTracker",
    "StrategyContext",
    "Timeline",
]

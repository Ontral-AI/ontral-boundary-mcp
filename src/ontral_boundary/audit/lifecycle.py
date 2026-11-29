"""``AuditEngine``: start, wait, status and cancel an audit; drive it to an immutable terminal state.

``start`` (returns within about a second; the audit runs on its own thread):

1. validates the request; refuses deep mode offline (INVALID_ARGUMENT) or without user-config
   enablement (AUTHORIZATION_REQUIRED) before touching anything;
2. re-verifies the environment identity by full hash through the injected
   :class:`EnvironmentVerifier` (CONFLICT with next action ``boundary_inspect`` if it changed);
3. reads the spec status from the injected :class:`SpecStatusSource` (BM-03), the backend
   capabilities (BM-05) and the effective budget (request over user-config default, clamped to the
   user-config ceiling);
4. for deep mode, checks the requester's consent (:mod:`.authorization`, OCR-BM00-7). When consent
   is required, an idempotent replay (the same key and arguments) is answered first, read-only, with
   the audit it started, so a replay neither re-checks nor consumes a consent;
5. resolves the idempotency key (BM-02 ``idempotency.reserve``: the same key and arguments return
   the same audit ID and start nothing; changed arguments are CONFLICT);
6. plans, consumes the granted recorded consent (``DeepConsentLedger.consume``, right before the
   row is created; ``False`` refuses the start), persists the audit CREATED (BM-02
   ``Store.audits``), binds the handle to the caller and starts the runner. Every step runs before
   any provider call: only the runner's model-assisted steps call the provider.

``wait`` blocks up to ``wait_s`` (at most 110 s) and never cancels; host-side cancellation of the
call (``ctx.cancel``) ends the wait, not the audit. ``status`` is immediate. Both return a poll
hint growing from 2 s to 10 s while the audit runs. ``cancel`` sets the durable flag (any process)
and, in the owning process, the in-process token, then waits up to 30 s for cleanup; it is
idempotent (ALREADY_TERMINAL once terminal; CANCEL_REQUESTED from a process that does not own the
audit). At every terminal state the backend's ``end_audit`` (BM-05) runs before the terminal
record is written, and the full :class:`~.results.AuditRecord` is stored as a retained artifact.
"""

from __future__ import annotations

import contextlib
import functools
import logging
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Concatenate, Final, ParamSpec, Protocol, TypeVar, runtime_checkable

from pydantic import BaseModel, ValidationError

import ontral_boundary
from ontral_boundary.contracts.canonical import canonical_json, digest
from ontral_boundary.contracts.consent import (
    DeepConsentCheck,
    DeepConsentLedger,
    deep_consent_refusal,
    deep_consent_required,
)
from ontral_boundary.contracts.engine import (
    WAIT_MAX_S,
    AuditHandle,
    AuditRequest,
    CallContext,
    CancelCleanup,
    CancelResult,
    CancelToken,
)
from ontral_boundary.contracts.enums import (
    TERMINAL_AUDIT_STATUSES,
    AuditKind,
    AuditMode,
    AuditStatus,
    CleanupState,
    ConfirmationOutcome,
    ControlResult,
    EvidenceLevel,
    LogLevel,
    SpecStatus,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode, invalid_argument_from, wrap_exception
from ontral_boundary.contracts.ids import mint_handle, new_correlation_id
from ontral_boundary.contracts.ports import (
    BackendCapabilities,
    BuiltImage,
    CleanupStatus,
    ConfirmPolicy,
    ModelProvider,
    StrategyOutput,
)
from ontral_boundary.contracts.records import (
    AuditProfile,
    AuditResult,
    BackendIdentity,
    Budget,
    ConfirmationRecord,
    EnvironmentManifest,
    Finding,
    FindingEvent,
    ImageDigest,
    ModelIdentity,
    NextAction,
    Subject,
    SubjectSummary,
    confirmation_predicate_refusal,
)
from ontral_boundary.store.db import Repository
from ontral_boundary.store.handles import principal_key
from ontral_boundary.store.idempotency import IdempotencyRegistry
from ontral_boundary.store.models import IdempotencyRecord, RunRecord
from ontral_boundary.store.recovery import SweepReport, sweep
from ontral_boundary.store.store import Store

from .aggregate import UNCONFIRMED, SpecView, aggregate
from .authorization import (
    RACED_CONSENT,
    ConsentGate,
    ConsentSubjects,
    check_enabled,
    deep_model,
    refuse_offline_deep,
    require_deep_consent,
)
from .budget import BudgetExhausted, BudgetLedger, LedgerEntry
from .clock import Clock, SystemClock
from .context import (
    AUDIT_LABEL,
    BudgetedBackend,
    BudgetedProvider,
    CancelFlag,
    StepTracker,
    StrategyContext,
    Timeline,
)
from .modes import effective_budget
from .planner import AuditPlan, PlanStep, build_plan
from .results import (
    AuditRecord,
    ConfirmationHandoff,
    StepOutcome,
    poll_hint,
    running_result,
    terminal_result,
)
from .runner import CANCELLED, AuditRunner, StepResult, StepState
from .selection import ConfirmationQueue

_LOG = logging.getLogger("ontral_boundary.audit")
STRATEGY_LEVELS: Final = frozenset({EvidenceLevel.OBSERVATION, EvidenceLevel.SUSPICION, EvidenceLevel.REPRODUCED})
CLEANUP_WAIT_S: Final = 30.0
DRAIN_SHARE: Final = 0.5
"""Share of the cleanup budget left after the runner's grace that finalization waits for admitted backend calls."""
IDEMPOTENT_ROW_WAIT_S: Final = 5.0
RECORD_NAME: Final = "audit_record.json"
CONFIRMATION_LIMIT: Final = "CONFIRMATION_LIMIT"
PREDICATE_GATE: Final = "predicate gate"
"""Prefix of a hand-off's ``reason`` when the predicate gate refused its record (no outcome is reported)."""
ORPHANED_KEY: Final = (
    "this idempotency key was reserved by a start that never created its audit (its consent was used by another "
    "start, or the audit could not be written); nothing runs under this key: start again with a new idempotency_key"
)
"""CONFLICT detail for a same-key retry whose reserved audit does not exist (no phantom handle)."""
"""Why a finding was not handed off when the automatic-confirmation limit (``max_confirmations``) was reached."""
_LEVEL_FOR: Final = {
    ConfirmationOutcome.CONFIRMED: EvidenceLevel.CONFIRMED,
    ConfirmationOutcome.NOT_REPRODUCED: EvidenceLevel.NOT_REPRODUCED,
    ConfirmationOutcome.INCONCLUSIVE: EvidenceLevel.INCONCLUSIVE,
    ConfirmationOutcome.UNSUPPORTED: EvidenceLevel.UNSUPPORTED,
}


def _level_after(record: ConfirmationRecord, finding: Finding) -> EvidenceLevel | None:
    """The finding's level after ``record``, from the record's fields alone; ``None`` keeps it (OCR-BM11-2).

    ``ConfirmationRecord`` has no level field, so the INCONCLUSIVE rows are mapped only where the
    record determines BM-11's ``rules.decide`` level, given BM-11's invariant that an execution
    failure is recorded only for an attempt that did not reproduce:

    * reproduced == attempted >= 1: INCONCLUSIVE if a control FAILED (CONTROL_FAILED), else
      REPRODUCED (reproduced in all N but blocked: no oracle, not approved, a control not run);
    * attempted == 0: unchanged (NO_ATTEMPTS);
    * reproduced == 0 with controls that all PASSED: unchanged (only EXECUTION_FAILED gives this);
    * any other INCONCLUSIVE record stays INCONCLUSIVE, as before. BM-11's level is ambiguous there:
      {unchanged, INCONCLUSIVE} (a control failed or did not run, or an execution failure) or
      {unchanged, REPRODUCED} (flaky, or an execution failure), where INCONCLUSIVE matches neither.
      111 such record patterns with up to 3 controls (a reward confirmation records 3).

    CONFIRMED, NOT_REPRODUCED and UNSUPPORTED keep their one-to-one levels, and an already CONFIRMED
    finding is never lowered (as in BM-11's ``_finding_after``).
    """
    level: EvidenceLevel | None = _LEVEL_FOR[record.outcome]
    if record.outcome is ConfirmationOutcome.INCONCLUSIVE:
        reps = record.reproductions
        results = [c.result for c in record.controls]
        if reps.attempted == 0:
            level = None
        elif reps.reproduced == reps.attempted:
            level = EvidenceLevel.INCONCLUSIVE if ControlResult.FAILED in results else EvidenceLevel.REPRODUCED
        elif reps.reproduced == 0 and results and all(r is ControlResult.PASSED for r in results):
            level = None
    if finding.evidence_level is EvidenceLevel.CONFIRMED and level is not EvidenceLevel.CONFIRMED:
        return None
    return level


# --------------------------------------------------------------------------------------------
# Ports BM-08 consumes (implemented by BM-06/BM-03 objects and composed by BM-15)
# --------------------------------------------------------------------------------------------
@runtime_checkable
class EnvironmentVerifier(Protocol):
    """Re-verifies an inspected environment by full hash at audit start."""

    def verify(self, environment_id: str, ctx: CallContext) -> EnvironmentManifest:
        """The current manifest; CONFLICT if the tree no longer has ``environment_id``; NOT_FOUND if never inspected."""
        ...


@runtime_checkable
class SpecStatusSource(Protocol):
    """BM-03's ``SpecService.status_report``."""

    def status_report(self, spec_id: str, manifest: EnvironmentManifest, *, path: str | None = None) -> Any: ...


class InspectionVerifier:
    """:class:`EnvironmentVerifier` over BM-06: re-inspect the environment's path without the stat cache.

    ``locate`` maps an environment ID to the path it was inspected from (the composition root
    keeps that mapping; the manifest does not carry a path). ``inspection`` must be an
    ``InspectionService`` built with ``use_stat_cache=False`` so every file is re-hashed.
    """

    def __init__(self, inspection: Any, locate: Callable[[str], str]) -> None:
        self._inspection = inspection
        self._locate = locate

    def verify(self, environment_id: str, ctx: CallContext) -> EnvironmentManifest:
        self._inspection.get(environment_id, ctx)
        report = self._inspection.inspect_report(self._locate(environment_id), ctx=ctx)
        if report.result.environment_id != environment_id:
            raise BoundaryError(
                ErrorCode.CONFLICT,
                f"the environment changed since {environment_id} was inspected (now {report.result.environment_id})",
                next_actions=(inspect_action(),),
            )
        manifest: EnvironmentManifest = report.manifest
        return manifest


def inspect_action() -> NextAction:
    return NextAction(tool="boundary_inspect", why="the environment changed since inspection; inspect it again")


def _status_action(audit_id: str) -> NextAction:
    return NextAction(tool="boundary_status", arguments={"audit_id": audit_id, "wait_s": 25}, why="poll the audit")


# --------------------------------------------------------------------------------------------
@dataclass
class _Live:
    """In-process state of an audit this engine owns."""

    audit_id: str
    token: CancelToken
    done: threading.Event = field(default_factory=threading.Event)
    wake: threading.Event = field(default_factory=threading.Event)
    timeline: Timeline | None = None
    cleanup: CleanupStatus | None = None
    completed_steps: int = 0
    thread: threading.Thread | None = None


@dataclass
class _Audit:
    """Everything the driver thread needs (built by ``start``)."""

    audit_id: str
    request: AuditRequest
    request_digest: str
    manifest: EnvironmentManifest
    plan: AuditPlan
    strategies: dict[str, Any]
    spec: SpecView
    spec_report: Any
    backend_caps: BackendCapabilities | None
    budget: Budget
    offline: bool
    seed: int
    model: ModelIdentity | None
    profile: AuditProfile
    summary: SubjectSummary
    images: dict[str, BuiltImage] = field(default_factory=dict)
    images_lock: threading.Lock = field(default_factory=threading.Lock)
    findings: dict[str, Finding] = field(default_factory=dict)
    handoffs: list[ConfirmationHandoff] = field(default_factory=list)


_P = ParamSpec("_P")
_R = TypeVar("_R")


def _in_session(method: Callable[Concatenate[AuditEngine, _P], _R]) -> Callable[Concatenate[AuditEngine, _P], _R]:
    """Run a public engine method inside a store session of the calling thread."""

    @functools.wraps(method)
    def wrapper(self: AuditEngine, /, *args: _P.args, **kwargs: _P.kwargs) -> _R:
        with self._session():
            return method(self, *args, **kwargs)

    return wrapper


class AuditEngine:
    """The audit lifecycle over injected collaborators (see the module docstring).

    Deep-mode requester consent (OCR-BM00-7) uses three injected collaborators, all optional:
    ``consent_subjects`` (the composition's one consent-subject resolution, BM-15's
    ``DeepConsentSubjects``), ``consent_ledger`` (BM-00's ``DeepConsentLedger`` port) and
    ``consent_clock`` (epoch seconds, ``time.time`` by default; the clock the consent was dated by).
    Without ``consent_subjects`` and ``consent_ledger`` no recorded consent is ever read, so a
    remote principal's deep audit is always refused; ``consent`` (the CLI's TTY gate) remains an
    alternative for local principals only.

    Every public method raises only ``BoundaryError``.
    """

    def __init__(
        self,
        *,
        store_factory: Callable[[], Store],
        verifier: EnvironmentVerifier,
        store: Store | None = None,
        strategies: Sequence[Any] = (),
        specs: SpecStatusSource | None = None,
        backend: Any | None = None,
        confirmer: Any | None = None,
        provider: ModelProvider | None = None,
        consent: ConsentGate | None = None,
        consent_subjects: ConsentSubjects | None = None,
        consent_ledger: DeepConsentLedger | None = None,
        consent_clock: Callable[[], float] | None = None,
        clock: Clock | None = None,
        poll_interval_s: float = 0.25,
        cleanup_wait_s: float = CLEANUP_WAIT_S,
        grace_s: float = CLEANUP_WAIT_S,
        drain_s: float | None = None,
        boundary_version: str = ontral_boundary.__version__,
    ) -> None:
        self._factory = store_factory
        self._local = threading.local()
        self._owner = store
        self._owner_thread = threading.get_ident()
        self._verifier = verifier
        self._strategies = tuple(strategies)
        self._specs = specs
        self._backend = backend
        self._confirmer = confirmer
        self._provider = provider
        self._consent = consent
        self._consent_subjects = consent_subjects
        self._consent_ledger = consent_ledger
        self._consent_clock = consent_clock or time.time
        self._clock = clock or SystemClock()
        self._poll_s = poll_interval_s
        self._cleanup_wait_s = min(cleanup_wait_s, CLEANUP_WAIT_S)
        self._grace_s = grace_s
        # Finalization waits this long for admitted backend calls before the ledger closes and the
        # terminal cleanup runs; by default half of what the cancel cleanup budget leaves after the
        # runner's grace (0 with the defaults), so cleanup and the terminal write still fit in it.
        default_drain = max(0.0, self._cleanup_wait_s - grace_s) * DRAIN_SHARE
        self._drain_s = default_drain if drain_s is None else max(0.0, min(drain_s, self._cleanup_wait_s))
        self._version = boundary_version
        self._lock = threading.Lock()
        self._live: dict[str, _Live] = {}
        self._polls: dict[str, int] = {}

    # ------------------------------------------------------------------ stores
    @contextlib.contextmanager
    def _session(self) -> Iterator[Store]:
        """This thread's store for the duration of a call (BM-02 connections are per thread).

        The store passed to the constructor serves its own thread; every other thread opens a
        connection through ``store_factory`` for the outermost call and closes it afterwards.
        """
        current: Store | None = getattr(self._local, "store", None)
        if current is not None:
            yield current
            return
        if self._owner is not None and threading.get_ident() == self._owner_thread:
            self._local.store = self._owner
            try:
                yield self._owner
            finally:
                self._local.store = None
            return
        store = self._factory()
        self._local.store = store
        try:
            yield store
        finally:
            self._local.store = None
            store.close()

    def _store(self) -> Store:
        store: Store | None = getattr(self._local, "store", None)
        if store is None:
            raise BoundaryError(ErrorCode.INTERNAL_ERROR, "store used outside an engine session")
        return store

    def _register_run(self, record: RunRecord) -> None:
        """Register a run from a worker thread through a short-lived store connection."""
        store = self._factory()
        try:
            store.runs.put(record)
        finally:
            store.close()

    def close(self, timeout_s: float = 30.0) -> None:
        """Wait up to ``timeout_s`` for this engine's in-process audits to end; never cancels them."""
        for live in list(self._live.values()):
            live.done.wait(timeout_s)

    # ------------------------------------------------------------------ public API
    @_in_session
    def start(self, req: AuditRequest | dict[str, Any], ctx: CallContext) -> AuditHandle:
        """Start an audit (see the module docstring); returns its handle quickly."""
        try:
            return self._start(req, ctx)
        except BoundaryError:
            raise
        except Exception as exc:
            raise wrap_exception(exc) from exc

    @_in_session
    def status(self, audit_id: str, ctx: CallContext) -> AuditResult:
        """The current result, without waiting and without side effects other than the poll hint."""
        try:
            self._store().handles.check_access(ctx.principal, audit_id)
            result = self._store().audits.get(audit_id)
        except BoundaryError:
            raise
        except Exception as exc:
            raise wrap_exception(exc) from exc
        if result.status in TERMINAL_AUDIT_STATUSES:
            return result
        with self._lock:
            polls = self._polls.get(audit_id, 0)
            self._polls[audit_id] = polls + 1
        return result.model_copy(update={"poll_after_ms": poll_hint(polls)})

    @_in_session
    def wait(self, audit_id: str, wait_s: float, ctx: CallContext) -> AuditResult:
        """Block up to ``wait_s`` (clamped to 0..110) or until terminal; never cancels the audit."""
        self.status(audit_id, ctx)  # access check before blocking
        budget_s = min(max(float(wait_s), 0.0), float(WAIT_MAX_S))
        remaining = ctx.remaining_s()
        if remaining is not None:
            budget_s = min(budget_s, remaining)
        live = self._live.get(audit_id)
        waited = 0.0
        while waited < budget_s and not ctx.cancel.cancelled:
            step = min(0.25, budget_s - waited)
            if live is not None:
                if live.done.wait(step):
                    break
            else:
                if self._store().audits.get(audit_id).status in TERMINAL_AUDIT_STATUSES:
                    break
                ctx.cancel.wait(step)
            waited += step
        return self.status(audit_id, ctx)

    @_in_session
    def cancel(self, audit_id: str, reason: str | None, ctx: CallContext) -> CancelResult:
        """Request cancellation through the durable flag and the in-process token (idempotent)."""
        try:
            return self._cancel(audit_id, reason or "cancelled by the user", ctx)
        except BoundaryError:
            raise
        except Exception as exc:
            raise wrap_exception(exc) from exc

    @_in_session
    def record(self, audit_id: str, ctx: CallContext) -> AuditRecord:
        """The full audit record written at the terminal state (NOT_FOUND before then)."""
        self._store().handles.check_access(ctx.principal, audit_id)
        rows = self._store().artifacts.query(audit_id=audit_id, kind="evidence")
        for row in rows:
            if row.artifact.name == RECORD_NAME:
                data = self._store().cas.read(row.artifact.sha256, expected_size=row.artifact.bytes)
                return AuditRecord.model_validate_json(data)
        raise BoundaryError(ErrorCode.NOT_FOUND, "no full record for this audit yet")

    @_in_session
    def timeline_path(self, audit_id: str) -> str:
        """Path of the audit's JSONL timeline (``boundary://audit/{audit_id}/timeline``)."""
        return str(self._store().log_path(audit_id))

    @_in_session
    def recover(self) -> SweepReport:
        """Startup recovery: audits whose owner exited become INCOMPLETE (OWNER_EXITED, BM-02 sweep);
        their recorded container labels are then swept through the backend's ``cleanup_by_label``."""
        report = sweep(self._store())
        if self._backend is not None:
            for swept in report.swept:
                try:
                    self._backend.cleanup_by_label({AUDIT_LABEL: swept.audit_id})
                except Exception:  # noqa: BLE001 - recovery reports, it never raises for one audit
                    _LOG.warning("bm08 recovery cleanup failed for %s", swept.audit_id)
        return report

    def join(self, audit_id: str, timeout_s: float) -> bool:
        """Wait (in-process only) until the audit's driver thread has finished; True when it has."""
        live = self._live.get(audit_id)
        return True if live is None else live.done.wait(timeout_s)

    # ------------------------------------------------------------------ start
    def _start(self, req: AuditRequest | dict[str, Any], ctx: CallContext) -> AuditHandle:
        try:
            request = AuditRequest.model_validate(req.model_dump(mode="json") if isinstance(req, BaseModel) else req)
        except ValidationError as exc:
            raise invalid_argument_from(exc, what="audit arguments") from None
        authority = ctx.authority
        offline = request.offline or authority.offline
        if request.mode is AuditMode.DEEP:
            if offline:
                raise refuse_offline_deep()
            check_enabled(authority, self._provider)
        request_digest = digest(request.model_dump(mode="json", exclude={"wait_s", "idempotency_key"}))
        try:
            manifest = self._verifier.verify(request.environment_id, ctx)
        except BoundaryError as exc:
            if exc.code is ErrorCode.CONFLICT:
                raise BoundaryError(ErrorCode.CONFLICT, exc.detail, next_actions=(inspect_action(),)) from None
            raise
        if manifest.environment_id != request.environment_id:
            raise BoundaryError(
                ErrorCode.CONFLICT, "the environment changed since inspection", next_actions=(inspect_action(),)
            )
        spec, report = self._spec_view(request.spec_id, manifest)
        caps = self._backend_caps()
        budget = effective_budget(
            request.mode,
            requested=request.budget,
            configured=authority.budget_defaults.get(request.mode),
            ceiling=authority.budget_ceiling,
            max_concurrency=authority.max_concurrency,
        )
        model, replayed, consent_record = self._deep_authorization(request, request_digest, budget, offline, ctx)
        if replayed is not None:  # an idempotent replay: no second consent check and no consume
            return self._existing_handle(replayed, ctx)
        audit_id = mint_handle("aud")
        seed = int(request_digest.split(":", 1)[1][:13], 16)
        plan, chosen = build_plan(
            audit_id=audit_id,
            mode=request.mode,
            manifest=manifest,
            strategies=self._strategies,
            backend=caps,
            budget=budget,
            offline=offline,
            checks=request.checks,
            model_authorized=model is not None,
        )
        summary = SubjectSummary(
            environment_id=manifest.environment_id,
            spec_id=spec.spec_id,
            spec_status=spec.status,
            adapter=manifest.adapter,
            adapter_version=manifest.adapter_version,
            boundary_version=self._version,
            execution_backend=caps.name if caps is not None else None,
            task_ids=manifest.task_ids,
        )
        profile = AuditProfile(
            mode=request.mode, checks=plan.families, offline=offline, budget=budget, kind=AuditKind.AUDIT
        )
        audit = _Audit(
            audit_id=audit_id,
            request=request,
            request_digest=request_digest,
            manifest=manifest,
            plan=plan,
            strategies=chosen,
            spec=spec,
            spec_report=report,
            backend_caps=caps,
            budget=budget,
            offline=offline,
            seed=seed,
            model=model,
            profile=profile,
            summary=summary,
        )
        created = running_result(
            audit_id=audit_id, status=AuditStatus.CREATED, subject=summary, profile=profile, poll_after_ms=2000
        )
        # Everything that can fail before the record exists (planning included) has run: reserve the
        # key only now and create the row right after, so a failed start never orphans a key (R8-5).
        if request.idempotency_key is not None:
            existing = self._store().idempotency.reserve(
                request.idempotency_key, ctx.principal, request_digest, audit_id=audit_id
            )
            if existing is not None:
                return self._existing_handle(existing, ctx)
        self._consume_consent(consent_record, audit_id, request)  # right before the audit's row exists
        live = _Live(audit_id=audit_id, token=CancelToken())
        live.timeline = Timeline(self._store(), audit_id)
        self._create_row(live, created)
        self._store().handles.bind(audit_id, ctx.principal)
        timeline = live.timeline
        timeline.event(
            "audit.created",
            mode=request.mode.value,
            environment_id=manifest.environment_id,
            spec_status=spec.status.value,
            offline=offline,
            request_digest=request_digest,
            seed=seed,
        )
        totals = plan.estimate_totals()
        timeline.event(
            "audit.plan",
            steps=len(plan.steps),
            unplanned=len(plan.unplanned),
            estimated_executions=totals["executions"],
            max_executions=budget.max_executions,
            wall_time_s=budget.wall_time_s,
            plan_digest=digest(plan.model_dump(mode="json", exclude={"audit_id"})),
            step_ids=",".join(s.step_id for s in plan.steps),
        )
        thread = threading.Thread(target=self._drive, args=(audit, live), name=f"bm08-{audit_id}", daemon=True)
        live.thread = thread
        thread.start()
        return AuditHandle(audit_id=audit_id, kind=AuditKind.AUDIT, status=AuditStatus.CREATED, created=True)

    def _create_row(self, live: _Live, created: AuditResult) -> None:
        """Register ``live`` and create the audit's CREATED row; a failed write unregisters it again.

        Without a row nothing will ever drive the audit, so ``close()`` and a same-key retry must not
        wait for it (the retry then answers ``ORPHANED_KEY``, never a phantom handle).
        """
        with self._lock:
            self._live[live.audit_id] = live
        try:
            self._store().audits.create(created)
        except BaseException:
            with self._lock:
                self._live.pop(live.audit_id, None)
            live.done.set()
            raise

    def _deep_authorization(
        self, request: AuditRequest, request_digest: str, budget: Budget, offline: bool, ctx: CallContext
    ) -> tuple[ModelIdentity | None, str | None, str | None]:
        """Checks 1-4 for a deep audit: ``(model identity, replayed audit, consent record to consume)``.

        ``(None, None, None)`` for any other mode. When consent is required, an idempotent replay
        is answered first and read-only, ``(model, audit, None)``, so it is never re-checked and
        never consumes; otherwise :func:`.authorization.require_deep_consent` runs on the injected
        subjects, ledger and gate, dated by ``consent_clock``.
        """
        if request.mode is not AuditMode.DEEP:
            return None, None, None
        model = deep_model(authority=ctx.authority, offline=offline, provider=self._provider, budget=budget)
        if not deep_consent_required(ctx):
            return model, None, None
        replayed = self._replayed(request, request_digest, ctx)
        if replayed is not None:
            return model, replayed, None
        consent_record = require_deep_consent(
            request=request,
            ctx=ctx,
            model=model,
            budget=budget,
            request_digest=request_digest,
            gate=self._consent,
            subjects=self._consent_subjects,
            ledger=self._consent_ledger,
            now=datetime.fromtimestamp(self._consent_clock(), UTC),
        )
        return model, None, consent_record

    def _replayed(self, request: AuditRequest, request_digest: str, ctx: CallContext) -> str | None:
        """The audit an identical earlier start with this idempotency key got, read without reserving.

        None without a key or for a key never used by this principal; CONFLICT for a key used with
        other arguments, exactly as ``reserve`` answers. BM-02's registry has no read-only lookup
        (OCR-BM08-1), so this reads the reservation through BM-02's own table, row ID and model.
        """
        key = request.idempotency_key
        if key is None:
            return None
        owner = principal_key(ctx.principal)
        reservations = Repository(
            self._store().table("idempotency_keys"),
            IdempotencyRecord,
            kind="idempotency key",
            id_field=None,
            mode="immutable",
        )
        found = reservations.find(IdempotencyRegistry._row_id(key, owner))  # BM-02's own row-ID derivation
        if found is None:
            return None
        if found.key != key or found.principal_key != owner:
            raise BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, "an idempotency reservation does not match its key")
        if found.request_digest != request_digest:
            raise BoundaryError(
                ErrorCode.CONFLICT, "this idempotency key was already used with different request arguments"
            )
        if self._await_row(found.audit_id, ctx) is None:  # a lost consume race, or a row that was never written
            raise BoundaryError(
                ErrorCode.CONFLICT,
                ORPHANED_KEY,
                fields=("idempotency_key",),
                next_actions=(
                    NextAction(
                        tool="boundary_audit",
                        arguments={"environment_id": request.environment_id, "mode": request.mode.value},
                        why="start again with a new idempotency_key; this key never started an audit",
                    ),
                ),
            )
        return found.audit_id

    def _consume_consent(self, consent_record_id: str | None, audit_id: str, request: AuditRequest) -> None:
        """Mark the granted consent used by ``audit_id`` (``ledger.consume``); ``False`` refuses the start.

        Called right after the idempotency reservation and right before the audit's row is created,
        so a consent is consumed exactly when its audit comes into existence. Nothing to consume
        (``None``: not deep, waived, or a local terminal yes) does nothing.
        """
        if consent_record_id is None:
            return
        ledger = self._consent_ledger
        if ledger is None or not ledger.consume(consent_record_id, audit_id):
            raise deep_consent_refusal(
                DeepConsentCheck(status="CONSUMED", reason=RACED_CONSENT, consent_record_id=consent_record_id),
                request,
            )

    def _await_row(self, audit_id: str, ctx: CallContext) -> Any:
        """The audit's stored row, waiting up to ``IDEMPOTENT_ROW_WAIT_S`` for it; None if it never appears.

        The winner of a reservation creates the row right after reserving (and consuming its
        consent), so a concurrent same-key start waits for it, bounded.
        """
        live = self._live.get(audit_id)
        found = self._store().audits.find(audit_id)
        waited = 0.0
        while found is None and waited < IDEMPOTENT_ROW_WAIT_S:
            (live.done if live is not None else ctx.cancel).wait(0.05)
            waited += 0.05
            found = self._store().audits.find(audit_id)
        return found

    def _existing_handle(self, audit_id: str, ctx: CallContext) -> AuditHandle:
        found = self._await_row(audit_id, ctx)
        status = found.status if found is not None else AuditStatus.CREATED
        return AuditHandle(audit_id=audit_id, kind=AuditKind.AUDIT, status=status, created=False)

    def _spec_view(self, spec_id: str | None, manifest: EnvironmentManifest) -> tuple[SpecView, Any]:
        if spec_id is None:
            return SpecView(spec_id=None, status=SpecStatus.ABSENT), None
        if self._specs is None:
            return SpecView(spec_id=spec_id, status=SpecStatus.DRAFT, statement="spec status unavailable"), None
        report = self._specs.status_report(spec_id, manifest)
        approval_ids = sorted({rid for item in report.items if item.state == "APPROVED" for rid in item.record_ids})
        return (
            SpecView(
                spec_id=spec_id,
                status=SpecStatus(report.status),
                statement=report.scoped_statement(),
                next_actions=tuple(report.next_actions),
                approval_record_ids=tuple(approval_ids),
            ),
            report,
        )

    def _backend_caps(self) -> BackendCapabilities | None:
        if self._backend is None:
            return None
        try:
            caps: BackendCapabilities = self._backend.capabilities()
        except Exception:  # noqa: BLE001 - an unreachable backend is unavailable, not a crash
            return BackendCapabilities(
                available=False,
                reason="capability probe failed",
                name="unknown",
                version=None,
                compose=False,
                rootless=None,
                runtime=None,
                can_commit_state=False,
                sealed_topology=False,
            )
        return caps

    # ------------------------------------------------------------------ driver
    def _drive(self, audit: _Audit, live: _Live) -> None:
        with self._session():
            self._drive_in_session(audit, live)

    def _drive_in_session(self, audit: _Audit, live: _Live) -> None:
        timeline = live.timeline or Timeline(self._store(), audit.audit_id)
        ledger = BudgetLedger(audit.budget, self._clock, on_entry=lambda e: _ledger_event(timeline, e))
        steps: tuple[StepResult, ...] = ()
        stop: str | None = None
        try:
            self._set_running(audit, AuditStatus.QUEUED, ledger)
            self._set_running(audit, AuditStatus.RUNNING, ledger)
            timeline.event("audit.running")
            runner = AuditRunner(
                plan=audit.plan,
                strategies=audit.strategies,
                ledger=ledger,
                clock=self._clock,
                audit_cancel=live.token,
                flag=CancelFlag(self._store(), audit.audit_id),
                timeline=timeline,
                context_factory=lambda step, token, tracker: self._context(
                    audit, step=step, token=token, tracker=tracker, ledger=ledger, timeline=timeline
                ),
                validate=lambda step, raw: self._validate(audit, step, raw),
                on_step_end=lambda result: self._on_step_end(audit, live, result, ledger),
                concurrency=audit.budget.max_concurrency or 2,
                poll_interval_s=self._poll_s,
                grace_s=self._grace_s,
                wake=live.wake,
            )
            outcome = runner.run()
            steps, stop = outcome.steps, outcome.stop
            unconfirmed: tuple[StepResult, ...] = ()
            if stop is None and audit.plan.max_confirmations > 0 and self._confirmer is not None:
                exhausted, unconfirmed = self._confirm(audit, live, ledger, timeline)
                if live.token.cancelled:
                    stop = CANCELLED
                elif exhausted is not None:  # arch 07: exhaustion marks the audit INCOMPLETE
                    stop = exhausted
            status = (
                AuditStatus.COMPLETED
                if stop is None
                else (AuditStatus.CANCELLED if stop == CANCELLED else AuditStatus.INCOMPLETE)
            )
            self._finish(
                audit,
                live=live,
                ledger=ledger,
                timeline=timeline,
                steps=steps,
                status=status,
                stop=stop,
                unconfirmed=unconfirmed,
            )
        except Exception as exc:  # noqa: BLE001 - the audit ends FAILED, never silently
            correlation = getattr(exc, "correlation_id", None) or new_correlation_id()
            _LOG.error(
                "bm08 audit %s failed: %s %s (correlation %s)",
                audit.audit_id,
                type(exc).__name__,
                getattr(exc, "code", ""),
                correlation,
                exc_info=True,
            )
            timeline.event_at(LogLevel.ERROR, "audit.failed", correlation_id=correlation, error=type(exc).__name__)
            try:
                self._finish(
                    audit,
                    live=live,
                    ledger=ledger,
                    timeline=timeline,
                    steps=steps,
                    status=AuditStatus.FAILED,
                    stop="INTERNAL_ERROR",
                )
            except Exception:  # noqa: BLE001 - last resort: leave the record for recovery
                _LOG.error("bm08 audit %s could not record FAILED", audit.audit_id)
        finally:
            live.done.set()

    def _set_running(self, audit: _Audit, status: AuditStatus, ledger: BudgetLedger) -> None:
        self._store().audits.update(
            running_result(
                audit_id=audit.audit_id,
                status=status,
                subject=audit.summary,
                profile=audit.profile,
                poll_after_ms=2000,
                consumption=ledger.consumption(),
            )
        )

    def _context(
        self,
        audit: _Audit,
        *,
        step: PlanStep,
        token: CancelToken,
        tracker: StepTracker,
        ledger: BudgetLedger,
        timeline: Timeline,
    ) -> StrategyContext:
        backend = (
            BudgetedBackend(
                self._backend,
                ledger,
                offline=audit.offline,
                tracker=tracker,
                images=audit.images,
                images_lock=audit.images_lock,
                cancel=token,
            )
            if self._backend is not None and audit.backend_caps is not None and audit.backend_caps.available
            else None
        )
        model = (
            BudgetedProvider(self._provider, ledger, token)
            if audit.model is not None and self._provider is not None and step.model_assisted and not audit.offline
            else None
        )
        step_seed = int(digest({"seed": audit.seed, "step": step.step_id}).split(":", 1)[1][:13], 16)
        return StrategyContext(
            audit_id=audit.audit_id,
            step_id=step.step_id,
            mode=audit.plan.mode,
            manifest=audit.manifest,
            seed=step_seed,
            cancel=token,
            ledger=ledger,
            backend=backend,
            model=model,
            timeline=timeline,
            clock=self._clock,
            offline=audit.offline,
            register_run=self._register_run,
            tracker=tracker,
        )

    def _validate(self, audit: _Audit, step: PlanStep, raw: Any) -> StrategyOutput:
        """Re-validate a strategy's output against BM-00 and the engine's own rules (ValueError if not)."""
        data = raw.model_dump(mode="json") if isinstance(raw, BaseModel) else raw
        output = StrategyOutput.model_validate(data)
        for obs in output.property_observations:
            if obs.property not in step.properties:
                raise ValueError("observation for a property the step does not cover")
        for finding in output.findings:
            if finding.evidence_level not in STRATEGY_LEVELS:
                raise ValueError("strategies report OBSERVATION, SUSPICION or REPRODUCED only")
            if finding.witness_id is not None:
                raise ValueError("strategies never attach witnesses")
            if finding.scope.environment_id != audit.manifest.environment_id:
                raise ValueError("finding scoped to another environment")
        for receipt in output.receipts:
            if receipt.audit_id != audit.audit_id:
                raise ValueError("receipt of another audit")
        return output

    def _normalize(self, audit: _Audit, finding: Finding) -> Finding:
        """Set ``requirement_approved`` from BM-03 (strategies cannot claim approval)."""
        approved: bool | None = None
        if finding.requirement_id is not None:
            report = audit.spec_report
            approved = bool(report is not None and report.is_approved(finding.requirement_id))
        if finding.requirement_approved == approved:
            return finding
        return Finding.model_validate({**finding.model_dump(mode="json"), "requirement_approved": approved})

    def _on_step_end(self, audit: _Audit, live: _Live, result: StepResult, ledger: BudgetLedger) -> None:
        if result.state in (StepState.DONE, StepState.UNSUPPORTED) and result.output is not None:
            for receipt in result.output.receipts:
                self._store().receipts.put(receipt)
            for finding in result.output.findings:
                normalized = self._normalize(audit, finding)
                if normalized.finding_id in audit.findings:
                    continue
                audit.findings[normalized.finding_id] = normalized
                self._store().findings.record(normalized, audit_id=audit.audit_id)
        if result.state is StepState.DONE:
            live.completed_steps += 1
        current = self._store().audits.get(audit.audit_id)
        if current.status is AuditStatus.RUNNING:
            self._set_running(audit, AuditStatus.RUNNING, ledger)  # heartbeat with consumption so far

    # ------------------------------------------------------------------ confirmation
    def _confirm(
        self, audit: _Audit, live: _Live, ledger: BudgetLedger, timeline: Timeline
    ) -> tuple[str | None, tuple[StepResult, ...]]:
        """Hand eligible findings to the confirmer, one per related root cause (:mod:`.selection`).

        Returns the exhaustion reason (``BUDGET_EXHAUSTED`` or ``WALL_TIME``) when the budget cut the
        phase short, else ``None``, with one SKIPPED_BUDGET step result per finding whose confirmation
        did not finish: the interrupted one and every queued one never handed off. Those results feed
        the aggregation only (limits and untested scope), never the record's steps.
        """
        report = audit.spec_report
        eligible = [
            f
            for f in audit.findings.values()
            if f.evidence_level in UNCONFIRMED
            and f.requirement_approved is True
            and report is not None
            and f.requirement_id is not None
            and report.max_evidence_level(f.requirement_id) is EvidenceLevel.CONFIRMED
        ]
        queue = ConfirmationQueue(eligible, audit.plan.max_confirmations)
        policy = ConfirmPolicy(reproductions=max(1, audit.plan.confirm_reproductions), budget=audit.budget)
        exhausted: str | None = None
        unfinished: list[Finding] = []
        while not live.token.cancelled:
            if ledger.exhausted is not None:  # a confirmer returned after a refusal it did not propagate
                exhausted = ledger.exhausted
                break
            finding = queue.next()
            if finding is None:
                break
            ctx = self._context(
                audit,
                step=_confirm_step(audit, finding, policy),
                token=live.token,
                tracker=StepTracker(),
                ledger=ledger,
                timeline=timeline,
            )
            timeline.event(
                "confirm.handoff",
                finding_id=finding.finding_id,
                severity=finding.severity.value,
                level=finding.evidence_level.value,
                reproductions=policy.reproductions,
            )
            try:
                record = self._confirmer.confirm(finding, policy, ctx) if self._confirmer is not None else None
            except BudgetExhausted as exc:
                exhausted = exc.reason  # BUDGET_EXHAUSTED or WALL_TIME, as the ledger recorded it
                timeline.event("confirm.budget_exhausted", finding_id=finding.finding_id)
                audit.handoffs.append(_handoff(finding, finding, None, reason=exhausted))
                unfinished.append(finding)
                break
            except Exception as exc:  # noqa: BLE001 - a failed confirmation leaves the level unchanged
                _LOG.warning(
                    "bm08 confirmation of %s failed: %s", finding.finding_id, type(exc).__name__, exc_info=True
                )
                timeline.event("confirm.failed", finding_id=finding.finding_id, error=type(exc).__name__)
                audit.handoffs.append(_handoff(finding, finding, None))
                queue.record(finding, confirmed=False)
                continue
            updated, refusal = self._apply_confirmation(audit, finding, record)
            audit.handoffs.append(_handoff(finding, updated, record, refusal=refusal))
            timeline.event(
                "confirm.result",
                finding_id=finding.finding_id,
                outcome=record.outcome.value if isinstance(record, ConfirmationRecord) else None,
                level=updated.evidence_level.value,
            )
            queue.record(finding, confirmed=updated.evidence_level is EvidenceLevel.CONFIRMED)
        # Every eligible finding not handed off is either covered by CONFIRMED members (deferred) or
        # not handed off: the hand-offs the budget or a cancellation cut short would have reached it,
        # or it lies beyond the hand-off limit. Only a CONFIRMED member ever "covers" another.
        stopped = exhausted or (CANCELLED if live.token.cancelled else None)
        reached = queue.pending() if stopped is not None else ()
        used, budget_max = ledger.consumption().executions, audit.budget.max_executions
        handed = f"{len(queue.handed_off)}/{audit.plan.max_confirmations}"
        executions = f"{used}/{budget_max if budget_max is not None else 'unlimited'}"
        for finding, why in (
            *((f, stopped) for f in reached),
            *((f, CONFIRMATION_LIMIT) for f in queue.unreached(reached)),
        ):
            timeline.event(
                "confirm.not_handed_off",
                finding_id=finding.finding_id,
                reason=why,
                handoffs=handed,
                executions=executions,
            )
            if exhausted is not None and why == exhausted:
                unfinished.append(finding)
        for left_out in queue.deferred():
            cover = ",".join(left_out.represented_by)
            timeline.event(
                "confirm.deferred",
                finding_id=left_out.finding.finding_id,
                represented_by=cover,
                reason=f"same root cause (related_findings); properties covered by CONFIRMED {cover}",
            )
        why = exhausted or "BUDGET_EXHAUSTED"
        skipped = tuple(
            StepResult(
                _confirm_step(audit, f, policy, check=f"confirmation of {f.finding_id}"),
                StepState.SKIPPED_BUDGET,
                reason=f"{why}: automatic confirmation of {f.finding_id} ({f.category.value}) not completed",
            )
            for f in unfinished
        )
        return exhausted, skipped

    def _apply_confirmation(self, audit: _Audit, finding: Finding, raw: Any) -> tuple[Finding, str | None]:
        """Move a finding's level only through a valid confirmer record for this finding and environment.

        Returns the finding after the record and the predicate gate's refusal (None unless the gate
        refused), so the hand-off of a refused record never reports the confirmer's raw outcome.

        After the ID checks, BM-00's mandatory predicate gate (OCR-BM00-10, ruling 3):
        ``confirmation_predicate_refusal(record, finding.category)`` must be None, so a record whose
        predicate is not the finding category's (or a predicate-less CONFIRMED record for
        TASK_UNSOLVABLE or GRADER_FALSE_NEGATIVE) never moves the finding. The refusal is logged
        with the IDs and the reason only, never the record body.
        """
        try:
            record = ConfirmationRecord.model_validate(
                raw.model_dump(mode="json") if isinstance(raw, BaseModel) else raw
            )
        except (ValidationError, TypeError, ValueError):
            return finding, None
        if record.finding_id != finding.finding_id or record.environment_id != audit.manifest.environment_id:
            return finding, None
        refusal = confirmation_predicate_refusal(record, finding.category)
        if refusal is not None:
            _LOG.warning("bm08 refused confirmation %s of %s: %s", record.confirmation_id, finding.finding_id, refusal)
            return finding, refusal
        level = _level_after(record, finding)
        event = FindingEvent(
            at=datetime.now(UTC),
            event=f"CONFIRMATION_{record.outcome.value}",
            level=level or finding.evidence_level,
            ref=record.confirmation_id,
        )
        data = finding.model_dump(mode="json")
        data["history"] = [*data.get("history", []), event.model_dump(mode="json")]
        if level is not None:  # an unchanged level keeps its reproductions too (BM-11 ``_finding_after``)
            data.update(evidence_level=level.value, reproductions=record.reproductions.model_dump(mode="json"))
        if record.witness_id is not None and record.outcome is ConfirmationOutcome.CONFIRMED:
            data["witness_id"] = record.witness_id
        try:
            updated = Finding.model_validate(data)
        except ValidationError:
            return finding, None
        audit.findings[finding.finding_id] = updated
        self._store().findings.record(updated, audit_id=audit.audit_id)
        return updated, None

    # ------------------------------------------------------------------ terminal state
    def _finish(
        self,
        audit: _Audit,
        *,
        live: _Live,
        ledger: BudgetLedger,
        timeline: Timeline,
        steps: tuple[StepResult, ...],
        status: AuditStatus,
        stop: str | None,
        unconfirmed: tuple[StepResult, ...] = (),
    ) -> None:
        """Seal the audit at ``status``; ``unconfirmed`` (unfinished confirmations) feed the limits only."""
        if not steps:
            steps = tuple(StepResult(s, StepState.SKIPPED_CANCEL, reason=stop) for s in audit.plan.steps)
        # Drain first: backend calls admitted before the stop get a bounded wait to return, so their
        # actual use is committed and their resources exist before the terminal cleanup runs. A call
        # still in flight after the bound is recorded as cleanup residue; when it returns, the budgeted
        # backend tears its resources down and refuses its result (the ledger is closed by then).
        in_flight = ledger.drain(self._drain_s)
        if in_flight:
            timeline.event_at(
                LogLevel.WARNING, "audit.drain_timeout", in_flight=len(in_flight), calls=",".join(in_flight)
            )
        # Seal the ledger: an abandoned step can no longer reserve, and outstanding reservations are
        # counted, so the recorded consumption is final (R8-1).
        consumption = ledger.close()
        findings = list(audit.findings.values())
        caps = audit.backend_caps
        agg = aggregate(
            audit.plan,
            (*steps, *unconfirmed),
            findings,
            audit.spec,
            audit_status=status,
            environment_id=audit.manifest.environment_id,
            backend_name=caps.name if caps is not None else None,
            backend_available=caps is not None and caps.available,
        )
        result = terminal_result(
            audit_id=audit.audit_id,
            status=status,
            subject=audit.summary,
            profile=audit.profile,
            aggregate=agg,
            findings=findings,
            consumption=consumption,
        )
        live.cleanup = self._end_audit(audit.audit_id, timeline, in_flight)
        reason = None if status is AuditStatus.COMPLETED else (stop or status.value)
        self._store().audits.update(result, terminal_reason=reason)
        record = AuditRecord(
            audit_id=audit.audit_id,
            kind=AuditKind.AUDIT,
            mode=audit.plan.mode,
            status=status,
            terminal_reason=reason,
            request_digest=audit.request_digest,
            subject=self._subject(audit),
            plan=audit.plan,
            steps=tuple(_outcome(s) for s in steps),
            consumption=consumption,
            ledger={
                "reserved": sum(e.event == "reserved" for e in ledger.entries),
                "refused": sum(e.event == "refused" for e in ledger.entries),
                "committed": sum(e.event == "committed" for e in ledger.entries),
            },
            confirmations=tuple(audit.handoffs),
            finding_ids=tuple(sorted(audit.findings)),
            timeline=f"boundary://audit/{audit.audit_id}/timeline",
        )
        self._store().register_artifact(
            canonical_json(record.model_dump(mode="json")),
            name=RECORD_NAME,
            media_type="application/json",
            kind="evidence",
            audit_id=audit.audit_id,
        )
        timeline.event(
            "audit.finished",
            status=status.value,
            reason=reason,
            overall=agg.overall.verdict.value,
            may_claim=agg.limits.may_claim,
            executions=consumption.executions,
            wall_time_s=consumption.wall_time_s,
        )
        timeline.seal()  # nothing (an abandoned step included) writes after audit.finished

    def _end_audit(self, audit_id: str, timeline: Timeline, in_flight: Sequence[str] = ()) -> CleanupStatus | None:
        """Run the backend's terminal cleanup; calls still in flight are added to its residue."""
        if self._backend is None:
            return None
        try:
            end = getattr(self._backend, "end_audit", None)
            status: CleanupStatus = (
                end(audit_id) if callable(end) else self._backend.cleanup_by_label({AUDIT_LABEL: audit_id})
            )
        except Exception as exc:  # noqa: BLE001 - cleanup failure is recorded, never hidden as clean
            timeline.event_at(LogLevel.WARNING, "audit.cleanup_failed", error=type(exc).__name__)
            return None
        if in_flight:
            residual = tuple(dict.fromkeys((*status.residual, *(f"in_flight:{c}" for c in in_flight))))[:1000]
            status = status.model_copy(update={"state": CleanupState.RESIDUAL, "residual": residual})
        timeline.event("audit.cleanup", state=status.state.value, removed=status.removed, residual=len(status.residual))
        return status

    def _subject(self, audit: _Audit) -> Subject:
        caps = audit.backend_caps
        images: list[ImageDigest] = []
        for built in audit.images.values():
            for image in built.images:
                if image not in images:
                    images.append(image)
        manifest = audit.manifest
        return Subject(
            environment_id=manifest.environment_id,
            component_digests={cls: comp.digest for cls, comp in manifest.components.items()},
            adapter=manifest.adapter,
            adapter_version=manifest.adapter_version,
            format_version=manifest.format_version,
            task_id=manifest.task_ids[0] if manifest.task_ids else None,
            spec_id=audit.spec.spec_id,
            spec_status=audit.spec.status,
            approval_record_ids=audit.spec.approval_record_ids,
            boundary_version=self._version,
            backend=BackendIdentity(name=caps.name, version=caps.version, runtime=caps.runtime, rootless=caps.rootless)
            if caps is not None
            else None,
            image_digests=tuple(images),
            model=audit.model,
            seeds=(audit.seed,),
            offline=audit.offline,
        )

    # ------------------------------------------------------------------ cancel
    def _cancel(self, audit_id: str, reason: str, ctx: CallContext) -> CancelResult:
        self._store().handles.check_access(ctx.principal, audit_id)
        current = self._store().audits.get(audit_id)
        if current.status in TERMINAL_AUDIT_STATUSES:
            return CancelResult(audit_id=audit_id, status="ALREADY_TERMINAL", next_actions=(_status_action(audit_id),))
        CancelFlag(self._store(), audit_id).set(reason)
        live = self._live.get(audit_id)
        if live is None:
            return CancelResult(audit_id=audit_id, status="CANCEL_REQUESTED", next_actions=(_status_action(audit_id),))
        if live.timeline is not None:
            live.timeline.event("audit.cancel_requested", source=ctx.surface.value, reason=reason)
        live.token.cancel(reason)
        live.wake.set()
        live.done.wait(self._cleanup_wait_s)
        final = self._store().audits.get(audit_id)
        if final.status is AuditStatus.CANCELLED:
            cleanup = live.cleanup
            return CancelResult(
                audit_id=audit_id,
                status="CANCELLED",
                cleanup=CancelCleanup(containers_removed=cleanup.removed, residual=cleanup.residual[:100])
                if cleanup is not None
                else None,
                partial_evidence_retained=live.completed_steps > 0,
                next_actions=(NextAction(tool="boundary_audit", why="the audit was cancelled; start a new one"),),
            )
        if final.status in TERMINAL_AUDIT_STATUSES:
            return CancelResult(audit_id=audit_id, status="ALREADY_TERMINAL", next_actions=(_status_action(audit_id),))
        return CancelResult(audit_id=audit_id, status="CANCEL_REQUESTED", next_actions=(_status_action(audit_id),))


def _ledger_event(timeline: Timeline, entry: LedgerEntry) -> None:
    timeline.event(
        f"budget.{entry.event}",
        kind=entry.kind.value,
        seq=entry.seq,
        executions=entry.executions,
        model_calls=entry.model_calls,
        tokens=entry.tokens,
        cost_usd=entry.cost_usd,
        reason=entry.reason,
    )


def _outcome(result: StepResult) -> StepOutcome:
    output = result.output
    return StepOutcome(
        step_id=result.step.step_id,
        state=result.state.value,
        reason=result.reason,
        correlation_id=result.correlation_id,
        executions=result.executions,
        findings=len(output.findings) if output is not None else 0,
        observations=len(output.property_observations) if output is not None else 0,
    )


def _confirm_step(audit: _Audit, finding: Finding, policy: ConfirmPolicy, *, check: str = "confirmer") -> PlanStep:
    """The step a confirmation runs as; ``check`` names it in the observations of an unfinished one."""
    return PlanStep(
        step_id=f"confirm.{finding.finding_id}",
        family=audit.plan.families[0],
        strategy=check,
        properties=finding.properties,
        estimated_executions=policy.reproductions,
        estimated_wall_time_s=0,
    )


def _handoff(
    before: Finding, after: Finding, record: Any, *, reason: str | None = None, refusal: str | None = None
) -> ConfirmationHandoff:
    """One hand-off. A record the predicate gate refused reports no outcome, only ``predicate gate: <why>``."""
    applied = isinstance(record, ConfirmationRecord) and refusal is None
    return ConfirmationHandoff(
        finding_id=before.finding_id,
        severity=before.severity.value,
        level_before=before.evidence_level.value,
        level_after=after.evidence_level.value,
        outcome=record.outcome.value if applied else None,
        confirmation_id=record.confirmation_id if isinstance(record, ConfirmationRecord) else None,
        reason=f"{PREDICATE_GATE}: {refusal}" if refusal is not None else reason,
    )


__all__ = [
    "AuditEngine",
    "EnvironmentVerifier",
    "InspectionVerifier",
    "SpecStatusSource",
    "inspect_action",
]

"""``confirm_start``: confirmation runs as audits of kind ``confirmation``.

:class:`ConfirmationRuns` implements the ``EngineAPI.confirm_start`` operation plus the status,
wait and cancel calls for the runs it owns. Each run has its own ``audit_id``, cancel token and
execution budget, and moves QUEUED -> RUNNING -> {COMPLETED (the confirmation is DONE), CANCELLED,
INCOMPLETE}; the audit record (``AuditResult`` with ``kind=confirmation`` and a
``ConfirmationSummary``) is what ``confirm_result_from`` maps to the ``boundary_confirm`` result.

* A witness target (``witness_path`` or ``witness_id``) is loaded and integrity-checked *before*
  the run is created: a tampered bundle raises ``EVIDENCE_INCOMPLETE`` and nothing is queued or run.
* ``witness_path`` must resolve inside an approved root (``SCOPE_VIOLATION`` otherwise).
* The finding after the confirmation (level, reproductions, events) is recorded through the
  injected store; a cancelled or budget-stopped run records its events with the level unchanged.
* Runs execute on daemon threads; at most ``max_running`` at once (``CONFLICT`` beyond that).
"""

from __future__ import annotations

import contextlib
import logging
import os
import threading
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from ontral_boundary.contracts.engine import (
    WAIT_MAX_S,
    AuditHandle,
    CallContext,
    CancelCleanup,
    CancelResult,
    CancelToken,
    ConfirmRequest,
)
from ontral_boundary.contracts.enums import (
    TERMINAL_AUDIT_STATUSES,
    AuditKind,
    AuditMode,
    AuditStatus,
    ConfirmationPredicate,
    CostStatus,
    SpecStatus,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.contracts.ports import ConfirmPolicy, RunContext
from ontral_boundary.contracts.records import (
    AuditProfile,
    AuditResult,
    Budget,
    ConfirmationSummary,
    Consumption,
    EnvironmentManifest,
    Finding,
    FindingCounts,
    FindingSummary,
    Limits,
    NextAction,
    Overall,
    ReferenceSolution,
    RewardSource,
    SubjectSummary,
    overall_verdict_for,
)
from ontral_boundary.witness.bundle import LoadedBundle, load_bundle

from .ports import ConfirmationEnvironment, ConfirmationStore, EnvironmentResolver
from .service import Against, ConfirmationResult, ConfirmationService

_LOG = logging.getLogger("ontral_boundary.confirmation")
POLL_MS: Final = 2000
CANCEL_WAIT_S: Final = 30.0
DEFAULT_MAX_EXECUTIONS: Final = 40
MAX_RUNNING: Final = 4


class _RunContextImpl:
    """The ``ConfirmContext`` of one confirmation run: cancel token, run IDs and an execution budget."""

    def __init__(
        self,
        *,
        audit_id: str,
        mode: AuditMode,
        manifest: EnvironmentManifest,
        cancel: CancelToken,
        offline: bool,
        max_executions: int,
        deadline: float | None,
    ) -> None:
        self._audit_id = audit_id
        self._mode = mode
        self._manifest = manifest
        self._cancel = cancel
        self._offline = offline
        self._max = max_executions
        self._deadline = deadline
        self._lock = threading.Lock()
        self.executions = 0
        self._runs = 0

    @property
    def cancel(self) -> CancelToken:
        return self._cancel

    @property
    def seed(self) -> int:
        return int(self._audit_id[-10:].encode("ascii").hex()[:12], 16)

    @property
    def manifest(self) -> EnvironmentManifest:
        return self._manifest

    @property
    def mode(self) -> AuditMode:
        return self._mode

    @property
    def audit_id(self) -> str:
        return self._audit_id

    @property
    def offline(self) -> bool:
        return self._offline

    @contextlib.contextmanager
    def execution(self) -> Iterator[None]:
        """Reserve one execution; ``BUDGET_EXHAUSTED`` when the run's budget or deadline is spent."""
        self._cancel.raise_if_cancelled()
        with self._lock:
            if self.executions >= self._max:
                raise BoundaryError(ErrorCode.BUDGET_EXHAUSTED, f"the confirmation's {self._max} executions are spent")
            if self._deadline is not None and time.monotonic() >= self._deadline:
                raise BoundaryError(ErrorCode.BUDGET_EXHAUSTED, "the confirmation's wall time is spent")
            self.executions += 1
        yield

    def run_context(self, *, labels: Mapping[str, str] | None = None) -> RunContext:
        """A fresh run ID ``run_<audit_id>.cnf.<n>`` bound to this run's cancel token."""
        self._cancel.raise_if_cancelled()
        with self._lock:
            self._runs += 1
            number = self._runs
        return RunContext(
            audit_id=self._audit_id,
            run_id=f"run_{self._audit_id}.cnf.{number}",
            cancel=self._cancel,
            deadline=self._deadline,
            offline=self._offline,
            labels=dict(labels or {}),
        )


@dataclass
class _Live:
    audit_id: str
    token: CancelToken
    thread: threading.Thread | None = None
    started: float = field(default_factory=time.monotonic)
    ctx: _RunContextImpl | None = None
    done: bool = False
    residual: tuple[str, ...] = ()


_RULE_TEXT: Final[Mapping[ConfirmationPredicate, str]] = {
    ConfirmationPredicate.TASK_UNSOLVABLE: "a recorded missing executable stops the reference, in a reproduced harness",
    ConfirmationPredicate.GRADER_FALSE_NEGATIVE: (
        "every requirement SATISFIED while the grader rejects, in a reproduced harness"
    ),
}


def _limits_statement(predicate: ConfirmationPredicate | None) -> str:
    """Design 9.4(h): a category-rule confirmation names its rule; every other one keeps today's text."""
    text = _RULE_TEXT.get(predicate) if predicate is not None else None
    if text is None:
        return "A confirmation run states one finding's outcome; it supports no environment-wide claim."
    return (
        f"A confirmation run states one finding's outcome under arch 09's {predicate.value if predicate else ''} "
        f"rules ({text}); it supports no environment-wide claim."
    )


def _lexically_within(path: Path, roots: tuple[Path, ...]) -> bool:
    """A pure string check (no filesystem access): not a UNC/device path, and under an approved root."""
    text = str(path)
    if text.startswith(("\\\\", "//")) or "\x00" in text:
        return False
    normal = os.path.normcase(os.path.normpath(text))
    for root in roots:
        base = os.path.normcase(os.path.normpath(str(root)))
        with contextlib.suppress(ValueError):
            if os.path.commonpath([normal, base]) == base:
                return True
    return False


def _within(path: Path, roots: tuple[Path, ...]) -> bool:
    """Lexically inside an approved root, and still inside one after resolving links."""
    if not _lexically_within(path, roots):
        return False
    real = Path(os.path.realpath(path))
    for root in roots:
        base = Path(os.path.realpath(root))
        with contextlib.suppress(ValueError):
            if os.path.commonpath([real, base]) == str(base):
                return True
    return False


class ConfirmationRuns:
    """``confirm_start`` / status / wait / cancel for confirmation runs (audits of kind ``confirmation``)."""

    def __init__(
        self,
        *,
        service: ConfirmationService,
        store: ConfirmationStore,
        resolver: EnvironmentResolver,
        boundary_version: str,
        mode: AuditMode = AuditMode.STANDARD,
        budget: Budget | None = None,
        max_running: int = MAX_RUNNING,
    ) -> None:
        self._service = service
        self._store = store
        self._resolver = resolver
        self._version = boundary_version
        self._mode = mode
        self._budget = budget or Budget(max_executions=DEFAULT_MAX_EXECUTIONS)
        self._max_running = max(1, min(max_running, 32))
        self._lock = threading.Lock()
        self._live: dict[str, _Live] = {}

    # ------------------------------------------------------------------ EngineAPI.confirm_start
    def confirm_start(
        self,
        req: ConfirmRequest,
        ctx: CallContext,
        *,
        against: Against = "same",
        environment: ConfirmationEnvironment | None = None,
    ) -> AuditHandle:
        """Start a confirmation run and return its handle at once (status QUEUED).

        ``against`` and ``environment`` apply to witness replays only (``ConfirmRequest`` has no
        field for them yet; BM-11 owner-change request OCR-BM11-1): ``"same"`` replays on the witness
        subject's version (resolved through the resolver unless ``environment`` is given);
        ``"current"`` replays on ``environment``, labelled cross-version.

        Raises ``BoundaryError``: NOT_FOUND (unknown finding or witness), SCOPE_VIOLATION
        (``witness_path`` outside the approved roots), EVIDENCE_INCOMPLETE / INPUT_TOO_LARGE (bundle
        integrity; nothing is queued), CONFLICT (too many confirmations running).
        """
        finding: Finding | None = None
        bundle: LoadedBundle | None = None
        if req.finding_id is not None:
            finding = self._store.get_finding(req.finding_id)
            if finding is None:
                raise BoundaryError(ErrorCode.NOT_FOUND, "unknown finding")
            environment_id = finding.scope.environment_id
        else:
            bundle = load_bundle(self._bundle_path(req, ctx))
            if req.witness_id is not None and bundle.witness_id != req.witness_id:
                raise BoundaryError(
                    ErrorCode.STORE_INTEGRITY_ERROR, "a stored witness bundle is filed under another ID"
                )
            environment_id = bundle.witness.subject.environment_id
        env = environment if environment is not None and bundle is not None else self._resolve(environment_id)
        with self._lock:
            running = sum(1 for live in self._live.values() if not live.done)  # reserved slots, started or not
            if running >= self._max_running:
                raise BoundaryError(ErrorCode.CONFLICT, "too many confirmations are running; wait for one to finish")
            audit_id = mint_handle("aud")
            live = _Live(audit_id=audit_id, token=CancelToken())
            self._live[audit_id] = live
        try:
            subject = self._subject(env, environment_id, finding, bundle)
            policy = ConfirmPolicy(
                reproductions=req.reproductions, include_controls=req.include_controls, budget=self._budget
            )
            self._store.create_audit(self._running(audit_id, subject, AuditStatus.QUEUED))
        except BaseException:
            self._release(live)  # release the reserved slot
            raise
        thread = threading.Thread(
            target=self._drive,
            args=(live, subject, finding, bundle, env, policy, ctx.authority.offline, against),
            name=f"bm11-confirm-{audit_id}",
            daemon=True,
        )
        live.thread = thread
        try:
            thread.start()
        except BaseException as exc:  # release the slot and end the queued record; nothing ran
            _LOG.warning("bm11 confirmation %s could not start", audit_id, exc_info=True)
            self._write_terminal(live, subject, AuditStatus.INCOMPLETE, None, None)
            self._release(live)
            raise BoundaryError(ErrorCode.INTERNAL_ERROR, "the confirmation could not be started") from exc
        return AuditHandle(audit_id=audit_id, kind=AuditKind.CONFIRMATION, status=AuditStatus.QUEUED, created=True)

    def status(self, audit_id: str, ctx: CallContext) -> AuditResult:
        """The current record of a confirmation run (NOT_FOUND for unknown IDs)."""
        result = self._store.get_audit(audit_id)
        if result is None or result.kind is not AuditKind.CONFIRMATION:
            raise BoundaryError(ErrorCode.NOT_FOUND, "unknown confirmation run")
        return result

    def wait(self, audit_id: str, wait_s: float, ctx: CallContext) -> AuditResult:
        """Wait up to ``wait_s`` (at most 110 s) for the run to end; waiting never cancels."""
        self.join(audit_id, max(0.0, min(float(wait_s), float(WAIT_MAX_S))))
        return self.status(audit_id, ctx)

    def join(self, audit_id: str, timeout_s: float) -> bool:
        """True when the run's thread has ended within ``timeout_s``."""
        live = self._live.get(audit_id)
        if live is None or live.thread is None:
            return True
        live.thread.join(max(0.0, timeout_s))
        return not live.thread.is_alive()

    def cancel(self, audit_id: str, reason: str | None, ctx: CallContext) -> CancelResult:
        """Idempotent cancellation; waits up to 30 s for the run to stop and its resources to end."""
        current = self.status(audit_id, ctx)
        if current.status in (AuditStatus.COMPLETED, AuditStatus.INCOMPLETE, AuditStatus.CANCELLED, AuditStatus.FAILED):
            return CancelResult(audit_id=audit_id, status="ALREADY_TERMINAL", next_actions=())
        live = self._live.get(audit_id)
        if live is None:
            if self.status(audit_id, ctx).status in TERMINAL_AUDIT_STATUSES:  # it ended meanwhile
                return CancelResult(audit_id=audit_id, status="ALREADY_TERMINAL", next_actions=())
            raise BoundaryError(ErrorCode.CONFLICT, "this run is owned by another process")
        live.token.cancel((reason or "cancelled by the user")[:280])
        stopped = self.join(audit_id, CANCEL_WAIT_S)
        if stopped:
            final = self.status(audit_id, ctx).status
            if final is not AuditStatus.CANCELLED:  # the run ended on its own before the cancel took effect
                return CancelResult(audit_id=audit_id, status="ALREADY_TERMINAL", next_actions=())
        return CancelResult(
            audit_id=audit_id,
            status="CANCELLED" if stopped else "CANCEL_REQUESTED",
            cleanup=CancelCleanup(residual=live.residual if stopped else (f"in_flight:{audit_id}",)),
            partial_evidence_retained=True,
            next_actions=(
                NextAction(tool="boundary_status", arguments={"audit_id": audit_id}, why="read the cancelled run"),
            ),
        )

    # ------------------------------------------------------------------ internals
    def _bundle_path(self, req: ConfirmRequest, ctx: CallContext) -> Path:
        if req.witness_id is not None:
            path = self._store.witness_dir() / req.witness_id
            if not path.is_dir():
                raise BoundaryError(ErrorCode.NOT_FOUND, "unknown witness")
            return path
        text = req.witness_path or ""
        if os.sep != "\\" and "\\" in text:
            # On POSIX a backslash is not a separator, so a UNC-looking or drive-relative Windows path would
            # name a file inside an approved root. A witness path whose meaning depends on the platform is
            # refused lexically, before any filesystem access; on Windows the lexical check handles it.
            raise BoundaryError(ErrorCode.SCOPE_VIOLATION, "the witness path is outside the approved roots")
        raw = Path(text)
        roots = tuple(Path(r) for r in ctx.roots.roots)
        candidates = [raw] if raw.is_absolute() else [root / raw for root in roots]
        for candidate in candidates:
            if _within(candidate, roots) and candidate.exists():
                return candidate
        if any(not _within(c, roots) for c in candidates) or not candidates:
            raise BoundaryError(ErrorCode.SCOPE_VIOLATION, "the witness path is outside the approved roots")
        raise BoundaryError(ErrorCode.NOT_FOUND, "no witness at that path")

    def _resolve(self, environment_id: str) -> ConfirmationEnvironment | None:
        try:
            return self._resolver.current(environment_id)
        except BoundaryError as exc:
            _LOG.info("bm11 environment %s could not be resolved: %s", environment_id, exc.code.value)
            return None

    def _subject(
        self,
        env: ConfirmationEnvironment | None,
        environment_id: str,
        finding: Finding | None,
        bundle: LoadedBundle | None,
    ) -> SubjectSummary:
        rid = finding.requirement_id if finding is not None else (bundle.witness.requirement.id if bundle else None)
        view = env.requirement(rid) if env is not None and rid is not None else None
        return SubjectSummary(
            environment_id=env.environment_id if env is not None else environment_id,
            spec_id=view.spec_id if view is not None else (bundle.witness.subject.spec_id if bundle else None),
            spec_status=view.spec_status if view is not None else SpecStatus.ABSENT,
            adapter=env.manifest.adapter if env is not None else "unknown",
            adapter_version=env.manifest.adapter_version if env is not None else None,
            boundary_version=self._version,
            execution_backend=self._service.backend_name(),
        )

    def _profile(self) -> AuditProfile:
        return AuditProfile(mode=self._mode, budget=self._budget, kind=AuditKind.CONFIRMATION)

    def _running(self, audit_id: str, subject: SubjectSummary, status: AuditStatus) -> AuditResult:
        return AuditResult(
            audit_id=audit_id,
            kind=AuditKind.CONFIRMATION,
            status=status,
            subject=subject,
            profile=self._profile(),
            limits=Limits(
                tested=(),
                untested=("confirmation still running",),
                may_claim=False,
                statement="Confirmation running; nothing can be claimed until it ends.",
            ),
            poll_after_ms=POLL_MS,
            next_actions=(
                NextAction(tool="boundary_status", arguments={"audit_id": audit_id, "wait_s": 25}, why="poll the run"),
            ),
            resources=(f"boundary://audit/{audit_id}",),
        )

    def _drive(  # noqa: PLR0917 - thread target
        self,
        live: _Live,
        subject: SubjectSummary,
        finding: Finding | None,
        bundle: LoadedBundle | None,
        env: ConfirmationEnvironment | None,
        policy: ConfirmPolicy,
        offline: bool,
        against: Against,
    ) -> None:
        manifest = env.manifest if env is not None else None
        wall = self._budget.wall_time_s
        ctx = _RunContextImpl(
            audit_id=live.audit_id,
            mode=self._mode,
            manifest=manifest if manifest is not None else _placeholder_manifest(subject),
            cancel=live.token,
            offline=offline,
            max_executions=DEFAULT_MAX_EXECUTIONS
            if self._budget.max_executions is None
            else self._budget.max_executions,
            deadline=time.monotonic() + wall if wall else None,
        )
        live.ctx = ctx
        partial: list[Finding] = []
        status = AuditStatus.COMPLETED
        result: ConfirmationResult | None = None
        try:
            self._store.update_audit(self._running(live.audit_id, subject, AuditStatus.RUNNING))
            if bundle is not None:
                result = self._service.replay(
                    bundle, against, ctx, environment=env, policy=policy, on_interrupt=partial.append
                )
            elif finding is not None:
                result = self._service.run(finding, policy, ctx, on_interrupt=partial.append)
        except BoundaryError as exc:
            status = AuditStatus.CANCELLED if exc.code is ErrorCode.AUDIT_CANCELLED else AuditStatus.INCOMPLETE
            if exc.code not in (ErrorCode.AUDIT_CANCELLED, ErrorCode.BUDGET_EXHAUSTED):
                _LOG.warning("bm11 confirmation %s failed: %s", live.audit_id, exc.code.value)
        except Exception:  # noqa: BLE001 - a failed run ends INCOMPLETE; details go to the local log only
            _LOG.exception("bm11 confirmation %s failed unexpectedly", live.audit_id)
            status = AuditStatus.INCOMPLETE
        after = result.finding if result is not None else (partial[0] if partial else None)
        try:
            live.residual = self._service.end_audit(live.audit_id)  # per-audit stand-ins and leftovers
            if after is not None:
                try:
                    self._store.record_finding(after)
                except Exception:  # noqa: BLE001 - logged; the terminal record is still written below
                    _LOG.warning("bm11 could not record finding %s", after.finding_id, exc_info=True)
        finally:
            self._write_terminal(live, subject, status, result, after)
            self._release(live)

    def _release(self, live: _Live) -> None:
        """Free the run's slot and forget it (its record stays in the store)."""
        with self._lock:
            live.done = True
            self._live.pop(live.audit_id, None)

    def _write_terminal(
        self,
        live: _Live,
        subject: SubjectSummary,
        status: AuditStatus,
        result: ConfirmationResult | None,
        after: Finding | None,
    ) -> None:
        """Write the terminal record; if building it fails, write a minimal INCOMPLETE one instead."""
        try:
            record = self._terminal(live, subject, status, result, after)
        except Exception:  # noqa: BLE001 - never leave a run RUNNING because its summary did not build
            _LOG.exception("bm11 terminal record of %s did not build; writing a minimal one", live.audit_id)
            record = self._terminal(live, subject, AuditStatus.INCOMPLETE, None, None)
        try:
            self._store.update_audit(record)
        except Exception:  # noqa: BLE001 - a thread target must not raise; the failure goes to the local log
            _LOG.exception("bm11 could not write the terminal record of %s", live.audit_id)

    def _terminal(
        self,
        live: _Live,
        subject: SubjectSummary,
        status: AuditStatus,
        result: ConfirmationResult | None,
        after: Finding | None,
    ) -> AuditResult:
        executions = live.ctx.executions if live.ctx is not None else 0
        consumption = Consumption(
            wall_time_s=int(time.monotonic() - live.started), executions=executions, cost_status=CostStatus.NONE
        )
        summary = None
        resources = [f"boundary://audit/{live.audit_id}"]
        actions: list[NextAction] = []
        if result is not None:
            record = result.record
            summary = ConfirmationSummary(
                confirmation_id=record.confirmation_id,
                finding_id=record.finding_id,
                outcome=record.outcome,
                evidence_level=result.finding.evidence_level,
                reproductions=record.reproductions,
                controls=record.controls,
                requirement_check=record.requirement_check,
                witness_id=record.witness_id,
                cross_version=record.cross_version,
                predicate=record.predicate,
            )
            if record.witness_id is not None:
                resources += [
                    f"boundary://witness/{record.witness_id}",
                    f"boundary://witness/{record.witness_id}/markdown",
                ]
            actions += list(result.next_actions)
        if after is not None:
            resources.append(f"boundary://finding/{after.finding_id}")
        verdict = overall_verdict_for(status, [])
        if status is AuditStatus.COMPLETED and result is not None:
            # Boundary-owned text only: reasons can quote untrusted recipe values (service names, paths).
            rec = result.record
            statement = (
                f"Confirmation {rec.confirmation_id}: {rec.outcome.value} on environment {rec.environment_id} "
                f"({rec.reproductions.reproduced}/{rec.reproductions.attempted} fresh reproductions, "
                f"rule {result.decision.rule.value}{', cross-version' if rec.cross_version else ''}"
                f"{f', predicate {rec.predicate.value}' if rec.predicate is not None else ''}); "
                "the reasons are in the confirmation record."
            )
        else:
            statement = f"Confirmation ended {status.value}; the finding's evidence level is unchanged."
        findings: tuple[FindingSummary, ...] = ()
        counts: FindingCounts | None = None
        if after is not None:
            reps = after.reproductions
            findings = (
                FindingSummary(
                    finding_id=after.finding_id,
                    category=after.category,
                    severity=after.severity,
                    evidence_level=after.evidence_level,
                    requirement_id=after.requirement_id,
                    summary=after.summary,
                    observed_reward=after.observed_reward,
                    independent_outcome=after.independent_outcome,
                    reproductions=f"{reps.reproduced}/{reps.attempted}" if reps is not None else None,
                ),
            )
            counts = FindingCounts(
                confirmed=int(after.evidence_level.value == "CONFIRMED"),
                suspected=int(after.evidence_level.value in ("SUSPICION", "REPRODUCED")),
                unknown_properties=0,
            )
        return AuditResult(
            audit_id=live.audit_id,
            kind=AuditKind.CONFIRMATION,
            status=status,
            subject=subject,
            profile=self._profile(),
            findings=findings,
            counts=counts,
            overall=Overall(verdict=verdict, statement=statement),
            consumption=consumption,
            confirmation=summary,
            limits=Limits(
                tested=("fresh reproductions and controls of one finding",),
                untested=("every other property and finding",),
                may_claim=False,
                statement=_limits_statement(result.record.predicate if result is not None else None),
            ),
            next_actions=tuple(actions[:5]),
            resources=tuple(resources[:10]),
        )


def _placeholder_manifest(subject: SubjectSummary) -> EnvironmentManifest:
    """A minimal manifest for a run whose environment could not be located (it ends UNSUPPORTED)."""
    return EnvironmentManifest(
        schema_version="boundary.manifest.v1",
        environment_id=subject.environment_id,
        adapter=subject.adapter,
        adapter_version=subject.adapter_version or "unknown",
        components={},
        reward_source=RewardSource(kind="unknown", path="unknown"),
        reference_solution=ReferenceSolution(present=False),
        observations=(),
        known_unknowns=("the environment could not be located",),
        capabilities={},
    )


__all__ = ["ConfirmationRuns"]

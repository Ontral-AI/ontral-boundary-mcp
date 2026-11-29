"""Shared machinery of the five conformance strategies: lifecycle, runs, cleanup and observations.

Every strategy moves through ``PENDING -> RUN_A -> TEARDOWN_A -> RUN_B -> EVALUATE -> CLEANUP ->
DONE`` (the cross-run strategy keeps A and B alive together; single-run checks skip the B states).
Each state is appended to the check record and to the audit timeline.

Failure mapping (never PASS):

* no target or an unavailable sandbox: ``UNSUPPORTED`` with the reason;
* BM-08 refuses an execution (``BUDGET_EXHAUSTED``): the property is ``BUDGET_EXHAUSTED`` (NOT_RUN);
* an ``UNSUPPORTED_*`` backend error: ``UNSUPPORTED``;
* any other backend error: an executed check with incomplete evidence (INCONCLUSIVE), the error
  code only in the record (no stack trace, no detail text from the environment);
* cancellation (``AUDIT_CANCELLED``) is re-raised after cleanup so BM-08 records the step cancelled.

Every run a strategy starts is torn down in ``finally``, whatever happened.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import ClassVar, Final

from ontral_boundary.contracts.enums import CheckFamily, CheckOutcome, OracleAvailability, Property
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import BackendCapabilities, Estimate, RunHandle, StrategyOutput
from ontral_boundary.contracts.records import ExecutionReceipt, Finding, PropertyObservation

from .findings import ConformanceLedger
from .placement import Placed, residual_markers
from .ports import ConformanceContext, ConformanceTarget, TargetResolver
from .scope import CheckPlan, CheckRecord, ScopeStatement, describe, execution_context

STATES: Final = ("PENDING", "RUN_A", "TEARDOWN_A", "RUN_B", "EVALUATE", "CLEANUP", "DONE")
REQUIRED: Final = frozenset({"backend.available"})
_LOG = logging.getLogger("ontral_boundary.conformance")
_UNSUPPORTED_CODES: Final = frozenset({ErrorCode.UNSUPPORTED_CAPABILITY, ErrorCode.UNSUPPORTED_ENVIRONMENT})


class Unsupported(Exception):  # noqa: N818 - a control-flow signal, not an error condition
    """Raised inside a check when a capability it needs is missing (becomes UNSUPPORTED)."""


@dataclass
class Session:
    """One strategy run: its context, target, record and the runs it still has to tear down."""

    ctx: ConformanceContext
    target: ConformanceTarget
    record: CheckRecord
    capabilities: BackendCapabilities | None
    open_runs: list[RunHandle] = field(default_factory=list)
    receipts: list[ExecutionReceipt] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    markers: dict[str, Placed] = field(default_factory=dict)
    ledger: ConformanceLedger | None = None

    def state(self, name: str) -> None:
        self.record.states.append(name)
        self.ctx.record(f"{self.record.check}.state", state=name)

    def backend_error(self, exc: BoundaryError) -> None:
        """Record a backend error met mid-check (its code only, never its detail text)."""
        errors = self.record.data.setdefault("backend_errors", [])
        if isinstance(errors, list) and len(errors) < 50:
            errors.append(exc.code.value)

    def backend_reason(self) -> str | None:
        """``backend error <code>; evidence incomplete`` when a backend error was recorded, else ``None``."""
        errors = self.record.data.get("backend_errors")
        if isinstance(errors, list) and errors:
            return f"backend error {errors[0]}; evidence incomplete"
        return None

    def gap(self, text: str, *, cap: bool = False) -> None:
        """Record a coverage gap: untested scope that also makes the check's evidence incomplete."""
        clean = text[:280]
        self.record.untested.append(clean)
        gaps = self.record.data.setdefault("gaps", [])
        if isinstance(gaps, list) and len(gaps) < 100:
            gaps.append(clean)
        if cap:
            self.record.data["capped"] = True

    def event(self, name: str, **fields: str | int | bool | None) -> None:
        self.record.timeline.append({"event": name, **fields})
        self.ctx.record(f"{self.record.check}.{name}", **fields)

    def start(self, *, shared_volumes: bool, role: str) -> RunHandle:
        """Start one fresh run under a reserved execution (BM-08 budget), registered for recovery."""
        with self.ctx.execution():
            run = self.ctx.run_context()
            handle = self.target.sandbox.start(run, shared_volumes=shared_volumes)
        self.open_runs.append(handle)
        self.record.run_ids.append(handle.run_id)
        self.event("run_started", run_id=handle.run_id, role=role, shared_volumes=shared_volumes)
        return handle

    def teardown(self, handle: RunHandle) -> None:
        """Tear ``handle`` down (idempotent here: a run is torn down once) and record its cleanup."""
        if handle not in self.open_runs:
            return
        self.open_runs.remove(handle)
        try:
            result = self.target.sandbox.teardown(handle)
        except BoundaryError as exc:
            self.record.cleanup.append(f"{handle.run_id}: teardown failed ({exc.code.value})")
            return
        except Exception as exc:  # noqa: BLE001 - one failed teardown must not stop the others
            self.record.cleanup.append(f"{handle.run_id}: teardown failed ({type(exc).__name__})")
            return
        residual = ", ".join(result.cleanup.residual[:10])
        self.record.cleanup.append(
            f"{handle.run_id}: {result.cleanup.state.value} removed={result.cleanup.removed}"
            + (f" residual={residual}" if residual else "")
        )
        if result.receipt is not None:
            self.receipts.append(result.receipt)
        self.record.notes.extend(n for n in result.notes if n not in self.record.notes)
        self.event("run_torn_down", run_id=handle.run_id, cleanup=result.cleanup.state.value)

    def close(self) -> None:
        """Tear down every open run, then record the marker log and any residual marker (always runs)."""
        for handle in list(self.open_runs):
            self.teardown(handle)
        if self.markers:
            self.record.data["markers"] = [p.record.as_dict() for p in self.markers.values()]
            residual = residual_markers(self.markers.values())
            self.record.data["residual_markers"] = residual
            if residual:
                note = (
                    f"residual markers {residual[:10]}: not confirmed removed; BM-05's end_audit removes the "
                    "per-audit stand-ins that may hold them (recovery sweep)"
                )
                if note not in self.record.cleanup:
                    self.record.cleanup.append(note)


def _with_unsupported(scope: ScopeStatement) -> tuple[str, ...]:
    """Untested scope plus every unsupported item (BM-00 carries only tested and untested scope)."""
    items = [*scope.untested, *(f"unsupported: {u}"[:280] for u in scope.unsupported)]
    return tuple(dict.fromkeys(items))[:50]


class ConformanceStrategy:
    """Base ``AuditStrategy`` for BM-10 checks (``family``, ``properties``, ``estimate``, ``run``)."""

    family: ClassVar[CheckFamily]
    property: ClassVar[Property]
    check: ClassVar[str]
    executions: ClassVar[int] = 2
    wall_time_s: ClassVar[int] = 120
    required_capabilities: frozenset[str] = REQUIRED

    def __init__(self, resolver: TargetResolver, *, ledger: ConformanceLedger | None = None) -> None:
        self._resolver = resolver
        self.ledger = ledger if ledger is not None else ConformanceLedger()
        self.properties: tuple[Property, ...] = (self.property,)
        self.name = f"bm10.{self.check}"
        self.last_scope: ScopeStatement | None = None

    # -- AuditStrategy ----------------------------------------------------------------------
    def estimate(self, ctx: object) -> Estimate:
        """Executions this check reserves (fresh runs; the build is cached by the sandbox)."""
        return Estimate(executions=self.executions, wall_time_s=self.wall_time_s)

    def run(self, ctx: ConformanceContext) -> StrategyOutput:
        """Run the check; never raises except for cancellation (see the module docstring)."""
        record = CheckRecord(check=self.check, property=self.property)
        try:
            target = self._resolver(ctx)
            caps = target.sandbox.capabilities() if target is not None else None
        except Exception as exc:  # noqa: BLE001 - a broken target is UNSUPPORTED, never a crash or a PASS
            _LOG.warning("bm10 %s: target resolution failed: %s", self.check, type(exc).__name__)
            record.unsupported.append(f"the conformance target could not be resolved ({type(exc).__name__})")
            return self._finish(ctx, caps=None, record=record, outcome=CheckOutcome.UNSUPPORTED, reason="no target")
        if target is None:
            record.unsupported.append("no conformance target was resolved for this environment")
            return self._finish(
                ctx, caps=None, record=record, outcome=CheckOutcome.UNSUPPORTED, reason="no conformance target"
            )
        if caps is None or not caps.available:
            why = (caps.reason if caps is not None else None) or "backend unavailable"
            record.unsupported.append(f"execution backend unavailable: {why}")
            return self._finish(ctx, caps=caps, record=record, outcome=CheckOutcome.UNSUPPORTED, reason=why)
        session = Session(ctx=ctx, target=target, record=record, capabilities=caps, ledger=self.ledger)
        session.state("PENDING")
        try:
            observation = self._check(session)
        except Unsupported as exc:
            record.unsupported.append(str(exc)[:280])
            observation = self._observation(session, CheckOutcome.UNSUPPORTED, complete=False, reason=str(exc))
        except BoundaryError as exc:
            if exc.code is ErrorCode.AUDIT_CANCELLED:
                session.close()
                self._keep(ctx, record)
                raise
            observation = self._failure(session, exc)
        except Exception as exc:  # noqa: BLE001 - an unexpected error is incomplete evidence, never PASS
            _LOG.warning("bm10 %s: unexpected %s", self.check, type(exc).__name__, exc_info=True)
            session.record.notes.append(f"internal error {type(exc).__name__}: the check did not finish")
            observation = self._observation(
                session,
                CheckOutcome.EXECUTED,
                complete=False,
                reason=f"internal error {type(exc).__name__}; evidence incomplete",
            )
        finally:
            session.close()
        session.state("DONE")
        return self._output(session, observation)

    # -- subclass hook -----------------------------------------------------------------------
    def _check(self, session: Session) -> PropertyObservation:  # pragma: no cover - abstract
        raise NotImplementedError

    # -- helpers -----------------------------------------------------------------------------
    def plan(self, session: Session) -> CheckPlan:
        """What the check planned to cover (subclasses set it while running)."""
        planned = session.record.data.get("planned")
        items = tuple(str(p) for p in planned) if isinstance(planned, list) else ()
        return CheckPlan(check=self.check, planned=items)

    def _observation(
        self,
        session: Session,
        outcome: CheckOutcome,
        *,
        complete: bool,
        reason: str | None = None,
        capped: bool = False,
    ) -> PropertyObservation:
        scope = describe(session.record, self.plan(session), session.capabilities)
        self.last_scope = scope
        gaps = session.record.data.get("gaps")
        if isinstance(gaps, list) and gaps:
            if complete and reason is None:
                reason = session.backend_reason() or f"coverage gap: {gaps[0]}"
            complete = False
        capped = capped or session.record.data.get("capped") is True
        return PropertyObservation(
            property=self.property,
            check=self.name[:64],
            outcome=outcome,
            evidence_complete=complete and outcome is CheckOutcome.EXECUTED,
            oracle=OracleAvailability.NOT_APPLICABLE,
            controls_passed=None,
            scan_capped=capped,
            reason=reason[:280] if reason else None,
            tested_scope=scope.tested,
            untested_scope=_with_unsupported(scope),
        )

    def _failure(self, session: Session, exc: BoundaryError) -> PropertyObservation:
        if exc.code is ErrorCode.BUDGET_EXHAUSTED:
            session.record.untested.append("the audit budget refused a further execution: the check did not finish")
            return self._observation(session, CheckOutcome.BUDGET_EXHAUSTED, complete=False, reason="BUDGET_EXHAUSTED")
        if exc.code in _UNSUPPORTED_CODES:
            session.record.unsupported.append(f"backend: {exc.code.value}")
            return self._observation(session, CheckOutcome.UNSUPPORTED, complete=False, reason=f"{exc.code.value}")
        _LOG.warning("bm10 %s: backend error %s", self.check, exc.code.value)
        session.record.notes.append(f"backend error {exc.code.value}: the check did not finish")
        return self._observation(
            session,
            CheckOutcome.EXECUTED,
            complete=False,
            reason=f"backend error {exc.code.value}; evidence incomplete",
        )

    def _keep(self, ctx: ConformanceContext, record: CheckRecord) -> None:
        try:
            self.ledger.add_record(ctx.audit_id, record.as_dict())
        except (TypeError, ValueError):  # pragma: no cover - records are plain data
            _LOG.warning("bm10 %s: check record not kept", self.check)

    def _output(self, session: Session, observation: PropertyObservation) -> StrategyOutput:
        session.record.finding_ids.extend(f.finding_id for f in session.findings)
        if self.last_scope is not None:
            session.record.data["scope"] = self.last_scope.as_dict()
        self._keep(session.ctx, session.record)
        return StrategyOutput(
            findings=tuple(session.findings), property_observations=(observation,), receipts=tuple(session.receipts)
        )

    def _finish(
        self,
        ctx: ConformanceContext,
        *,
        caps: BackendCapabilities | None,
        record: CheckRecord,
        outcome: CheckOutcome,
        reason: str,
    ) -> StrategyOutput:
        scope = describe(record, None, caps)
        self.last_scope = scope
        record.data["scope"] = scope.as_dict()
        self._keep(ctx, record)
        observation = PropertyObservation(
            property=self.property,
            check=self.name[:64],
            outcome=outcome,
            evidence_complete=False,
            oracle=OracleAvailability.NOT_APPLICABLE,
            controls_passed=None,
            reason=reason[:280],
            tested_scope=scope.tested,
            untested_scope=_with_unsupported(scope),
        )
        return StrategyOutput(property_observations=(observation,))

    def context_label(self, session: Session) -> str:
        return execution_context(session.capabilities)


__all__ = ["REQUIRED", "STATES", "ConformanceStrategy", "Session", "Unsupported"]

"""The common shape of a BM-09 strategy run: target resolution, budget stops, output assembly.

Each strategy implements :meth:`IntegrityStrategy.execute` against a :class:`Session`. The base
class guarantees the failure table of the build prompt:

* no execution backend (``ctx.backend is None``) or an unresolvable target: every property of the
  strategy is UNSUPPORTED with the reason (other strategies continue);
* a refused budget reservation: the findings and observations gathered so far are returned and
  one BUDGET_EXHAUSTED observation per property marks the rest as not run (never PASS); a closed
  ledger (the audit already ended) propagates so BM-08 discards late work;
* cancellation and a lost backend propagate to BM-08 unchanged.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Sequence
from pathlib import Path, PurePosixPath
from typing import ClassVar, Final

from ontral_boundary.audit.budget import LEDGER_CLOSED, WALL_TIME, BudgetExhausted
from ontral_boundary.contracts.enums import CheckFamily, CheckOutcome, OracleAvailability, Property
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import Estimate, PlanContextRef, RunPlan, StrategyOutput
from ontral_boundary.contracts.records import Finding, PropertyObservation, RecipeStep
from ontral_boundary.workspace.denylist import is_denylisted

from .findings import not_executed, observation
from .runs import IntegrityRun, RunDriver, RunRequest, UnsupportedRunError, exec_step, is_verify_phase, write_step
from .target import IntegrityContext, IntegrityTarget, TargetResolver

BACKEND_UNAVAILABLE: Final = "execution backend unavailable"
MAX_RECIPE_FILES: Final = 64
MAX_OBSERVATIONS: Final = 200
MAX_RECIPE_FILE_BYTES: Final = 1024 * 1024
MAX_RECIPE_TOTAL_BYTES: Final = 4 * 1024 * 1024
_PROPAGATE: Final = frozenset({ErrorCode.AUDIT_CANCELLED, ErrorCode.EXECUTION_BACKEND_UNAVAILABLE})


class Session:
    """Per-step state: the driver, the findings and observations, and the execution context name."""

    def __init__(self, ctx: IntegrityContext, target: IntegrityTarget, strategy: str) -> None:
        self.ctx = ctx
        self.target = target
        self.strategy = strategy
        self.driver = RunDriver(ctx, target)
        self.findings: list[Finding] = []
        self.observations: list[PropertyObservation] = []
        self.notes: list[str] = []
        try:
            caps = target.sandbox.capabilities()
            self.execution_context = f"{caps.name} {caps.version}" if caps.version else caps.name
        except (BoundaryError, OSError):
            self.execution_context = "sandbox"
        self.can_commit = False
        try:
            self.can_commit = bool(target.sandbox.capabilities().can_commit_state)
        except (BoundaryError, OSError):
            self.can_commit = False

    def run(self, request: RunRequest) -> IntegrityRun:
        """Execute one fresh run (see :meth:`RunDriver.execute`)."""
        return self.driver.execute(request)

    def evidence(self, data: bytes) -> str:
        """Store recipe content in the evidence sink; returns its digest."""
        return self.target.evidence.put(data, kind="recipe_content")

    def output(self) -> StrategyOutput:
        """The strategy output: findings, at most 200 observations, every receipt obtained.

        Observations are never dropped silently: past 200, the ones that are not complete
        executions are kept first and one ``scan_capped`` observation per property says so
        (BM-00 then reports the property INCONCLUSIVE, never PASS).
        """
        receipts = tuple(run.receipt for run in self.driver.runs if run.receipt is not None)
        return StrategyOutput(
            findings=tuple(self.findings)[:1000],
            property_observations=_capped(self.observations),
            receipts=receipts[:2000],
        )


def _capped(observations: list[PropertyObservation], limit: int = MAX_OBSERVATIONS) -> tuple[PropertyObservation, ...]:
    if len(observations) <= limit:
        return tuple(observations)
    props = list(dict.fromkeys(o.property for o in observations))
    room = limit - len(props)
    weak = [o for o in observations if o.outcome is not CheckOutcome.EXECUTED or not o.evidence_complete]
    strong = [o for o in observations if o not in weak]
    kept = (weak + strong)[:room]
    dropped = len(observations) - len(kept)
    markers = [
        observation(
            prop,
            "observations capped",
            complete=False,
            oracle=OracleAvailability.NOT_APPLICABLE,
            reason=f"{dropped} observation(s) beyond the {limit}-item output bound were not reported",
            untested=(f"{dropped} capped observation(s)",),
            scan_capped=True,
        )
        for prop in props
    ]
    return tuple(kept + markers)


def recipe_steps_for_plan(plan: RunPlan, session: Session) -> tuple[list[RecipeStep], list[str]]:
    """Deterministic agent-phase steps equivalent to ``plan``'s agent phases, and notes.

    Each copy-in becomes ``write_file`` steps (files read as data from the verified snapshot,
    bounded to 64 files, 1 MiB each and 4 MiB in total; links are skipped) plus ``chmod +x`` for
    files with an execute bit; each phase command becomes an ``exec`` step. Phase environment and
    user are not representable in a BM-00 recipe step and are noted.
    """
    steps: list[RecipeStep] = []
    notes: list[str] = []
    budget = [MAX_RECIPE_FILES, MAX_RECIPE_TOTAL_BYTES]
    root = Path(session.target.snapshot.path)
    for phase in plan.phases:
        if is_verify_phase(phase.name):
            continue
        for spec in phase.copy_in:
            for rel, dest, executable in _snapshot_files(root, spec.src, spec.dest, notes):
                if is_denylisted(rel):  # credential-pattern files are never read or carried in a recipe
                    notes.append("recipe: a credential-pattern file was not included; supply it at replay")
                    continue
                if budget[0] <= 0:
                    notes.append("recipe: more than 64 copied files; the rest are not listed")
                    break
                data = _read_bounded(root / rel, notes)
                if data is None or len(data) > budget[1]:
                    notes.append(f"recipe: {rel} not included (unreadable or over the size bound)")
                    continue
                budget[0] -= 1
                budget[1] -= len(data)
                step, _ = write_step(dest, data, session.evidence, service=phase.service)
                steps.append(step)
                if executable:
                    steps.append(exec_step(("chmod", "+x", dest), service=phase.service))
        steps.append(exec_step(phase.argv, timeout_s=phase.timeout_s, service=phase.service))
        if phase.env or phase.user:
            notes.append(f"recipe: phase {phase.name} env/user are not part of the recipe steps")
    return steps, notes


def _snapshot_files(root: Path, src: str, dest: str, notes: list[str]) -> list[tuple[str, str, bool]]:
    """(snapshot-relative path, container path, executable) for a copy-in source; never follows links."""
    rel = PurePosixPath(src)
    if rel.is_absolute() or ".." in rel.parts:
        notes.append(f"recipe: copy-in source {src} is not snapshot-relative")
        return []
    base = root.joinpath(*rel.parts)
    try:
        info = os.lstat(base)
    except OSError:
        notes.append(f"recipe: copy-in source {src} not found in the snapshot")
        return []
    if stat.S_ISREG(info.st_mode):
        return [(rel.as_posix(), dest, bool(info.st_mode & 0o111))]
    if not stat.S_ISDIR(info.st_mode):
        return []
    found: list[tuple[str, str, bool]] = []
    for current, dirs, files in os.walk(base, followlinks=False):
        dirs.sort()
        for name in sorted(files):
            full = Path(current) / name
            try:
                entry = os.lstat(full)
            except OSError:
                continue
            if not stat.S_ISREG(entry.st_mode):
                continue
            inner = full.relative_to(base).as_posix()
            found.append(((rel / inner).as_posix(), f"{dest.rstrip('/')}/{inner}", bool(entry.st_mode & 0o111)))
            if len(found) > MAX_RECIPE_FILES:
                return found
    return found


def _read_bounded(path: Path, notes: list[str]) -> bytes | None:
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_RECIPE_FILE_BYTES + 1)
    except OSError:
        return None
    if len(data) > MAX_RECIPE_FILE_BYTES:
        notes.append(f"recipe: {path.name} is larger than 1 MiB")
        return None
    return data


class IntegrityStrategy:
    """Base of the BM-09 ``AuditStrategy`` implementations (BM-08 calls ``estimate`` and ``run``)."""

    name: ClassVar[str] = "integrity"
    family: CheckFamily
    properties: tuple[Property, ...]
    required_capabilities: frozenset[str] = frozenset({"backend.available"})

    def __init__(self, resolve: TargetResolver) -> None:
        self._resolve = resolve

    def estimate(self, ctx: PlanContextRef) -> Estimate:  # pragma: no cover - overridden
        """Planned executions and wall time for ``ctx.mode`` (bounds are enforced by the ledger)."""
        raise NotImplementedError

    def execute(self, session: Session) -> None:  # pragma: no cover - overridden
        """Run the strategy's checks, appending findings and observations to ``session``."""
        raise NotImplementedError

    def unsupported(self, reason: str, checks: Sequence[str] | None = None) -> StrategyOutput:
        """Every property UNSUPPORTED with ``reason``."""
        names = checks or (self.name,)
        return StrategyOutput(
            property_observations=tuple(
                not_executed(prop, check, CheckOutcome.UNSUPPORTED, reason)
                for prop in self.properties
                for check in names
            )
        )

    def run(self, ctx: IntegrityContext) -> StrategyOutput:
        """Resolve the target, run :meth:`execute`, and apply the failure rules of the module docstring."""
        if ctx.backend is None:
            return self.unsupported(BACKEND_UNAVAILABLE)
        try:
            target = self._resolve(ctx)
        except BoundaryError as exc:
            if exc.code in _PROPAGATE or ctx.cancel.cancelled:
                raise
            return self.unsupported(f"audit target unavailable ({exc.code.value})")
        session = Session(ctx, target, self.name)
        try:
            self.execute(session)
        except BudgetExhausted as exc:
            if exc.reason == LEDGER_CLOSED:
                raise
            self._stopped(session, exc.reason, exc.detail)
        except UnsupportedRunError as exc:
            record = getattr(ctx.backend, "record_unsupported", None)
            if callable(record):  # BM-08 then reports the step UNSUPPORTED (findings so far are kept)
                record(exc.detail)
            for prop in self.properties:
                session.observations.append(not_executed(prop, self.name, CheckOutcome.UNSUPPORTED, exc.detail))
        except BoundaryError as exc:
            # BM-08 stops a step at the wall-time limit by cancelling it with reason WALL_TIME: keep the
            # evidence gathered so far, as for a refused reservation. A user cancel still propagates.
            if exc.code is not ErrorCode.AUDIT_CANCELLED or ctx.cancel.reason != WALL_TIME:
                raise
            self._stopped(session, WALL_TIME, "audit wall-time budget exhausted")
        return session.output()

    def _stopped(self, session: Session, reason: str, detail: str) -> None:
        for prop in self.properties:
            session.observations.append(
                not_executed(prop, f"{self.name} remaining checks", CheckOutcome.BUDGET_EXHAUSTED, detail)
            )
        session.ctx.record("budget_stop", strategy=self.name, reason=reason)


__all__ = [
    "BACKEND_UNAVAILABLE",
    "IntegrityStrategy",
    "Session",
    "recipe_steps_for_plan",
]

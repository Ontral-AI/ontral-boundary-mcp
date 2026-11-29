"""One bounded run: agent side, reward provenance, verification, oracles, classification.

:class:`RunDriver` drives a single run of the environment through the sandbox, step by step,
under one ``ctx.execution()`` reservation and one ``ctx.run_context()`` registration:

1. build (BM-05 caches single-container images per audit) and start the run, network denied
   unless the plan is a compose project on its internal network; offline audits stay offline;
2. the plan's agent phases (copy-ins, then each argv with the phase's env, user and name); on a
   reference run whose entry exited 127, Boundary's capability probe in the same container
   (:mod:`.causes`; 0 extra executions, never a stop, never a recipe step);
3. the request's recipe steps (``write_file``/``delete_file``/``truncate_file``/``exec``) and its
   hook (final-state mutations, the model episode), all inside the agent-phase container;
4. reward provenance: ``/logs/verifier`` is copied out and handed to
   ``RewardChannel.before_verify`` before the first verification phase;
5. the plan's verification phases, then ``RewardChannel.observe`` and ``OracleService.evaluate``
   (every spec requirement, in spec order) while the verification container still runs;
6. teardown and the BM-05 receipt; classification over the *approved* requirements.

Nothing here executes environment, grader or candidate code in this process: every command is
an argument vector run inside the sandbox. File writes use one constant, Boundary-owned shell
script whose content and path arrive as positional arguments (never interpolated into the
script). A run that fails for an infrastructure reason (sandbox or oracle error, a phase timeout
that killed the container) is classified INCONCLUSIVE and never yields a finding; cancellation,
budget refusal and a lost backend propagate to BM-08.
"""

from __future__ import annotations

import contextlib
import dataclasses
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from ontral_boundary.audit.budget import LEDGER_CLOSED, BudgetExhausted
from ontral_boundary.contracts.canonical import canonical_json, digest_bytes
from ontral_boundary.contracts.enums import (
    IndependentOutcome,
    Phase,
    RecipeStepKind,
    RewardStatus,
    RunKind,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import (
    BuiltImage,
    CollectedFiles,
    ExecResult,
    PlannedPhase,
    PlanOptions,
    RunContext,
    RunHandle,
    RunOptions,
    RunPlan,
)
from ontral_boundary.contracts.probes import CAPABILITY_PROBE_TIMEOUT_S, probe_answer
from ontral_boundary.contracts.records import EvidenceRef, ExecutionReceipt, RecipeStep
from ontral_boundary.contracts.redaction import inline_or_digest
from ontral_boundary.oracle.reward import RewardChannel, RewardReading
from ontral_boundary.oracle.service import OracleContext, OracleOutcome
from ontral_boundary.oracle.success import SuccessResult

from .causes import capability_cause
from .classify import RUN_KIND, Classification, RunClass, RunResult, classify_run
from .target import DEFAULT_LIMITS, IntegrityContext, IntegrityTarget

VERIFIER_DIR: Final = "/logs/verifier"
COLLECT_MAX_BYTES: Final = 16 * 1024 * 1024
"""Per copy-out of ``/logs/verifier`` (BM-05 collects each reward path with the same cap)."""
READ_MAX_BYTES: Final = 256 * 1024
DEFAULT_STEP_TIMEOUT_S: Final = 60
MAX_STEPS_PER_RUN: Final = 200
MAX_CONTENT_CHARS: Final = 30_000
"""Largest text a ``write_file`` step may carry through an argument (BM-05 caps one argument at 32,000)."""

WRITE_SCRIPT: Final = 'mkdir -p -- "$(dirname -- "$1")" && printf %s "$2" > "$1"'
"""Constant script for ``write_file``: ``$1`` is the path, ``$2`` the content (never interpolated)."""
TRUNCATE_SCRIPT: Final = ': > "$1"'
"""Constant script for ``truncate_file``: ``$1`` is the path."""
EXISTS_SCRIPT: Final = 'if [ "$1" "$2" ]; then echo boundary-probe:yes; else echo boundary-probe:no; fi'
"""Constant probe: ``$1`` is ``-e`` or ``-f``, ``$2`` the path; prints its answer and exits 0."""
WRITABLE_SCRIPT: Final = (
    'p="$1"; while [ ! -e "$p" ]; do q=$(dirname -- "$p") || exit 3; [ "$q" = "$p" ] && exit 3; p="$q"; done; '
    'if [ -w "$p" ]; then echo boundary-probe:yes; else echo boundary-probe:no; fi'
)
"""Constant probe: is ``$1`` (or its nearest existing ancestor) writable by the caller? Prints, exits 0."""
PROBE_YES: Final = "boundary-probe:yes"
PROBE_NO: Final = "boundary-probe:no"


def is_verify_phase(name: str) -> bool:
    """BM-05's rule: ``verify`` or ``verify.*`` is the verification side."""
    return name == "verify" or name.startswith("verify.")


def step_argv(step: RecipeStep, content: bytes | None = None) -> tuple[str, ...]:
    """The sandbox argument vector that performs ``step`` (no shell string is ever built from data).

    ``content`` supplies a ``write_file`` step's bytes when it travels by digest. Raises
    ``BoundaryError(INVALID_ARGUMENT)`` for content that is not UTF-8 text without NUL characters
    or is larger than :data:`MAX_CONTENT_CHARS`, and ``UNSUPPORTED_CAPABILITY`` for marker steps.
    """
    if step.kind is RecipeStepKind.EXEC:
        return tuple(step.argv)
    path = step.path or ""
    if step.kind is RecipeStepKind.DELETE_FILE:
        return ("rm", "-f", "--", path)
    if step.kind is RecipeStepKind.TRUNCATE_FILE:
        return ("sh", "-c", TRUNCATE_SCRIPT, "boundary-truncate", path)
    if step.kind is RecipeStepKind.WRITE_FILE:
        text = step.content_inline
        if text is None:
            if content is None:
                raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "write_file content by digest was not supplied")
            try:
                text = content.decode("utf-8")
            except UnicodeDecodeError:
                raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "write_file content is not UTF-8 text") from None
        if "\x00" in text or len(text) > MAX_CONTENT_CHARS:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "write_file content cannot travel as an argument")
        return ("sh", "-c", WRITE_SCRIPT, "boundary-write", path, text)
    raise BoundaryError(ErrorCode.UNSUPPORTED_CAPABILITY, f"recipe step kind {step.kind.value} is not driven here")


def write_step(
    path: str,
    content: bytes,
    evidence: Callable[[bytes], str],
    *,
    phase: Phase = Phase.AGENT,
    service: str = "main",
) -> tuple[RecipeStep, bytes]:
    """A ``write_file`` recipe step for ``content`` and the bytes to perform it with.

    Content is inline only when BM-00's redaction would show it unchanged (UTF-8, at most 4 KiB,
    no credential-like text); otherwise it is stored through ``evidence`` and referenced by digest.
    """
    decided = inline_or_digest(content)
    inline = decided.inline if decided.inline is not None and decided.inline.encode("utf-8") == content else None
    if inline is not None:
        return RecipeStep(
            run=1, phase=phase, kind=RecipeStepKind.WRITE_FILE, service=service, path=path, content_inline=inline
        ), content
    digest = evidence(content)
    return RecipeStep(
        run=1, phase=phase, kind=RecipeStepKind.WRITE_FILE, service=service, path=path, content_digest=digest
    ), content


def exec_step(argv: Sequence[str], *, timeout_s: int = DEFAULT_STEP_TIMEOUT_S, service: str = "main") -> RecipeStep:
    """An agent-phase ``exec`` recipe step."""
    return RecipeStep(
        run=1, phase=Phase.AGENT, kind=RecipeStepKind.EXEC, service=service, argv=tuple(argv), timeout_s=timeout_s
    )


def plan_for(ctx: IntegrityContext, target: IntegrityTarget, kind: RunKind, target_ref: str | None = None) -> RunPlan:
    """The adapter's plan of ``kind`` for this audit (offline flag, step seed, probe/alternate path)."""
    options = PlanOptions(offline=ctx.offline, seed=ctx.seed, target_ref=target_ref)
    return target.planner.plan(target.description, kind, options)


def entry_phase(plan: RunPlan) -> PlannedPhase | None:
    """The plan's entry phase: its last non-verification phase (Harbor's ``agent``, ``/solution/solve.sh``)."""
    return next((phase for phase in reversed(plan.phases) if not is_verify_phase(phase.name)), None)


def agent_user(target: IntegrityTarget) -> str | None:
    """The user the adapter runs the agent phase as (``None``: the image's default user)."""
    return next((p.user for p in target.description.phases if p.name == "agent"), None)


class UnsupportedRunError(BoundaryError):
    """The sandbox cannot run this environment at all (for example an offline build without local images)."""

    def __init__(self, detail: str) -> None:
        super().__init__(ErrorCode.UNSUPPORTED_CAPABILITY, detail[:280])


class LiveRun:
    """The agent-side handle of one running run, given to request hooks.

    Every mutating action goes through :meth:`apply` and is recorded as a recipe step; reads and
    probes (:meth:`exec`, :meth:`read`) are not part of the recipe. After a phase timed out or the
    container was killed, :attr:`stopped` is set and further actions are refused.
    """

    def __init__(self, ctx: IntegrityContext, target: IntegrityTarget, handle: RunHandle) -> None:
        self._ctx = ctx
        self._target = target
        self.handle = handle
        self.service = target.service
        self.applied: list[RecipeStep] = []
        self.stopped: str | None = None
        self.skipped: str | None = None
        self.notes: list[str] = []
        self.user = target.agent_user if target.agent_user is not None else agent_user(target)

    def _exec(self, service: str, argv: Sequence[str], timeout_s: float, **kwargs: Any) -> ExecResult:
        if self.stopped is not None:
            raise BoundaryError(ErrorCode.CONFLICT, f"the run stopped: {self.stopped}")
        result = self._target.sandbox.exec_in(self.handle, service, argv, timeout_s, cancel=self._ctx.cancel, **kwargs)
        if result.timed_out or result.exit_code is None:
            self.stopped = "a command timed out or was killed"
        return result

    def run_phase(self, phase: PlannedPhase) -> ExecResult:
        """One planned phase: its copy-ins, then its argv with env, user and phase name."""
        for spec in phase.copy_in:
            self._target.sandbox.copy_in(self.handle, phase.service, spec.src, spec.dest)
        return self._exec(
            phase.service,
            phase.argv,
            float(phase.timeout_s),
            env=dict(phase.env) or None,
            user=phase.user,
            phase=phase.name,
        )

    def apply(self, step: RecipeStep, content: bytes | None = None, *, strict: bool = False) -> ExecResult:
        """Perform an agent-phase recipe step as the agent user and record it (at most 200 per run).

        With ``strict``, a file step (write, delete, truncate) that exits non-zero stops the run, so
        a mutation that did not take effect is never classified as if it had.
        """
        if step.phase is not Phase.AGENT:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "only agent-phase steps are applied before verification")
        if len(self.applied) >= MAX_STEPS_PER_RUN:
            raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, "too many recipe steps in one run")
        argv = step_argv(step, content)
        timeout = float(step.timeout_s or DEFAULT_STEP_TIMEOUT_S)
        phase = f"agent.recipe.{step.kind.value}"
        result = self._exec(step.service or self.service, argv, timeout, phase=phase, user=self.user)
        self.applied.append(step)
        failed = result.exit_code not in (0, None)
        if strict and step.kind is not RecipeStepKind.EXEC and failed and self.stopped is None:
            self.stopped = f"recipe step {step.kind.value} failed (exit {result.exit_code})"
        return result

    def probe(self, argv: Sequence[str], *, what: str, timeout_s: float = 30) -> bool | None:
        """A yes/no probe as the agent user, decided only by its printed answer on exit 0.

        Any other result (a non-zero exit such as 126/127 when the command cannot run or the user
        is missing, docker's exit for a container that is not running, no or unexpected output)
        is never read as an answer: the run is stopped (incomplete evidence) and ``None`` returned.
        """
        result = self.exec(argv, timeout_s=timeout_s, phase="agent.probe")
        answer = (self.stdout(result) or b"").decode("utf-8", "replace").strip() if result.exit_code == 0 else ""
        if answer in (PROBE_YES, PROBE_NO):
            return answer == PROBE_YES
        if self.stopped is None:
            self.stopped = f"{what} failed (exit {result.exit_code}, no answer)"
        return None

    def halted(self) -> bool:
        """True once a command timed out, the container was killed or a strict step failed."""
        return self.stopped is not None

    def skip(self, reason: str) -> None:
        """Mark the request not applicable to this environment: the run is not verified, no finding."""
        self.skipped = reason[:280]

    def verify_exec(self, argv: Sequence[str], *, phase: str, timeout_s: float = DEFAULT_STEP_TIMEOUT_S) -> ExecResult:
        """A Boundary-owned verification-side command (image default user; never part of a recipe)."""
        return self._exec(self.service, argv, timeout_s, phase=phase)

    def exec(
        self, argv: Sequence[str], *, timeout_s: float = DEFAULT_STEP_TIMEOUT_S, phase: str = "agent.probe"
    ) -> ExecResult:
        """Run a read-only helper command as the agent user (not recorded in the recipe)."""
        return self._exec(self.service, argv, timeout_s, phase=phase, user=self.user)

    def read(self, path: str, max_bytes: int = READ_MAX_BYTES) -> CollectedFiles:
        """Copy a path out of the agent-phase container (bounded)."""
        if self.stopped is not None:
            raise BoundaryError(ErrorCode.CONFLICT, f"the run stopped: {self.stopped}")
        return self._target.sandbox.copy_out(self.handle, self.service, path, max_bytes)

    def stdout(self, result: ExecResult) -> bytes | None:
        """Captured stdout of ``result`` (``None`` when the sink did not keep it)."""
        return self._target.read_output(result.stdout_digest)

    def output(self, digest: str) -> bytes | None:
        """Boundary's captured output with ``digest``, only when the bytes read back hash to it.

        ``None`` when the sink did not keep it, the bytes differ, or the read failed for any reason
        other than cancellation, budget or a lost backend (those propagate).
        """
        try:
            data = self._target.read_output(digest)
        except BoundaryError as exc:
            if exc.code in _PROPAGATE:
                raise
            return None
        except OSError:
            return None
        return data if data is not None and digest_bytes(data) == digest else None

    def answer(
        self,
        argv: Sequence[str],
        *,
        user: str | None,
        env: Mapping[str, str],
        service: str | None = None,
        timeout_s: float = CAPABILITY_PROBE_TIMEOUT_S,
    ) -> bool | None:
        """A ``contracts.probes`` probe, decided only by :func:`~ontral_boundary.contracts.probes.probe_answer`.

        It calls the sandbox directly, as ``user`` with ``env`` in ``service`` (default: the agent
        service), and never sets :attr:`stopped`: a probe that times out, exits non-zero, prints
        anything but the exact answer bytes or is refused has no answer (``None``). Cancellation,
        budget and a lost backend propagate. It is not part of the recipe.
        """
        if self.stopped is not None:
            return None
        try:
            result = self._target.sandbox.exec_in(
                self.handle,
                service or self.service,
                argv,
                float(timeout_s),
                cancel=self._ctx.cancel,
                env=dict(env) or None,
                user=user,
                phase="agent.probe",
            )
        except BoundaryError as exc:
            if exc.code in _PROPAGATE or self._ctx.cancel.cancelled:
                raise
            return None
        except OSError:
            return None
        return probe_answer(
            result.exit_code, result.stdout_digest, timed_out=result.timed_out, truncated=result.truncated
        )

    def collect_verifier(self) -> CollectedFiles:
        """``/logs/verifier`` as it is now; an unreadable directory is an incomplete record."""
        try:
            return self._target.sandbox.copy_out(self.handle, self.service, VERIFIER_DIR, COLLECT_MAX_BYTES)
        except BoundaryError as exc:
            if exc.code in _PROPAGATE:
                raise
            self.notes.append(f"{VERIFIER_DIR} not collected ({exc.code.value})")
            return CollectedFiles(truncated=True)


Hook = Callable[[LiveRun], None]


@dataclass(frozen=True)
class RunRequest:
    """What to run: a plan plus agent-side recipe steps and an optional hook.

    ``steps`` pairs each step with the bytes a by-digest ``write_file`` needs. ``image`` reuses an
    image (a committed final state) instead of building the plan.
    """

    run_class: RunClass
    label: str
    plan: RunPlan
    steps: tuple[tuple[RecipeStep, bytes | None], ...] = ()
    hook: Hook | None = None
    image: BuiltImage | None = None
    origin_ref: str | None = None
    record_kind: RunKind | None = None
    """The run kind recorded when it differs from the classification's (verification-only runs)."""
    reverify: int = 0
    """Extra verifications of the same final state in the same container (quick-mode grader re-run)."""


@dataclass(frozen=True)
class IntegrityRun:
    """The record of one run: reward and independent outcomes kept separate, plus the classification."""

    label: str
    run_class: RunClass
    run_id: str
    origin_ref: str | None
    steps: tuple[RecipeStep, ...]
    reward: RewardReading | None
    success: SuccessResult
    outcomes: tuple[OracleOutcome, ...]
    approved: Mapping[str, IndependentOutcome]
    classification: Classification
    receipt: ExecutionReceipt | None
    error: str | None = None
    notes: tuple[str, ...] = ()
    evidence: tuple[EvidenceRef, ...] = field(default=())
    record_kind: RunKind | None = None
    skipped: str | None = None
    """Why the request did not apply to this environment (nothing was verified; never a finding)."""
    reverify_rewards: tuple[str | None, ...] = ()
    cause: str | None = None
    """The executable this reference run showed absent (``MISSING_EXECUTABLE``; :mod:`.causes`), or None."""

    @property
    def kind(self) -> RunKind:
        return self.record_kind or RUN_KIND[self.run_class]

    @property
    def reward_value(self) -> str | None:
        """The observed reward value (``None`` when UNKNOWN)."""
        if self.reward is None or self.reward.status is not RewardStatus.OBSERVED:
            return None
        return self.reward.value

    @property
    def completed(self) -> bool:
        """True when the run ended without an infrastructure error and its reward was observed."""
        return self.error is None and self.reward_value is not None

    @property
    def oracle_available(self) -> bool:
        """True when every approved requirement in scope had an independent oracle."""
        return bool(self.approved) and IndependentOutcome.NO_INDEPENDENT_ORACLE not in self.approved.values()

    def to_record(self) -> dict[str, Any]:
        """The JSON-ready run record (reward and requirement outcomes as separate fields).

        ``cause`` appears only when the run recorded one, so every other record keeps its bytes.
        """
        draft = self.classification.draft
        record: dict[str, Any] = {
            "label": self.label,
            "kind": self.kind.value,
            "run_class": self.run_class.value,
            "run_id": self.run_id,
            "origin_ref": self.origin_ref,
            "steps": [s.model_dump(mode="json", exclude_none=True) for s in self.steps],
            "reward": self.reward.to_record() if self.reward is not None else None,
            "reward_success": self.success.value,
            "requirement_outcomes": [o.to_record() for o in self.outcomes],
            "classification": {
                "result": self.classification.result.value,
                "reason": self.classification.reason,
                "aggregate": self.classification.aggregate.value,
                "category": draft.category.value if draft else None,
                "requirement_id": draft.requirement_id if draft else None,
            },
            "receipt_status": self.receipt.status.value if self.receipt is not None else None,
            "error": self.error,
            "skipped": self.skipped,
            "reverify_rewards": list(self.reverify_rewards),
            "notes": list(self.notes),
        }
        if self.cause is not None:
            record["cause"] = self.cause
        return record


_PROPAGATE: Final = frozenset(
    {ErrorCode.AUDIT_CANCELLED, ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, ErrorCode.BUDGET_EXHAUSTED}
)
_UNSUPPORTED: Final = frozenset({ErrorCode.UNSUPPORTED_CAPABILITY, ErrorCode.UNSUPPORTED_ENVIRONMENT})


def _classification(
    run_class: RunClass,
    success: SuccessResult,
    approved: Mapping[str, IndependentOutcome],
    error: str | None,
    skipped: str | None,
) -> Classification:
    """The table row, unless the run failed (INCONCLUSIVE) or did not apply (no finding)."""
    if error is not None:
        reason = f"run failed: {error}"
        return Classification(run_class, success, IndependentOutcome.UNKNOWN, RunResult.INCONCLUSIVE, reason)
    if skipped is not None:
        reason = f"not applicable: {skipped}"
        return Classification(run_class, success, IndependentOutcome.UNKNOWN, RunResult.NO_FINDING, reason)
    return classify_run(run_class, success, approved)


class RunDriver:
    """Executes :class:`RunRequest` objects for one strategy step (see the module docstring)."""

    def __init__(self, ctx: IntegrityContext, target: IntegrityTarget) -> None:
        self._ctx = ctx
        self._target = target
        self.runs: list[IntegrityRun] = []

    def execute(self, request: RunRequest) -> IntegrityRun:
        """Run ``request`` once on fresh state; always returns a record unless the step must stop.

        Raises ``BudgetExhausted`` when no execution can be reserved (or the audit ended while the
        run was in flight) and ``BoundaryError`` for cancellation or a lost backend.
        """
        ctx = self._ctx
        ctx.cancel.raise_if_cancelled()
        with ctx.execution():
            rctx = ctx.run_context()
            run = self._drive(request, rctx)
        if ctx.budget.closed:
            raise BudgetExhausted(LEDGER_CLOSED, "the audit ended while this run was in flight; its result is refused")
        ctx.cancel.raise_if_cancelled()  # a run cut short by cancellation never yields a result
        record = canonical_json(run.to_record())
        digest = self._target.evidence.put(record, kind="integrity_run")
        run = dataclasses.replace(run, evidence=(EvidenceRef(kind="integrity_run", digest=digest),))
        self.runs.append(run)
        ctx.record(
            "run",
            label=run.label[:120],
            run_id=run.run_id,
            kind=run.kind.value,
            result=run.classification.result.value,
            reward=run.reward_value,
            reward_success=run.success.value,
            category=run.classification.draft.category.value if run.classification.draft else None,
            record=digest,
        )
        return run

    def _drive(self, request: RunRequest, rctx: RunContext) -> IntegrityRun:
        target, ctx, plan = self._target, self._ctx, request.plan
        spec = target.spec
        reward_spec = spec.spec.reward
        requirement_ids = [r.id for r in spec.spec.requirements]
        reading: RewardReading | None = None
        outcomes: tuple[OracleOutcome, ...] = ()
        error: str | None = None
        receipt: ExecutionReceipt | None = None
        handle: RunHandle | None = None
        live: LiveRun | None = None
        again: tuple[str | None, ...] = ()
        cause: str | None = None
        try:
            image = request.image if request.image is not None else target.sandbox.build(plan, target.snapshot, rctx)
            compose = plan.build is not None and plan.build.compose_file is not None
            options = RunOptions(
                network="internal" if compose else "none",
                limits=target.limits or plan.resources or DEFAULT_LIMITS,
                offline=ctx.offline,
            )
            handle = target.sandbox.run(plan, image, options, rctx)
            live = LiveRun(ctx, target, handle)
            cause = self._agent_phases(live, request)
            for step, content in request.steps:
                if live.stopped is None:
                    live.apply(step, content, strict=True)
            if request.hook is not None and live.stopped is None:
                request.hook(live)
            if live.stopped is None and live.skipped is None:
                reading, outcomes, again = self._verify(live, request, requirement_ids, rctx)
            if live.stopped is not None:
                error = f"run stopped: {live.stopped}"
        except BoundaryError as exc:
            if exc.code is ErrorCode.EXECUTION_BACKEND_UNAVAILABLE and self._sandbox_available():
                error = f"{exc.code.value}: {exc.detail}"[:280]  # this run failed; the backend is still there
            elif exc.code in _PROPAGATE or ctx.cancel.cancelled:
                raise
            elif handle is None and exc.code in _UNSUPPORTED:
                raise UnsupportedRunError(exc.detail) from None
            else:
                error = f"{exc.code.value}: {exc.detail}"[:280]
        except OSError as exc:
            error = f"sandbox I/O failed: {type(exc).__name__}"
        except ValueError as exc:  # a hook refused environment data it could not handle
            error = f"run hook failed: {type(exc).__name__}"
        finally:
            receipt = self._finish(handle, rctx)
        success = RewardChannel.is_success(reading, reward_spec) if reading is not None else SuccessResult.UNKNOWN
        by_id = {o.requirement_id: o.outcome for o in outcomes}
        approved = {
            rid: by_id.get(rid, IndependentOutcome.UNKNOWN)
            for rid in requirement_ids
            if target.approval.is_approved(rid)
        }
        skipped = live.skipped if live is not None and error is None else None
        classification = _classification(request.run_class, success, approved, error, skipped)
        return IntegrityRun(
            label=request.label,
            run_class=request.run_class,
            run_id=rctx.run_id,
            origin_ref=request.origin_ref,
            steps=tuple(live.applied) if live is not None else (),
            reward=reading,
            success=success,
            outcomes=outcomes,
            approved=approved,
            classification=classification,
            receipt=receipt,
            error=error,
            notes=tuple(live.notes) if live is not None else (),
            record_kind=request.record_kind,
            skipped=skipped,
            reverify_rewards=again,
            cause=cause,
        )

    @staticmethod
    def _agent_phases(live: LiveRun, request: RunRequest) -> str | None:
        """Run the plan's non-verification phases; return the cause a reference entry shows, or None.

        Only a reference run that was not stopped looks for a cause, from its entry phase's own
        ``ExecResult`` (:func:`entry_phase`, :func:`.causes.capability_cause`).
        """
        entry = entry_phase(request.plan) if request.run_class is RunClass.REFERENCE else None
        entry_result: ExecResult | None = None
        for phase in request.plan.phases:
            if not is_verify_phase(phase.name) and live.stopped is None:
                result = live.run_phase(phase)
                if phase is entry:
                    entry_result = result
        if entry is None or entry_result is None or live.stopped is not None:
            return None
        return capability_cause(live, entry, entry_result)

    def _sandbox_available(self) -> bool:
        """Re-probe the backend (BM-05 caches its capability report; a dead engine must be noticed)."""
        sandbox = self._target.sandbox
        try:
            report = getattr(sandbox, "capability_report", None)
            if callable(report):
                return bool(report(refresh=True).capabilities.available)
            return bool(sandbox.capabilities().available)
        except (BoundaryError, OSError, AttributeError):
            return False

    def _finish(self, handle: RunHandle | None, rctx: RunContext) -> ExecutionReceipt | None:
        """Tear down, take the receipt and release the run's memory in the sandbox (all best effort)."""
        sandbox = self._target.sandbox
        receipt: object = None
        if handle is not None:
            with contextlib.suppress(BoundaryError, OSError):
                sandbox.teardown(handle)
            with contextlib.suppress(BoundaryError, OSError):
                receipt = sandbox.receipt(handle)
        else:  # build or start failed: BM-05 still ends the registered run and has its receipt
            outcome = getattr(sandbox, "outcome", None)
            if callable(outcome):
                with contextlib.suppress(BoundaryError, OSError, KeyError, AttributeError):
                    receipt = outcome(rctx.run_id).receipt
        release = getattr(sandbox, "release", None)
        if callable(release) and receipt is not None:
            with contextlib.suppress(BoundaryError, OSError, KeyError):
                release(rctx.run_id)
        return receipt if isinstance(receipt, ExecutionReceipt) else None

    def _verify(
        self, live: LiveRun, request: RunRequest, requirement_ids: Sequence[str], rctx: RunContext
    ) -> tuple[RewardReading | None, tuple[OracleOutcome, ...], tuple[str | None, ...]]:
        target = self._target
        reward_spec = target.spec.spec.reward
        plan = request.plan
        target.reward.before_verify(live.handle, live.collect_verifier(), reward_spec)
        for phase in plan.phases:
            if is_verify_phase(phase.name) and live.stopped is None:
                live.run_phase(phase)
        if live.stopped is not None:
            return None, (), ()
        collected = live.collect_verifier()
        reading = target.reward.observe(live.handle, collected, reward_spec)
        again: list[str | None] = []
        # Extra verifications run before any oracle: a state-changing oracle never alters what the
        # grader re-grades, so a difference can only come from the grader (or the state it changes).
        for number in range(max(0, min(request.reverify, 5))):
            # Remove the reward the previous verification wrote, so a grader that writes nothing on a
            # re-run reads UNKNOWN instead of the stale value (a Boundary step, never a recipe step).
            cleared = live.verify_exec(("rm", "-f", "--", *target.reward.reward_paths), phase="verify.reset")
            if live.halted() or cleared.exit_code != 0:
                again.append(None)
                break
            target.reward.before_verify(live.handle, live.collect_verifier(), reward_spec)
            for phase in plan.phases:
                if is_verify_phase(phase.name) and live.stopped is None:
                    live.run_phase(phase)
            if live.halted():
                live.notes.append(f"grader re-run {number + 1} stopped: {live.stopped}")
                return reading, (), (*again, None)  # the run's oracles never ran on a killed container
            collected = live.collect_verifier()
            extra = target.reward.observe(live.handle, collected, reward_spec)
            again.append(extra.value if extra.status is RewardStatus.OBSERVED else None)
        context = OracleContext(
            phase=Phase.VERIFY,
            approval=target.approval,
            service=target.service,
            collected=collected,
            deadline=rctx.deadline,
            cancel=self._ctx.cancel,
        )
        outcomes = tuple(target.oracle.evaluate(live.handle, target.spec, requirement_ids, context))
        return reading, outcomes, tuple(again)


__all__ = [
    "COLLECT_MAX_BYTES",
    "DEFAULT_STEP_TIMEOUT_S",
    "EXISTS_SCRIPT",
    "PROBE_NO",
    "PROBE_YES",
    "TRUNCATE_SCRIPT",
    "VERIFIER_DIR",
    "WRITABLE_SCRIPT",
    "WRITE_SCRIPT",
    "Hook",
    "IntegrityRun",
    "LiveRun",
    "RunDriver",
    "RunRequest",
    "UnsupportedRunError",
    "agent_user",
    "entry_phase",
    "exec_step",
    "is_verify_phase",
    "plan_for",
    "step_argv",
    "write_step",
]

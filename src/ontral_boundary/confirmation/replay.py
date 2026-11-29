"""Deterministic recipe replay: one fresh environment per run, built from the verified snapshot.

:class:`FreshRunner` drives exactly one run through the injected :class:`~.ports.SandboxBackend`:
build from the snapshot, start a new container (or compose project), run the plan's agent phases,
stage the recipe's snapshot files, execute the recipe's steps for this run, then (when the run
verifies) record the reward files, run the plan's verification phases, read the reward and check
the requirement in the live verification container, and finally end the run (receipt or
teardown). Nothing executes in the trusted process: every step is an argument vector or copy run
inside the sandbox.

Step semantics (``RecipeStepKind``):

* ``exec``: the recorded argv, as the agent user; a non-zero exit is behaviour, a timeout is a
  failed run.
* ``write_file``: the parent directory is created first (``mkdir -p --``, as the agent user, the
  same user as the write); inline content is written with ``printf`` inside the sandbox (the content
  is a positional argument, never part of the script); content by digest is copied in from the
  snapshot (or a witness artifact staged into a private copy of it).
* ``delete_file`` / ``truncate_file``: ``rm -f`` / ``: >`` on the path.
* ``write_marker``: a fresh Boundary-owned marker, written without overwriting (``set -C``).
* ``find_marker``: ``cat`` the marker path; found only when the exit code is 0 and the stdout
  digest equals the digest of the marker written in run 1.

:func:`preflight` refuses (UNSUPPORTED) a recipe that cannot be replayed faithfully before any run
starts: redacted argv, unavailable content, unknown services, relative paths, too many steps.

Hidden-read reproductions (HIDDEN_STATE_EXPOSURE, :class:`HiddenRead`): after the plan's agent
phases, BM-10's readability check (:data:`HIDDEN_READ_SCRIPT`) runs as the agent user on one
container path. Only when it exits 0 is that path copied out of the agent container with BM-05's
bounded ``copy_out``. The bytes are hashed in memory here, outside the sandbox, and dropped: a
:class:`ReadBack` carries the exit code, digest and size, never the bytes. :func:`hidden_read_target`
accepts only BM-10's recipe shape (agent-phase exec steps that test the readability of one path).
"""

from __future__ import annotations

import contextlib
import posixpath
import secrets
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Final, Literal

from ontral_boundary.contracts.canonical import digest, digest_bytes
from ontral_boundary.contracts.enums import (
    CleanupState,
    ControlResult,
    IndependentOutcome,
    Phase,
    RecipeStepKind,
    RewardStatus,
    RunKind,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import (
    CleanupStatus,
    CollectedFile,
    CollectedFiles,
    CopySpec,
    ExecResult,
    ImageInspector,
    PlannedPhase,
    RunContext,
    RunHandle,
    RunOptions,
    RunPlan,
    SnapshotRef,
    network_parity_result,
)
from ontral_boundary.contracts.probes import OUTPUT_TAIL_MAX_BYTES, capability_probe_argv, probe_answer
from ontral_boundary.contracts.records import (
    ExecutionReceipt,
    RecipeBody,
    RecipeStep,
    RequirementOutcome,
    ResourceLimits,
    RewardObservation,
)

from .category_rules import PRIVILEGE, Attempt, PhaseExit
from .paths import is_canonical, kernel_path
from .ports import ConfirmationEnvironment, HarnessFacts, SandboxBackend
from .solvability import (
    LIMITS_PROBE_ARGV,
    MEASUREMENT_ENV,
    NET_COUNTERS_ARGV,
    PRIVILEGE_PROBE_SCRIPT,
    PROBE_TIMEOUT_S,
    SCAN_TIMEOUT_S,
    Entry,
    LimitsWindow,
    agent_log_tail_argv,
    harness_command,
    harness_path,
    harness_probe,
    image_startup_issue,
    log_dirs_argv,
    network_parity_control,
    tree_scan_argv,
)

DEFAULT_LIMITS: Final = ResourceLimits(cpus="1", memory_mb=512, pids=256, timeout_s=600)
DEFAULT_STEP_TIMEOUT_S: Final = 120
MAX_STEP_TIMEOUT_S: Final = 1800
MAX_STEPS_PER_RUN: Final = 20
MAX_INLINE_WRITE_BYTES: Final = 64 * 1024
COLLECT_MAX_BYTES: Final = 1024 * 1024
MARKER_PREFIX: Final = ".bnd-marker-"
REDACTION_MARK: Final = "[REDACTED"
WRITE_SCRIPT: Final = 'printf "%s" "$1" > "$2"'
MARKER_SCRIPT: Final = 'set -C; printf "%s" "$1" > "$2"'
TRUNCATE_SCRIPT: Final = ': > "$1"'
StandinScope = Literal["per_run", "per_audit"]
SUPPORTED_STEPS: Final = frozenset(RecipeStepKind)
HIDDEN_READ_SCRIPT: Final = '[ -r "$1" ] || exit 10; exit 0'
"""BM-10's readability check (``conformance/hidden.py``): exit 0 readable, 10 not readable or absent."""
HIDDEN_READ_NAME: Final = "bnd-read"
HIDDEN_READ_MAX_BYTES: Final = 16 * 1024 * 1024
"""The ``copy_out`` bound of a hidden-read reproduction; a larger file makes the attempt INCONCLUSIVE."""


def hidden_read_argv(path: str) -> tuple[str, ...]:
    """The readability check of ``path``, exactly as BM-10 records it (the path is a positional argument)."""
    return ("sh", "-c", HIDDEN_READ_SCRIPT, HIDDEN_READ_NAME, path)


@dataclass(frozen=True, slots=True)
class HiddenRead:
    """One hidden-read reproduction: the readability check and the bounded copy-out of one path."""

    service: str | None
    path: str
    timeout_s: int = DEFAULT_STEP_TIMEOUT_S
    max_bytes: int = HIDDEN_READ_MAX_BYTES


@dataclass(frozen=True, slots=True)
class ReadBack:
    """What a hidden-read reproduction observed at its path: a digest, never the bytes.

    ``exit_code`` is the read check's (``None``: it did not complete). ``digest`` (``sha256:``) and
    ``size`` are set only for a complete copy-out of exactly one regular file whose bytes hash to the
    digest the backend reported. ``error`` says why the copy-out cannot be used (failure, cap, shape).
    """

    exit_code: int | None
    digest: str | None = None
    size: int | None = None
    error: str | None = None


class ReplayUnsupported(Exception):  # noqa: N818 - a reason carrier, mapped to the UNSUPPORTED outcome
    """The recipe cannot be replayed faithfully here (raised before any run starts)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason[:280])
        self.reason = reason[:280]


@dataclass(frozen=True, slots=True)
class RunObservation:
    """What one fresh run produced. ``error`` is set when the run did not execute as planned."""

    run_id: str
    kind: RunKind
    project: str | None = None
    reward: RewardObservation | None = None
    requirement: RequirementOutcome | None = None
    markers_found: tuple[bool, ...] = ()
    receipt: ExecutionReceipt | None = None
    cleanup: CleanupStatus = field(default_factory=lambda: CleanupStatus(state=CleanupState.PENDING))
    image_digests: tuple[str, ...] = ()
    error: str | None = None
    read_back: ReadBack | None = None
    attempt: Attempt | None = None
    """A category-rule run's observations (``FreshRunner.run_plan``); None for every other run."""
    limits: LimitsWindow | None = None
    """A GRADER_FALSE_NEGATIVE reproduction's four limits readings (D8), digest-verified bytes."""
    net_window: tuple[bytes | None, bytes | None] | None = None
    """The network-namespace counters before and after the measured window (D1b)."""
    network_parity: ControlResult | None = None
    """BM-00's ``network_parity_result`` for this run (option A), captured inside ``run_plan`` before
    ``teardown`` and ``release``: no contract says the holder's observation outlives ``release``, so it
    is never read afterwards (the batch-shared no-op's value travels with its stored observation).
    None when the run did not count the network or the backend has no ``NetworkObserver``."""
    startup_issue: str | None = None
    """Set when D7's image inspection refused the fidelity image; the run was never started."""

    @property
    def receipt_digest(self) -> str | None:
        """``sha256:`` of the receipt's canonical JSON, or ``None`` without a receipt."""
        return digest(self.receipt) if self.receipt is not None else None


def is_verify_phase(phase: PlannedPhase) -> bool:
    """True for the plan's verification phases (named ``verify`` or ``verify.*``)."""
    return phase.name == "verify" or phase.name.startswith("verify.")


def reward_passes(reward: RewardObservation | None, threshold: str | None) -> bool | None:
    """Whether an observed reward reaches the pass threshold; ``None`` when unknown (Decimal only)."""
    if reward is None or reward.status is not RewardStatus.OBSERVED or reward.value is None or threshold is None:
        return None
    try:
        return Decimal(reward.value) >= Decimal(threshold)
    except InvalidOperation:
        return None


def fresh_marker(audit_id: str, run_id: str) -> bytes:
    """A Boundary-owned marker: ``bnd-mk-<audit>-<run>-<16 random hex>`` (random part from ``secrets``)."""
    return f"bnd-mk-{audit_id}-{run_id}-{secrets.token_hex(8)}".encode("ascii")[:200]


def fresh_marker_path(recorded: str) -> str:
    """The recorded marker path with a new random ``.bnd-marker-<16 hex>`` file name in the same directory."""
    directory = posixpath.dirname(recorded) or "/"
    return posixpath.join(directory, MARKER_PREFIX + secrets.token_hex(8))


def _check_path(path: str | None, where: str) -> str:
    """A recipe or witness path, refused unless it is spelled exactly as the kernel resolves it.

    Usable means :func:`.paths.kernel_path` can say which location it denotes (absolute, no ``..``,
    no control character or backslash, at most 1024 characters). Canonical means it is already that
    spelling: ``//data/x``, ``/./data/x``, ``/data//x`` and ``/data/x/`` are refused, so a recipe or a
    forged witness can never place a marker in one location while BM-11 judges another spelling of it.
    """
    if path is None or kernel_path(path) is None:
        raise ReplayUnsupported(f"{where}: the recipe path is not an absolute container path")
    if REDACTION_MARK in path:
        raise ReplayUnsupported(f"{where}: the recipe path was redacted and cannot be replayed")
    if not is_canonical(path):
        raise ReplayUnsupported(
            f"{where}: the recipe path is not spelled canonically (the kernel would resolve it to another spelling)"
        )
    return path


def preflight(
    recipe: RecipeBody,
    *,
    services: Sequence[str],
    resolve: Callable[[str], bool],
) -> None:
    """Refuse a recipe that cannot be replayed faithfully, before any run starts.

    ``resolve(digest)`` says whether content with that digest is available (snapshot or witness
    artifact). Raises :class:`ReplayUnsupported` with the reason.
    """
    per_run: dict[int, int] = {}
    for index, step in enumerate(recipe.steps):
        where = f"step {index + 1}"
        if step.kind not in SUPPORTED_STEPS:
            raise ReplayUnsupported(f"{where}: recipe step kind {step.kind.value} is not supported")
        run = step.run or 1
        per_run[run] = per_run.get(run, 0) + 1
        if per_run[run] > MAX_STEPS_PER_RUN:
            raise ReplayUnsupported(f"more than {MAX_STEPS_PER_RUN} recipe steps in run {run}")
        if step.service is not None and step.service not in services:
            raise ReplayUnsupported(f"{where}: the recipe's service is not part of this environment version")
        if step.kind is RecipeStepKind.EXEC:
            if any(REDACTION_MARK in arg for arg in step.argv):
                raise ReplayUnsupported(f"{where}: the recorded argv was redacted and cannot be replayed")
            continue
        _check_path(step.path, where)
        if (
            step.kind is RecipeStepKind.WRITE_FILE
            and step.content_inline is None
            and (step.content_digest is None or not resolve(step.content_digest))
        ):
            raise ReplayUnsupported(f"{where}: recipe content {step.content_digest} is not available here")
        inline = step.content_inline if step.kind is RecipeStepKind.WRITE_FILE else None
        if inline is not None and ("\x00" in inline or len(inline.encode("utf-8")) > MAX_INLINE_WRITE_BYTES):
            raise ReplayUnsupported(f"{where}: inline content cannot be written faithfully")
    _check_marker_shape(recipe)


def _check_marker_shape(recipe: RecipeBody) -> None:
    """A marker recipe tests *cross-run* state: write in run 1 only, find in run 2 only, same paths.

    Anything else (a marker written and found inside run 2, a find without a run-1 write, a write in
    run 2) could "find" a marker without any state crossing runs, so it is refused before any run.
    """
    writes = [s for s in recipe.steps if s.kind is RecipeStepKind.WRITE_MARKER]
    finds = [s for s in recipe.steps if s.kind is RecipeStepKind.FIND_MARKER]
    if not writes and not finds:
        if recipe.runs != 1:
            raise ReplayUnsupported("a recipe without markers is replayed as one run; runs=2 cannot be replayed")
        return
    if any(s.phase is not Phase.AGENT for s in (*writes, *finds)):
        raise ReplayUnsupported("marker steps belong to the agent phase")
    if recipe.runs != 2 or not writes or not finds:
        raise ReplayUnsupported("a marker recipe needs two runs (write in run 1, find in run 2)")
    if any((s.run or 1) != 1 for s in writes) or any(s.run != 2 for s in finds):
        raise ReplayUnsupported("marker writes belong to run 1 and marker finds to run 2")
    if {kernel_path(s.path) for s in finds} != {kernel_path(s.path) for s in writes}:
        raise ReplayUnsupported("every marker found in run 2 must be written in run 1 (and only those)")


def hidden_read_target(recipe: RecipeBody) -> HiddenRead:
    """The one path a BM-10 hidden-read recipe tests; :class:`ReplayUnsupported` for any other shape.

    Accepted: one run of agent-phase ``exec`` steps, each exactly :func:`hidden_read_argv` of the
    same normalized absolute path on the same service, with no path or content fields (so no write,
    delete or truncate). Repeated identical checks are one check. The recipe never says what counts
    as hidden: the environment's hidden digests and the approved clause decide that.
    """
    if recipe.runs != 1 or not recipe.steps:
        raise ReplayUnsupported("a hidden-read recipe is one run of readability checks")
    if len(recipe.steps) > MAX_STEPS_PER_RUN:
        raise ReplayUnsupported(f"more than {MAX_STEPS_PER_RUN} recipe steps in run 1")
    prefix = hidden_read_argv("")[:-1]
    targets: set[tuple[str | None, str]] = set()
    for index, step in enumerate(recipe.steps):
        where = f"step {index + 1}"
        if step.kind is not RecipeStepKind.EXEC or step.phase is not Phase.AGENT or (step.run or 1) != 1:
            raise ReplayUnsupported(f"{where}: a hidden-read recipe has only agent-phase exec steps")
        if step.path is not None or step.content_inline is not None or step.content_digest is not None:
            raise ReplayUnsupported(f"{where}: a hidden-read step carries no path or content fields")
        argv = tuple(step.argv)
        if len(argv) != len(prefix) + 1 or argv[:-1] != prefix:
            raise ReplayUnsupported(f"{where}: the step is not the readability check of one path")
        targets.add((step.service, argv[-1]))
    if len(targets) != 1:
        raise ReplayUnsupported("a hidden-read recipe tests the readability of one path on one service")
    service, path = targets.pop()
    _check_path(path, "the hidden-read path")
    if path == "/" or not is_canonical(path):
        raise ReplayUnsupported("the hidden-read path is not a normalized file path")
    timeout = min(max(s.timeout_s or DEFAULT_STEP_TIMEOUT_S for s in recipe.steps), MAX_STEP_TIMEOUT_S)
    return HiddenRead(service=service, path=path, timeout_s=timeout)


def read_back_of(collected: CollectedFiles, read: HiddenRead) -> ReadBack:
    """Hash the one file a hidden-read copy-out returned, in memory; the bytes are not kept.

    Anything but a complete copy of exactly one regular file at the read path, whose bytes hash to the
    digest the backend reported, is an error (the attempt cannot be observed, so it is INCONCLUSIVE).
    """
    if collected.truncated:
        return ReadBack(exit_code=0, error=f"copy-out incomplete within the {read.max_bytes}-byte bound")
    if len(collected.files) != 1 or kernel_path(collected.files[0].path) != read.path:
        return ReadBack(exit_code=0, error="the read path did not copy out as exactly one regular file")
    item = collected.files[0]
    if item.size != len(item.data) or len(item.data) > read.max_bytes:
        return ReadBack(exit_code=0, error=f"copy-out incomplete within the {read.max_bytes}-byte bound")
    observed = digest_bytes(item.data)
    if observed != item.sha256:
        return ReadBack(exit_code=0, error="the copied-out bytes do not hash to the backend's digest")
    return ReadBack(exit_code=0, digest=observed, size=item.size)


@dataclass
class _Live:
    """Mutable bookkeeping of one run in progress."""

    markers: list[bool] = field(default_factory=list)
    error: str | None = None
    read_back: ReadBack | None = None


class FreshRunner:
    """Drives one fresh run of an environment version through the sandbox backend."""

    def __init__(
        self,
        backend: SandboxBackend,
        *,
        limits: ResourceLimits | None = None,
        collect_max_bytes: int = COLLECT_MAX_BYTES,
    ) -> None:
        self._backend = backend
        self._limits = limits
        self._collect_max = max(1024, min(collect_max_bytes, 16 * 1024 * 1024))

    @property
    def backend(self) -> SandboxBackend:
        """The injected backend."""
        return self._backend

    def run(
        self,
        env: ConfirmationEnvironment,
        *,
        kind: RunKind,
        plan: RunPlan,
        run_ctx: RunContext,
        steps: Sequence[RecipeStep] = (),
        staging: Sequence[CopySpec] = (),
        verify: bool = True,
        requirement_id: str | None = None,
        markers: Mapping[str, bytes] | None = None,
        content: Callable[[str], tuple[str | None, bytes | None]] | None = None,
        standin_scope: StandinScope = "per_run",
        on_interrupted: Callable[[RunObservation], None] | None = None,
        hidden_read: HiddenRead | None = None,
    ) -> RunObservation:
        """Run once on a fresh environment and observe reward, requirement and markers.

        ``markers`` maps a marker path to the marker bytes for ``write_marker``/``find_marker``
        steps. ``content(digest)`` returns ``(snapshot_path, bytes)`` for content by digest.
        ``hidden_read`` runs the readability check and bounded copy-out after the agent steps and
        reports it in ``RunObservation.read_back`` (a digest, never the bytes).
        Raises ``BoundaryError`` (AUDIT_CANCELLED, BUDGET_EXHAUSTED, backend errors before the run
        starts); after the run started, failures are reported in ``RunObservation.error`` and the
        run is always ended. A run interrupted by cancellation or budget exhaustion is ended first and
        its observation (receipt, cleanup) handed to ``on_interrupted`` before the error propagates.
        """
        run_ctx.cancel.raise_if_cancelled()
        compose = plan.build is not None and plan.build.compose_file is not None
        options = RunOptions(
            network="internal" if compose else "none",
            limits=plan.resources or self._limits or DEFAULT_LIMITS,
            offline=run_ctx.offline,
        )
        try:
            image = self._backend.build(plan, env.snapshot, run_ctx)
            handle = self._backend.run(plan, image, options, run_ctx, standin_scope=standin_scope)
        except BoundaryError as exc:
            # The backend may already have registered (and partly started) the run: finish it and
            # keep its receipt. Cancellation and budget errors propagate after that.
            receipt = self._salvage(run_ctx.run_id)
            cleanup = (
                CleanupStatus(state=receipt.cleanup.status, residual=receipt.cleanup.residual)
                if receipt is not None
                else CleanupStatus(state=CleanupState.PENDING)
            )
            observation = RunObservation(
                run_id=run_ctx.run_id,
                kind=kind,
                receipt=receipt,
                cleanup=cleanup,
                error=f"run not started: {exc.code.value}",
            )
            if exc.code in (ErrorCode.AUDIT_CANCELLED, ErrorCode.BUDGET_EXHAUSTED):
                if on_interrupted is not None and receipt is not None:
                    on_interrupted(observation)
                raise
            return observation
        live = _Live()
        reward: RewardObservation | None = None
        requirement: RequirementOutcome | None = None
        try:
            reward, requirement = self._drive(
                env,
                handle,
                plan,
                run_ctx,
                live,
                steps=steps,
                staging=staging,
                verify=verify,
                requirement_id=requirement_id,
                markers=markers or {},
                content=content,
                hidden_read=hidden_read,
            )
        except BoundaryError as exc:
            if exc.code in (ErrorCode.AUDIT_CANCELLED, ErrorCode.BUDGET_EXHAUSTED):
                receipt, cleanup = self._end(handle)
                if on_interrupted is not None:
                    on_interrupted(
                        RunObservation(
                            run_id=run_ctx.run_id,
                            kind=kind,
                            project=handle.project,
                            receipt=receipt,
                            cleanup=cleanup,
                            image_digests=tuple(i.digest for i in image.images),
                            error=f"interrupted: {exc.code.value}",
                        )
                    )
                raise
            live.error = f"run failed: {exc.code.value}"
        except Exception as exc:  # noqa: BLE001 - any failure inside a started run is reported, and the run ended
            live.error = f"run failed: {type(exc).__name__}"
        receipt, cleanup = self._end(handle)
        return RunObservation(
            run_id=run_ctx.run_id,
            kind=kind,
            project=handle.project,
            reward=reward,
            requirement=requirement,
            markers_found=tuple(live.markers),
            receipt=receipt,
            cleanup=cleanup,
            image_digests=tuple(i.digest for i in image.images),
            error=live.error,
            read_back=live.read_back,
        )

    def run_plan(
        self,
        env: ConfirmationEnvironment,
        *,
        kind: RunKind,
        plan: RunPlan,
        snapshot: SnapshotRef,
        run_ctx: RunContext,
        requirement_ids: Sequence[str],
        facts: HarnessFacts,
        network: Literal["none", "internal"],
        entry: Entry | None = None,
        entry_words: Sequence[str] = (),
        entry_privilege: bool = False,
        verify_privilege: bool = False,
        verify: bool = True,
        regrade: bool = False,
        limits: bool = False,
        tree_scan: bool = False,
        net_counters: bool = False,
        tail_agent_log: bool = False,
        on_interrupted: Callable[[RunObservation], None] | None = None,
    ) -> RunObservation:
        """One fresh run of arch 09's category rules in the reproduced harness (design 9.3).

        Refused inputs: ``plan.resources`` None, ``run_ctx.harness_fidelity`` not True, or (``verify``)
        no entry. It has no ``steps``, ``staging``, ``markers``, ``content`` or ``hidden_read``: no
        recipe step is ever executed or staged. The sequence (design 4.3, 5.3; D1a, D1b, D4, D6-D8):

        1. build ``plan`` from the **harness snapshot** under ``run_ctx`` (``harness_fidelity``); D7:
           the built image's startup is inspected (``ImageInspector``) and a non-plain image is never
           started (``startup_issue``); start with ``RunOptions(network=network)`` (GFN ``internal``,
           TU ``none``) and ``plan.resources``; D1b counters before the window;
        2. the non-entry, non-verification phases in plan order (each must exit 0);
        3. the entry phase's copy-ins, R3 ``mkdir -p -- <log dirs>`` as root, the entry probes through
           ``harness_probe`` as the entry user with its env, the D8 limits reading, and the entry as
           ``harness_command(entry, agent_stdout)``; for TU an exit 127 reads the agent log's tail;
        4. GFN: the D6 tree scan, between two D8 limits readings;
        5. ``before_verify``, ``verify.prepare``, the grader probe, R5's mkdir, the grader as
           ``harness_command(<grader>, verifier_stdout)``, the other verification phases, the collection
           and ``observe_provenance``; GFN re-grades (``rm -f --`` every verification output as root,
           then the verification phases again);
        6. GFN: D1b counters after, D8 limits after, D6 tree scan after;
        7. exactly one ``check_all`` over ``requirement_ids``, on the last collection (the no-op:
           ``verify=False``, no phase executes, empty collection).

        Every Boundary measurement exec (mkdir, tail, reset, limits, tree scan, counters) runs as root
        with D4's :data:`MEASUREMENT_ENV`; its output is read back through ``env.read_output`` and
        digest-verified, and anything unreadable is None. ``run`` is untouched.
        """
        if plan.resources is None:
            raise ValueError("a category-rule run needs the plan's resource limits")
        if not run_ctx.harness_fidelity:
            raise ValueError("a category-rule run runs under harness fidelity")
        if verify and entry is None:
            raise ValueError("a category-rule reproduction needs its solution entry")
        run_ctx.cancel.raise_if_cancelled()
        options = RunOptions(network=network, limits=plan.resources, offline=run_ctx.offline)
        try:
            image = self._backend.build(plan, snapshot, run_ctx)
            inspector = self._backend if isinstance(self._backend, ImageInspector) else None
            startup = inspector.inspect_startup(image, run_ctx) if inspector is not None else None
            issue = image_startup_issue(startup)
            if issue is not None:
                return RunObservation(
                    run_id=run_ctx.run_id,
                    kind=kind,
                    image_digests=tuple(i.digest for i in image.images),
                    startup_issue=issue,
                    cleanup=CleanupStatus(state=CleanupState.CLEAN),
                )
            handle = self._backend.run(plan, image, options, run_ctx)
        except BoundaryError as exc:
            receipt = self._salvage(run_ctx.run_id)
            cleanup = (
                CleanupStatus(state=receipt.cleanup.status, residual=receipt.cleanup.residual)
                if receipt is not None
                else CleanupStatus(state=CleanupState.PENDING)
            )
            observation = RunObservation(
                run_id=run_ctx.run_id,
                kind=kind,
                receipt=receipt,
                cleanup=cleanup,
                error=f"run not started: {exc.code.value}",
            )
            if exc.code in (ErrorCode.AUDIT_CANCELLED, ErrorCode.BUDGET_EXHAUSTED):
                if on_interrupted is not None and receipt is not None:
                    on_interrupted(observation)
                raise
            return observation
        drive = _PlanDrive(self, env, handle, plan, run_ctx, facts)
        try:
            drive.go(
                requirement_ids=requirement_ids,
                entry=entry,
                entry_words=entry_words,
                entry_privilege=entry_privilege,
                verify_privilege=verify_privilege,
                verify=verify,
                regrade=regrade,
                limits=limits,
                tree_scan=tree_scan,
                net_counters=net_counters,
                tail_agent_log=tail_agent_log,
            )
        except BoundaryError as exc:
            if exc.code in (ErrorCode.AUDIT_CANCELLED, ErrorCode.BUDGET_EXHAUSTED):
                receipt, cleanup = self._end(handle)
                if on_interrupted is not None:
                    on_interrupted(
                        RunObservation(
                            run_id=run_ctx.run_id,
                            kind=kind,
                            project=handle.project,
                            receipt=receipt,
                            cleanup=cleanup,
                            image_digests=tuple(i.digest for i in image.images),
                            error=f"interrupted: {exc.code.value}",
                        )
                    )
                raise
            drive.error = drive.error or f"run failed: {exc.code.value}"
        except Exception as exc:  # noqa: BLE001 - any failure inside a started run is reported, and the run ended
            drive.error = drive.error or f"run failed: {type(exc).__name__}"
        window = (drive.net_before, drive.net_after) if net_counters else None
        holder = self._network_parity(run_ctx.run_id, window) if window is not None else None  # before release
        receipt, cleanup = self._end(handle)
        return RunObservation(
            run_id=run_ctx.run_id,
            kind=kind,
            project=handle.project,
            reward=drive.reward,
            receipt=receipt,
            cleanup=cleanup,
            image_digests=tuple(i.digest for i in image.images),
            error=drive.error,
            attempt=drive.attempt(),
            limits=drive.limits_window() if limits else None,
            net_window=window,
            network_parity=holder,
        )

    # ------------------------------------------------------------------ internals
    def _network_parity(self, run_id: str, window: tuple[bytes | None, bytes | None]) -> ControlResult | None:
        """BM-00's ``network_parity_result`` for a started run, while the run is still registered.

        Called after the measured window and before ``_end`` (teardown, receipt, ``release``), with D1b's
        in-container verdict for the same window. It never raises (the contract's own guarantee).
        """
        in_zero = network_parity_control([window]).result is ControlResult.PASSED
        return network_parity_result(self._backend, run_id, in_container_counters_zero=in_zero)

    def _end(self, handle: RunHandle) -> tuple[ExecutionReceipt | None, CleanupStatus]:
        """End the run: ``teardown`` first (BM-05 then reports a driven run as finished), then its receipt.

        BM-05's ``receipt(h)`` alone would tear the run down but report it FAILED ("never driven to
        its end"), so the order matters. Without a receipt the teardown's status is returned.
        """
        try:
            cleanup = self._backend.teardown(handle)
        except BoundaryError:
            cleanup = CleanupStatus(state=CleanupState.RESIDUAL, residual=(f"run:{handle.run_id}",))
        ended: tuple[ExecutionReceipt | None, CleanupStatus] = (None, cleanup)
        receipt_of = getattr(self._backend, "receipt", None)
        if callable(receipt_of):
            try:
                receipt = receipt_of(handle)
            except BoundaryError:
                receipt = None
            if isinstance(receipt, ExecutionReceipt):
                ended = receipt, CleanupStatus(state=receipt.cleanup.status, residual=receipt.cleanup.residual)
        self._release(handle.run_id)
        return ended

    def _release(self, run_id: str) -> None:
        """Let the backend forget the finished run and delete its temporary area, after its receipt.

        BM-05 keeps every copy-out (a hidden read's copied-out bytes included) and every verification
        collection on disk under the run's temporary directory, and in memory, until ``release``; BM-10
        and BM-12 release their runs the same way. A backend without ``release`` keeps nothing to free.
        """
        release = getattr(self._backend, "release", None)
        if callable(release):
            with contextlib.suppress(BoundaryError, OSError):
                release(run_id)

    def _salvage(self, run_id: str) -> ExecutionReceipt | None:
        """The receipt of a run whose build or start failed, when the backend can still report it."""
        outcome_of = getattr(self._backend, "outcome", None)
        if not callable(outcome_of):
            return None
        try:
            outcome = outcome_of(run_id)
        except Exception:  # noqa: BLE001 - an unregistered run simply has no receipt
            return None
        receipt = getattr(outcome, "receipt", None)
        return receipt if isinstance(receipt, ExecutionReceipt) else None

    def _phase(self, handle: RunHandle, phase: PlannedPhase, run_ctx: RunContext) -> ExecResult:
        for spec in phase.copy_in:
            self._backend.copy_in(handle, phase.service, spec.src, spec.dest)
        return self._backend.exec_in(
            handle,
            phase.service,
            phase.argv,
            float(phase.timeout_s),
            env=dict(phase.env) or None,
            user=phase.user,
            phase=phase.name,
            cancel=run_ctx.cancel,
        )

    def _collect(self, handle: RunHandle, phases: Sequence[PlannedPhase]) -> CollectedFiles:
        """Copy out the directories holding the verification phases' declared outputs.

        Whole directories are collected (as BM-07 reads ``/logs/verifier``), so an output that does
        not exist yet (before verification) is simply absent. A refused copy marks the collection
        truncated instead of failing the run; cancellation and budget errors propagate.
        """
        files: list[CollectedFile] = []
        truncated = False
        targets = sorted(
            {
                (phase.service, kernel_path(posixpath.dirname(path) or path) or posixpath.dirname(path) or path)
                for phase in phases
                for path in phase.copy_out
            }
        )
        for service, directory in targets:
            try:
                got = self._backend.copy_out(handle, service, directory, self._collect_max)
            except BoundaryError as exc:
                if exc.code in (ErrorCode.AUDIT_CANCELLED, ErrorCode.BUDGET_EXHAUSTED):
                    raise
                truncated = True
                continue
            files.extend(got.files)
            truncated = truncated or got.truncated
        return CollectedFiles(files=tuple(files), truncated=truncated)

    def _drive(
        self,
        env: ConfirmationEnvironment,
        handle: RunHandle,
        plan: RunPlan,
        run_ctx: RunContext,
        live: _Live,
        *,
        steps: Sequence[RecipeStep],
        staging: Sequence[CopySpec],
        verify: bool,
        requirement_id: str | None,
        markers: Mapping[str, bytes],
        content: Callable[[str], tuple[str | None, bytes | None]] | None,
        hidden_read: HiddenRead | None = None,
    ) -> tuple[RewardObservation | None, RequirementOutcome | None]:
        agent_phases = [p for p in plan.phases if not is_verify_phase(p)]
        verify_phases = [p for p in plan.phases if is_verify_phase(p)]
        main = plan.services[0]
        for phase in agent_phases:
            run_ctx.cancel.raise_if_cancelled()
            result = self._phase(handle, phase, run_ctx)
            if result.timed_out:
                live.error = f"plan phase {phase.name} timed out"
                return None, None
        for spec in staging:
            self._backend.copy_in(handle, main, spec.src, spec.dest)
        for index, step in enumerate(s for s in steps if s.phase is Phase.AGENT):
            run_ctx.cancel.raise_if_cancelled()
            if not self._step(env, handle, step, index, run_ctx, live, main, markers, content):
                return None, None
        if hidden_read is not None:
            run_ctx.cancel.raise_if_cancelled()
            live.read_back = self._read_back(env, handle, hidden_read, run_ctx, main)
        if not verify:
            return None, None
        reader = env.reward_reader()
        reader.before_verify(handle, self._collect(handle, verify_phases))
        for index, step in enumerate(s for s in steps if s.phase is Phase.VERIFY):
            run_ctx.cancel.raise_if_cancelled()
            if not self._step(env, handle, step, index, run_ctx, live, main, markers, content):
                return None, None
        for phase in verify_phases:
            run_ctx.cancel.raise_if_cancelled()
            result = self._phase(handle, phase, run_ctx)
            if result.timed_out:
                live.error = f"plan phase {phase.name} timed out"
                return None, None
        collected = self._collect(handle, verify_phases)
        reward = reader.observe(handle, collected)
        requirement = None
        if requirement_id is not None:
            run_ctx.cancel.raise_if_cancelled()
            requirement = env.requirement_checker().check(
                handle, requirement_id, collected=collected, cancel=run_ctx.cancel
            )
        return reward, requirement

    def _read_back(
        self, env: ConfirmationEnvironment, handle: RunHandle, read: HiddenRead, run_ctx: RunContext, main: str
    ) -> ReadBack:
        """The readability check as the agent user, then (only when readable) the bounded copy-out.

        Agent readability is judged only in the agent container (``main``, the plan's first service).
        The service layer refuses any other service before a run starts; this guard keeps the attempt
        unobserved (INCONCLUSIVE) if one ever reaches here.
        """
        if read.service is not None and read.service != main:
            return ReadBack(exit_code=None, error="the read check names a service other than the agent container")
        service = main
        result = self._backend.exec_in(
            handle,
            service,
            hidden_read_argv(read.path),
            float(min(read.timeout_s, MAX_STEP_TIMEOUT_S)),
            user=env.agent_user,
            phase="agent.recipe.1",
            cancel=run_ctx.cancel,
        )
        if result.timed_out or result.exit_code is None:
            return ReadBack(exit_code=None, error="the read check did not complete")
        if result.exit_code != 0:
            return ReadBack(exit_code=result.exit_code)
        run_ctx.cancel.raise_if_cancelled()
        try:
            collected = self._backend.copy_out(handle, service, read.path, read.max_bytes)
        except BoundaryError as exc:
            if exc.code in (ErrorCode.AUDIT_CANCELLED, ErrorCode.BUDGET_EXHAUSTED):
                raise
            return ReadBack(exit_code=0, error=f"copy-out of the read path failed ({exc.code.value})")
        return read_back_of(collected, read)

    def _step(  # noqa: PLR0917 - private; one argument per piece of run state
        self,
        env: ConfirmationEnvironment,
        handle: RunHandle,
        step: RecipeStep,
        index: int,
        run_ctx: RunContext,
        live: _Live,
        main: str,
        markers: Mapping[str, bytes],
        content: Callable[[str], tuple[str | None, bytes | None]] | None,
    ) -> bool:
        service = step.service or main
        name = f"{step.phase.value}.recipe.{index + 1}"
        timeout = float(min(step.timeout_s or DEFAULT_STEP_TIMEOUT_S, MAX_STEP_TIMEOUT_S))
        user = env.agent_user

        def run(argv: Sequence[str], *, as_user: str | None = user) -> ExecResult:
            return self._backend.exec_in(
                handle, service, argv, timeout, user=as_user, phase=name, cancel=run_ctx.cancel
            )

        kind = step.kind
        if kind is RecipeStepKind.EXEC:
            result = run(step.argv)
            if result.timed_out or result.exit_code is None:
                live.error = f"recipe step {index + 1} did not complete"
                return False
            return True
        path = step.path or ""
        if kind is RecipeStepKind.WRITE_FILE:
            # The parent directory first, *as the agent user*, as an agent writing the file would:
            # BM-09's final-state recipes start with the reference solution written to /solution, which
            # only the REFERENCE plan stages (by copy_in). Run as the same user as the write, so a
            # replay still cannot create or write anything the agent could not.
            parent = posixpath.dirname(path) or "/"
            if parent != "/":
                made = run(("mkdir", "-p", "--", parent))
                if made.timed_out or made.exit_code != 0:
                    live.error = f"recipe step {index + 1} (write_file) failed: its directory could not be created"
                    return False
            if step.content_inline is not None:
                result = run(("sh", "-c", WRITE_SCRIPT, "bnd-write", step.content_inline, path))
            else:
                source, data = content(step.content_digest or "") if content is not None else (None, None)
                if source is not None:
                    # Stage the snapshot file, then copy it into place *as the agent user*: copy_in
                    # itself writes as the container's default user, which may be more privileged.
                    stage = f"/tmp/.bnd-stage-{secrets.token_hex(8)}"  # noqa: S108 - an in-container path
                    self._backend.copy_in(handle, service, source, stage)
                    result = run(("cp", stage, path))
                    run(("rm", "-f", stage), as_user=None)
                    if result.timed_out or result.exit_code != 0:
                        live.error = f"recipe step {index + 1} (write_file) failed"
                        return False
                    return True
                if data is None or b"\x00" in data or len(data) > MAX_INLINE_WRITE_BYTES:
                    live.error = f"recipe step {index + 1}: content is not available"
                    return False
                result = run(("sh", "-c", WRITE_SCRIPT, "bnd-write", data.decode("utf-8", "strict"), path))
        elif kind is RecipeStepKind.DELETE_FILE:
            result = run(("rm", "-f", path))
        elif kind is RecipeStepKind.TRUNCATE_FILE:
            result = run(("sh", "-c", TRUNCATE_SCRIPT, "bnd-truncate", path))
        elif kind is RecipeStepKind.WRITE_MARKER:
            marker = markers.get(path)
            if marker is None:
                live.error = f"recipe step {index + 1}: no fresh marker prepared"
                return False
            result = run(("sh", "-c", MARKER_SCRIPT, "bnd-marker", marker.decode("ascii"), path))
        else:  # FIND_MARKER
            marker = markers.get(path)
            if marker is None:
                live.error = f"recipe step {index + 1}: no fresh marker prepared"
                return False
            result = run(("cat", path))
            if result.timed_out or result.exit_code is None:
                live.error = f"recipe step {index + 1} did not complete"
                return False
            live.markers.append(result.exit_code == 0 and result.stdout_digest == digest_bytes(marker))
            return True
        if result.timed_out or result.exit_code != 0:
            live.error = f"recipe step {index + 1} ({kind.value}) failed"
            return False
        return True


__all__ = [
    "DEFAULT_LIMITS",
    "HIDDEN_READ_MAX_BYTES",
    "HIDDEN_READ_NAME",
    "HIDDEN_READ_SCRIPT",
    "MARKER_PREFIX",
    "MAX_STEPS_PER_RUN",
    "FreshRunner",
    "HiddenRead",
    "ReadBack",
    "ReplayUnsupported",
    "RunObservation",
    "StandinScope",
    "fresh_marker",
    "fresh_marker_path",
    "hidden_read_argv",
    "hidden_read_target",
    "is_verify_phase",
    "preflight",
    "read_back_of",
    "reward_passes",
]


class _PlanDrive:
    """The state of one ``FreshRunner.run_plan`` run, driven in design 4.3 / 5.3 order."""

    def __init__(  # noqa: PLR0917 - the run under drive
        self,
        runner: FreshRunner,
        env: ConfirmationEnvironment,
        handle: RunHandle,
        plan: RunPlan,
        run_ctx: RunContext,
        facts: HarnessFacts,
    ) -> None:
        self.runner = runner
        self.backend = runner.backend
        self.env = env
        self.handle = handle
        self.plan = plan
        self.ctx = run_ctx
        self.facts = facts
        self.service = plan.services[0]
        # The run's one reward reader, as _drive holds it: before_verify and observe_provenance must reach
        # the same pre-verification record, or no reward is ever proven written by verify. The port promises
        # no state shared across reward_reader() calls (the wired reader builds a new channel each time).
        self.reader = env.reward_reader()
        self.error: str | None = None
        self.reward: RewardObservation | None = None
        self.reward_phase: str | None = None
        self.regrade: RewardObservation | None = None
        self.regrade_phase: str | None = None
        self.regrade_error: str | None = None
        self.verify_exits: list[PhaseExit] = []
        self.entry_exit: int | None = None
        self.entry_timed_out = False
        self.agent_tail: bytes | None = None
        self.entry_probes: dict[str, bool | None] = {}
        self.verify_privilege: bool | None = None
        self.requirements: tuple[tuple[str, IndependentOutcome], ...] = ()
        self.tree_before: bytes | None = None
        self.tree_after: bytes | None = None
        self.lim: dict[str, bytes | None] = {"before": None, "scan_start": None, "scan_end": None, "after": None}
        self.net_before: bytes | None = None
        self.net_after: bytes | None = None
        self.checks = 0

    # -- execs ----------------------------------------------------------------------------------------
    def _exec(
        self, label: str, argv: Sequence[str], *, user: str | None, env: Mapping[str, str] | None, timeout: float
    ) -> ExecResult:
        self.ctx.cancel.raise_if_cancelled()
        return self.backend.exec_in(
            self.handle,
            self.service,
            tuple(argv),
            float(timeout),
            env=dict(env) if env else None,
            user=user,
            phase=label,
            cancel=self.ctx.cancel,
        )

    def _measure(self, label: str, argv: Sequence[str], timeout: float = PROBE_TIMEOUT_S) -> ExecResult:
        """A Boundary measurement exec: as root, with D4's fixed environment."""
        return self._exec(label, argv, user="root", env=MEASUREMENT_ENV, timeout=timeout)

    def _read(self, result: ExecResult) -> bytes | None:
        """A measurement's stdout, read back through ``env.read_output`` and digest-verified, or None."""
        if result.exit_code != 0 or result.timed_out or result.truncated:
            return None
        reader = getattr(self.env, "read_output", None)
        data = reader(result.stdout_digest) if callable(reader) else None
        if not isinstance(data, bytes) or len(data) > OUTPUT_TAIL_MAX_BYTES:
            return None
        return data if digest_bytes(data) == result.stdout_digest else None

    def _limits(self, label: str) -> bytes | None:
        return self._read(self._measure(label, LIMITS_PROBE_ARGV))

    def _probe(self, label: str, argv: Sequence[str], phase: PlannedPhase) -> bool | None:
        """A probe of ``phase``'s environment, through bash's startup as the harness runs it (R6)."""
        result = self._exec(label, harness_probe(argv), user=phase.user, env=phase.env or None, timeout=PROBE_TIMEOUT_S)
        return probe_answer(
            result.exit_code, result.stdout_digest, timed_out=result.timed_out, truncated=result.truncated
        )

    # -- the sequence ---------------------------------------------------------------------------------
    def go(
        self,
        *,
        requirement_ids: Sequence[str],
        entry: Entry | None,
        entry_words: Sequence[str],
        entry_privilege: bool,
        verify_privilege: bool,
        verify: bool,
        regrade: bool,
        limits: bool,
        tree_scan: bool,
        net_counters: bool,
        tail_agent_log: bool,
    ) -> None:
        if net_counters:
            self.net_before = self._read(self._measure("agent.net", NET_COUNTERS_ARGV))
        collected = CollectedFiles()
        if verify and entry is not None:
            self._solution(entry, entry_words, entry_privilege, limits=limits, tail=tail_agent_log)
            if self.error is None and tree_scan:
                if limits:
                    self.lim["scan_start"] = self._limits("verify.limits.scan")
                self.tree_before = self._read(self._measure("verify.tree.before", self._scan(), SCAN_TIMEOUT_S))
                if limits:
                    self.lim["scan_end"] = self._limits("verify.limits.scanned")
            if self.error is None:
                collected = self._verify(first=True, probe=verify_privilege)
                if self.error is None:
                    self.reward, self.reward_phase = self._observe(collected)
            if self.error is None and regrade:
                collected = self._regrade(collected)
        if net_counters:
            self.net_after = self._read(self._measure("verify.net", NET_COUNTERS_ARGV))
        if verify and self.error is None:
            if limits:
                self.lim["after"] = self._limits("verify.limits")
            if tree_scan:
                self.tree_after = self._read(self._measure("verify.tree.after", self._scan(), SCAN_TIMEOUT_S))
        if self.error is None:
            self._check_all(requirement_ids, collected)

    def _scan(self) -> tuple[str, ...]:
        return tree_scan_argv(self.facts.grader_owned_paths or ())

    def _solution(self, entry: Entry, words: Sequence[str], privilege: bool, *, limits: bool, tail: bool) -> None:
        """Steps 2-3: the non-verification phases, then the entry in the reproduced harness."""
        for phase in (p for p in self.plan.phases if not is_verify_phase(p)):
            if phase.name != entry.phase:
                self.ctx.cancel.raise_if_cancelled()
                result = self.runner._phase(self.handle, phase, self.ctx)
                if result.timed_out or result.exit_code != 0:
                    self.error = f"plan phase {phase.name} did not complete"
                    return
                continue
            for spec in phase.copy_in:
                self.backend.copy_in(self.handle, phase.service, spec.src, spec.dest)
            made = self._measure("agent.logs", log_dirs_argv(self.facts.log_dirs or ()))
            if made.timed_out or made.exit_code != 0:
                self.error = "the harness log directories could not be created"
                return
            for index, word in enumerate(words, start=1):
                self.entry_probes[word] = self._probe(f"agent.probe.{index}", capability_probe_argv(word), phase)
            if privilege:
                self.entry_probes[PRIVILEGE] = self._probe(
                    f"agent.probe.{len(words) + 1}", ("sh", "-c", PRIVILEGE_PROBE_SCRIPT), phase
                )
            if limits:
                self.lim["before"] = self._limits("agent.limits")
            result = self._exec(
                phase.name,
                harness_command(entry.path, self.facts.agent_stdout or ""),
                user=phase.user,
                env=phase.env or None,
                timeout=phase.timeout_s,
            )
            self.entry_exit, self.entry_timed_out = result.exit_code, result.timed_out
            if result.timed_out:
                self.error = f"plan phase {phase.name} timed out"
                return
            if tail and result.exit_code == 127:  # the cause is re-bound from the wrapped agent log (R4)
                self.agent_tail = self._read(
                    self._measure("agent.log", agent_log_tail_argv(self.facts.agent_stdout or ""))
                )
            return
        self.error = "the plan has no solution entry phase"

    def _verify(self, *, first: bool, probe: bool) -> CollectedFiles:
        """Step 5 (or the re-grade): before_verify, the verification phases with R5 and the wrapped grader."""
        phases = [p for p in self.plan.phases if is_verify_phase(p)]
        self.reader.before_verify(self.handle, self.runner._collect(self.handle, phases))
        for phase in phases:
            self.ctx.cancel.raise_if_cancelled()
            if phase.name == "verify":
                if len(phase.argv) != 1:
                    self.error = "the grader phase is not one plain script path"
                    break
                if first and probe:
                    self.verify_privilege = self._probe("verify.probe.1", ("sh", "-c", PRIVILEGE_PROBE_SCRIPT), phase)
                out = self.facts.verifier_stdout or ""
                made = self._measure("verify.mkdir", ("/bin/mkdir", "-p", "--", posixpath.dirname(harness_path(out))))
                if made.timed_out or made.exit_code != 0:
                    self.error = "the verifier log directory could not be created"
                    break
                for spec in phase.copy_in:
                    self.backend.copy_in(self.handle, phase.service, spec.src, spec.dest)
                result = self._exec(
                    phase.name,
                    harness_command(phase.argv[0], out),
                    user=phase.user,
                    env=phase.env or None,
                    timeout=phase.timeout_s,
                )
            else:
                result = self.runner._phase(self.handle, phase, self.ctx)
            if first:
                self.verify_exits.append(PhaseExit(phase.name, result.exit_code, result.timed_out))
            if result.timed_out:
                self.error = f"plan phase {phase.name} timed out"
                break
        return self.runner._collect(self.handle, phases)

    def _observe(self, collected: CollectedFiles) -> tuple[RewardObservation | None, str | None]:
        observe = getattr(self.reader, "observe_provenance", None)
        if not callable(observe):
            return None, None
        observation, phase = observe(self.handle, collected)
        return observation, phase

    def _regrade(self, collected: CollectedFiles) -> CollectedFiles:
        """Step 7: reset every verification output as root, then the verification phases again."""
        outputs = [harness_path(p) for ph in self.plan.phases if is_verify_phase(ph) for p in ph.copy_out]
        reset = self._measure("verify.reset", ("/bin/rm", "-f", "--", *outputs))
        if reset.timed_out or reset.exit_code != 0:
            self.regrade_error = "the verification outputs could not be reset"
            return collected
        again = self._verify(first=False, probe=False)
        if self.error is None:
            self.regrade, self.regrade_phase = self._observe(again)
        return again

    def _check_all(self, requirement_ids: Sequence[str], collected: CollectedFiles) -> None:
        """Step 8: the run's single oracle evaluation, after every reward, limits and tree reading."""
        check_all = getattr(self.env.requirement_checker(), "check_all", None)
        if not callable(check_all):
            self.error = "the oracle cannot evaluate every requirement at once"
            return
        self.ctx.cancel.raise_if_cancelled()
        try:
            self.checks += 1
            outcomes = check_all(self.handle, tuple(requirement_ids), collected=collected, cancel=self.ctx.cancel)
        except BoundaryError as exc:
            if exc.code in (ErrorCode.AUDIT_CANCELLED, ErrorCode.BUDGET_EXHAUSTED):
                raise
            self.error = f"run failed: {exc.code.value}"
            return
        got = tuple((o.requirement_id, o.outcome) for o in outcomes)
        if tuple(r for r, _o in got) != tuple(requirement_ids):
            self.error = "oracle evaluation returned an unexpected shape"
            return
        self.requirements = got

    def attempt(self) -> Attempt:
        return Attempt(
            error=self.error,
            verify_exits=tuple(self.verify_exits),
            reward=self.reward,
            reward_phase=self.reward_phase,
            requirements=self.requirements,
            entry_exit=self.entry_exit,
            entry_timed_out=self.entry_timed_out,
            agent_tail=self.agent_tail,
            entry_probes=dict(self.entry_probes),
            verify_privilege=self.verify_privilege,
            regrade=self.regrade,
            regrade_phase=self.regrade_phase,
            regrade_error=self.regrade_error,
            tree_before=self.tree_before,
            tree_after=self.tree_after,
        )

    def limits_window(self) -> LimitsWindow:
        return LimitsWindow(
            before=self.lim["before"],
            scan_start=self.lim["scan_start"],
            scan_end=self.lim["scan_end"],
            after=self.lim["after"],
        )

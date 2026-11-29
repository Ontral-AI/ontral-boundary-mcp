"""The Docker backend: BM-00's ``ExecutionBackend`` plus the run lifecycle and its receipts.

:class:`DockerBackend` implements ``capabilities``, ``build``, ``run``, ``exec_in``, ``copy_in``,
``copy_out``, ``teardown`` and ``cleanup_by_label``, and adds what the protocol cannot express
(OCR-BM05-1): :meth:`DockerBackend.execute` drives one run through the frozen state machine
(:mod:`.lifecycle`) and, once the plan is accepted, **always** returns a
:class:`~.receipts.RunOutcome`; :meth:`DockerBackend.outcome` and :meth:`DockerBackend.receipt`
serve runs driven step by step through the protocol. Every attempted run, including failed,
timed-out and cancelled ones, has a receipt, unless the backend is closed before a step-by-step run is
finished, and teardown always runs before a terminal state.

Only the docker CLI is ever started (:mod:`.docker_cli`), with argument vectors built by
:mod:`.plan`. The backend never resolves an executable implicitly: without ``executable`` or
``search_path`` in its :class:`~.config.BackendConfig`, it is unavailable.
"""

from __future__ import annotations

import contextlib
import dataclasses
import functools
import logging
import os
import posixpath
import re
import shutil
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Concatenate, Final, ParamSpec, TypeVar

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import CleanupState, RunKind
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import ENVIRONMENT_ID_PATTERN
from ontral_boundary.contracts.ports import (
    FIDELITY_NETNS_IMAGE,
    NETWORK_OBSERVATION_COUNTERS,
    TOPOLOGY_ELEMENTS,
    BackendCapabilities,
    BackendPlatform,
    BuiltImage,
    CleanupStatus,
    CollectedFile,
    CollectedFiles,
    ExecResult,
    ImageStartup,
    NetworkObservation,
    PlannedPhase,
    RunContext,
    RunHandle,
    RunOptions,
    RunPlan,
    SnapshotRef,
)
from ontral_boundary.contracts.records import (
    ExecutionReceipt,
    ImageDigest,
    NetworkAttachment,
    NextAction,
    ResourceLimits,
)
from ontral_boundary.contracts.records import Standin as StandinRecord

from . import build as build_mod
from . import fidelity as fid
from . import netns as netns_mod
from ._log import emit
from .capabilities import (
    CLOSED_REASON,
    CapabilityReport,
    closed_report,
    compose_supports_reset,
    detect,
    probe_runtime_problem,
)
from .cleanup import (
    Ledger,
    Removal,
    cap,
    check_selector,
    discover,
    entry_matches,
    exact_match,
    identity,
    mismatch,
    observe,
)
from .compose_override import (
    ComposeProject,
    Standin,
    StandinScope,
    analyse_plan,
    compose_argv,
    image_tag,
    render_base,
    render_override,
    standins,
)
from .config import BackendConfig
from .copy import build_copy_in_tar, copy_out_cap, extract_tar_stream
from .docker_cli import (
    CliResult,
    DockerCli,
    DockerCliPort,
    Resolution,
    prepare_docker_config,
    resolve_docker,
    sanitized_environment,
)
from .lifecycle import RunLifecycle, RunState, phase_state
from .netns import (
    COMPOSE_PROJECT_LABEL,
    COMPOSE_SERVICE_LABEL,
    NOT_RUNNING,
    PROBE_MISSING_REASON,
    PROBE_STDOUT_CAP,
    PROBE_UNSET_REASON,
    SINGLE_CONTAINER_REASON,
    IdentityProblem,
    IdentityState,
    MountSourceKind,
    MountView,
    NetnsProbe,
    Observation,
    ProbeStatus,
    attach_timeout,
    authorise_destination,
    check_port,
    check_probe_timeout,
    decide,
    no_verdict,
    parse_mounts,
    parse_output,
    probe_create_argv,
    run_network_addresses,
    target_problem,
)
from .ownership import (
    Entry,
    ForeignRecord,
    Kind,
    OwnershipStore,
    UntrustedRecordError,
    check_entry,
    fits_record,
    foreign_records,
    new_token,
)
from .plan import (
    AUDIT_ID_RE,
    CONTAINER_ID_RE,
    IMAGE_ID_RE,
    LABEL_AUDIT,
    LABEL_EXECUTION,
    LABEL_INSTANCE,
    LABEL_OWNER,
    LABEL_RUN,
    ValidatedRun,
    accept_plan,
    boundary_labels,
    check_limits,
    check_run_id,
    container_name,
    container_path,
    exec_argv,
    identity_labels,
    label_args,
    project_name,
    run_container_argv,
    validate_run,
)
from .receipts import (
    MemoryOutputSink,
    OutputSink,
    ReceiptBuilder,
    RunOutcome,
    backend_identity,
    observed_fields,
    phase_record,
    unexecuted_phase,
)
from .topology import (
    CANARY_ALIAS,
    CANARY_UNSET_REASON,
    SealedTopologies,
    Topology,
    canary_argv,
    network_create_argv,
    outside_network_name,
    outside_sources,
    plan_topology,
    with_canary,
)

DOCTOR_ACTION: Final = NextAction(
    tool="cli",
    arguments={"command": "boundary doctor"},
    why="the Docker execution backend is not usable here; boundary doctor shows why",
    requires_user=True,
)
ENVIRONMENT_ID_RE: Final = re.compile(ENVIRONMENT_ID_PATTERN)
KILL_TIMEOUT_S: Final = 30.0
MAX_RECEIPT_RESIDUAL: Final = 100
MAX_STATUS_RESIDUAL: Final = 1000
LABEL_STANDIN: Final = "ontral.boundary.standin"
COMPOSE_MISSING: Final = "compose runs need the docker compose plugin, which capabilities did not find"
COLLECT_MAX_BYTES: Final = 16 * 1024 * 1024
"""Copy-out budget per collected path in :meth:`DockerBackend.execute`."""
CLOSED_NOTE: Final = (
    "the backend was closed before the run finished: it was stopped at its next step and torn down"
    " while its instance lock was still held"
)

_P = ParamSpec("_P")
_R = TypeVar("_R")
_Method = Callable[Concatenate["DockerBackend", _P], _R]


def _entry(name: str) -> Callable[[_Method[_P, _R]], _Method[_P, _R]]:
    """A public entry of :class:`DockerBackend`: new work, refused once the backend is closing (E-R3)."""

    def decorate(method: _Method[_P, _R]) -> _Method[_P, _R]:
        @functools.wraps(method)
        def guarded(self: DockerBackend, /, *args: _P.args, **kwargs: _P.kwargs) -> _R:
            with self._operation(name):
                return method(self, *args, **kwargs)

        return guarded

    return decorate


def _known(entries: Sequence[Entry]) -> set[str]:
    """The engine IDs these entries hold for their objects themselves.

    A tag entry's ID is the image it resolved to, never a record of that image: an image counts as
    recorded only by an image entry (E-R3, N1), so a tag never vouches for an image.
    """
    return {e.object_id for e in entries if e.object_id and e.kind != "tag"}


@dataclass
class _Run:
    """Everything the backend knows about one run (keyed by ``run_id``)."""

    run_id: str
    audit_id: str
    project: str
    temp: Path
    builder: ReceiptBuilder
    execution: str
    """The Boundary-generated execution identity (128 bits; never caller-supplied or derived)."""
    lifecycle: RunLifecycle = field(default_factory=RunLifecycle)
    snapshot: Path | None = None
    containers: dict[str, str] = field(default_factory=dict)
    collected: list[CollectedFile] = field(default_factory=list)
    collection_partial: bool = False
    collection_planned: int = 0
    """Copy-out paths the plan asks ``execute`` to collect (0 for step-by-step runs)."""
    collections_completed: int = 0
    """Copy-outs that ended with a complete extraction."""
    unsupported_reason: str | None = None
    copies: int = 0
    next_phase: int = 0
    terminal_target: RunState | None = None
    torn_down: bool = False
    compose: list[str] | None = None
    project_info: ComposeProject | None = None
    stand_ins: tuple[Standin, ...] = ()
    standin_scope: StandinScope = "per_run"
    built: bool = False
    tags: dict[str, Entry | None] = field(default_factory=dict)
    """The image tags this run's compose builds create, name-checked free first; each with its record
    entry when ``cleanup_images`` is configured (``None`` otherwise: then tags are never removed)."""
    topology: Topology | None = None
    completed: bool = False
    starting: bool = False
    """Claimed (under the instance lock) by the one ``run()`` call that starts this run."""
    """True only when the run was driven to its end (``execute`` finished, or its driver tore it down)."""
    probes: int = 0
    """Probe calls this run has made (bounded by ``netns.MAX_PROBES_PER_RUN``); also numbers its probe containers."""
    probe_ports: dict[str, set[int]] = field(default_factory=dict)
    """Distinct ports probed per destination host (bounded by ``netns.MAX_PORTS_PER_HOST``: no port sweeps)."""
    fidelity: bool = False
    """``RunContext.harness_fidelity`` when the run was registered (design section 11 item 1)."""
    fidelity_topology: bool = False
    """The run started the harness-fidelity topology (holder plus ``main``; :mod:`.fidelity`)."""
    fidelity_gateway: str | None = None
    fidelity_verified: bool | None = None
    fidelity_unmatched: tuple[str, ...] = ()
    fidelity_default_route: bool | None = None
    observation: NetworkObservation | None = None
    """The holder's last observation (read after the measured window, and at teardown before removal)."""

    def fail(self, target: RunState, note: str) -> None:
        """Record the terminal state to reach after teardown (the first failure wins) and why."""
        if self.terminal_target is None:
            self.terminal_target = target
        self.builder.note(note)

    @property
    def stopping(self) -> bool:
        return self.terminal_target is not None


@dataclass(frozen=True, slots=True)
class _Destination:
    """A probe destination: its verified endpoints, or the typed reason its identity is not established."""

    endpoints: tuple[str, ...] = ()
    problem: IdentityProblem | None = None
    why: str = ""
    container: str = ""
    """The verified container's full ID (re-observed after the probe)."""
    compose: bool = False
    service: str = ""
    networks: Mapping[str, str] = field(default_factory=dict)
    """The recorded networks its endpoints were read from (name -> network ID)."""
    started_at: str = ""
    """``State.StartedAt`` when verified: a restart in between changes it."""
    restart_count: int = -1
    """``RestartCount`` when verified."""


@dataclass(frozen=True, slots=True)
class _Source:
    """The container whose network namespace a probe joins, as verified before the probe (re-checked after)."""

    container: str
    service: str
    started_at: object
    """``State.StartedAt`` (a restart changes it; unreadable means the re-check cannot prove it unchanged)."""
    restart_count: object
    sandbox: tuple[object, object]
    """``NetworkSettings.SandboxID`` and ``SandboxKey``: the network namespace, when docker reports them."""
    networks: frozenset[str]
    """The recorded run networks it is attached to (name and ``NetworkID`` matching the record)."""


def _source_of(obj: Mapping[str, Any], container: str, service: str, networks: Mapping[str, str]) -> _Source:
    state = obj.get("State")
    settings = obj.get("NetworkSettings")
    settings = settings if isinstance(settings, Mapping) else {}
    attached = settings.get("Networks")
    joined = frozenset(
        name
        for name, spec in (attached.items() if isinstance(attached, Mapping) else ())
        if name in networks and isinstance(spec, Mapping) and spec.get("NetworkID") == networks[name]
    )
    return _Source(
        container=container,
        service=service,
        started_at=state.get("StartedAt") if isinstance(state, Mapping) else None,
        restart_count=obj.get("RestartCount"),
        sandbox=(settings.get("SandboxID"), settings.get("SandboxKey")),
        networks=joined,
    )


_FULL_IMAGE_ID: Final = re.compile(r"sha256:[0-9a-f]{64}")
"""A full image ID (an adopted retained image is recorded only under one)."""


class DockerBackend:
    """The v0.1 execution backend over the docker CLI (one instance per audit process)."""

    def __init__(
        self,
        config: BackendConfig,
        *,
        cli: DockerCliPort | None = None,
        resolution: Resolution | None = None,
        sink: OutputSink | None = None,
        host_env: Mapping[str, str] | None = None,
    ) -> None:
        self.config = config
        self.sink: OutputSink = sink if sink is not None else MemoryOutputSink()
        if cli is None:
            resolution = resolution or resolve_docker(config.executable, search_path=config.search_path)
        executable = resolution.executable if resolution is not None else None
        # Boundary's DOCKER_CONFIG is written before any CLI call; on Windows it names the Docker Desktop
        # plugin directory derived from this selected executable only, never from host_env (BM-05 item 22).
        prepare_docker_config(config.docker_config_dir, executable=executable)
        if cli is None and executable is not None:
            env = sanitized_environment(
                os.environ if host_env is None else host_env,
                docker_config_dir=config.docker_config_dir,
                executable=executable,
            )
            cli = DockerCli(executable, env, cwd=config.work_dir)
        self._resolution = resolution or Resolution(None, "no docker CLI was configured", "not configured")
        self._cli = cli
        self._report: CapabilityReport | None = None
        self._runs: dict[str, _Run] = {}
        self._images: dict[tuple[object, ...], BuiltImage] = {}
        self._store = OwnershipStore(config.work_dir / "ownership", owner=config.owner)
        self.instance = self._store.instance
        """This backend instance's Boundary-generated identity (128 bits; see :mod:`.ownership`)."""
        self._mutex = threading.RLock()
        self._ledger = Ledger(self._store, config.call_timeout_s)
        self._gate = threading.Lock()
        """Guards only the four lifecycle fields below; never held across a call or another lock."""
        self._closing = False
        self._inflight = 0
        self._released = False
        self._depth = threading.local()

    # -- lifecycle (E-R3) -----------------------------------------------------------------------
    def close(self) -> None:
        """End this instance (internal, not part of the protocol). Idempotent; never waits.

        From the moment it is called, every public entry refuses **new** work (EXECUTION_BACKEND_UNAVAILABLE,
        "the backend is closed"). The liveness lock is released at once when nothing is in flight; otherwise
        the last operation in flight releases it when it returns, so the lock is never surrendered while
        another thread can still use this instance's resources. A run in flight stops at its next step
        (CANCELLED) and tears itself down while the lock is still held. The record stays for recovery when
        anything is left. ``close()`` takes neither the instance mutex nor any lock held across a docker call,
        so it cannot deadlock, whether called from an operation's own thread or by several threads at once.
        """
        with self._gate:
            self._closing = True
            release = self._inflight == 0 and not self._released
            if release:
                self._released = True
        if release:
            self._store.close()

    @property
    def closing(self) -> bool:
        """True once :meth:`close` was called: new work is refused."""
        return self._closing

    @property
    def closed(self) -> bool:
        """True once the liveness lock is released (after :meth:`close`, when nothing is in flight)."""
        return self._released

    @contextlib.contextmanager
    def _operation(self, entry: str) -> Iterator[None]:
        """One public entry in flight. A call nested in an operation of the same thread is part of it."""
        depth = getattr(self._depth, "value", 0)
        if depth == 0:
            with self._gate:
                if self._closing:
                    raise BoundaryError(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, f"{CLOSED_REASON}: {entry} is refused")
                self._inflight += 1
        self._depth.value = depth + 1
        try:
            yield
        finally:
            self._depth.value = depth
            if depth == 0:
                self._leave()

    def _leave(self) -> None:
        """An operation returned (or raised); the last one out after :meth:`close` releases the lock."""
        with self._gate:
            self._inflight -= 1
            release = self._closing and self._inflight == 0 and not self._released
            if release:
                self._released = True
        if release:
            self._store.close()

    # -- capabilities -------------------------------------------------------------------------
    def capability_report(self, *, refresh: bool = False) -> CapabilityReport:
        """The full capability report (cached; never raises). Once closing: ``BACKEND_CLOSED``, nothing probed."""
        if self._closing:
            return closed_report(self._resolution)
        return self._probed(refresh=refresh)

    def _probed(self, *, refresh: bool = False) -> CapabilityReport:
        """The engine's report, for the operations themselves (also while an operation in flight finishes)."""
        if self._report is None or refresh:
            self._report = detect(self._resolution, self._cli, self.config)
        return self._report

    def capabilities(self) -> BackendCapabilities:
        """BM-00 ``BackendCapabilities``; never raises (once closing: unavailable, "the backend is closed")."""
        return self.capability_report().capabilities

    # -- optional BM-00 ports (H7, D7, option A): each never raises ------------------------------
    def platform(self) -> BackendPlatform:
        """``PlatformReporter`` (H7): the daemon's ``Architecture`` and user-namespace remapping from
        ``docker info``; ``BackendPlatform(None, None)`` when unavailable or unparsable. Never raises."""
        unknown = BackendPlatform(arch=None, userns=None)
        try:
            with self._operation("platform"):
                cli = self._available_cli()
                info = cli.run(["info", "--format", "{{json .}}"], timeout_s=self.config.probe_timeout_s)
                return fid.parse_platform(info.stdout_text()) if info.ok else unknown
        except Exception:  # noqa: BLE001 - the port never raises: anything unknown is None
            return unknown

    def inspect_startup(self, image: BuiltImage, ctx: RunContext) -> ImageStartup:
        """``ImageInspector`` (D7): the built image's ``Entrypoint`` and ``Healthcheck`` from ``docker image
        inspect`` (no container, 0 executions). Only a single image this instance built in ``ctx``'s audit
        is inspected; anything else, or unparsable data, gives ``ImageStartup(None, None)``. Never raises."""
        unknown = ImageStartup(entrypoint=None, healthcheck=None)
        try:
            with self._operation("inspect_startup"):
                if len(image.images) != 1 or not IMAGE_ID_RE.fullmatch(image.images[0].digest):
                    return unknown
                digest = image.images[0].digest
                built = any(
                    key[0] == ctx.audit_id and any(i.digest == digest for i in value.images)
                    for key, value in self._images.items()
                )
                if not built:
                    return unknown
                cli = self._available_cli()
                found = cli.run(
                    ["image", "inspect", "--format", "{{json .Config}}", digest],
                    timeout_s=self.config.probe_timeout_s,
                    cancel=ctx.cancel,
                )
                return fid.parse_startup(found.stdout_text()) if found.ok else unknown
        except Exception:  # noqa: BLE001 - the port never raises for engine data
            return unknown

    def harness_fidelity_supported(self) -> bool:
        """``HarnessFidelityBackend``: True when the backend can run the harness-fidelity topology here
        (available, Linux containers, the compose plugin). Each run still fails closed on its own checks."""
        try:
            report = self.capability_report()
        except Exception:  # noqa: BLE001 - never raises
            return False
        return report.available and report.compose_version is not None and report.server_os == "linux"

    def network_observation(self, run_id: str) -> NetworkObservation | None:
        """``NetworkObserver`` (option A): what ``boundary-netns`` counted for ``run_id``.

        A live harness-fidelity run is read now (after the caller's measured window); a torn-down one
        returns what was read just before its teardown. None for a run without the topology. Never raises:
        an unreadable or unparsable counter is None, never 0.
        """
        try:
            run = self._runs.get(str(run_id))
            if run is None or not run.fidelity_topology:
                return None
            live = not run.torn_down and not run.lifecycle.terminal and fid.HOLDER in run.containers
            if live:
                with self._operation("network_observation"):
                    self._read_observation(run)
        except Exception:  # noqa: BLE001 - the port never raises
            return None
        return run.observation

    def _available_cli(self) -> DockerCliPort:
        report = self._probed()
        if not report.available or self._cli is None:
            raise BoundaryError(
                ErrorCode.EXECUTION_BACKEND_UNAVAILABLE,
                report.capabilities.reason or "the docker backend is unavailable",
                next_actions=(DOCTOR_ACTION,),
            )
        return self._cli

    # -- run registry -------------------------------------------------------------------------
    def _state(self, ctx: RunContext, plan: RunPlan, limits: ResourceLimits | None) -> _Run:
        with self._mutex:
            return self._register(ctx, plan, limits)

    def _register(self, ctx: RunContext, plan: RunPlan, limits: ResourceLimits | None) -> _Run:
        run_id = check_run_id(ctx.run_id)
        existing = self._runs.get(run_id)
        fidelity = bool(getattr(ctx, "harness_fidelity", False))
        if existing is not None:
            if existing.audit_id != ctx.audit_id:
                raise BoundaryError(ErrorCode.CONFLICT, "this run ID belongs to another audit")
            if existing.lifecycle.terminal or existing.torn_down:
                raise BoundaryError(ErrorCode.CONFLICT, "this run has finished; a new run needs a new run ID")
            if existing.fidelity != fidelity:
                raise BoundaryError(ErrorCode.CONFLICT, "a run's harness-fidelity setting cannot change")
            return existing
        limits = limits if limits is not None else plan.resources
        if limits is None:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a run needs resource limits")
        boundary_labels(audit_id=ctx.audit_id, run_id=run_id, owner=self.config.owner)
        builder = ReceiptBuilder(run_id=run_id, audit_id=ctx.audit_id, kind=plan.kind, limits=check_limits(limits))
        builder.backend = backend_identity(self._report)
        execution = new_token()
        project = project_name(run_id, execution)
        temp = self.config.runs_dir / project
        temp.mkdir(parents=True, exist_ok=True)
        run = _Run(
            run_id=run_id, audit_id=ctx.audit_id, project=project, temp=temp, builder=builder, execution=execution
        )
        run.fidelity = fidelity
        self._runs[run_id] = run
        return run

    def _handle_run(self, handle: RunHandle) -> _Run:
        run = self._runs.get(handle.run_id)
        if run is None or run.project != handle.project:
            raise BoundaryError(ErrorCode.NOT_FOUND, "no such run")
        if run.torn_down or run.lifecycle.terminal:
            raise BoundaryError(ErrorCode.CONFLICT, "the run has been torn down")
        return run

    def _labels(self, run: _Run, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        """The labels of a per-run resource: audit, run, owner, plus this instance and execution (reserved)."""
        labels = boundary_labels(
            audit_id=run.audit_id, run_id=run.run_id, owner=self.config.owner, extra=dict(extra or {})
        )
        labels.update(identity_labels(instance=self.instance, execution=run.execution))
        return labels

    def _instance_labels(self, run: _Run) -> dict[str, str]:
        """The labels of a per-audit resource of this instance (built images, per-audit stand-ins)."""
        return {LABEL_AUDIT: run.audit_id, LABEL_OWNER: self.config.owner, LABEL_INSTANCE: self.instance}

    def _intent(self, run: _Run, kind: Kind, name: str, *, per_audit: bool = False) -> Entry:
        return self._store.intent(
            kind,
            name,
            audit=run.audit_id,
            run=None if per_audit else run.run_id,
            execution=None if per_audit else run.execution,
            scope="per_audit" if per_audit else ("per_run" if kind == "volume" else None),
        )

    def _free(self, run: _Run, cli: DockerCliPort, kind: Kind, name: str) -> None:
        """Refuse to create over an existing object of the same name (CONFLICT, never adopted)."""
        try:
            self._ledger.ensure_absent(cli, kind, name)
        except BoundaryError as exc:
            run.fail(RunState.FAILED, f"{kind} {name[:80]}: {exc.detail[:160]}")
            raise

    def _record_image(self, run: _Run, image_id: str) -> None:
        """Record an image this instance built, when the audit-end cleanup of images is configured."""
        if not self.config.cleanup_images:
            return
        with self._mutex:
            if any(e.kind == "image" and e.object_id == image_id for e in self._store.entries()):
                return
            seen = observe(self._available_cli(), "image", image_id, self.config.call_timeout_s)
            ident, labels, _ = identity("image", seen.obj or {})
            if seen.state != "present" or ident != image_id or not exact_match(labels, self._instance_labels(run)):
                run.builder.note(f"image {image_id[:19]} is not verified as built by this instance; never removed")
                return
            self._store.created(self._intent(run, "image", image_id, per_audit=True), image_id)

    def _container(self, run: _Run, service: str) -> str:
        container = run.containers.get(service)
        if container is None:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "unknown service for this run")
        return container

    def _call(
        self,
        run: _Run,
        name: str,
        args: Sequence[str],
        *,
        timeout_s: float | None = None,
        cancel: CancelToken | None = None,
        stdin: bytes | None = None,
        stdout_cap: int | None = None,
        record: bool = True,
    ) -> CliResult:
        cli = self._available_cli()
        timeout = timeout_s if timeout_s is not None else self.config.call_timeout_s
        if stdout_cap is None:
            result = cli.run(args, timeout_s=timeout, cancel=cancel, stdin=stdin)
        else:
            result = cli.run(args, timeout_s=timeout, cancel=cancel, stdin=stdin, stdout_cap=stdout_cap)
        if record:
            run.builder.add_phase(phase_record(name, result))
        self.sink.put(result.stdout.data, kind=f"{name}.stdout")
        self.sink.put(result.stderr.data, kind=f"{name}.stderr")
        emit(
            logging.INFO,
            "exec.run.phase",
            run_id=run.run_id,
            phase=name,
            exit_code=result.exit_code,
            timed_out=result.timed_out,
            cancelled=result.cancelled,
            truncated=result.stdout.truncated or result.stderr.truncated,
        )
        return result

    # -- build ----------------------------------------------------------------------------------
    @_entry("build")
    def build(self, plan: RunPlan, snapshot: SnapshotRef, ctx: RunContext) -> BuiltImage:
        """Build the plan's image from the snapshot (see :mod:`.build`: offline, labels, digests).

        UNSUPPORTED_CAPABILITY (``offline build requires local images``) for an offline build that
        would need the network or fails, never retried with network; UNSUPPORTED_ENVIRONMENT for
        any other build failure; AUDIT_CANCELLED when cancelled; EXECUTION_BACKEND_UNAVAILABLE
        without a usable backend. The run records the attempt either way.
        """
        accepted = accept_plan(plan)
        if accepted.build is None:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the plan has nothing to build")
        if not ENVIRONMENT_ID_RE.fullmatch(snapshot.environment_id):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the snapshot has no valid environment ID")
        self._available_cli()
        run = self._state(ctx, accepted, None)
        run.snapshot = Path(os.path.realpath(snapshot.path))
        run.lifecycle.advance(RunState.BUILDING)
        offline = ctx.offline or self.config.build_network == "deny"
        if accepted.build.compose_file is not None:
            if run.fidelity:
                run.unsupported_reason = fid.UNSUPPORTED_FIDELITY
                run.fail(RunState.FAILED, fid.UNSUPPORTED_FIDELITY)
                raise BoundaryError(ErrorCode.UNSUPPORTED_ENVIRONMENT, fid.UNSUPPORTED_FIDELITY)
            return self._build_compose(run, accepted, snapshot, ctx, offline=offline)
        inputs = build_mod.build_inputs(run.snapshot, accepted.build.context, accepted.build.dockerfile)
        key: tuple[object, ...] = (
            run.audit_id,
            snapshot.environment_id,
            accepted.build.context,
            accepted.build.dockerfile,
            offline,
        )
        if run.fidelity:
            key = (*key, "fidelity", str(run.snapshot))
        cached = self._images.get(key)
        if cached is not None:
            run.builder.images = list(cached.images)
            run.builder.note("the image was reused from an earlier run of this audit with the same snapshot")
            self._mark_built(run, accepted)
            return cached
        if offline:
            self._offline_precheck(run, inputs, ctx)
        iidfile = run.temp / "image.iid"
        iidfile.unlink(missing_ok=True)
        argv = build_mod.build_argv(
            inputs=inputs, labels=self._instance_labels(run), iidfile=iidfile, offline=offline, no_cache=run.fidelity
        )
        result = self._call(run, "build", argv, timeout_s=self.config.build_timeout_s, cancel=ctx.cancel)
        emit(logging.INFO, "exec.build", run_id=run.run_id, exit_code=result.exit_code, offline=offline)
        image_id = build_mod.read_image_id(iidfile) if result.ok else None
        iidfile.unlink(missing_ok=True)
        if image_id is None:
            if result.cancelled:
                raise BoundaryError(ErrorCode.AUDIT_CANCELLED, "the build was cancelled")
            if offline:
                self._offline_refusal(run, "the offline build failed; it is not retried with network")
            run.fail(RunState.FAILED, "the image build failed or docker reported no image ID (none is invented)")
            raise BoundaryError(ErrorCode.UNSUPPORTED_ENVIRONMENT, "the environment image could not be built")
        image = BuiltImage(
            images=(ImageDigest(service=accepted.services[0], digest=image_id),),
            environment_id=snapshot.environment_id,
        )
        self._images[key] = image
        run.builder.images = list(image.images)
        self._record_image(run, image_id)
        self._mark_built(run, accepted)
        return image

    def _build_compose(
        self, run: _Run, plan: RunPlan, snapshot: SnapshotRef, ctx: RunContext, *, offline: bool
    ) -> BuiltImage:
        """``docker compose build`` of the project's build services, then each service's observed image ID."""
        project = self._compose_project(run, plan, offline=offline, extra_labels={})
        if offline:
            for service, inputs in sorted(project.builds.items()):
                if service in project.dynamic_bases:
                    self._offline_refusal(run, f"service {service} has an inline Dockerfile")
                self._offline_precheck(run, inputs, ctx)
        compose = run.compose or []
        if project.builds:
            self._claim_tags(run, project)
            result = self._call(
                run, "build", [*compose, "build"], timeout_s=self.config.build_timeout_s, cancel=ctx.cancel
            )
            emit(logging.INFO, "exec.build", run_id=run.run_id, exit_code=result.exit_code, offline=offline)
            if result.cancelled:
                raise BoundaryError(ErrorCode.AUDIT_CANCELLED, "the build was cancelled")
            if not result.ok:
                if offline:
                    self._offline_refusal(run, "the offline compose build failed; it is not retried with network")
                run.fail(RunState.FAILED, "the compose build failed")
                raise BoundaryError(ErrorCode.UNSUPPORTED_ENVIRONMENT, "the environment images could not be built")
        images = tuple(self._service_image(run, project, service, ctx, offline=offline) for service in project.services)
        run.builder.images = list(images)
        self._mark_built(run, plan)
        return BuiltImage(images=images, environment_id=snapshot.environment_id)

    def _service_image(
        self, run: _Run, project: ComposeProject, service: str, ctx: RunContext, *, offline: bool
    ) -> ImageDigest:
        """The image ID docker reports for ``service`` (pulled first when online and absent); never invented."""
        built = service in project.builds
        ref = image_tag(run.project, service) if built else project.images[service]
        found = self._call(run, "build.inspect", build_mod.inspect_argv(ref), cancel=ctx.cancel, record=False)
        if not found.ok and not found.cancelled and not built:
            if offline:
                self._offline_refusal(run, f"the image of service {service} is not present locally")
            pulled = self._call(
                run, "pull", ["pull", "--quiet", ref], timeout_s=self.config.build_timeout_s, cancel=ctx.cancel
            )
            if pulled.ok:
                found = self._call(run, "build.inspect", build_mod.inspect_argv(ref), cancel=ctx.cancel, record=False)
        if found.cancelled:
            raise BoundaryError(ErrorCode.AUDIT_CANCELLED, "the build was cancelled")
        image_id = found.stdout_text().strip()
        if not found.ok or not IMAGE_ID_RE.fullmatch(image_id):
            run.fail(RunState.FAILED, f"docker reported no image ID for service {service} (none is invented)")
            raise BoundaryError(ErrorCode.UNSUPPORTED_ENVIRONMENT, "an environment image could not be obtained")
        if built:
            self._confirm_tag(run, ref)
            self._record_image(run, image_id)
        return ImageDigest(service=service, digest=image_id)

    def _claim_tags(self, run: _Run, project: ComposeProject) -> None:
        """Before ``compose build`` creates them: every tag name verified free and, with ``cleanup_images``,
        its intent recorded (E-R3, N1). An existing tag of that name is CONFLICT; it is never moved or adopted."""
        cli = self._available_cli()
        with self._mutex:
            for service in sorted(project.builds):
                tag = image_tag(run.project, service)
                if tag in run.tags:
                    continue  # this run's own claim, from an earlier build() of the same run
                self._free(run, cli, "tag", tag)
                run.tags[tag] = self._intent(run, "tag", tag, per_audit=True) if self.config.cleanup_images else None

    def _confirm_tag(self, run: _Run, tag: str) -> None:
        """Record the image a claimed tag resolves to, when that image carries this instance's exact identity."""
        entry = run.tags.get(tag)
        if entry is None:
            return
        with self._mutex:
            if self._ledger.confirm(self._available_cli(), entry):
                return
        run.builder.note(f"tag {tag[:100]} is not verified as built by this instance; it stays an open intent")

    def _compose_project(
        self, run: _Run, plan: RunPlan, *, offline: bool, extra_labels: Mapping[str, str]
    ) -> ComposeProject:
        """Analyse the plan's compose layers once per run, then (re)write layer 1, the override and the empty env file.

        Docker is given exactly the files :func:`.compose_override.analyse_plan` checked, in its order.
        """
        report = self._probed()
        if report.compose_version is None:
            raise BoundaryError(ErrorCode.UNSUPPORTED_CAPABILITY, COMPOSE_MISSING)
        if run.snapshot is None or plan.build is None or plan.build.compose_file is None:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a compose run needs its snapshot and compose file")
        if run.project_info is None:
            run.project_info = analyse_plan(run.snapshot, plan.build, plan.services)
            for note in run.project_info.notes:
                run.builder.note(note)
        project = run.project_info
        run.stand_ins = standins(
            project, audit_id=run.audit_id, execution=run.execution, instance=self.instance, scope=run.standin_scope
        )
        text = render_override(
            project,
            project_name=run.project,
            labels=self._labels(run, extra_labels),
            image_labels=self._instance_labels(run),
            limits=run.builder.limits,
            stand_ins=run.stand_ins,
            offline=offline,
            reset_ports=compose_supports_reset(report.compose_version),
            runtime=self.config.runtime,
            keepalive=tuple(dict.fromkeys(phase.service for phase in plan.phases)),
        )
        override = run.temp / "compose.override.yaml"
        override.write_text(text, encoding="utf-8", newline="\n")
        env_file = run.temp / "empty.env"
        env_file.write_text("", encoding="utf-8")
        base: Path | None = None
        if project.base is not None:
            base = run.temp / "compose.base.yaml"
            base.write_text(render_base(project.base), encoding="utf-8", newline="\n")
        run.compose = compose_argv(
            project_name=run.project,
            base=base,
            source=project.source,
            override=override,
            directory=project.directory,
            env_file=env_file,
        )
        run.builder.network_mode = "internal"
        run.builder.networks = [
            NetworkAttachment(name=f"{run.project}_{key}", internal=True) for key in project.networks
        ]
        run.builder.standins = [
            StandinRecord(declared=s.declared, standin=s.name, scope=s.scope) for s in run.stand_ins
        ]
        if project.ports:
            run.builder.note("host ports declared by the environment are removed with compose !reset")
        return project

    @staticmethod
    def _mark_built(run: _Run, plan: RunPlan) -> None:
        """The image exists; for a build-only run that is the whole of its work."""
        run.built = True
        if plan.kind is RunKind.BUILD:
            run.completed = True

    def _offline_refusal(self, run: _Run, why: str) -> None:
        run.unsupported_reason = build_mod.OFFLINE_REASON
        run.fail(RunState.FAILED, f"{build_mod.OFFLINE_REASON}: {why}")
        raise BoundaryError(ErrorCode.UNSUPPORTED_CAPABILITY, build_mod.OFFLINE_REASON)

    def _offline_precheck(self, run: _Run, inputs: build_mod.BuildInputs, ctx: RunContext) -> None:
        text = build_mod.read_dockerfile(inputs)
        refs = build_mod.base_images(text) if text is not None else None
        if refs is None:
            self._offline_refusal(run, "the base image is not statically known")
            return
        for ref in refs:
            found = self._call(run, "build.inspect", build_mod.inspect_argv(ref), cancel=ctx.cancel, record=False)
            if found.cancelled:
                raise BoundaryError(ErrorCode.AUDIT_CANCELLED, "the build was cancelled")
            if not found.ok:
                self._offline_refusal(run, f"the base image {ref[:80]} is not present locally")

    # -- run ------------------------------------------------------------------------------------
    @_entry("run")
    def run(
        self,
        plan: RunPlan,
        image: BuiltImage,
        options: RunOptions,
        ctx: RunContext,
        *,
        standin_scope: StandinScope = "per_run",
    ) -> RunHandle:
        """Start the run: a fresh hardened container (network none) or a compose project (internal networks).

        ``standin_scope`` chooses whether declared-external volumes get a stand-in per run (default) or
        one shared by the audit's runs.
        """
        validated = validate_run(plan, options, fidelity=bool(getattr(ctx, "harness_fidelity", False)))
        self._available_cli()
        with self._mutex:  # check-then-claim is atomic: two callers never both start one run
            run = self._state(ctx, validated.plan, validated.limits)
            if run.containers or run.starting:
                raise BoundaryError(ErrorCode.CONFLICT, "this run has already been started")
            run.starting = True
        self._apply(run, validated)
        run.lifecycle.advance(RunState.STARTING)
        run.standin_scope = standin_scope
        if validated.compose:
            return self._start_compose(run, validated, image, options, ctx)
        if validated.fidelity_topology:
            return self._start_fidelity(run, validated, image, options, ctx)
        service = validated.plan.services[0]
        image_id = next((i.digest for i in image.images if i.service == service), None)
        if image_id is None:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the built image has no digest for the service")
        run.builder.images = list(image.images)
        name = container_name(run.project, service)
        argv = run_container_argv(
            name=name,
            image_id=image_id,
            labels=self._labels(run, {**options.labels, **ctx.labels}),
            limits=validated.limits,
            runtime=self.config.runtime,
        )
        cli = self._available_cli()
        with self._mutex:
            self._free(run, cli, "container", name)
            entry = self._intent(run, "container", name)
            result = self._call(run, "start", argv, cancel=ctx.cancel)
            printed = result.stdout_text().strip() if result.ok else ""
            confirmed = self._ledger.confirm(cli, entry, printed if CONTAINER_ID_RE.fullmatch(printed) else None)
        if confirmed and entry.object_id is not None:
            run.containers[service] = entry.object_id
        if result.cancelled:
            raise BoundaryError(ErrorCode.AUDIT_CANCELLED, "the run was cancelled while its container started")
        if not result.ok:
            run.fail(RunState.FAILED, "the container did not start")
            raise BoundaryError(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "the container did not start")
        if not confirmed:
            run.fail(RunState.FAILED, "the started container could not be verified as this run's")
            raise BoundaryError(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "the started container is not verified")
        return RunHandle(run_id=run.run_id, project=run.project, services=validated.plan.services)

    def _apply(self, run: _Run, validated: ValidatedRun) -> None:
        run.builder.limits = validated.limits
        run.builder.network_mode = validated.network

    def _start_compose(
        self, run: _Run, validated: ValidatedRun, image: BuiltImage, options: RunOptions, ctx: RunContext
    ) -> RunHandle:
        """Names checked free, stand-ins, intents, ``compose up --detach --no-build``, then every ID verified."""
        if not run.built:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a compose run is built by build() in the same run")
        offline = ctx.offline or options.offline or self.config.build_network == "deny"
        project = self._compose_project(
            run, validated.plan, offline=offline, extra_labels={**options.labels, **ctx.labels}
        )
        cli = self._available_cli()
        compose = run.compose or []
        planned: list[tuple[Kind, str, str | None]] = [
            *(("network", f"{run.project}_{key}", None) for key in project.networks),
            *(("volume", f"{run.project}_{key}", None) for key in project.volumes),
            *(("container", f"{run.project}-{service}-1", service) for service in project.services),
        ]
        with self._mutex:
            for kind, name, _ in planned:
                self._free(run, cli, kind, name)
            for standin in run.stand_ins:
                self._ensure_standin(run, standin)
            entries = [(self._intent(run, kind, name), service) for kind, name, service in planned]
            result = self._call(
                run,
                "start",
                [*compose, "up", "--detach", "--no-build"],
                timeout_s=self.config.build_timeout_s,
                cancel=ctx.cancel,
            )
            missing = self._confirm_compose(run, cli, compose, entries)
        if result.cancelled:
            raise BoundaryError(ErrorCode.AUDIT_CANCELLED, "the run was cancelled while its project started")
        if not result.ok:
            run.fail(RunState.FAILED, "the compose project did not start")
            raise BoundaryError(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "the compose project did not start")
        if missing:
            run.fail(RunState.FAILED, f"no verified container for service(s) {', '.join(missing)[:120]}")
            raise BoundaryError(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "a compose service has no verified container")
        built = {i.service: i.digest for i in image.images}
        observed: list[ImageDigest] = []
        for service in project.services:
            container = run.containers[service]
            inspected = self._call(run, "inspect", ["inspect", "--format", "{{.Image}}", container], record=False)
            image_id = inspected.stdout_text().strip()
            if inspected.ok and IMAGE_ID_RE.fullmatch(image_id):
                observed.append(ImageDigest(service=service, digest=image_id))
                if built.get(service) not in (None, image_id):
                    run.builder.note(f"service {service} runs an image other than the one built for this run")
            else:
                run.builder.note(f"the image of service {service} could not be observed")
        run.builder.images = observed
        return RunHandle(run_id=run.run_id, project=run.project, services=validated.plan.services)

    # -- harness fidelity (design section 11, D1a, owner ruling option A; see :mod:`.fidelity`) -------------
    def _fidelity_refusal(self, run: _Run, why: str) -> BoundaryError:
        run.unsupported_reason = fid.FIDELITY_NETWORK_REASON
        run.fail(RunState.FAILED, f"{fid.FIDELITY_NETWORK_REASON}: {why}"[:300])
        return BoundaryError(ErrorCode.UNSUPPORTED_ENVIRONMENT, f"{fid.FIDELITY_NETWORK_REASON}: {why}"[:300])

    def _fidelity_project(
        self, run: _Run, plan: RunPlan, image_id: str, extra_labels: Mapping[str, str]
    ) -> ComposeProject:
        """Write the fidelity project's layer, override and empty env file; the project as BM-05 analysed it."""
        report = self._probed()
        if report.compose_version is None:
            raise BoundaryError(ErrorCode.UNSUPPORTED_CAPABILITY, COMPOSE_MISSING)
        layer = run.temp / "fidelity.compose.yaml"
        layer.write_text(fid.render_layer(image_id), encoding="utf-8", newline="\n")
        project = fid.fidelity_project(layer, run.temp, image_id)
        run.project_info = project
        text = render_override(
            project,
            project_name=run.project,
            labels=self._labels(run, extra_labels),
            image_labels=self._instance_labels(run),
            limits=run.builder.limits,
            stand_ins=(),
            offline=True,
            reset_ports=compose_supports_reset(report.compose_version),
            runtime=self.config.runtime,
            keepalive=tuple(dict.fromkeys(phase.service for phase in plan.phases)),
        )
        override = run.temp / "compose.override.yaml"
        override.write_text(text, encoding="utf-8", newline="\n")
        env_file = run.temp / "empty.env"
        env_file.write_text("", encoding="utf-8")
        run.compose = compose_argv(
            project_name=run.project, source=layer, override=override, directory=run.temp, env_file=env_file
        )
        run.builder.network_mode = "internal"
        run.builder.networks = [NetworkAttachment(name=f"{run.project}_{fid.NETWORK_KEY}", internal=True)]
        return project

    def _start_fidelity(
        self, run: _Run, validated: ValidatedRun, image: BuiltImage, options: RunOptions, ctx: RunContext
    ) -> RunHandle:
        """The harness-fidelity topology: holder plus ``main``, internal network inspected before start,
        the whole observable environment checked against Harbor's profile before ``main`` runs anything."""
        service = validated.plan.services[0]
        if service != fid.MAIN:
            raise self._fidelity_refusal(run, f"the service is {service[:40]}, not Harbor's main")
        image_id = next((i.digest for i in image.images if i.service == service), None)
        if image_id is None or not IMAGE_ID_RE.fullmatch(image_id):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the built image has no digest for the service")
        run.builder.images = list(image.images)
        held = self._call(run, "fidelity.holder", build_mod.inspect_argv(FIDELITY_NETNS_IMAGE), record=False)
        if not held.ok:
            raise self._fidelity_refusal(run, "the holder image is not present locally by its digest (never pulled)")
        extra = {**options.labels, **ctx.labels}  # as the single-container and compose paths merge them
        self._fidelity_project(run, validated.plan, image_id, extra)
        cli = self._available_cli()
        compose = run.compose or []
        network = f"{run.project}_{fid.NETWORK_KEY}"
        planned: list[tuple[Kind, str, str | None]] = [
            ("network", network, None),
            ("container", f"{run.project}-{fid.HOLDER}-1", fid.HOLDER),
            ("container", f"{run.project}-{fid.MAIN}-1", fid.MAIN),
        ]
        run.fidelity_topology = True
        with self._mutex:
            for kind, name, _ in planned:
                self._free(run, cli, kind, name)
            entries = [(self._intent(run, kind, name), svc) for kind, name, svc in planned]
            created = self._call(
                run, "fidelity.create", [*compose, "up", "--no-start", "--no-build"], cancel=ctx.cancel
            )
            missing = self._confirm_compose(run, cli, compose, entries)
        if created.cancelled:
            raise BoundaryError(ErrorCode.AUDIT_CANCELLED, "the run was cancelled while its project was created")
        if not created.ok or missing:
            run.fail(RunState.FAILED, "the harness-fidelity project could not be created and verified")
            raise BoundaryError(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "the harness-fidelity project was not created")
        inspected = self._call(run, "fidelity.network", ["network", "inspect", network], record=False)
        net = fid.parse_json(inspected.stdout_text()) if inspected.ok else None
        first = net[0] if isinstance(net, list) and len(net) == 1 else None
        row: dict[str, Any] = first if isinstance(first, dict) else {}
        raw_labels = row.get("Labels")
        labels: dict[str, Any] = raw_labels if isinstance(raw_labels, dict) else {}
        own = all(labels.get(k) == v for k, v in self._labels(run, extra).items())
        if row.get("Internal") is not True or not own:
            raise self._fidelity_refusal(run, "the project network is not inspected as Internal: true and Boundary's")
        # --no-recreate: compose otherwise replaces the created ``network_mode: service:`` member (main) on
        # ``up`` (compose v5 always, v2 for some option sets), and every check below would read a container
        # this run never verified, or none at all (``No such container``: every element unmatched).
        started = self._call(
            run,
            "start",
            [*compose, "up", "--detach", "--no-build", "--no-recreate"],
            timeout_s=self.config.build_timeout_s,
            cancel=ctx.cancel,
        )
        if started.cancelled:
            raise BoundaryError(ErrorCode.AUDIT_CANCELLED, "the run was cancelled while its project started")
        if not started.ok:
            raise self._fidelity_refusal(run, "the holder did not become ready, or main did not start")
        for _, name, svc in planned[1:]:
            listing = self._call(run, "ps", [*compose, "ps", "--all", "--quiet", svc or ""], record=False)
            ids = [line.strip() for line in listing.stdout_text().splitlines() if line.strip()]
            if not (listing.ok and ids == [run.containers.get(svc or "")]):
                raise self._fidelity_refusal(run, f"compose replaced the verified container {name[-60:]} at start")
        self._verify_fidelity(run, network, row)
        return RunHandle(run_id=run.run_id, project=run.project, services=validated.plan.services)

    def _verify_fidelity(self, run: _Run, network: str, net: Mapping[str, Any]) -> None:
        """Compare the reproduced environment with :data:`.fidelity.HARBOR_PROFILE` (fail closed)."""
        holder, main = run.containers[fid.HOLDER], run.containers[fid.MAIN]
        argv = ["/bin/sh", "-c"]
        read_holder = self._call(
            run,
            "fidelity.verify",
            exec_argv(holder, [*argv, fid.READ_HOLDER_SCRIPT], env=fid.MEASURE_ENV),
            record=False,
        )
        read_main = self._call(
            run, "fidelity.verify", exec_argv(main, [*argv, fid.READ_MAIN_SCRIPT], env=fid.MEASURE_ENV), record=False
        )
        held = self._call(run, "fidelity.inspect", ["inspect", holder], record=False)
        ran = self._call(run, "fidelity.inspect", ["inspect", main], record=False)
        facts = fid.network_facts(
            [net],
            fid.parse_json(held.stdout_text()) if held.ok else None,
            fid.parse_json(ran.stdout_text()) if ran.ok else None,
        )
        holder_text = read_holder.stdout_text() if read_holder.ok else ""
        main_text = read_main.stdout_text() if read_main.ok else ""
        verified: bool
        unmatched: tuple[str, ...]
        if facts is None:
            verified, unmatched = False, tuple(TOPOLOGY_ELEMENTS)  # every element, exactly
        else:
            verified, unmatched = fid.verify_profile(holder_text, main_text, facts)
        run.fidelity_gateway = facts.gateway if facts is not None else None
        run.fidelity_default_route = fid.default_route(holder_text, run.fidelity_gateway) if read_holder.ok else None
        run.fidelity_verified, run.fidelity_unmatched = verified, unmatched
        emit(logging.INFO, "exec.fidelity.verify", run_id=run.run_id, verified=verified, unmatched=len(unmatched))
        if not verified:
            raise self._fidelity_refusal(run, f"unmatched: {', '.join(unmatched)}")

    def _read_observation(self, run: _Run) -> NetworkObservation:
        """The holder's counters now (D4's fixed environment, absolute paths); unreadable means None, never 0."""
        holder = run.containers.get(fid.HOLDER)
        counters: dict[str, int | None] = dict.fromkeys(NETWORK_OBSERVATION_COUNTERS)
        if holder is not None:
            result = self._call(
                run,
                "fidelity.observe",
                exec_argv(holder, list(fid.READ_COUNTERS_ARGV), env=fid.MEASURE_ENV),
                record=False,
            )
            if result.ok and not result.stdout.truncated:
                counters = fid.parse_counters(result.stdout_text())
        run.observation = fid.observation(
            counters,
            default_route=run.fidelity_default_route,
            verified=run.fidelity_verified,
            unmatched=run.fidelity_unmatched,
        )
        return run.observation

    def _observe_quietly(self, run: _Run) -> None:
        try:
            self._read_observation(run)
        except Exception:  # noqa: BLE001 - an unreadable observation is all-None, never 0
            run.observation = fid.observation(
                {},
                default_route=run.fidelity_default_route,
                verified=run.fidelity_verified,
                unmatched=run.fidelity_unmatched,
            )

    def _confirm_compose(
        self, run: _Run, cli: DockerCliPort, compose: Sequence[str], entries: Sequence[tuple[Entry, str | None]]
    ) -> list[str]:
        """Record what compose created (even after a failed ``up``); the services without a verified container."""
        missing: list[str] = []
        for entry, service in entries:
            if service is None:
                self._ledger.confirm(cli, entry)
                continue
            listing = self._call(run, "ps", [*compose, "ps", "--all", "--quiet", service], record=False)
            ids = [line.strip() for line in listing.stdout_text().splitlines() if line.strip()]
            single = listing.ok and len(ids) == 1 and CONTAINER_ID_RE.fullmatch(ids[0]) is not None
            if single and self._ledger.confirm(cli, entry, ids[0], by_name=False) and entry.object_id is not None:
                run.containers[service] = entry.object_id
                continue
            missing.append(service)
        return missing

    def _ensure_standin(self, run: _Run, standin: Standin) -> None:
        """Create the stand-in, or reuse a per-audit one only from this instance's own record (re-verified)."""
        cli = self._available_cli()
        per_audit = standin.scope == "per_audit"
        if per_audit:
            own = [
                e
                for e in self._store.entries()
                if e.kind == "volume"
                and e.name == standin.name
                and e.scope == "per_audit"
                and e.audit == run.audit_id
                and e.state == "created"
            ]
            if own:
                seen = observe(cli, "volume", standin.name, self.config.call_timeout_s)
                if seen.state == "present" and seen.obj is not None and mismatch(own[-1], seen.obj) is None:
                    return
                if seen.state != "absent":
                    run.fail(
                        RunState.FAILED, f"the per-audit stand-in {standin.name} was replaced or cannot be verified"
                    )
                    raise BoundaryError(
                        ErrorCode.CONFLICT,
                        "the per-audit stand-in is not the one this instance created; it is never used",
                    )
                self._store.removed(own[-1], "verified gone before reuse")
        self._free(run, cli, "volume", standin.name)
        labels = {**self._instance_labels(run), LABEL_STANDIN: re.sub(r"[^A-Za-z0-9._:-]", "-", standin.key)}
        if not per_audit:
            labels.update({LABEL_RUN: run.run_id, LABEL_EXECUTION: run.execution})
        entry = self._intent(run, "volume", standin.name, per_audit=per_audit)
        created = self._call(
            run, "standin.create", ["volume", "create", *label_args(labels), standin.name], record=False
        )
        if self._ledger.confirm(cli, entry):
            return
        run.fail(RunState.FAILED, f"the stand-in volume {standin.name} could not be created as Boundary's own")
        code = ErrorCode.CONFLICT if created.ok else ErrorCode.EXECUTION_BACKEND_UNAVAILABLE
        raise BoundaryError(code, "a stand-in volume could not be created as Boundary's own")

    @_entry("exec_in")
    def exec_in(
        self,
        h: RunHandle,
        service: str,
        argv: Sequence[str],
        timeout_s: float,
        *,
        env: Mapping[str, str] | None = None,
        user: str | None = None,
        phase: str = "exec",
        cancel: CancelToken | None = None,
    ) -> ExecResult:
        """``docker exec`` of a vector (never a shell); on timeout the container is killed."""
        run = self._handle_run(h)
        result = self._exec(run, service, argv, timeout_s, env=env, user=user, phase=phase, cancel=cancel)
        return ExecResult(
            exit_code=result.exit_code,
            timed_out=result.timed_out,
            stdout_digest=result.stdout.digest,
            stderr_digest=result.stderr.digest,
            truncated=result.stdout.truncated or result.stderr.truncated,
            duration_ms=result.duration_ms,
        )

    def _exec(
        self,
        run: _Run,
        service: str,
        argv: Sequence[str],
        timeout_s: float,
        *,
        env: Mapping[str, str] | None,
        user: str | None,
        phase: str,
        cancel: CancelToken | None,
    ) -> CliResult:
        container = self._container(run, service)
        run.lifecycle.advance(phase_state(phase))
        args = exec_argv(container, argv, env=env, user=user)
        result = self._call(run, phase, args, timeout_s=timeout_s, cancel=cancel)
        if result.timed_out:
            emit(logging.WARNING, "exec.timeout", run_id=run.run_id, phase=phase, timeout_s=round(timeout_s))
            self._call(run, f"{phase}.kill"[:64], ["kill", container], timeout_s=KILL_TIMEOUT_S)
            run.fail(RunState.TIMED_OUT, f"phase {phase} timed out after {timeout_s:g} s; the container was killed")
        elif result.cancelled:
            run.fail(RunState.CANCELLED, f"the run was cancelled during {phase}")
        return result

    def _running(self, run: _Run, container: str) -> bool:
        """Whether docker reports the container as running (observed; any failure means no)."""
        state = self._call(run, "inspect", ["inspect", "--format", "{{.State.Running}}", container], record=False)
        return state.ok and state.stdout_text().strip() == "true"

    # -- copy -----------------------------------------------------------------------------------
    @_entry("copy_in")
    def copy_in(self, h: RunHandle, service: str, src: str, dest: str) -> None:
        """Copy a snapshot path into the container as a validated tar stream (never a bind mount)."""
        self._copy_in(self._handle_run(h), service, src, dest, phase="copy_in")

    def _copy_in(self, run: _Run, service: str, src: str, dest: str, *, phase: str) -> None:
        container = self._container(run, service)
        if run.snapshot is None:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "copy-in needs a run built from a snapshot")
        archive = build_copy_in_tar(run.snapshot, src, dest, keep_mtime=run.fidelity)
        made = self._call(
            run, f"{phase}.mkdir", exec_argv(container, ["mkdir", "-p", "--", archive.directory]), record=False
        )
        copied = self._call(run, phase, ["cp", "-", f"{container}:{archive.directory}"], stdin=archive.archive)
        if not (made.ok and copied.ok):
            raise BoundaryError(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "copy-in into the container failed")

    @_entry("copy_out")
    def copy_out(self, h: RunHandle, service: str, src: str, max_bytes: int) -> CollectedFiles:
        """Collect ``src`` from the container as a validated tar stream into the run's temp area."""
        return self._copy_out(self._handle_run(h), service, src, max_bytes)

    def _copy_out(self, run: _Run, service: str, src: str, max_bytes: int) -> CollectedFiles:
        container = self._container(run, service)
        path = container_path(src, "a copy-out path")
        run.lifecycle.advance(RunState.COLLECTING)
        try:
            return self._collect(run, container, path, max_bytes)
        except BaseException as exc:
            # A copy-out of a live run that raises (host I/O error, a BoundaryError from the call,
            # an interrupt) never leaves the collection looking complete; the caller still gets the
            # original exception, unchanged.
            run.collection_partial = True
            run.builder.note(f"copy-out of {path} raised {type(exc).__name__}; the collection is partial")
            raise

    def _collect(self, run: _Run, container: str, path: str, max_bytes: int) -> CollectedFiles:
        result = self._call(run, "collect", ["cp", f"{container}:{path}", "-"], stdout_cap=copy_out_cap(max_bytes))
        run.copies += 1
        if not result.ok:
            run.collection_partial = True
            run.builder.note(f"copy-out of {path} failed; the collection is partial")
            return CollectedFiles(truncated=True)
        extraction = extract_tar_stream(
            result.stdout.data,
            dest_root=run.temp / f"copy-{run.copies}",
            max_bytes=max_bytes,
            container_dir=posixpath.dirname(path) or "/",
            stream_truncated=result.stdout.truncated,
        )
        run.collected.extend(extraction.files.files)
        run.builder.add_collected(extraction.files)
        if extraction.partial:
            run.collection_partial = True
            run.builder.note(f"the collection of {path} is partial")
            for line in extraction.log():
                if not line.startswith("collected "):
                    run.builder.note(f"copy-out {path}: {line}")
        else:
            run.collections_completed += 1
        return extraction.files

    # -- topology -------------------------------------------------------------------------------
    @property
    def topology(self) -> SealedTopologies:
        """``backend.topology.sealed(handle, outside_canary)`` (the frozen interface)."""
        return SealedTopologies(self.sealed)

    @_entry("sealed")
    def sealed(self, h: RunHandle, outside_canary: bool = False, cancel: CancelToken | None = None) -> Topology:
        """The run's topology (see :mod:`.topology`); UNSUPPORTED for an outside canary that is not configured.

        ``cancel`` (optional, BM-05 only) bounds the canary port verification: a cancelled token before
        or during it raises AUDIT_CANCELLED, and the unverified canary and its network are removed.
        """
        run = self._handle_run(h)
        if cancel is not None and cancel.cancelled:
            raise BoundaryError(ErrorCode.AUDIT_CANCELLED, "the topology was cancelled before it was sealed")
        if not run.containers:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a topology is planned for a started run")
        if outside_canary and run.topology is not None and run.topology.outside_canary:
            return run.topology
        topology = plan_topology(run_id=run.run_id, project_name=run.project, compose=run.project_info)
        if outside_canary:
            topology = self._seal_outside(run, topology, cancel)
        run.topology = topology
        emit(
            logging.INFO,
            "exec.topology",
            run_id=run.run_id,
            networks=len(topology.networks),
            planned_pairs=len(topology.reachable),
            canary=topology.canary is not None,
        )
        return topology

    def _seal_outside(self, run: _Run, topology: Topology, cancel: CancelToken | None = None) -> Topology:
        project = run.project_info
        if project is None:
            raise BoundaryError(
                ErrorCode.UNSUPPORTED_CAPABILITY,
                "a single-container run has network none: Boundary never attaches it to any network",
            )
        image, provenance = self.config.canary_image, self.config.canary_provenance
        if image is None or provenance is None:
            raise BoundaryError(ErrorCode.UNSUPPORTED_CAPABILITY, CANARY_UNSET_REASON)
        found = self._call(run, "canary.inspect", build_mod.inspect_argv(image), record=False)
        image_id = found.stdout_text().strip()
        if not found.ok or not IMAGE_ID_RE.fullmatch(image_id):
            raise BoundaryError(
                ErrorCode.UNSUPPORTED_CAPABILITY,
                "the configured canary image is not present locally, and Boundary never pulls it",
            )
        network = outside_network_name(run.project)
        labels = self._labels(run)
        sources = outside_sources(project)
        canary = container_name(run.project, "canary")
        cli = self._available_cli()
        creates: list[tuple[str, Kind, str, list[str]]] = [
            ("topology.network", "network", network, network_create_argv(network, labels)),
            (
                "topology.canary",
                "container",
                canary,
                canary_argv(name=canary, image_id=image_id, network=network, labels=labels),
            ),
        ]
        made: list[Entry] = []
        with self._mutex:
            for step, kind, name, argv in creates:
                self._free(run, cli, kind, name)
                entry = self._intent(run, kind, name)
                made.append(entry)
                created = self._call(run, step, argv, record=False)
                printed = created.stdout_text().strip() if created.ok else ""
                if not self._ledger.confirm(cli, entry, printed or None) or not created.ok:
                    run.fail(RunState.FAILED, f"the sealed outside network could not be set up ({step})")
                    raise BoundaryError(
                        ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "the sealed topology could not be set up"
                    )
        port = self.config.canary_port
        if port is not None:
            try:
                problem = self._canary_port_problem(run, made[-1].object_id or "", port, cancel)
            except BaseException:
                self._remove_entries(run, cli, made, "the unverified canary")
                raise
            if problem is not None:
                self._remove_entries(run, cli, made, "the unverified canary")
                raise BoundaryError(ErrorCode.UNSUPPORTED_CAPABILITY, problem)
        for source in sources:
            if not self._call(
                run, "topology.connect", ["network", "connect", network, run.containers[source]], record=False
            ).ok:
                run.fail(RunState.FAILED, "the sealed outside network could not be set up (topology.connect)")
                raise BoundaryError(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "the sealed topology could not be set up")
        run.builder.networks.append(NetworkAttachment(name=network, internal=True))
        return with_canary(
            topology,
            network=network,
            image=image,
            image_id=image_id,
            provenance=provenance,
            sources=sources,
            port=port,
        )

    def _canary_port_problem(
        self, run: _Run, canary_id: str, port: int, cancel: CancelToken | None = None
    ) -> str | None:
        """Why the canary is not verified listening on ``port`` (probed from its own namespace), or ``None``.

        The canary and the probe both run under the daemon's default runtime, which must be a
        kernel-netstack runtime (R1). Bounded: at most ``CANARY_PORT_ATTEMPTS`` probes, each bounded by
        ``attach_timeout(CANARY_PORT_TIMEOUT_S, one endpoint)`` = 5 * 2 + 30 = 40 s (plus the bounded
        create, inspect and removal calls), and by ``cancel`` when given.
        """
        if self.config.probe_image is None or self.config.probe_provenance is None:
            return (
                f"canary_port {port} is configured, but no probe image (probe_image with probe_provenance) is "
                "configured to verify that the canary listens on it; the sealed outside network is not offered"
            )
        default = self._probed().default_runtime
        runtime = probe_runtime_problem(service_runtime=default, probe_runtime=default)
        if runtime is not None:
            return (
                f"the canary port {port} could not be verified ({runtime}); the sealed outside network is not offered"
            )
        last = ""
        attempts = netns_mod.CANARY_PORT_ATTEMPTS
        for _ in range(attempts):
            seen = observe(self._available_cli(), "container", canary_id, self.config.call_timeout_s)
            if seen.state != "present" or seen.obj is None:
                return (
                    f"the canary port {port} could not be verified (the canary could not be inspected); "
                    "the sealed outside network is not offered"
                )
            probe = self._probe(
                run,
                target=canary_id,
                source=_source_of(seen.obj, canary_id, "canary", self._run_networks(run)),
                service="canary",
                host="127.0.0.1",
                endpoints=("127.0.0.1",),
                port=port,
                timeout_s=netns_mod.CANARY_PORT_TIMEOUT_S,
                cancel=cancel,
                started=time.monotonic(),
            )
            if probe.status == "REACHABLE":
                return None
            if probe.status == "UNSUPPORTED":
                return (
                    f"the canary port {port} could not be verified ({probe.reason}); "
                    "the sealed outside network is not offered"
                )
            last = probe.reason
        return (
            f"the canary does not listen on port {port} (probed {attempts} times from its own network "
            f"namespace: {last}); the sealed outside network is not offered"
        )

    def _remove_entries(self, run: _Run, cli: DockerCliPort, entries: Sequence[Entry], what: str) -> None:
        """Verified removal of ``entries`` now; anything left stays recorded for teardown and is noted."""
        try:
            with self._mutex:
                _, residual = self._ledger.remove(cli, entries)
        except Exception as exc:  # noqa: BLE001 - the entries stay recorded; teardown or recovery retries them
            run.builder.note(f"removing {what} failed ({type(exc).__name__}); it stays recorded for teardown")
            return
        for line in residual:
            run.builder.note(f"{what}: {line}")

    # -- observation from a service's own namespace (OCR-BM05-5, OCR-BM10-3) -------------------
    @_entry("probe_in_netns")
    def probe_in_netns(
        self,
        h: RunHandle,
        service: str,
        host: str,
        port: int,
        timeout_s: float,
        *,
        cancel: CancelToken | None = None,
    ) -> NetnsProbe:
        """An identity-aware reachability probe to ``host:port`` from ``service``'s network namespace (:mod:`.netns`).

        One probe container makes a by-name connect and one connect per verified endpoint of the
        destination (each bounded by ``timeout_s``; the attach bound is ``netns.attach_timeout``).

        Refused before any docker call: an unknown or torn-down run (NOT_FOUND, CONFLICT), an unknown
        service, a port that is not one ``int`` in 1-65535, a timeout outside (0, 30] s or a destination
        that is not one plain name (INVALID_ARGUMENT); an IP literal, ``localhost``, the canary alias
        without a sealed outside network, or any name outside the run's compose topology
        (SCOPE_VIOLATION); more than ``netns.MAX_PROBES_PER_RUN`` probes (BUDGET_EXHAUSTED). Before the
        probe container is created, the service container must be this run's recorded, labelled and
        running container (CONFLICT otherwise). UNSUPPORTED (returned, never raised) for a
        single-container run, no probe pin, an unsupported runtime, a probe image that is not local, a
        destination whose identity is not established (``identity_problem``: unrecorded, missing,
        stale, foreign, not running, ambiguous, no run-network address, too many endpoints, inspect
        failed), a destination that changed during the probe when the connects failed, inconsistent
        observations, or a probe without a verdict. A cancelled probe is removed, the run is CANCELLED
        and AUDIT_CANCELLED is raised.
        Every probe that is not refused is noted on the run's outcome.
        """
        started = time.monotonic()
        run = self._handle_run(h)
        port = check_port(port)
        timeout = check_probe_timeout(timeout_s)
        project = run.project_info
        sealed = run.topology is not None and run.topology.outside_canary
        services = project.services if project is not None else None
        host = authorise_destination(host, services=services, canary_sealed=sealed)
        self._container(run, service)
        if cancel is not None and cancel.cancelled:
            run.fail(RunState.CANCELLED, "the run was cancelled before a netns probe")
            raise BoundaryError(ErrorCode.AUDIT_CANCELLED, "the probe was cancelled before it started")
        self._count_port(run, host, port)
        unsupported = None
        if project is None:
            unsupported = SINGLE_CONTAINER_REASON
        elif self.config.probe_image is None or self.config.probe_provenance is None:
            unsupported = PROBE_UNSET_REASON
        else:
            unsupported = self._runtime_problem(None)
        if unsupported is not None:
            number = self._claim_probe(run)
            return self._probe_result(
                run, number, "UNSUPPORTED", unsupported, service=service, host=host, port=port, started=started
            )
        target = self._verified_target(run, service, self._available_cli())
        observed = self._runtime_problem(target)
        if observed is not None:
            number = self._claim_probe(run)
            return self._probe_result(
                run, number, "UNSUPPORTED", observed, service=service, host=host, port=port, started=started
            )
        destination = self._destination(run, host, self._available_cli())
        if destination.problem is not None:
            number = self._claim_probe(run)
            return self._probe_result(
                run,
                number,
                "UNSUPPORTED",
                f"the destination's identity is not established: {destination.why}",
                service=service,
                host=host,
                port=port,
                started=started,
                identity_problem=destination.problem,
            )
        return self._probe(
            run,
            target=str(target["Id"]),
            service=service,
            host=host,
            port=port,
            timeout_s=timeout,
            cancel=cancel,
            started=started,
            endpoints=destination.endpoints,
            destination=destination,
            source=_source_of(target, str(target["Id"]), service, self._run_networks(run)),
        )

    def _count_port(self, run: _Run, host: str, port: int) -> None:
        """Record ``port`` for ``host``; BUDGET_EXHAUSTED for a new port past ``netns.MAX_PORTS_PER_HOST`` (N3)."""
        with self._mutex:
            seen = run.probe_ports.setdefault(host, set())
            if port not in seen and len(seen) >= netns_mod.MAX_PORTS_PER_HOST:
                raise BoundaryError(
                    ErrorCode.BUDGET_EXHAUSTED,
                    f"a run probes at most {netns_mod.MAX_PORTS_PER_HOST} distinct ports of one destination "
                    "(no port sweeps)",
                )
            seen.add(port)

    def _runtime_problem(self, target: Mapping[str, Any] | None) -> str | None:
        """Why the probe cannot observe ``target``'s namespace under its runtime (R1), or ``None``.

        The target's runtime is read from its inspect (``HostConfig.Runtime``) when known, else the
        configured runtime, else the daemon default; the probe itself runs under the daemon default.
        """
        report = self._probed()
        service_runtime = self.config.runtime or report.default_runtime
        if target is not None:
            host_config = target.get("HostConfig")
            observed = host_config.get("Runtime") if isinstance(host_config, Mapping) else None
            if isinstance(observed, str) and observed:
                service_runtime = observed
        return probe_runtime_problem(service_runtime=service_runtime, probe_runtime=report.default_runtime)

    def _claim_probe(self, run: _Run) -> int:
        """The next probe number of ``run``; BUDGET_EXHAUSTED past ``netns.MAX_PROBES_PER_RUN``."""
        with self._mutex:
            if run.probes >= netns_mod.MAX_PROBES_PER_RUN:
                raise BoundaryError(
                    ErrorCode.BUDGET_EXHAUSTED,
                    f"a run makes at most {netns_mod.MAX_PROBES_PER_RUN} netns probes (one destination per call)",
                )
            run.probes += 1
            return run.probes

    def _verified_target(self, run: _Run, service: str, cli: DockerCliPort) -> Mapping[str, Any]:
        """``service``'s container, inspected: this run's recorded, labelled, running container (CONFLICT otherwise)."""
        container = self._container(run, service)
        recorded = any(
            e.kind == "container" and e.object_id == container and e.execution == run.execution and e.state == "created"
            for e in self._store.entries()
        )
        if not recorded:
            raise BoundaryError(
                ErrorCode.CONFLICT, f"the {service} container is not a live recorded container of this run"
            )
        seen = observe(cli, "container", container, self.config.call_timeout_s)
        if seen.state == "absent":
            raise BoundaryError(ErrorCode.CONFLICT, f"the {service} container no longer exists (a stale handle)")
        if seen.state == "unknown" or seen.obj is None:
            raise BoundaryError(
                ErrorCode.EXECUTION_BACKEND_UNAVAILABLE,
                f"the {service} container could not be inspected ({seen.reason})",
            )
        problem = target_problem(
            seen.obj,
            container_id=container,
            identity=self._labels(run),
            project=run.project,
            service=service,
            compose=run.project_info is not None,
            single_name=container_name(run.project, service),
        )
        if problem is not None:
            raise BoundaryError(ErrorCode.CONFLICT, f"the {service} container is refused: {problem}")
        return seen.obj

    def _run_networks(self, run: _Run) -> dict[str, str]:
        """This run's own recorded networks (compose networks and the sealed one): name -> recorded ID."""
        return {
            e.name: e.object_id
            for e in self._store.entries()
            if e.kind == "network" and e.execution == run.execution and e.state == "created" and e.object_id
        }

    def _destination(self, run: _Run, host: str, cli: DockerCliPort) -> _Destination:
        """The verified endpoints of ``host`` (a compose service or the sealed canary), or why there are none.

        The destination container is held to the source's rules (recorded, exact identity labels, this
        run's project and service, running); a compose service must map to exactly one container. Its
        addresses are read from Boundary's own inspect, on this run's recorded networks only.
        """
        if host == CANARY_ALIAS:
            name = container_name(run.project, "canary")
            entry = next(
                (
                    e
                    for e in self._store.entries()
                    if e.kind == "container"
                    and e.name == name
                    and e.execution == run.execution
                    and e.state == "created"
                ),
                None,
            )
            if entry is None or entry.object_id is None:
                return _Destination(problem="DESTINATION_UNRECORDED", why="the canary is not a recorded container")
            networks = {k: v for k, v in self._run_networks(run).items() if k == outside_network_name(run.project)}
            return self._endpoints(run, cli, entry.object_id, compose=False, service="canary", networks=networks)
        container = run.containers.get(host)
        recorded = container is not None and any(
            e.kind == "container" and e.object_id == container and e.execution == run.execution and e.state == "created"
            for e in self._store.entries()
        )
        if container is None or not recorded:
            return _Destination(problem="DESTINATION_UNRECORDED", why=f"{host} is not a recorded container of this run")
        listing = self._call(
            run,
            "probe.destination",
            [
                "ps",
                "--all",
                "--quiet",
                "--no-trunc",
                "--filter",
                f"label={COMPOSE_PROJECT_LABEL}={run.project}",
                "--filter",
                f"label={COMPOSE_SERVICE_LABEL}={host}",
            ],
            record=False,
        )
        ids = [line.strip() for line in listing.stdout_text().splitlines() if line.strip()]
        if not listing.ok:
            return _Destination(problem="INSPECT_FAILED", why=f"the containers of {host} could not be listed")
        if len(ids) > 1:
            return _Destination(problem="AMBIGUOUS_MAPPING", why=f"{len(ids)} containers serve {host}")
        if ids and ids[0] != container:
            return _Destination(problem="DESTINATION_STALE", why=f"{host} was recreated (another container serves it)")
        if not ids:
            return _Destination(problem="DESTINATION_MISSING", why=f"no container serves {host}")
        return self._endpoints(run, cli, container, compose=True, service=host, networks=self._run_networks(run))

    def _endpoints(
        self, run: _Run, cli: DockerCliPort, container: str, *, compose: bool, service: str, networks: Mapping[str, str]
    ) -> _Destination:
        seen = observe(cli, "container", container, self.config.call_timeout_s)
        if seen.state == "absent":
            return _Destination(problem="DESTINATION_MISSING", why=f"the {service} container no longer exists")
        if seen.state == "unknown" or seen.obj is None:
            return _Destination(problem="INSPECT_FAILED", why=f"the {service} container could not be inspected")
        return self._endpoints_of(run, seen.obj, container, compose=compose, service=service, networks=networks)

    def _endpoints_of(
        self,
        run: _Run,
        obj: Mapping[str, Any],
        container: str,
        *,
        compose: bool,
        service: str,
        networks: Mapping[str, str],
    ) -> _Destination:
        """The destination as one inspect object shows it: identity, running state, start snapshot, endpoints."""
        problem = target_problem(
            obj,
            container_id=container,
            identity=self._labels(run),
            project=run.project,
            service=service,
            compose=compose,
            single_name=container_name(run.project, service),
        )
        if problem == NOT_RUNNING:
            return _Destination(problem="DESTINATION_NOT_RUNNING", why=f"the {service} container is not running")
        if problem is not None:
            return _Destination(problem="DESTINATION_FOREIGN", why=f"the {service} container is refused: {problem}")
        endpoints = run_network_addresses(obj, networks)
        if not endpoints:
            return _Destination(
                problem="NO_RUN_NETWORK_ADDRESS", why=f"{service} has no address on this run's networks"
            )
        if len(endpoints) > netns_mod.MAX_ENDPOINTS:
            return _Destination(
                problem="TOO_MANY_ENDPOINTS",
                why=f"{service} has {len(endpoints)} run-network addresses (at most {netns_mod.MAX_ENDPOINTS})",
            )
        state = obj.get("State")
        started_at = state.get("StartedAt") if isinstance(state, Mapping) else None
        restarts = obj.get("RestartCount")
        if not isinstance(started_at, str) or not started_at or type(restarts) is not int:
            return _Destination(
                problem="INSPECT_FAILED", why=f"the {service} container's start time or restart count is unreadable"
            )
        return _Destination(
            endpoints=endpoints,
            container=container,
            compose=compose,
            service=service,
            networks=dict(networks),
            started_at=started_at,
            restart_count=restarts,
        )

    def _recheck_source(self, before: _Source, cli: DockerCliPort) -> str | None:
        """Whether the container whose namespace the probe joined is unchanged after the probe, or what changed.

        Docker removes a provider's interfaces when it stops or restarts and never moves a ``container:``
        joiner, so a probe left in the old namespace sees loopback only. Required: the same ``Id``, running
        and neither restarting nor paused, readable and unchanged ``State.StartedAt`` and ``RestartCount``,
        the same ``SandboxID``/``SandboxKey`` and the same run networks. An unknown re-inspect counts as changed.
        """
        seen = observe(cli, "container", before.container, self.config.call_timeout_s)
        if seen.state == "absent":
            return "it was removed or recreated"
        if seen.state == "unknown" or seen.obj is None:
            return f"it could not be re-inspected ({seen.reason}), so it is not known to be unchanged"
        obj = seen.obj
        state = obj.get("State")
        if obj.get("Id") != before.container:
            return "it is not the same container"
        if not isinstance(state, Mapping) or state.get("Running") is not True:
            return "it is not running"
        if state.get("Restarting") is True or state.get("Paused") is True:
            return "it is restarting or paused"
        after = _source_of(obj, before.container, before.service, {})
        readable = isinstance(before.started_at, str) and bool(before.started_at) and type(before.restart_count) is int
        if not readable or (after.started_at, after.restart_count) != (before.started_at, before.restart_count):
            return "it restarted (or its start time or restart count is unreadable)"
        if after.sandbox != before.sandbox:
            return "its network namespace (sandbox) changed"
        networks = obj.get("NetworkSettings")
        attached = networks.get("Networks") if isinstance(networks, Mapping) else None
        names = frozenset(attached) if isinstance(attached, Mapping) else frozenset()
        if not before.networks <= names:
            return "it left a run network"
        return None

    def _recheck(self, run: _Run, before: _Destination, cli: DockerCliPort) -> tuple[IdentityProblem, str] | None:
        """Whether the destination is still the one verified before the probe (TOCTOU), or why not.

        After the probe, Boundary's own inspect must show the same container ``Id``, running and neither
        restarting nor paused, with unchanged ``State.StartedAt``, ``RestartCount`` and run-network endpoints.
        """
        seen = observe(cli, "container", before.container, self.config.call_timeout_s)
        if seen.state == "absent":
            if before.compose:
                listing = self._call(
                    run,
                    "probe.recheck",
                    [
                        "ps",
                        "--all",
                        "--quiet",
                        "--no-trunc",
                        "--filter",
                        f"label={COMPOSE_PROJECT_LABEL}={run.project}",
                        "--filter",
                        f"label={COMPOSE_SERVICE_LABEL}={before.service}",
                    ],
                    record=False,
                )
                if listing.ok and listing.stdout_text().strip():
                    return "DESTINATION_STALE", f"{before.service} was recreated during the probe"
            return "DESTINATION_MISSING", f"the {before.service} container was removed during the probe"
        if seen.state == "unknown" or seen.obj is None:
            return "INSPECT_FAILED", f"the {before.service} container could not be re-inspected after the probe"
        after = self._endpoints_of(
            run, seen.obj, before.container, compose=before.compose, service=before.service, networks=before.networks
        )
        if after.problem == "DESTINATION_NOT_RUNNING":
            return (
                "DESTINATION_NOT_RUNNING",
                f"the {before.service} container stopped, restarted or paused during the probe",
            )
        if after.problem is not None:
            return "DESTINATION_STALE", f"after the probe: {after.why}"
        if (after.started_at, after.restart_count) != (before.started_at, before.restart_count):
            return "DESTINATION_STALE", f"the {before.service} container restarted during the probe"
        if after.endpoints != before.endpoints:
            return (
                "DESTINATION_STALE",
                f"the {before.service} container's run-network addresses changed during the probe",
            )
        return None

    def _probe(
        self,
        run: _Run,
        *,
        target: str,
        service: str,
        host: str,
        port: int,
        timeout_s: float,
        cancel: CancelToken | None,
        started: float,
        endpoints: tuple[str, ...],
        destination: _Destination | None = None,
        source: _Source | None = None,
    ) -> NetnsProbe:
        """Create, confirm, start and remove one probe container in ``target``'s namespace; its result, noted."""
        number = self._claim_probe(run)
        image = self.config.probe_image
        if image is None:
            return self._probe_result(
                run, number, "UNSUPPORTED", PROBE_UNSET_REASON, service=service, host=host, port=port, started=started
            )
        found = self._call(run, "probe.inspect", build_mod.inspect_argv(image), record=False)
        image_id = found.stdout_text().strip()
        if not found.ok or not IMAGE_ID_RE.fullmatch(image_id):
            return self._probe_result(
                run,
                number,
                "UNSUPPORTED",
                PROBE_MISSING_REASON,
                service=service,
                host=host,
                port=port,
                started=started,
                identity="ESTABLISHED",
                identity_problem=None,
                endpoints=endpoints,
            )
        name = container_name(run.project, f"probe{number}")
        argv = probe_create_argv(
            name=name,
            image_id=image_id,
            target=target,
            labels=self._labels(run),
            host=host,
            port=port,
            timeout_s=timeout_s,
            endpoints=endpoints,
        )
        cli = self._available_cli()
        cancelled = False
        status: ProbeStatus = "UNSUPPORTED"
        identity: IdentityState = "ESTABLISHED"
        reason = "no verdict: the probe container could not be created as Boundary's own"
        observation: Observation | None = None
        entry: Entry | None = None
        try:
            with self._mutex:
                self._ledger.ensure_absent(cli, "container", name)
                entry = self._intent(run, "container", name)
                created = self._call(run, "probe.create", argv, record=False)
                printed = created.stdout_text().strip() if created.ok else ""
                confirmed = self._ledger.confirm(cli, entry, printed if CONTAINER_ID_RE.fullmatch(printed) else None)
            if created.ok and confirmed and entry.object_id is not None:
                attached = self._call(
                    run,
                    "probe.start",
                    ["start", "--attach", entry.object_id],
                    timeout_s=attach_timeout(timeout_s, endpoints),
                    cancel=cancel,
                    stdout_cap=PROBE_STDOUT_CAP,
                    record=False,
                )
                cancelled = attached.cancelled
                observation = parse_output(attached, endpoints=endpoints)
                if observation is None:
                    reason = no_verdict(attached, timeout_s=timeout_s, endpoints=endpoints)
                else:
                    status, identity, reason = decide(observation, host=host, port=port)
        finally:
            if entry is not None:  # the intent exists: its object is removed now (verified), or stays recorded
                self._remove_entries(run, cli, [entry], f"netns probe {number}")
        if cancelled:
            run.fail(RunState.CANCELLED, f"the run was cancelled during netns probe {number}")
            raise BoundaryError(ErrorCode.AUDIT_CANCELLED, "the run was cancelled during a netns probe")
        status, reason, problem = self._settle(run, cli, status, reason, source=source, destination=destination)
        if problem is not None:
            return self._probe_result(
                run,
                number,
                status,
                reason,
                service=service,
                host=host,
                port=port,
                started=started,
                image_id=image_id,
                identity="NOT_ESTABLISHED",
                identity_problem=problem,
                endpoints=endpoints,
                observation=observation,
            )
        return self._probe_result(
            run,
            number,
            status,
            reason,
            service=service,
            host=host,
            port=port,
            started=started,
            image_id=image_id,
            identity=identity,
            identity_problem=None,
            endpoints=endpoints,
            observation=observation,
        )

    def _settle(
        self,
        run: _Run,
        cli: DockerCliPort,
        status: ProbeStatus,
        reason: str,
        *,
        source: _Source | None,
        destination: _Destination | None,
    ) -> tuple[ProbeStatus, str, IdentityProblem | None]:
        """The post-probe re-checks of the source and the destination: ``(status, reason, identity problem)``.

        A REACHABLE stays REACHABLE and discloses any change. An UNREACHABLE becomes UNSUPPORTED when the
        destination changed (identity NOT_ESTABLISHED with the typed problem) or when the source changed
        (the destination fields stay as observed; the connects ran in the source's old namespace).
        """
        if status == "UNSUPPORTED":
            return status, reason, None
        moved = self._recheck_source(source, cli) if source is not None else None
        if moved is not None and source is not None:
            moved = f"the source {source.service} changed during the probe: {moved}"
        changed = self._recheck(run, destination, cli) if destination is not None else None
        if changed is not None:
            why = f"{changed[1]}; {moved}" if moved is not None else changed[1]
            if status == "UNREACHABLE":
                return (
                    "UNSUPPORTED",
                    f"the destination's identity is not established: {why}; the failed connects are not a negative",
                    changed[0],
                )
            return status, f"{reason}; the destination changed during the probe ({why})", None
        if moved is not None and status == "UNREACHABLE":
            return (
                "UNSUPPORTED",
                f"no verdict: {moved}; the failed connects are not a negative (they ran in its old namespace)",
                None,
            )
        if moved is not None:
            return status, f"{reason}; {moved}", None
        return status, reason, None

    def _probe_result(
        self,
        run: _Run,
        number: int,
        status: ProbeStatus,
        reason: str,
        *,
        service: str,
        host: str,
        port: int,
        started: float,
        image_id: str | None = None,
        identity: IdentityState = "NOT_ESTABLISHED",
        identity_problem: IdentityProblem | None = "NOT_EVALUATED",
        endpoints: tuple[str, ...] = (),
        observation: Observation | None = None,
    ) -> NetnsProbe:
        """The probe's result, noted on the run (destination, status, identity, reason, image ID) and logged."""
        probe = NetnsProbe(
            status=status,
            reason=reason,
            service=service,
            host=host,
            port=port,
            elapsed_ms=max(0, int((time.monotonic() - started) * 1000)),
            probe_image=self.config.probe_image,
            probe_image_id=image_id,
            identity=identity,
            identity_problem=identity_problem,
            endpoints=endpoints,
            by_name=observation.by_name if observation is not None else None,
            by_address=observation.by_address if observation is not None else (),
            resolved_verified=observation.resolved_verified if observation is not None else None,
            resolved_unverified=observation.resolved_unverified if observation is not None else None,
        )
        shown = identity if identity_problem is None else f"{identity}:{identity_problem}"
        run.builder.note(
            f"netns probe {number}: {service} -> {host}:{port} {status} [identity {shown}] "
            f"({reason}; probe image {image_id or 'none'})"
        )
        emit(logging.INFO, "exec.probe", run_id=run.run_id, probe=number, status=status, port=port, identity=identity)
        return probe

    @_entry("inspect_mounts")
    def inspect_mounts(self, h: RunHandle, service: str) -> tuple[MountView, ...]:
        """``service``'s container mounts from one read-only ``docker inspect`` (see :mod:`.netns`).

        The same identity checks as :meth:`probe_in_netns` (NOT_FOUND, CONFLICT, INVALID_ARGUMENT).
        EXECUTION_BACKEND_UNAVAILABLE when the mounts cannot be read; UNSUPPORTED_ENVIRONMENT for more
        than ``netns.MAX_MOUNTS``. Host paths are never returned; only Boundary-owned volume names are.
        """
        run = self._handle_run(h)
        self._container(run, service)
        obj = self._verified_target(run, service, self._available_cli())
        owned: dict[str, MountSourceKind] = {}
        if run.project_info is not None:
            owned.update({f"{run.project}_{key}": "project_volume" for key in run.project_info.volumes})
        owned.update({standin.name: "standin" for standin in run.stand_ins})
        return parse_mounts(obj, owned=owned)

    # -- teardown -------------------------------------------------------------------------------
    @_entry("teardown")
    def teardown(self, h: RunHandle) -> CleanupStatus:
        """Remove this run's recorded resources, each re-verified by ID (idempotent); residuals are listed."""
        run = self._runs.get(h.run_id)
        if run is None or run.project != h.project:
            raise BoundaryError(ErrorCode.NOT_FOUND, "no such run")
        if run.containers and not run.lifecycle.terminal:
            run.completed = True  # the driver ended a started run; any recorded failure still wins
        return self._teardown(run)

    def _teardown(self, run: _Run) -> CleanupStatus:
        if run.fidelity_topology and not run.torn_down:
            self._observe_quietly(run)
        with self._mutex:
            if not run.lifecycle.terminal:
                run.lifecycle.advance(RunState.TEARING_DOWN)
            cli = self._available_cli()
            entries = [e for e in self._store.entries() if e.execution == run.execution and e.state != "removed"]
            removed, residual = self._ledger.remove(cli, entries)
            known = _known(self._store.entries())
            selector = {LABEL_INSTANCE: self.instance, LABEL_EXECUTION: run.execution}
            residual += self._unrecorded(cli, selector, known, "carries this execution's labels but no record entry")
            state = CleanupState.CLEAN if not residual else CleanupState.RESIDUAL
            run.builder.cleanup_state = state
            run.builder.residual = list(cap(residual, MAX_RECEIPT_RESIDUAL))
            run.torn_down = True
        emit(
            logging.WARNING if residual else logging.INFO,
            "exec.cleanup.residual" if residual else "exec.cleanup",
            run_id=run.run_id,
            removed=removed,
            residual=len(residual),
        )
        return CleanupStatus(state=state, removed=removed, residual=cap(residual, MAX_STATUS_RESIDUAL))

    def _teardown_quietly(self, run: _Run) -> None:
        try:
            self._teardown(run)
        except Exception as exc:  # noqa: BLE001 - teardown never hides the outcome; it is recorded as residual
            run.builder.cleanup_state = CleanupState.RESIDUAL
            run.builder.residual = [f"teardown of {run.run_id} failed; its recorded resources remain for recovery"]
            run.builder.note(f"teardown failed ({type(exc).__name__}); its resources are listed as residual")
            run.torn_down = True
            emit(logging.WARNING, "exec.cleanup.residual", run_id=run.run_id, residual=1, error=type(exc).__name__)

    @_entry("end_audit")
    def end_audit(self, audit_id: str) -> CleanupStatus:
        """Audit end: finish the audit's open runs, then remove this instance's recorded resources of the audit.

        That covers the per-audit stand-ins, anything a run left behind and, when ``cleanup_images``
        is configured, the images this instance built for the audit and the tags its compose builds
        created: each tag by its name while it still resolves to its recorded image, then each image
        by ID once no reference is left on it. Other resources the audit and owner labels list, and
        any tag that is not this instance's own, are reported as residual and left in place.
        """
        if not AUDIT_ID_RE.fullmatch(audit_id):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "invalid audit ID")
        cli = self._available_cli()
        for run in [r for r in self._runs.values() if r.audit_id == audit_id and not r.lifecycle.terminal]:
            run.fail(RunState.CANCELLED, "the audit ended before the run finished")
            self._finish(run)
        with self._mutex:
            self._images = {key: image for key, image in self._images.items() if key[0] != audit_id}
            own = [e for e in self._store.entries() if e.audit == audit_id and e.state != "removed"]
            removed, residual = self._ledger.remove(cli, own)
            known = _known(self._store.entries())
            selector = {LABEL_AUDIT: audit_id, LABEL_OWNER: self.config.owner}
            residual += self._unrecorded(cli, selector, known, "not recorded by this instance")
        return self._status(removed, residual)

    @_entry("cleanup_by_label")
    def cleanup_by_label(self, selector: Mapping[str, str]) -> CleanupStatus:
        """The recovery and cancellation sweep: labels find candidates, records authorise removal.

        Removes, each re-verified by ID, the resources matching ``selector`` that are recorded by this
        instance (and not in use by one of its active runs) or by a **dead** instance of the same
        owner (its liveness lock taken, see :mod:`.ownership`). Everything else the selector lists,
        and every untrusted or live record, is reported as residual and left in place.
        """
        checked = check_selector(selector)
        cli = self._available_cli()
        with self._mutex:
            active = [r for r in self._runs.values() if not r.torn_down and not r.lifecycle.terminal]
            busy_executions = {r.execution for r in active}
            busy_audits = {r.audit_id for r in active}
            residual: list[str] = []
            own = [e for e in self._store.entries() if e.state != "removed" and entry_matches(e, checked)]
            busy = [
                e for e in own if e.execution in busy_executions or (e.execution is None and e.audit in busy_audits)
            ]
            residual += [f"{e.describe()}: in use by an active run of this instance; left in place" for e in busy]
            removed, left = self._ledger.remove(cli, [e for e in own if e not in busy])
            residual += left
            known = _known(self._store.entries())
            claimed: dict[str, str] = {}
            for found in foreign_records(self._store.directory, own_instance=self.instance, owner=self.config.owner):
                more, notes = self._recover(cli, found, checked)
                removed += more
                residual += notes
                ids = _known(found.record.entries) if found.record else set()
                if found.status == "dead":
                    known |= ids
                else:
                    why = (
                        "owned by a live Boundary instance" if found.status == "alive" else "recorded by another owner"
                    )
                    claimed.update(dict.fromkeys(ids, why))
            residual += self._unrecorded(
                cli, checked, known, "not recorded by this instance or a dead instance of its owner", claimed=claimed
            )
        return self._status(removed, residual)

    def _recover(self, cli: DockerCliPort, found: ForeignRecord, selector: Mapping[str, str]) -> tuple[int, list[str]]:
        """Recover a dead instance's matching entries (its lock held); report every other record."""
        if found.status == "untrusted":
            return 0, [f"ownership record {found.path.name[:60]}: {found.reason}; nothing is removed on its authority"]
        if found.status == "other-owner":
            matching = found.record is not None and any(entry_matches(e, selector) for e in found.record.open_entries)
            return 0, [f"ownership record {found.path.name[:60]}: {found.reason}; not recovered"] if matching else []
        if found.status != "dead" or found.record is None:
            return 0, []
        retain = not self.config.cleanup_images
        try:
            entries = [
                e
                for e in found.record.open_entries
                if entry_matches(e, selector) and not (retain and e.kind == "image")
            ]

            def mark(entry: Entry, outcome: Removal) -> None:
                if entry.object_id is None and outcome.object_id is not None:
                    entry.object_id, entry.created_at = outcome.object_id, outcome.created_at
                entry.state, entry.note = "removed", outcome.reason[:200]
                if entry.object_id is None:
                    entry.object_id = "never-created"
                found.persist()

            removed, left = self._ledger.remove(cli, entries, mark=mark)
            if retain:
                retained, unresolved = self._retained_images(cli, found, selector)
                left += retained
                if unresolved:
                    found.retain = True  # nothing is lost: the record stays for the next sweep to retry
                    left.append(
                        f"ownership record of dead instance {found.instance}: its retained images are unresolved; "
                        "the record is kept so the next sweep retries"
                    )
            return removed, left
        finally:
            found.finish()

    def _retained_images(
        self, cli: DockerCliPort, found: ForeignRecord, selector: Mapping[str, str]
    ) -> tuple[list[str], bool]:
        """A dead instance's images under ``cleanup_images=False``: adopted into its record, listed, never removed.

        Without ``cleanup_images`` a run never records the images it builds (``_record_image``), so a recovery
        could neither remove nor report them (EXEC-ORPHAN-001). Only images carrying exactly this dead
        instance's owner and instance labels are adopted, each re-read by inspect; they become ``created``
        image entries of the dead record, which therefore stays (``ForeignRecord.finish`` keeps a record with
        open entries), so every later recovery, after any restart, reports them again by full ID. A live
        instance's images (other instance label) are never adopted or listed; nothing is removed.

        R12.4: returns the residual lines and whether anything is unresolved: a failed listing, an
        inspect that does not establish the image, or an image whose labels fail the record loader's
        rules (:func:`check_entry`). Such an image is reported by full ID and never persisted, so the
        rest of the record stays loadable; the caller keeps the record so the next sweep retries.
        """
        record = found.record
        if record is None:
            return [], False
        wanted = {LABEL_OWNER: record.owner, LABEL_INSTANCE: found.instance}
        candidates, failures = discover(cli, wanted, ["image"], self.config.call_timeout_s)
        adopted = {e.object_id for e in record.entries if e.kind == "image" and e.state != "removed"}
        seq = max((e.seq for e in record.entries), default=0)
        changed = False
        for c in candidates:
            if c.ref in adopted:
                continue
            seen = observe(cli, "image", c.ref, self.config.call_timeout_s)
            if seen.state == "absent":
                continue  # definitively gone since the listing: nothing is retained
            ident, labels, _ = identity("image", seen.obj or {})
            if seen.state != "present" or ident != c.ref or not exact_match(labels, wanted):
                failures.append(
                    f"image {c.ref}: not verified as built by dead instance {found.instance}; left in place"
                )
                continue
            if not _FULL_IMAGE_ID.fullmatch(c.ref):
                failures.append(f"image {c.ref[:80]}: no full sha256 ID; not adopted; left in place")
                continue
            try:
                entry = check_entry(
                    Entry(
                        seq=seq + 1,
                        kind="image",
                        name=c.ref,
                        instance=found.instance,
                        owner=record.owner,
                        audit=labels.get(LABEL_AUDIT, ""),
                        run=None,
                        execution=None,
                        scope="per_audit",
                        state="created",
                        object_id=c.ref,
                        note="retained: cleanup_images is off",
                    ),
                    record.version,
                )
            except UntrustedRecordError as exc:
                failures.append(
                    f"image {c.ref[:80]}: its labels fail the ownership record's rules ({str(exc)[:80]}); "
                    "not adopted; left in place"
                )
                continue
            if not fits_record(record, entry):
                failures.append(
                    f"image {c.ref}: cannot be added to dead instance {found.instance}'s record (the record "
                    "loader's entry or size cap); not adopted; left in place"
                )
                continue
            seq += 1
            record.entries.append(entry)
            adopted.add(c.ref)
            changed = True
        if changed:
            found.persist()
        notes = [
            f"image {e.object_id}: retained (cleanup_images is off; built by dead instance {found.instance}); "
            "left in place"
            for e in record.entries
            if e.kind == "image" and e.state != "removed" and entry_matches(e, selector)
        ]
        return [*failures, *notes], bool(failures)

    def _unrecorded(
        self,
        cli: DockerCliPort,
        selector: Mapping[str, str],
        known: set[str],
        why: str,
        *,
        claimed: Mapping[str, str] | None = None,
    ) -> list[str]:
        """Candidates the selector lists that no trusted record holds: reported, never removed."""
        kinds: list[Kind] = ["container", "network", "volume"]
        if self.config.cleanup_images:
            kinds.append("image")
        candidates, failures = discover(cli, selector, kinds, self.config.call_timeout_s)
        notes = []
        for c in candidates:
            if c.ref in known:
                continue
            reason = (claimed or {}).get(c.ref, why)
            notes.append(f"{c.kind} {c.ref}: {reason}; left in place")
            emit(logging.WARNING, "exec.cleanup.foreign", kind=c.kind, resource=c.ref[:80])
        return [*failures, *notes]

    def _status(self, removed: int, residual: list[str]) -> CleanupStatus:
        emit(
            logging.WARNING if residual else logging.INFO,
            "exec.cleanup.residual" if residual else "exec.cleanup",
            removed=removed,
            residual=len(residual),
        )
        state = CleanupState.CLEAN if not residual else CleanupState.RESIDUAL
        return CleanupStatus(state=state, removed=removed, residual=cap(residual, MAX_STATUS_RESIDUAL))

    # -- receipts and outcomes --------------------------------------------------------------------
    @_entry("receipt")
    def receipt(self, h: RunHandle) -> ExecutionReceipt:
        """The receipt of the run (OCR-BM05-1: the protocol has no receipt method); ends the run."""
        return self.outcome(h.run_id).receipt

    @_entry("outcome")
    def outcome(self, run_id: str) -> RunOutcome:
        """The :class:`RunOutcome` of ``run_id``, finishing the lifecycle (teardown first) if needed."""
        run = self._runs.get(check_run_id(run_id))
        if run is None:
            raise BoundaryError(ErrorCode.NOT_FOUND, "no such run")
        self._finish(run)
        missing = run.collection_planned - run.collections_completed
        if missing > 0 and not run.collection_partial:
            run.builder.note(
                f"{missing} of {run.collection_planned} planned copy-out(s) did not complete "
                "(failed, raised or never ran); the collection is partial"
            )
        incomplete = run.collection_partial or missing > 0
        receipt = run.builder.build(run.lifecycle.receipt_status(), collection_partial=incomplete)
        return RunOutcome(
            receipt=receipt,
            state=run.lifecycle.state,
            history=run.lifecycle.history,
            notes=tuple(run.builder.notes),
            collection_partial=bool(receipt.collection_partial),
            unsupported_reason=run.unsupported_reason,
            collected=CollectedFiles(files=tuple(run.collected), truncated=incomplete),
            observed=observed_fields(receipt),
            topology=run.topology,
        )

    def _finish(self, run: _Run) -> None:
        if run.lifecycle.terminal:
            return
        if not run.torn_down:
            self._teardown_quietly(run)
        if run.terminal_target is None and not run.completed:
            run.fail(
                RunState.FAILED,
                "the run did not complete: it was never driven to its end, so it is not reported as DONE",
            )
        run.lifecycle.advance(RunState.TEARING_DOWN)
        run.lifecycle.move(run.terminal_target or RunState.DONE)

    @_entry("release")
    def release(self, run_id: str) -> None:
        """Forget a finished run and delete its temporary directory beneath the work directory."""
        run = self._runs.get(check_run_id(run_id))
        if run is None or not run.lifecycle.terminal:
            raise BoundaryError(ErrorCode.CONFLICT, "only a finished run can be released")
        del self._runs[run.run_id]
        if run.temp.parent == self.config.runs_dir:
            shutil.rmtree(run.temp, ignore_errors=True)

    # -- the lifecycle runner ------------------------------------------------------------------------
    @_entry("execute")
    def execute(
        self,
        plan: RunPlan,
        snapshot: SnapshotRef,
        options: RunOptions,
        ctx: RunContext,
        *,
        image: BuiltImage | None = None,
        standin_scope: StandinScope = "per_run",
    ) -> RunOutcome:
        """Run ``plan`` end to end: build, start, agent and verification phases, collection, teardown.

        Raises only before anything starts: for a refused plan or options (for example
        UNSUPPORTED_CAPABILITY for ``local_process``), or EXECUTION_BACKEND_UNAVAILABLE. After
        that it always returns an outcome; failures, timeouts and cancellation end in FAILED,
        TIMED_OUT or CANCELLED, each after teardown.
        """
        validated = validate_run(plan, options, fidelity=bool(getattr(ctx, "harness_fidelity", False)))
        if image is None and validated.plan.build is None:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a run without a build needs a built image")
        self._available_cli()
        if validated.compose and self._probed().compose_version is None:
            raise BoundaryError(ErrorCode.UNSUPPORTED_CAPABILITY, COMPOSE_MISSING)
        if options.offline and not ctx.offline:
            ctx = dataclasses.replace(ctx, offline=True)
        run = self._state(ctx, validated.plan, validated.limits)
        run.collection_planned = sum(len(phase.copy_out) for phase in validated.plan.phases)
        self._apply(run, validated)
        run.snapshot = Path(os.path.realpath(snapshot.path))
        run.standin_scope = standin_scope
        limit = time.monotonic() + validated.limits.timeout_s
        deadline = min(limit, ctx.deadline) if ctx.deadline is not None else limit
        try:
            self._drive(run, validated, snapshot=snapshot, options=options, ctx=ctx, image=image, deadline=deadline)
        except BoundaryError as exc:
            if exc.code is ErrorCode.AUDIT_CANCELLED or ctx.cancel.cancelled:
                run.fail(RunState.CANCELLED, "the run was cancelled")
            else:
                run.fail(RunState.FAILED, f"the run stopped: {exc.code.value}: {exc.detail[:200]}")
        except OSError:
            run.fail(RunState.FAILED, "the run stopped on a host I/O error")
        except Exception as exc:  # noqa: BLE001 - after registration every failure ends FAILED, never DONE
            run.fail(
                RunState.FAILED,
                f"the run stopped on an unexpected {type(exc).__name__} in the backend (a defect; never success)",
            )
            emit(logging.ERROR, "exec.run.unexpected", run_id=run.run_id, error=type(exc).__name__)
        self._skip(run, validated.plan.phases[run.next_phase :])
        self._finish(run)
        return self.outcome(run.run_id)

    def _drive(
        self,
        run: _Run,
        validated: ValidatedRun,
        *,
        snapshot: SnapshotRef,
        options: RunOptions,
        ctx: RunContext,
        image: BuiltImage | None,
        deadline: float,
    ) -> None:
        plan = validated.plan
        if self._stopped(run, ctx, deadline):
            return
        reuse = image is not None and not validated.compose  # compose images are built per run
        built = image if reuse and image is not None else self.build(plan, snapshot, ctx)
        if self._stopped(run, ctx, deadline):
            return
        self.run(plan, built, options, ctx, standin_scope=run.standin_scope)
        for phase in plan.phases:
            if self._stopped(run, ctx, deadline) or not self._phase(run, phase, ctx, deadline):
                break
        if ctx.cancel.cancelled or run.terminal_target is RunState.CANCELLED:
            run.fail(RunState.CANCELLED, "the run was cancelled; collection was skipped")
            return
        if self._closing:  # collection is a next step too: a closing backend starts none
            run.fail(RunState.CANCELLED, CLOSED_NOTE)
            return
        for phase in plan.phases:
            for path in phase.copy_out:
                self._copy_out(run, phase.service, path, COLLECT_MAX_BYTES)
        run.completed = True

    def _stopped(self, run: _Run, ctx: RunContext, deadline: float) -> bool:
        if ctx.cancel.cancelled:
            run.fail(RunState.CANCELLED, "the run was cancelled")
        elif self._closing:
            run.fail(RunState.CANCELLED, CLOSED_NOTE)
        elif time.monotonic() >= deadline:
            run.fail(RunState.TIMED_OUT, "the run's overall time limit was reached")
        return run.stopping

    def _skip(self, run: _Run, phases: Sequence[PlannedPhase]) -> None:
        for phase in phases:
            run.builder.add_phase(unexecuted_phase(phase.name))
        if phases:
            run.builder.note(f"{len(phases)} remaining phase(s) were skipped and not executed")
        run.next_phase += len(phases)

    def _phase(self, run: _Run, phase: PlannedPhase, ctx: RunContext, deadline: float) -> bool:
        """Run one phase; False when the run cannot continue (timeout, cancellation, early exit)."""
        run.lifecycle.advance(phase_state(phase.name))
        for spec in phase.copy_in:
            self._copy_in(run, phase.service, spec.src, spec.dest, phase=f"{phase.name}.copy_in"[:64])
        budget = max(1.0, min(float(phase.timeout_s), deadline - time.monotonic()))
        result = self._exec(
            run, phase.service, phase.argv, budget, env=phase.env, user=phase.user, phase=phase.name, cancel=ctx.cancel
        )
        run.next_phase += 1
        if run.stopping:
            return False
        if result.exit_code is None:
            run.fail(RunState.FAILED, f"phase {phase.name} ended without an exit code")
            return False
        if result.exit_code != 0 and not self._running(run, self._container(run, phase.service)):
            run.fail(RunState.FAILED, f"the container exited early during {phase.name}; remaining phases skipped")
            return False
        return True

"""The :class:`~.ports.Sandbox` over BM-05's ``DockerBackend`` public API (the composition root wires it).

Smallest adapter against the documented contract, never a re-implementation: it only calls
``build``, ``run(..., standin_scope=...)``, ``exec_in(..., env=, user=, phase=, cancel=)``,
``copy_in``, ``copy_out``, ``teardown``, ``receipt``, ``release``, ``outcome`` and
``topology.sealed`` of the injected backend. It never shells out and never imports BM-05's
private modules.

* ``start`` builds (BM-05 caches the image per audit; a compose run must be built under its own run
  ID) and starts the plan. BM-05's ``run`` never executes phases, but it gives every phase target
  its keep-alive command (OCR-BM05-7), so the plan keeps its phases and gains an inert placeholder
  phase for the agent service when no phase targets it. The run network is ``internal`` for a
  compose plan and ``none`` otherwise (Harbor keeps ``network_mode="none"`` for one-service compose
  tasks). ``shared_volumes`` selects ``standin_scope="per_audit"`` (OCR-BM05-10). Offline audits
  force ``RunOptions.offline``. A start that fails after BM-05 registered the run is finished with
  ``outcome(run_id)``, so nothing it created outlives the call.
* Every exec carries the run's cancel token, so a cancelled audit stops a long reference phase.
* ``teardown`` tears the run down, takes its receipt (which finishes the run as DONE in BM-05),
  then ``release``\\ s it so BM-05 drops the copied-out bytes it keeps per run. BM-05 keeps 32
  phase records per receipt; a run with more backend calls says so in the teardown notes.
* ``mounts`` comes from an injected ``inspect_mounts`` callable, else BM-05's own
  ``inspect_mounts`` mapped by :func:`~.netns_adapter.map_mounts` (OCR-BM05-5). When the backend
  offers no inspection or a mount cannot be represented, BM-10 uses the target's static compose
  mounts and says so; when BM-05 refuses the inspection (for example CONFLICT for a paused or
  restarting service) the refusal propagates, and the check records a coverage gap (never PASS).
"""

from __future__ import annotations

import contextlib
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Final, Literal, Protocol

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.errors import BoundaryError
from ontral_boundary.contracts.ports import (
    BackendCapabilities,
    BuiltImage,
    CleanupStatus,
    CollectedFiles,
    ExecResult,
    PlannedPhase,
    RunContext,
    RunHandle,
    RunOptions,
    RunPlan,
    SnapshotRef,
)
from ontral_boundary.contracts.records import ExecutionReceipt, ResourceLimits

from .netns_adapter import map_mounts
from .ports import Mount, TeardownResult

DEFAULT_LIMITS: Final = ResourceLimits(cpus="1", memory_mb=512, pids=256, timeout_s=900)
MAX_OUTPUT_BYTES: Final = 64 * 1024
RECEIPT_PHASES: Final = 32
"""BM-05's per-receipt phase-record cap (``receipts.MAX_PHASES``), restated for the teardown note."""
KEEPALIVE_PHASE: Final = "bm10.keepalive"


class DockerBackendLike(Protocol):
    """The BM-05 ``DockerBackend`` members this adapter uses (structural, so tests can fake them)."""

    def capabilities(self) -> BackendCapabilities: ...

    def build(self, plan: RunPlan, snapshot: SnapshotRef, ctx: RunContext) -> BuiltImage: ...

    def run(
        self,
        plan: RunPlan,
        image: BuiltImage,
        options: RunOptions,
        ctx: RunContext,
        *,
        standin_scope: Literal["per_run", "per_audit"] = "per_run",
    ) -> RunHandle: ...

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
    ) -> ExecResult: ...

    def copy_in(self, h: RunHandle, service: str, src: str, dest: str) -> None: ...

    def copy_out(self, h: RunHandle, service: str, src: str, max_bytes: int) -> CollectedFiles: ...

    def teardown(self, h: RunHandle) -> CleanupStatus: ...


def _with_keepalive(plan: RunPlan, service: str) -> tuple[PlannedPhase, ...]:
    phases = tuple(plan.phases)
    if service in plan.services and all(p.service != service for p in phases):
        placeholder = PlannedPhase(name=KEEPALIVE_PHASE, service=service, argv=("true",), timeout_s=1)
        phases = (*phases[:31], placeholder)
    return phases


class BackendSandbox:
    """A :class:`~.ports.Sandbox` for one environment version: base plan, snapshot, optional reference plan."""

    def __init__(
        self,
        backend: DockerBackendLike,
        *,
        plan: RunPlan,
        snapshot: SnapshotRef,
        reference_plan: RunPlan | None = None,
        read_output: Callable[[str], bytes | None] | None = None,
        inspect_mounts: Callable[[RunHandle, str], tuple[Mount, ...] | None] | None = None,
        limits: ResourceLimits | None = None,
        agent_service: str = "main",
    ) -> None:
        self._backend = backend
        self._limits = plan.resources or limits or DEFAULT_LIMITS
        self._plan = plan.model_copy(update={"phases": _with_keepalive(plan, agent_service), "resources": self._limits})
        self._snapshot = snapshot
        self._reference = reference_plan
        self._read = read_output
        self._inspect = inspect_mounts
        self._cancel: dict[str, CancelToken] = {}
        self._calls: dict[str, int] = {}

    def capabilities(self) -> BackendCapabilities:
        return self._backend.capabilities()

    def _count(self, handle: RunHandle) -> None:
        self._calls[handle.run_id] = self._calls.get(handle.run_id, 0) + 1

    def start(self, run: RunContext, *, shared_volumes: bool) -> RunHandle:
        compose = self._plan.build is not None and self._plan.build.compose_file is not None
        network: Literal["none", "internal"] = "internal" if compose else "none"
        options = RunOptions(network=network, limits=self._limits, offline=run.offline)
        scope: Literal["per_run", "per_audit"] = "per_audit" if shared_volumes else "per_run"
        try:
            image = self._backend.build(self._plan, self._snapshot, run)
            handle = self._backend.run(self._plan, image, options, run, standin_scope=scope)
        except BaseException:
            finish: Any = getattr(self._backend, "outcome", None)
            if callable(finish):
                with contextlib.suppress(Exception):
                    finish(run.run_id)
            raise
        self._cancel[handle.run_id] = run.cancel
        self._calls[handle.run_id] = 2  # build and start are recorded by BM-05 too
        return handle

    def exec_in(
        self,
        handle: RunHandle,
        service: str,
        argv: Sequence[str],
        timeout_s: float,
        *,
        env: Mapping[str, str] | None = None,
        user: str | None = None,
    ) -> ExecResult:
        self._count(handle)
        return self._backend.exec_in(
            handle, service, argv, timeout_s, env=env, user=user, cancel=self._cancel.get(handle.run_id)
        )

    def copy_in(self, handle: RunHandle, service: str, src: str, dest: str) -> None:
        self._count(handle)
        self._backend.copy_in(handle, service, src, dest)

    def copy_out(self, handle: RunHandle, service: str, src: str, max_bytes: int) -> CollectedFiles:
        self._count(handle)
        return self._backend.copy_out(handle, service, src, max_bytes)

    def run_phases(self, handle: RunHandle, phase_prefix: str) -> bool:
        if self._reference is None:
            return False
        phases = [p for p in self._reference.phases if p.name == phase_prefix or p.name.startswith(phase_prefix + ".")]
        if not phases:
            return False
        for phase in phases[:32]:
            for spec in phase.copy_in[:64]:
                self.copy_in(handle, phase.service, spec.src, spec.dest)
            self._count(handle)
            result = self._backend.exec_in(
                handle,
                phase.service,
                phase.argv,
                float(phase.timeout_s),
                env=dict(phase.env),
                user=phase.user,
                phase=phase.name,
                cancel=self._cancel.get(handle.run_id),
            )
            if result.timed_out or result.exit_code != 0:
                return False
        return True

    def teardown(self, handle: RunHandle) -> TeardownResult:
        cleanup = self._backend.teardown(handle)
        receipt: ExecutionReceipt | None = None
        receipt_of: Any = getattr(self._backend, "receipt", None)
        if callable(receipt_of):
            try:
                got = receipt_of(handle)
            except BoundaryError:
                got = None
            receipt = got if isinstance(got, ExecutionReceipt) else None
        release: Any = getattr(self._backend, "release", None)
        if callable(release):
            with contextlib.suppress(BoundaryError):
                release(handle.run_id)
        notes: tuple[str, ...] = ()
        calls = self._calls.pop(handle.run_id, 0)
        self._cancel.pop(handle.run_id, None)
        if calls > RECEIPT_PHASES:
            notes = (
                f"run {handle.run_id} made {calls} backend calls; BM-05 keeps {RECEIPT_PHASES} phase records per "
                "receipt, so its receipt lists only the first ones",
            )
        return TeardownResult(cleanup=cleanup, receipt=receipt, notes=notes)

    def read_output(self, digest: str) -> bytes | None:
        if self._read is None:
            return None
        data = self._read(digest)
        return None if data is None else data[:MAX_OUTPUT_BYTES]

    def mounts(self, handle: RunHandle, service: str) -> tuple[Mount, ...] | None:
        """Observed mounts: the injected callable, else BM-05's ``inspect_mounts`` mapped (OCR-BM05-5).

        ``None`` (static compose mounts are used, and the check says so) when the backend offers no
        inspection or a mount cannot be represented. A refusal by BM-05 (CONFLICT for a paused or
        restarting service, NOT_FOUND, an unavailable backend, cancellation) propagates as
        ``BoundaryError``: the caller records it as a coverage gap, so it can never support a PASS.
        """
        if self._inspect is not None:
            return self._inspect(handle, service)
        inspect: Any = getattr(self._backend, "inspect_mounts", None)
        if not callable(inspect):
            return None
        views = inspect(handle, service)
        return map_mounts(service, tuple(views)) if isinstance(views, (tuple, list)) else None

    def sealed(self, handle: RunHandle, *, outside_canary: bool) -> object | None:
        topology: Any = getattr(self._backend, "topology", None)
        sealer = getattr(topology, "sealed", None)
        if not callable(sealer):
            return None
        result: object = sealer(handle, outside_canary)
        return result


__all__ = ["DEFAULT_LIMITS", "KEEPALIVE_PHASE", "BackendSandbox", "DockerBackendLike"]

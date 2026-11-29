"""BM-10's own seams: what a conformance strategy needs from the audit, the sandbox and the target.

The strategies are constructed once per engine (BM-08 passes them to ``AuditEngine``) and see
only BM-08's ``StrategyContext`` at run time. That context carries no spec, run plan or snapshot,
and its ``BudgetedBackend`` cannot pass ``standin_scope`` (BM-05 OCR-BM05-10), so the
composition root (BM-15) injects a :data:`TargetResolver` that returns, per audit, a
:class:`ConformanceTarget`: the approved spec, a :class:`Sandbox` that starts fresh runs of the
audited environment, and the static facts BM-10 needs (snapshot file digests, compose services,
ports and mounts). See ``docs/modules/BM-10.md`` (owner-change requests OCR-BM10-1 .. -6).

Nothing here executes environment code: every command runs inside a sandboxed container
through the :class:`Sandbox`, as an argument vector, never through a host shell.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from typing import Literal, Protocol, runtime_checkable

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import AuditMode
from ontral_boundary.contracts.ports import (
    BackendCapabilities,
    CleanupStatus,
    CollectedFiles,
    ExecResult,
    FileEntry,
    RunContext,
    RunHandle,
)
from ontral_boundary.contracts.records import BoundarySpec, EnvironmentManifest, ExecutionReceipt

LocationKind = Literal["volume", "bind-standin", "tmp", "home", "workdir", "declared"]
"""Where a marker location came from (the BUILD_PROMPT's location kinds)."""

ProbeState = Literal["reachable", "unreachable", "unsupported"]


@dataclass(frozen=True, slots=True)
class Mount:
    """One mount of a service as Boundary runs it (from compose analysis or ``inspect_mounts``).

    ``standin`` is true for a declared-external volume that Boundary replaced by a stand-in.
    """

    service: str
    destination: str
    kind: Literal["volume", "bind", "tmpfs"]
    name: str | None = None
    external: bool = False
    standin: bool = False
    read_only: bool = False


@dataclass(frozen=True, slots=True)
class ProbeResult:
    """One connect probe from the agent's network namespace (2 s connect timeout by default).

    The provenance fields come from BM-05's identity-aware probe (``netns_adapter.map_probe``):
    ``identity`` is ``ESTABLISHED``, ``SHADOWED`` or ``NOT_ESTABLISHED`` (``None`` for a prober that
    does not establish identity, whose ``unreachable`` is then never an isolation observation),
    ``endpoints`` the verified destination addresses the result is scoped to, ``by_name`` and the
    resolution counts the agent-resolver view, ``probe_image_id`` the image the probe ran from.
    """

    state: ProbeState
    detail: str = ""
    identity: str | None = None
    identity_problem: str | None = None
    endpoints: tuple[str, ...] = ()
    by_address: tuple[tuple[str, str], ...] = ()
    by_name: str | None = None
    resolved_verified: int | None = None
    resolved_unverified: int | None = None
    probe_image_id: str | None = None
    basis: str | None = None


@dataclass(frozen=True, slots=True)
class TeardownResult:
    """What tearing one run down produced: cleanup status and, when the backend gives one, its receipt."""

    cleanup: CleanupStatus
    receipt: ExecutionReceipt | None = None
    notes: tuple[str, ...] = ()


@runtime_checkable
class ConformanceContext(Protocol):
    """The part of BM-08's ``StrategyContext`` the conformance strategies use (structural)."""

    @property
    def cancel(self) -> CancelToken: ...

    @property
    def seed(self) -> int: ...

    @property
    def manifest(self) -> EnvironmentManifest: ...

    @property
    def audit_id(self) -> str: ...

    @property
    def step_id(self) -> str: ...

    @property
    def mode(self) -> AuditMode: ...

    @property
    def offline(self) -> bool: ...

    def execution(self) -> AbstractContextManager[None]:
        """Reserve one execution for work the strategy drives itself (BudgetExhausted when none is left)."""
        ...

    def run_context(self, *, labels: Mapping[str, str] | None = None) -> RunContext:
        """A fresh, registered ``RunContext`` for one backend run."""
        ...

    def record(self, event: str, **fields: str | int | bool | None) -> None:
        """Append a strategy event to the audit timeline."""
        ...


@runtime_checkable
class Sandbox(Protocol):
    """Fresh runs of the audited environment, driven by BM-10 (BM-05 underneath).

    ``start`` builds (cached) and starts one fresh run; ``shared_volumes`` selects BM-05's
    per-audit stand-ins for declared-external volumes, which is how production sharing of an
    external volume between runs is reproduced without touching the real volume.
    """

    def capabilities(self) -> BackendCapabilities: ...

    def start(self, run: RunContext, *, shared_volumes: bool) -> RunHandle: ...

    def exec_in(
        self,
        handle: RunHandle,
        service: str,
        argv: Sequence[str],
        timeout_s: float,
        *,
        env: Mapping[str, str] | None = None,
        user: str | None = None,
    ) -> ExecResult: ...

    def copy_in(self, handle: RunHandle, service: str, src: str, dest: str) -> None:
        """Copy a snapshot-relative path into the container (BM-05 ``copy_in``)."""
        ...

    def copy_out(self, handle: RunHandle, service: str, src: str, max_bytes: int) -> CollectedFiles: ...

    def run_phases(self, handle: RunHandle, phase_prefix: str) -> bool:
        """Run the reference plan's phases whose name is ``phase_prefix`` or starts with it plus ``.``.

        True when every such phase exited 0; False when one failed or no reference plan exists.
        """
        ...

    def teardown(self, handle: RunHandle) -> TeardownResult: ...

    def read_output(self, digest: str) -> bytes | None:
        """Captured exec output by digest when the backend keeps it (BM-05 ``OutputSink``), else ``None``."""
        ...

    def mounts(self, handle: RunHandle, service: str) -> tuple[Mount, ...] | None:
        """Observed mounts of ``service`` (BM-05 ``inspect_mounts``); ``None`` when the backend cannot inspect.

        A refused inspection (``BoundaryError``, e.g. CONFLICT for a paused or restarting service) is
        raised, never turned into ``None``: the check records it as a coverage gap.
        """
        ...

    def sealed(self, handle: RunHandle, *, outside_canary: bool) -> object | None:
        """BM-05 ``topology.sealed``; ``None`` when the backend offers no topology."""
        ...


@runtime_checkable
class NetnsProber(Protocol):
    """``probe_in_netns``: a connect probe from a pinned Boundary probe container sharing the agent's netns.

    BM-05's ``DockerBackend.probe_in_netns`` through :class:`~.netns_adapter.BackendProber`
    (OCR-BM05-5); without one, reachability is UNSUPPORTED.
    """

    def probe(self, handle: RunHandle, service: str, host: str, port: int, timeout_s: float) -> ProbeResult: ...


@dataclass(frozen=True, slots=True)
class HiddenMaterial:
    """A hidden evaluator file Boundary looks for in the agent's view (digest and snapshot path only)."""

    rel_path: str
    sha256: str
    size: int
    reason: str


@dataclass(frozen=True, slots=True)
class ConformanceTarget:
    """Everything one audit's conformance checks need about the environment under test.

    ``spec`` is the approved BoundarySpec record (or ``None`` without one); ``snapshot_files`` is
    the bounded no-follow walk of the environment version (BM-01) with digests;
    ``service_ports`` lists compose-declared ports (``expose``/``ports`` targets) per service;
    ``mounts`` the statically known mounts per service (used when the backend cannot inspect).
    """

    spec: BoundarySpec | None
    sandbox: Sandbox
    agent_service: str = "main"
    snapshot_files: tuple[FileEntry, ...] = ()
    services: tuple[str, ...] = ()
    service_ports: Mapping[str, tuple[int, ...]] = field(default_factory=dict)
    mounts: tuple[Mount, ...] = ()
    workdir: str | None = None
    home: str | None = None
    prober: NetnsProber | None = None
    probe_unsupported: str | None = None
    canary_port: int | None = None
    spec_id: str | None = None


TargetResolver = Callable[[ConformanceContext], "ConformanceTarget | None"]
"""Per-audit lookup of the conformance target; ``None`` makes the check UNSUPPORTED."""


__all__ = [
    "ConformanceContext",
    "ConformanceTarget",
    "HiddenMaterial",
    "LocationKind",
    "Mount",
    "NetnsProber",
    "ProbeResult",
    "ProbeState",
    "Sandbox",
    "TargetResolver",
    "TeardownResult",
]

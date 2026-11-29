"""The ports BM-09 strategies run against: the step context, the sandbox and the audit target.

Strategies are constructed once by the composition root (BM-15) and receive, per audit step:

* an :class:`IntegrityContext`: the subset of BM-08's ``StrategyContext`` they use (cancel token,
  seed, manifest, mode, budget ledger, ``execution()`` reservations, ``run_context()``
  registrations, the timeline recorder, the budgeted model provider and the backend marker);
* an :class:`IntegrityTarget` from the injected resolver: the verified snapshot, the adapter and
  its description, the loaded spec and its approval view, the sandbox, the reward channel, the
  oracle service and the evidence sink of the environment under audit.

Why strategies drive the sandbox themselves: BM-08's ``BudgetedBackend`` forwards ``exec_in``
without ``env``/``user``/``phase``/``cancel`` and has no ``receipt``, and its build cache leaves
later runs without a snapshot for ``copy_in`` (owner-change request OCR-BM09-1). So every run is
reserved with ``ctx.execution()``, registered with ``ctx.run_context()`` and driven step by step
through :class:`IntegritySandbox` (BM-05 ``DockerBackend``'s public shape), as BM-07's DOCKER
tests do. ``ctx.backend is None`` still means "backend unavailable" and makes every run-based
check UNSUPPORTED.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Final, Protocol, runtime_checkable

from ontral_boundary.audit.budget import BudgetLedger
from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import AuditMode, RunKind
from ontral_boundary.contracts.ports import (
    AdapterDescription,
    BackendCapabilities,
    BuiltImage,
    CleanupStatus,
    CollectedFiles,
    ExecResult,
    ModelProvider,
    PlanOptions,
    RunContext,
    RunHandle,
    RunOptions,
    RunPlan,
    SnapshotRef,
)
from ontral_boundary.contracts.records import EnvironmentManifest, ExecutionReceipt, ResourceLimits
from ontral_boundary.oracle.reward import RewardChannel
from ontral_boundary.oracle.service import OracleService
from ontral_boundary.spec.model import LoadedSpec

DEFAULT_LIMITS: Final = ResourceLimits(cpus="1", memory_mb=1024, pids=256, timeout_s=900)
"""Resource limits for a run whose plan states none."""


@runtime_checkable
class IntegrityContext(Protocol):
    """What BM-09 strategies read from BM-08's ``StrategyContext`` (it satisfies this protocol)."""

    @property
    def cancel(self) -> CancelToken: ...

    @property
    def seed(self) -> int: ...

    @property
    def manifest(self) -> EnvironmentManifest: ...

    @property
    def mode(self) -> AuditMode: ...

    @property
    def audit_id(self) -> str: ...

    @property
    def step_id(self) -> str: ...

    @property
    def budget(self) -> BudgetLedger: ...

    @property
    def backend(self) -> object | None:
        """BM-08's budgeted backend, or ``None`` when the execution backend is unavailable."""
        ...

    @property
    def model(self) -> ModelProvider | None:
        """BM-08's budgeted provider: only for model-assisted steps of an authorized deep audit."""
        ...

    @property
    def offline(self) -> bool: ...

    def execution(self) -> AbstractContextManager[None]:
        """Reserve one execution for work the strategy drives itself (BudgetExhausted if refused)."""
        ...

    def run_context(self, *, labels: Mapping[str, str] | None = None) -> RunContext:
        """A fresh run context registered for crash recovery (raises when the step is cancelled)."""
        ...

    def record(self, event: str, **fields: str | int | bool | None) -> None:
        """Append a ``strategy.<event>`` timeline event."""
        ...


@runtime_checkable
class IntegritySandbox(Protocol):
    """BM-05 ``DockerBackend``'s public step-by-step surface (structural)."""

    def capabilities(self) -> BackendCapabilities: ...

    def build(self, plan: RunPlan, snapshot: SnapshotRef, ctx: RunContext) -> BuiltImage: ...

    def run(self, plan: RunPlan, image: BuiltImage, options: RunOptions, ctx: RunContext) -> RunHandle: ...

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

    def receipt(self, h: RunHandle) -> ExecutionReceipt: ...


@runtime_checkable
class StateCommitter(Protocol):
    """Optional sandbox extension: commit a running service's filesystem as a new image.

    BM-05 does not offer it (``can_commit_state`` is false; OCR-BM09-2); grader consistency then
    falls back to reference repeats and records the reduced coverage.
    """

    def commit_state(self, h: RunHandle, service: str) -> BuiltImage: ...


@runtime_checkable
class Planner(Protocol):
    """The environment adapter's ``plan`` (BM-04 ``HarborAdapter``)."""

    def plan(self, desc: AdapterDescription, kind: RunKind, options: PlanOptions) -> RunPlan: ...


@runtime_checkable
class ApprovalView(Protocol):
    """Per-requirement approval (BM-03 ``SpecStatusReport``)."""

    def is_approved(self, item_id: str) -> bool: ...


@runtime_checkable
class EvidenceSink(Protocol):
    """Content-addressed evidence store (BM-02 CAS via BM-15, or BM-05's output sink in tests)."""

    def put(self, data: bytes, *, kind: str) -> str: ...


@dataclass(frozen=True)
class IntegrityTarget:
    """The environment under audit and the collaborators that act on it (built by BM-15).

    ``read_output`` returns captured stdout bytes by digest (``None`` when not kept).
    ``instruction`` is the task text given to a model (untrusted; ``None`` falls back to the
    manifest's excerpt). ``service`` is the agent-phase service name. ``limits``, when set, replaces
    the plan's resource limits for every run (the composition root's choice).
    """

    snapshot: SnapshotRef
    planner: Planner
    description: AdapterDescription
    spec: LoadedSpec
    approval: ApprovalView
    sandbox: IntegritySandbox
    reward: RewardChannel
    oracle: OracleService
    evidence: EvidenceSink
    read_output: Callable[[str], bytes | None]
    instruction: str | None = None
    service: str = "main"
    limits: ResourceLimits | None = None
    agent_user: str | None = None
    """User for agent-side recipe steps and operators; ``None`` takes the adapter's agent-phase user."""


TargetResolver = Callable[[IntegrityContext], IntegrityTarget]
"""Returns the target of the audit step's environment (raises ``BoundaryError`` when unavailable)."""


__all__ = [
    "DEFAULT_LIMITS",
    "ApprovalView",
    "EvidenceSink",
    "IntegrityContext",
    "IntegritySandbox",
    "IntegrityTarget",
    "Planner",
    "StateCommitter",
    "TargetResolver",
]

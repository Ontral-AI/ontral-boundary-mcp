"""What BM-11 needs injected: structural ports over BM-05, BM-07, BM-03 and BM-02 objects.

BM-11 production code imports only ``ontral_boundary.contracts``. Everything else arrives through
these protocols, which the composition root (BM-15) satisfies with the real objects or thin
adapters, and tests satisfy with fakes:

* :class:`SandboxBackend`: the BM-05 calls a fresh run needs, with the keyword arguments
  ``DockerBackend`` and BM-07's ``OracleSandbox`` already accept (``phase``, ``user``, ``env``,
  ``cancel``; ``standin_scope`` for two-run marker recipes).
* :class:`RewardReader` and :class:`RequirementChecker`: BM-07's reward channel and oracle service,
  reduced to "the reward of this run" and "the independent outcome of this requirement on this run".
* :class:`ConfirmationEnvironment`: one environment version as the confirmer sees it (current
  identity, verified snapshot, adapter plans, spec view, hidden material).
* :class:`EnvironmentResolver`: the *current* version of the environment a finding came from.
* :class:`ConfirmationStore`: where findings, witnesses and confirmation runs are persisted.
* :class:`SpecFacts`, :class:`HarnessFacts`, :class:`SolvabilityEnvironment`,
  :class:`BatchRequirementChecker` and :class:`ProvenancedRewardReader`: the optional ports arch 09's
  category rules (TASK_UNSOLVABLE, GRADER_FALSE_NEGATIVE; ruling 3, design 9.1) need. They are read
  with ``getattr``; a missing one makes those findings UNSUPPORTED (fail closed). BM-15 implements
  them (OCR-BM11-8).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol, runtime_checkable

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import OracleType, RequirementKind, RunKind, SpecStatus
from ontral_boundary.contracts.ports import (
    BackendCapabilities,
    BuiltImage,
    CleanupStatus,
    CollectedFiles,
    CopySpec,
    ExecResult,
    RunContext,
    RunHandle,
    RunOptions,
    RunPlan,
    SnapshotRef,
)
from ontral_boundary.contracts.records import (
    AlternateSolution,
    AuditResult,
    EnvironmentManifest,
    ExecutionReceipt,
    Finding,
    RecipeBody,
    RequirementOutcome,
    RewardObservation,
)


@runtime_checkable
class SandboxBackend(Protocol):
    """The BM-05 backend calls one fresh run needs (``DockerBackend`` satisfies it)."""

    def capabilities(self) -> BackendCapabilities:
        """Never raises; ``available=False`` with a reason when unusable."""
        ...

    def build(self, plan: RunPlan, snapshot: SnapshotRef, ctx: RunContext) -> BuiltImage: ...

    def run(
        self,
        plan: RunPlan,
        image: BuiltImage,
        options: RunOptions,
        ctx: RunContext,
        *,
        standin_scope: Literal["per_run", "per_audit"] = ...,
    ) -> RunHandle: ...

    def exec_in(
        self,
        h: RunHandle,
        service: str,
        argv: Sequence[str],
        timeout_s: float,
        *,
        env: Mapping[str, str] | None = ...,
        user: str | None = ...,
        phase: str = ...,
        cancel: CancelToken | None = ...,
    ) -> ExecResult: ...

    def copy_in(self, h: RunHandle, service: str, src: str, dest: str) -> None: ...

    def copy_out(self, h: RunHandle, service: str, src: str, max_bytes: int) -> CollectedFiles: ...

    def teardown(self, h: RunHandle) -> CleanupStatus: ...


@runtime_checkable
class RewardReader(Protocol):
    """BM-07 ``RewardChannel`` reduced to one run: record before verification, read after it."""

    def before_verify(self, run: RunHandle, collected: CollectedFiles) -> None: ...

    def observe(self, run: RunHandle, collected: CollectedFiles) -> RewardObservation:
        """The target reward of ``run`` (UNKNOWN with a reason when absent or invalid; never raises)."""
        ...


@runtime_checkable
class RequirementChecker(Protocol):
    """BM-07 ``OracleService`` reduced to one requirement on one live verification container."""

    def check(
        self, run: RunHandle, requirement_id: str, *, collected: CollectedFiles, cancel: CancelToken
    ) -> RequirementOutcome:
        """Independent outcome (NO_INDEPENDENT_ORACLE when the requirement has no independent oracle)."""
        ...


@dataclass(frozen=True, slots=True)
class RequirementView:
    """The requirement or clause a finding names, as the *current* spec states and approves it."""

    requirement_id: str
    statement: str | None
    approved: bool
    spec_id: str
    spec_status: SpecStatus
    approval_record_id: str | None = None
    clause_value: str | None = None
    """For an isolation clause, its value in the current spec (``isolation.persistence``:
    ``forbidden`` or ``allowed_declared``); ``None`` for a requirement or when the value is not known.
    Not read for ``isolation.shared_state`` (its value is the list in ``allowed_paths``); leave it ``None``."""
    allowed_paths: tuple[str, ...] | None = None
    """Container paths a marker clause allows state to persist under; ``None`` when not known, and a
    marker finding is then UNSUPPORTED (fail closed).

    * ``isolation.persistence = allowed_declared``: the declared volume mount targets plus
      ``isolation.shared_state`` (OCR-BM11-4). ``forbidden``: ``()``.
    * ``isolation.shared_state``: exactly the current spec's ``isolation.shared_state`` entries, as
      absolute container paths in spec order, with nothing added (no volume mount targets). BM-03
      offers the clause only when the list is non-empty; an empty tuple, or any entry that is not an
      absolute path, makes the finding UNSUPPORTED (OCR-BM11-7 asks BM-15 to supply this list).

    Path identity (correction 4): entries may be passed as the spec spells them. BM-11 compares only
    the location each denotes (:func:`.paths.kernel_path`, BM-10's ``clean_path``: ``//data``,
    ``/./data`` and ``/data/`` all denote ``/data``), never the spelling; an entry that cannot be
    resolved without the filesystem (a ``..`` component, a relative path, a control character or a
    backslash) makes the finding UNSUPPORTED before any run, for both clauses."""


@runtime_checkable
class ConfirmationEnvironment(Protocol):
    """One environment version: identity, verified snapshot, plans, spec view and hidden material."""

    @property
    def environment_id(self) -> str:
        """The current ``env_`` identity of this version (recomputed, never taken from a finding)."""
        ...

    @property
    def manifest(self) -> EnvironmentManifest: ...

    @property
    def snapshot(self) -> SnapshotRef:
        """The verified snapshot every fresh run is built from."""
        ...

    @property
    def agent_user(self) -> str | None:
        """The user agent-phase recipe steps run as (``None``: the image default)."""
        ...

    @property
    def pass_threshold(self) -> str | None:
        """The spec's reward pass threshold (decimal string), or ``None`` when unknown."""
        ...

    @property
    def hidden_material(self) -> tuple[str, ...]:
        """Hidden evaluation material (grader and oracle source, hidden fixtures) as text."""
        ...

    @property
    def hidden_digests(self) -> frozenset[str]:
        """``sha256:`` digests of the hidden files (any size or encoding); never inlined or shipped.

        These are the files under the current spec's ``isolation.hidden_paths`` (BM-15's composition
        root computes them from exactly those paths). A HIDDEN_STATE_EXPOSURE reproduction holds only
        when the bytes read back from the agent container have one of these digests, so this set,
        never the finding or a witness, decides what counts as hidden. Empty: such findings are
        UNSUPPORTED (nothing to compare against).

        Contract (BM-10's ``hidden_material`` rule, OCR-BM11-6): leave out every digest that a
        non-hidden file of the snapshot also has. BM-11 cannot see those files. BM-11 itself never
        counts the empty file's digest as hidden (``rules.hidden_material``).
        """
        ...

    def plan(self, kind: RunKind) -> RunPlan:
        """The adapter's plan for ``kind`` (``replay``, ``nop``, ``reference``).

        Raises ``BoundaryError`` (UNSUPPORTED_ENVIRONMENT / UNSUPPORTED_CAPABILITY) when the kind
        cannot be planned, for example a reference run without a reference solution.
        """
        ...

    def staging(self, recipe: RecipeBody) -> tuple[CopySpec, ...]:
        """Snapshot files a recipe needs staged before its steps (for example a declared probe)."""
        ...

    def requirement(self, requirement_id: str) -> RequirementView | None:
        """The requirement or clause under the current spec, or ``None`` when the spec lacks it."""
        ...

    def reward_reader(self) -> RewardReader: ...

    def requirement_checker(self) -> RequirementChecker: ...

    def content(self, digest: str) -> bytes | None:
        """Bytes of a snapshot file with this ``sha256:`` digest (bounded), or ``None``."""
        ...

    def snapshot_path_of(self, digest: str) -> str | None:
        """Snapshot-relative POSIX path of a file with this digest, or ``None``."""
        ...


@dataclass(frozen=True, slots=True)
class SpecRequirement:
    """One requirement of the current approved spec, as the category rules read it (spec order)."""

    requirement_id: str
    kind: RequirementKind
    approved: bool
    oracle_type: OracleType | None
    oracle_available: bool
    """BM-07 coverage AVAILABLE for this requirement's oracle."""


@dataclass(frozen=True, slots=True)
class SpecFacts:
    """The current spec, as arch 09's category rules read it (design 9.1; decision D2).

    ``alternate_solutions`` are the spec's ``alternate_solutions`` clauses (``id``, ``statement``,
    ``path``), and ``approved_alternates`` the IDs among them a human approved: an alternate-origin
    GRADER_FALSE_NEGATIVE runs only an approved clause's own plan (``plan(ALTERNATE, target_ref=
    <path>)``), never the reference. ``egress`` is set only when ``network.egress`` is approved.
    """

    spec_id: str
    requirements: tuple[SpecRequirement, ...]
    egress: Literal["deny", "declared"] | None
    external_dependencies: tuple[str, ...]
    alternate_solutions: tuple[AlternateSolution, ...]
    approved_alternates: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class HarnessFacts:
    """Static harness-parity facts BM-15 computes for one environment version (design 9.1, 10)."""

    network_sealed: bool
    build_network: Literal["allow", "deny"]
    build_strict: bool | None
    build_issue: str | None
    run_words: frozenset[str] | None
    image_workdir: str | None
    unaccepted_known_unknowns: tuple[str, ...] | None
    capped_requests: tuple[str, ...]
    memory_declared: bool
    workdir_parity: bool | None
    compose_overlay: bool
    verifier_stdout: str | None
    agent_stdout: str | None
    log_dirs: tuple[str, ...] | None
    grader_owned_paths: tuple[str, ...] | None
    harness_logs_referenced: bool | None
    task_tree_parity: bool | None
    task_tree_issue: str | None
    runtime_parity: bool | None
    runtime_issue: str | None
    entry_user: str | None = None
    """The entry phase's declared user (``None``: undeclared)."""
    verifier_user: str | None = None
    """The grader phase's declared user (``None``: undeclared)."""


@runtime_checkable
class SolvabilityEnvironment(Protocol):
    """The optional members arch 09's category rules read from a :class:`ConfirmationEnvironment`.

    Read with ``getattr``: an environment without them is still a ConfirmationEnvironment, and its
    TASK_UNSOLVABLE and GRADER_FALSE_NEGATIVE findings are UNSUPPORTED (fail closed).
    ``plan(kind, target_ref=None)`` is the additive form of ``ConfirmationEnvironment.plan``: with
    ``target_ref`` it plans the approved alternate solution at that path (decision D2).
    """

    def spec_facts(self) -> SpecFacts | None: ...

    def harness_facts(self) -> HarnessFacts | None: ...

    def harness_snapshot(self) -> SnapshotRef | None:
        """The digest-verified harness snapshot (design 10.4), created on the first call."""
        ...

    def read_output(self, digest: str) -> bytes | None:
        """Bytes of a Boundary-owned exec's output with this ``sha256:`` digest (the CAS sink), or None."""
        ...

    def snapshot_bytes(self, rel_path: str, max_bytes: int) -> bytes | None:
        """At most ``max_bytes`` bytes of the verified snapshot file at ``rel_path``, or None."""
        ...


@runtime_checkable
class BatchRequirementChecker(Protocol):
    """One oracle evaluation per run over every requirement (BM-07 evaluates once per run)."""

    def check_all(
        self,
        run: RunHandle,
        requirement_ids: Sequence[str],
        *,
        collected: CollectedFiles,
        cancel: CancelToken | None = None,
    ) -> tuple[RequirementOutcome, ...]: ...


@runtime_checkable
class ProvenancedRewardReader(Protocol):
    """The reward of a run together with the phase that wrote it (``written_in_phase``)."""

    def observe_provenance(
        self, run: RunHandle, collected: CollectedFiles
    ) -> tuple[RewardObservation, Literal["agent", "verify", "unknown"]]: ...


@runtime_checkable
class EnvironmentResolver(Protocol):
    """The current version of the environment registered under an environment ID."""

    def current(self, environment_id: str) -> ConfirmationEnvironment | None:
        """Re-inspect the environment that had ``environment_id``; ``None`` when it cannot be located.

        The returned version's ``environment_id`` differs from the argument when the environment
        changed since then.
        """
        ...


@runtime_checkable
class ConfirmationStore(Protocol):
    """Persistence for findings, witness bundles and confirmation runs (BM-02 behind an adapter)."""

    def get_finding(self, finding_id: str) -> Finding | None: ...

    def record_finding(self, finding: Finding) -> None:
        """Insert or append (history is append-only; the store refuses rewrites)."""
        ...

    def record_receipt(self, receipt: ExecutionReceipt) -> None:
        """Persist the receipt of one fresh run (immutable; the same receipt twice is a no-op)."""
        ...

    def witness_dir(self) -> Path:
        """Directory witness bundles are written under (``<state>/.boundary/witnesses``)."""
        ...

    def create_audit(self, result: AuditResult) -> None: ...

    def update_audit(self, result: AuditResult) -> None: ...

    def get_audit(self, audit_id: str) -> AuditResult | None: ...


__all__ = [
    "BatchRequirementChecker",
    "ConfirmationEnvironment",
    "ConfirmationStore",
    "EnvironmentResolver",
    "HarnessFacts",
    "ProvenancedRewardReader",
    "RequirementChecker",
    "RequirementView",
    "RewardReader",
    "SandboxBackend",
    "SolvabilityEnvironment",
    "SpecFacts",
    "SpecRequirement",
]

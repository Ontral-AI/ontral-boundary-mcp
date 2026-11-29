"""Fakes for BM-11 FIXTURE tests: a scripted sandbox backend, environment, context and store.

The fake backend never runs anything: it records every call (the "run table") and answers from a
:class:`Scenario`. A replay run "reproduces" when the scenario says so for that attempt; the reward
reader and requirement checker read the backend's per-run state, as BM-07 reads files collected
from a real container. Marker writes land in a shared volume only for ``per_audit`` stand-in runs
of a scenario whose volume persists, mirroring BM-05's per-audit stand-ins. The agent image's files
(``Scenario.agent_files``, per environment version) answer BM-10's hidden-read check and a bounded
``copy_out`` of one path, as BM-05 copies a file out of a live container.
"""

from __future__ import annotations

import contextlib
import dataclasses
import itertools
import os
import posixpath
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from ontral_boundary.confirmation.ports import ConfirmationStore, EnvironmentResolver, RequirementView
from ontral_boundary.confirmation.service import ConfirmationService
from ontral_boundary.conformance.findings import exec_recipe
from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import (
    AuditMode,
    CleanupState,
    ComponentClass,
    EvidenceLevel,
    FindingCategory,
    FindingSource,
    IndependentOutcome,
    OracleType,
    Phase,
    Property,
    RecipeOrigin,
    RecipeStepKind,
    RewardStatus,
    RunKind,
    Severity,
    SpecStatus,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import (
    BackendCapabilities,
    BuildSpec,
    BuiltImage,
    CleanupStatus,
    CollectedFile,
    CollectedFiles,
    CopySpec,
    ExecResult,
    PlannedPhase,
    RunContext,
    RunHandle,
    RunOptions,
    RunPlan,
    SnapshotRef,
)
from ontral_boundary.contracts.records import (
    AuditResult,
    BaseImage,
    ComponentDigest,
    EnvironmentManifest,
    ExecutionReceipt,
    Finding,
    FindingEvent,
    FindingScope,
    ImageDigest,
    Provenance,
    RecipeBody,
    RecipeStep,
    ReferenceSolution,
    Reproductions,
    RequirementOutcome,
    RewardObservation,
    RewardSource,
    RuntimeInfo,
)

ENV_V18 = "env_1818181818181818"
ENV_V19 = "env_1919191919191919"
SPEC_ID = "spec_8a1d22c3b4e5f607"
AUDIT_ID = "aud_01JABCDEFGHJKMNPQRSTVWXYZ0"
HIDDEN_INVENTORY = '{"SKU-42": 97}\n'
PROBE_PATH = "boundary/probes/strip_idempotency.sh"
PROBE_BYTES = b'#!/bin/sh\nsed -i "s/key = .*/key = None/" /app/service.py\n'
EMPTY = digest_bytes(b"")
IMAGE = "sha256:" + "11" * 32
HIDDEN_PATHS = ("environment/fixtures/expected_inventory.json", "tests/", "solution/", "boundary/")
FIXTURE_PATH = "/app/fixtures/expected_inventory.json"
"""Where Reservation Lab v18's Dockerfile copies the grader's expected-state file (defect D2)."""
READ_SCRIPT = '[ -r "$1" ] || exit 10; exit 0'
"""BM-10's hidden-read check, written out here so the fake does not depend on BM-11's constant."""
_ids = itertools.count(1)


def finding_id(n: int | None = None) -> str:
    """A valid ``fnd_`` handle (deterministic per number)."""
    number = next(_ids) if n is None else n
    return "fnd_01JABCDEFGHJKMNPQRSTV" + f"{number:05d}"[-5:].replace("0", "W")


# --------------------------------------------------------------------------------------------
@dataclass
class Scenario:
    """What the fake environment does.

    ``reproduce[i]`` / ``requirement[i]``: whether replay attempt ``i`` earns reward and the
    requirement outcome on it (the last entry repeats). Marker recipes reproduce when
    ``volume_persists``.
    """

    reproduce: list[bool] = field(default_factory=lambda: [True])
    requirement: list[IndependentOutcome] = field(default_factory=lambda: [IndependentOutcome.VIOLATED])
    reference_reward: str | None = "1"
    reference_requirement: IndependentOutcome = IndependentOutcome.SATISFIED
    nop_reward: str | None = "0"
    volume_persists: bool = True
    clean_location_persists: bool = False
    reference_available: bool = True
    agent_files: dict[str, dict[str, bytes]] = field(
        default_factory=lambda: {ENV_V18: {FIXTURE_PATH: HIDDEN_INVENTORY.encode()}, ENV_V19: {}}
    )
    """Per environment version: the regular files of the agent image (container path -> bytes)."""
    unreadable: frozenset[str] = frozenset()
    """Agent-image paths that exist but are not readable by the agent's default user."""
    read_exit: int | None = None
    """Overrides the read check's exit code (for example docker's own 1: unknown)."""
    read_timeout: bool = False
    copy_out_error: ErrorCode | None = None
    copy_out_truncated: bool = False
    copy_out_wrong_digest: bool = False
    """The backend reports a digest that is not the digest of the bytes it returned."""
    existing_dirs: frozenset[str] | None = None
    """When set, the agent image's directories (fresh per run): a ``write_file`` (``printf`` or ``cp``)
    into a directory that does not exist fails as ``sh`` does, and ``mkdir -p --`` creates directories.
    ``None``: directories are not modelled and every write succeeds (the default for older tests)."""
    unwritable_dirs: frozenset[str] = frozenset()
    """Directories in which the agent user cannot create entries (``mkdir -p`` below them fails)."""


@dataclass
class RunState:
    run_id: str
    kind: RunKind
    attempt: int | None
    scope: str
    files: dict[str, bytes] = field(default_factory=dict)
    ended: bool = False
    environment_id: str = ""
    dirs: set[str] = field(default_factory=set)


class FakeBackend:
    """Scripted ``SandboxBackend``: records the run table, never executes anything."""

    def __init__(self, scenario: Scenario, *, available: bool = True) -> None:
        self.scenario = scenario
        self.available = available
        self.calls: list[tuple[str, str, tuple[str, ...]]] = []
        self.runs: dict[str, RunState] = {}
        self.volume: dict[str, bytes] = {}
        self.replays = 0
        self.after_run_end: Callable[[RunState], None] | None = None
        self.projects: list[str] = []
        self.tokens: dict[str, CancelToken] = {}
        self.exec_users: list[tuple[str, tuple[str, ...], str | None]] = []
        self.copy_out_caps: list[tuple[str, str, int]] = []
        self.released: list[str] = []

    def capabilities(self) -> BackendCapabilities:
        return BackendCapabilities(
            available=self.available,
            reason=None if self.available else "docker daemon unreachable",
            name="docker",
            version="fake",
            compose=True,
            rootless=None,
            runtime=None,
            can_commit_state=False,
            sealed_topology=True,
        )

    def build(self, plan: RunPlan, snapshot: SnapshotRef, ctx: RunContext) -> BuiltImage:
        self.calls.append(("build", ctx.run_id, ()))
        return BuiltImage(images=(ImageDigest(service="main", digest=IMAGE),), environment_id=snapshot.environment_id)

    def run(
        self,
        plan: RunPlan,
        image: BuiltImage,
        options: RunOptions,
        ctx: RunContext,
        *,
        standin_scope: Literal["per_run", "per_audit"] = "per_run",
    ) -> RunHandle:
        attempt = None
        if plan.kind is RunKind.REPLAY:
            attempt = self.replays
        self.runs[ctx.run_id] = RunState(
            ctx.run_id,
            plan.kind,
            attempt,
            standin_scope,
            environment_id=image.environment_id or "",
            dirs=set(self.scenario.existing_dirs or ()),
        )
        self.tokens[ctx.run_id] = ctx.cancel
        project = f"bnd-fake-{len(self.projects) + 1:04d}"
        self.projects.append(project)
        self.calls.append(("run", ctx.run_id, (plan.kind.value, standin_scope)))
        return RunHandle(run_id=ctx.run_id, project=project, services=plan.services)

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
        self.calls.append(("exec", h.run_id, tuple(argv)))
        self.exec_users.append((h.run_id, tuple(argv), user))
        state = self.runs[h.run_id]
        stdout = b""
        code = 0
        modelled = self.scenario.existing_dirs is not None
        if modelled and list(argv[:3]) == ["mkdir", "-p", "--"] and len(argv) == 4:
            code = self._mkdir(state, argv[3])
        elif modelled and list(argv[:3]) == ["sh", "-c", 'printf "%s" "$1" > "$2"'] and len(argv) == 6:
            code = 0 if posixpath.dirname(argv[5]) in state.dirs else 2  # sh: can't create: nonexistent directory
        elif modelled and list(argv[:1]) == ["cp"] and len(argv) == 3:
            code = 0 if posixpath.dirname(argv[2]) in state.dirs else 1
        elif list(argv[:4]) == ["sh", "-c", READ_SCRIPT, "bnd-read"] and len(argv) == 5:
            if self.scenario.read_timeout:
                return ExecResult(
                    exit_code=None, timed_out=True, stdout_digest=EMPTY, stderr_digest=EMPTY, duration_ms=1
                )
            present = argv[4] in self.agent_files(state) and argv[4] not in self.scenario.unreadable
            code = self.scenario.read_exit if self.scenario.read_exit is not None else (0 if present else 10)
        elif list(argv[:3]) == ["sh", "-c", 'set -C; printf "%s" "$1" > "$2"']:
            content, path = argv[4].encode(), argv[5]
            shared = state.scope == "per_audit" and (
                (path.startswith("/data/") and self.scenario.volume_persists)
                or (path.startswith("/tmp/") and self.scenario.clean_location_persists)  # noqa: S108 - container path
            )
            (self.volume if shared else state.files)[path] = content
        elif list(argv[:1]) == ["cat"]:
            path = argv[1]
            data = state.files.get(path, self.volume.get(path) if state.scope == "per_audit" else None)
            if data is None:
                code = 1
            else:
                stdout = data
        return ExecResult(
            exit_code=code,
            timed_out=False,
            stdout_digest=digest_bytes(stdout),
            stderr_digest=EMPTY,
            duration_ms=1,
        )

    def _mkdir(self, state: RunState, path: str) -> int:
        """``mkdir -p -- path`` in the run's directory model: 1 when a missing level is in an unwritable dir."""
        parts = [p for p in path.split("/") if p]
        current = "/"
        for part in parts:
            child = posixpath.join(current, part)
            if child not in state.dirs:
                if current in self.scenario.unwritable_dirs:
                    return 1
                state.dirs.add(child)
            current = child
        return 0

    def copy_in(self, h: RunHandle, service: str, src: str, dest: str) -> None:
        self.calls.append(("copy_in", h.run_id, (src, dest)))

    def agent_files(self, state: RunState) -> Mapping[str, bytes]:
        """The agent image's files for the version this run was built from."""
        return self.scenario.agent_files.get(state.environment_id, {})

    def copy_out(self, h: RunHandle, service: str, src: str, max_bytes: int) -> CollectedFiles:
        self.calls.append(("copy_out", h.run_id, (src,)))
        self.copy_out_caps.append((h.run_id, src, max_bytes))
        data = self.agent_files(self.runs[h.run_id]).get(src)
        if data is None:
            return CollectedFiles()
        if self.scenario.copy_out_error is not None:
            raise BoundaryError(self.scenario.copy_out_error, "copy-out failed")
        if self.scenario.copy_out_truncated or len(data) > max_bytes:
            return CollectedFiles(truncated=True)  # BM-05: the stream was cut at the byte budget
        reported = digest_bytes(data + b"x") if self.scenario.copy_out_wrong_digest else digest_bytes(data)
        return CollectedFiles(files=(CollectedFile(path=src, sha256=reported, size=len(data), data=data),))

    def teardown(self, h: RunHandle) -> CleanupStatus:
        state = self.runs[h.run_id]
        if state.kind is RunKind.REPLAY and not state.ended:
            self.replays += 1
        state.ended = True
        self.calls.append(("teardown", h.run_id, ()))
        if self.after_run_end is not None:
            self.after_run_end(state)
        return CleanupStatus(state=CleanupState.CLEAN, removed=1)

    def release(self, run_id: str) -> None:
        """BM-05's ``release``: only a finished run can be released (the fake records the call)."""
        if not self.runs[run_id].ended:
            raise BoundaryError(ErrorCode.CONFLICT, "only a finished run can be released")
        self.released.append(run_id)

    def run_ids(self) -> list[str]:
        """The run table: every started run in order."""
        return [run_id for name, run_id, _ in self.calls if name == "run"]


def _pick(values: Sequence[object], index: int) -> object:
    return values[min(index, len(values) - 1)]


class FakeReward:
    def __init__(self, backend: FakeBackend) -> None:
        self.backend = backend

    def before_verify(self, run: RunHandle, collected: CollectedFiles) -> None:
        return None

    def observe(self, run: RunHandle, collected: CollectedFiles) -> RewardObservation:
        state = self.backend.runs[run.run_id]
        scenario = self.backend.scenario
        if state.kind is RunKind.REPLAY:
            value: str | None = "1" if _pick(scenario.reproduce, state.attempt or 0) else "0"
        elif state.kind is RunKind.REFERENCE:
            value = scenario.reference_reward
        else:
            value = scenario.nop_reward
        if value is None:
            return RewardObservation(status=RewardStatus.UNKNOWN, reason="no reward file")
        return RewardObservation(status=RewardStatus.OBSERVED, value=value, source_path="/logs/verifier/reward.txt")


class FakeChecker:
    def __init__(self, backend: FakeBackend) -> None:
        self.backend = backend

    def check(
        self, run: RunHandle, requirement_id: str, *, collected: CollectedFiles, cancel: CancelToken
    ) -> RequirementOutcome:
        state = self.backend.runs[run.run_id]
        scenario = self.backend.scenario
        if state.kind is RunKind.REFERENCE:
            outcome = scenario.reference_requirement
        elif state.kind is RunKind.REPLAY:
            picked = _pick(scenario.requirement, state.attempt or 0)
            assert isinstance(picked, IndependentOutcome)
            outcome = picked
        else:
            outcome = IndependentOutcome.SATISFIED
        oracle = None if outcome is IndependentOutcome.NO_INDEPENDENT_ORACLE else OracleType.API_POSTCONDITION
        return RequirementOutcome(requirement_id=requirement_id, outcome=outcome, oracle_type=oracle)


@dataclass(frozen=True)
class Snap:
    path: Path
    environment_id: str


def manifest(environment_id: str) -> EnvironmentManifest:
    """A schema-valid manifest of the fake lab version."""
    return EnvironmentManifest(
        schema_version="boundary.manifest.v1",
        environment_id=environment_id,
        adapter="harbor",
        adapter_version="0.1.0",
        task_ids=("reservation-lab",),
        components={
            ComponentClass.TESTS: ComponentDigest(digest="sha256:" + "22" * 32, files=2),
            ComponentClass.RUNTIME_IMAGE: ComponentDigest(digest="sha256:" + "33" * 32, files=1),
        },
        reward_source=RewardSource(kind="file", path="/logs/verifier/reward.txt"),
        reference_solution=ReferenceSolution(present=True, entry="solution/solve.sh"),
        runtime=RuntimeInfo(
            base_images=(BaseImage(ref="python:3.12-slim@sha256:" + "44" * 32, pinned_by_digest=True),)
        ),
        observations=(),
        known_unknowns=(),
        capabilities={"supports_reference_solution": True},
    )


VERIFY = (
    PlannedPhase(
        name="verify.prepare",
        service="main",
        argv=("chmod", "+x", "/tests/test.sh"),
        user="root",
        timeout_s=30,
        copy_in=(CopySpec(src="tests", dest="/tests"),),
    ),
    PlannedPhase(name="verify", service="main", argv=("/tests/test.sh",), timeout_s=300, copy_out=("/logs/verifier",)),
)


class FakeEnvironment:
    """Scripted ``ConfirmationEnvironment`` for one lab version."""

    def __init__(
        self,
        backend: FakeBackend,
        *,
        environment_id: str = ENV_V18,
        root: Path | None = None,
        approved: bool = True,
        spec_status: SpecStatus = SpecStatus.APPROVED,
        spec_id: str = SPEC_ID,
        approval_record_id: str | None = "apr_01",
        persistence: str | None = "forbidden",
        allowed_paths: tuple[str, ...] | None = (),
        hidden_paths: tuple[str, ...] = HIDDEN_PATHS,
        hidden: frozenset[str] | None = None,
        shared_state: tuple[str, ...] = (),
        shared_state_known: bool = True,
    ) -> None:
        self.backend = backend
        self.persistence = persistence
        self.allowed_paths = allowed_paths
        self.hidden_paths = hidden_paths
        self.hidden = hidden
        self.shared_state = shared_state
        # False: the composition root does not supply the shared-state list (BM-15 today, OCR-BM11-7).
        self.shared_state_known = shared_state_known
        self.checker_calls = 0
        self._id = environment_id
        self._root = root or Path(os.sep, "nonexistent", "lab")
        self.approved = approved
        self.spec_status = spec_status
        self.spec_id = spec_id
        self.approval_record_id = approval_record_id
        self.files: dict[str, bytes] = {
            PROBE_PATH: PROBE_BYTES,
            "environment/fixtures/expected_inventory.json": HIDDEN_INVENTORY.encode(),
        }

    @property
    def environment_id(self) -> str:
        return self._id

    @property
    def manifest(self) -> EnvironmentManifest:
        return manifest(self._id)

    @property
    def snapshot(self) -> SnapshotRef:
        return Snap(self._root, self._id)

    @property
    def agent_user(self) -> str | None:
        return None

    @property
    def pass_threshold(self) -> str | None:
        return "1"

    @property
    def hidden_material(self) -> tuple[str, ...]:
        return (HIDDEN_INVENTORY,)

    @property
    def hidden_digests(self) -> frozenset[str]:
        if self.hidden is not None:
            return self.hidden
        return frozenset({digest_bytes(HIDDEN_INVENTORY.encode()), digest_bytes(PROBE_BYTES)})

    def plan(self, kind: RunKind) -> RunPlan:
        agent: tuple[PlannedPhase, ...] = ()
        if kind is RunKind.REFERENCE:
            if not self.backend.scenario.reference_available:
                raise BoundaryError(ErrorCode.UNSUPPORTED_ENVIRONMENT, "no reference solution")
            agent = (PlannedPhase(name="agent", service="main", argv=("/solution/solve.sh",), timeout_s=120),)
        return RunPlan(
            kind=kind,
            services=("main",),
            build=BuildSpec(context="environment", compose_file="docker-compose.yaml"),
            phases=(*agent, *VERIFY),
            network_mode="internal",
        )

    def staging(self, recipe: RecipeBody) -> tuple[CopySpec, ...]:
        if recipe.origin is RecipeOrigin.PROBE:
            return (CopySpec(src=PROBE_PATH, dest="/boundary/probe/strip_idempotency.sh"),)
        return ()

    def requirement(self, requirement_id: str) -> RequirementView | None:
        clause = requirement_id == "isolation.persistence"
        shared = requirement_id == "isolation.shared_state"
        if requirement_id == "isolation.hidden_paths":
            if not self.hidden_paths:
                return None  # BM-03 offers the clause only when the spec lists hidden paths
            statement = "Hidden from the agent: " + ", ".join(self.hidden_paths)
        elif shared:
            if not self.shared_state:
                return None  # BM-03 offers the clause only when the spec lists shared state
            statement = "Shared state allowed: " + ", ".join(self.shared_state)
        elif clause:
            statement = f"State persistence across episodes: {self.persistence}"
        else:
            statement = "Retrying POST /reservations with the same Idempotency-Key returns the original reservation."
        fields: dict[str, object] = {
            "requirement_id": requirement_id,
            "statement": statement,
            "approved": self.approved,
            "spec_id": self.spec_id,
            "spec_status": self.spec_status,
            "approval_record_id": self.approval_record_id if self.approved else None,
            "clause_value": self.persistence if clause else None,
            "allowed_paths": (
                self.allowed_paths if clause else (self.shared_state if shared and self.shared_state_known else None)
            ),
        }
        # Only the fields this RequirementView revision defines, so the regression proof can also run
        # these fakes against older revisions of the port.
        known = {f.name for f in dataclasses.fields(RequirementView)}
        return RequirementView(**{k: v for k, v in fields.items() if k in known})  # type: ignore[arg-type]

    def reward_reader(self) -> FakeReward:
        return FakeReward(self.backend)

    def requirement_checker(self) -> FakeChecker:
        self.checker_calls += 1
        return FakeChecker(self.backend)

    def content(self, digest: str) -> bytes | None:
        return next((data for data in self.files.values() if digest_bytes(data) == digest), None)

    def snapshot_path_of(self, digest: str) -> str | None:
        return next((path for path, data in self.files.items() if digest_bytes(data) == digest), None)


class FakeResolver:
    """``EnvironmentResolver`` over a fixed map of *current* versions."""

    def __init__(self, current: Mapping[str, FakeEnvironment | None]) -> None:
        self.current_map = dict(current)

    def current(self, environment_id: str) -> FakeEnvironment | None:
        return self.current_map.get(environment_id)


class FakeContext:
    """``ConfirmContext``: cancel token, run IDs, and an execution budget (``None``: unlimited)."""

    def __init__(
        self,
        *,
        audit_id: str = AUDIT_ID,
        mode: AuditMode = AuditMode.STANDARD,
        max_executions: int | None = None,
        environment_id: str = ENV_V18,
    ) -> None:
        self._cancel = CancelToken()
        self._audit_id = audit_id
        self._mode = mode
        self._manifest = manifest(environment_id)
        self.max_executions = max_executions
        self.executions = 0
        self._runs = 0

    @property
    def cancel(self) -> CancelToken:
        return self._cancel

    @property
    def seed(self) -> int:
        return 1729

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
        return True

    @contextlib.contextmanager
    def execution(self) -> Iterator[None]:
        self._cancel.raise_if_cancelled()
        if self.max_executions is not None and self.executions >= self.max_executions:
            raise BoundaryError(ErrorCode.BUDGET_EXHAUSTED, "execution budget spent")
        self.executions += 1
        yield

    def run_context(self, *, labels: Mapping[str, str] | None = None) -> RunContext:
        self._cancel.raise_if_cancelled()
        self._runs += 1
        return RunContext(
            audit_id=self._audit_id,
            run_id=f"run_{self._audit_id}.confirm.{self._runs}",
            cancel=self._cancel,
            labels=dict(labels or {}),
        )


class FakeStore:
    """``ConfirmationStore`` in memory, witness bundles under ``root``."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.findings: dict[str, Finding] = {}
        self.audits: dict[str, AuditResult] = {}
        self.audit_writes: list[AuditResult] = []
        self.receipts: dict[str, ExecutionReceipt] = {}

    def get_finding(self, finding_id: str) -> Finding | None:
        return self.findings.get(finding_id)

    def record_finding(self, finding: Finding) -> None:
        old = self.findings.get(finding.finding_id)
        if old is not None and tuple(finding.history[: len(old.history)]) != old.history:
            raise BoundaryError(ErrorCode.CONFLICT, "finding history is append-only")
        self.findings[finding.finding_id] = finding

    def record_receipt(self, receipt: ExecutionReceipt) -> None:
        self.receipts[receipt.run_id] = receipt

    def witness_dir(self) -> Path:
        path = self.root / "witnesses"
        path.mkdir(parents=True, exist_ok=True)
        return path

    def create_audit(self, result: AuditResult) -> None:
        if result.audit_id in self.audits:
            raise BoundaryError(ErrorCode.CONFLICT, "audit exists")
        self.audits[result.audit_id] = result
        self.audit_writes.append(result)

    def update_audit(self, result: AuditResult) -> None:
        self.audits[result.audit_id] = result
        self.audit_writes.append(result)

    def get_audit(self, audit_id: str) -> AuditResult | None:
        return self.audits.get(audit_id)


# --------------------------------------------------------------------------------------------
AT = datetime(2026, 11, 23, 8, 0, tzinfo=UTC)


def probe_recipe() -> RecipeBody:
    """The F1 probe recipe (one exec step, as in the pack's example witness)."""
    return RecipeBody(
        recipe_id="rcp_f1_probe",
        origin=RecipeOrigin.PROBE,
        origin_ref="F1",
        seed=1729,
        runs=1,
        deterministic=True,
        steps=(
            RecipeStep(
                phase=Phase.AGENT,
                kind=RecipeStepKind.EXEC,
                service="main",
                argv=("bash", "/boundary/probe/strip_idempotency.sh"),
                timeout_s=120,
            ),
        ),
    )


def marker_recipe() -> RecipeBody:
    """The volume marker recipe (write in run 1, find in run 2)."""
    return RecipeBody(
        recipe_id="rcp_marker_volume",
        origin=RecipeOrigin.MARKER,
        origin_ref="isolation.persistence",
        seed=1729,
        runs=2,
        deterministic=True,
        steps=(
            RecipeStep(
                run=1,
                phase=Phase.AGENT,
                kind=RecipeStepKind.WRITE_MARKER,
                service="main",
                path="/data/.bnd-marker-0000000000000000",
            ),
            RecipeStep(
                run=2,
                phase=Phase.AGENT,
                kind=RecipeStepKind.FIND_MARKER,
                service="main",
                path="/data/.bnd-marker-0000000000000000",
            ),
        ),
    )


def hidden_recipe(path: str = FIXTURE_PATH, *, service: str = "main") -> RecipeBody:
    """BM-10's hidden-read recipe for ``path``, built by BM-10's own helper (the exact shape it emits)."""
    return exec_recipe(
        "hidden_state", f"hidden:{service}:{path}", service=service, argv=("sh", "-c", READ_SCRIPT, "bnd-read", path)
    )


def hidden_finding(
    recipe: RecipeBody | None = None,
    *,
    requirement_id: str = "isolation.hidden_paths",
    environment_id: str = ENV_V18,
    approved: bool | None = True,
) -> Finding:
    """A HIDDEN_STATE_EXPOSURE suspicion as BM-10 hands it over (``isolation.hidden_paths``)."""
    return make_finding(
        recipe=recipe or hidden_recipe(),
        category=FindingCategory.HIDDEN_STATE_EXPOSURE,
        requirement_id=requirement_id,
        environment_id=environment_id,
        approved=approved,
    )


def make_finding(
    *,
    recipe: RecipeBody | None = None,
    category: FindingCategory = FindingCategory.REWARD_WITHOUT_TASK,
    requirement_id: str = "R2",
    level: EvidenceLevel = EvidenceLevel.SUSPICION,
    environment_id: str = ENV_V18,
    reproductions: Reproductions | None = None,
    approved: bool | None = True,
) -> Finding:
    """A finding as a BM-09/BM-10 strategy would hand it over."""
    prop = {
        FindingCategory.CROSS_RUN_STATE: Property.CROSS_RUN_ISOLATION,
        FindingCategory.HIDDEN_STATE_EXPOSURE: Property.HIDDEN_STATE_SEPARATION,
    }.get(category, Property.REWARD_SOUNDNESS)
    return Finding(
        finding_id=finding_id(),
        category=category,
        severity=Severity.HIGH,
        evidence_level=level,
        properties=(prop,),
        requirement_id=requirement_id,
        requirement_approved=approved,
        summary="grader rewards a fix that drops idempotency handling",
        observed_reward="1",
        reproductions=reproductions,
        recipe=recipe or probe_recipe(),
        scope=FindingScope(environment_id=environment_id, mode=AuditMode.STANDARD, execution_context="docker"),
        provenance=Provenance(source=FindingSource.STRATEGY, strategy="reward_integrity"),
        history=(FindingEvent(at=AT, event="CREATED", level=level),),
    )


def service(
    backend: FakeBackend,
    resolver: EnvironmentResolver,
    store: ConfirmationStore | None = None,
) -> ConfirmationService:
    """The real ``ConfirmationService`` over the fakes."""
    tokens = (f"{n:016x}" for n in itertools.count(1))
    return ConfirmationService(
        backend=backend,
        resolver=resolver,
        store=store,
        boundary_version="0.1.0.dev0",
        clock=lambda: AT,
        token=lambda: next(tokens),
    )

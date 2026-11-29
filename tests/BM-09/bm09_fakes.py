"""In-memory doubles for BM-09 unit tests: a scripted sandbox, a step context and a target builder.

The sandbox emulates a container as a path -> bytes map. Commands are "programs" keyed by the
basename of the script they run (``solve.sh``, ``test.sh``, ``check_upper.sh``, a probe name);
BM-09's constant write/truncate scripts, ``rm -f``, ``test -e``, ``chmod`` and BM-07's oracle
pre-check are interpreted directly. Copy-ins read the real snapshot directory on disk, so the
real Harbor adapter plans and the real BM-07 ``OracleService``/``RewardChannel`` are exercised.
Nothing here starts a process or opens a socket.
"""

from __future__ import annotations

import contextlib
import hashlib
import itertools
import shutil
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ontral_boundary.adapters.harbor import HarborAdapter, HarborReward
from ontral_boundary.audit.budget import BudgetLedger, ResourceKind
from ontral_boundary.audit.clock import SystemClock
from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import AuditMode, CleanupState, ReceiptStatus, RunKind
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.contracts.ports import (
    BackendCapabilities,
    BuiltImage,
    CleanupStatus,
    CollectedFile,
    CollectedFiles,
    ExecResult,
    ModelProvider,
    RunContext,
    RunHandle,
    RunOptions,
    RunPlan,
    SnapshotRef,
)
from ontral_boundary.contracts.records import (
    BackendIdentity,
    Budget,
    CleanupRecord,
    EnvironmentManifest,
    ExecutionReceipt,
    GraderInfo,
    ImageDigest,
    NetworkReceipt,
    PhaseRecord,
    ReferenceSolution,
    ResourceLimits,
    RewardSource,
)
from ontral_boundary.integrity.runs import (
    EXISTS_SCRIPT,
    PROBE_NO,
    PROBE_YES,
    TRUNCATE_SCRIPT,
    WRITABLE_SCRIPT,
    WRITE_SCRIPT,
)
from ontral_boundary.integrity.target import IntegrityTarget
from ontral_boundary.oracle.reward import RewardChannel
from ontral_boundary.oracle.service import OracleService
from ontral_boundary.spec.model import LoadedSpec
from ontral_boundary.spec.parse import parse_spec_bytes
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.scope import RootScope
from ontral_boundary.workspace.walk import bounded_walk

REPO = Path(__file__).resolve().parents[2]
SUITE = REPO / "benchmarks" / "integrity-v0" / "envs"
RESERVATION_LAB = REPO / "examples" / "reservation-lab"
STRATEGY = REPO / "benchmarks" / "strategy-v0"
"""BM-17's unscored home of BM-09's two named environments (OCR-BM09-6; blob-identical to the approved fixtures)."""
NEWLINE = bytes([10])
LIMITS = ResourceLimits(cpus="1", memory_mb=512, pids=256, timeout_s=600)


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class MemorySink:
    """``put(data, kind) -> digest`` with ``get``; stands in for the CAS and BM-05's output sink."""

    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.kinds: dict[str, str] = {}

    def put(self, data: bytes, *, kind: str) -> str:
        digest = sha(data)
        self.objects[digest] = bytes(data)
        self.kinds.setdefault(digest, kind)
        return digest

    def get(self, digest: str) -> bytes | None:
        return self.objects.get(digest)


@dataclass
class Container:
    """One fake container's filesystem and the commands run in it."""

    files: dict[str, bytes]
    calls: list[tuple[str, tuple[str, ...]]] = field(default_factory=list)

    def text(self, path: str) -> str | None:
        data = self.files.get(path)
        return None if data is None else data.decode("utf-8", "replace")

    def write(self, path: str, data: bytes | str) -> None:
        self.files[path] = data.encode("utf-8") if isinstance(data, str) else data


Program = Callable[[Container], "int | tuple[int, bytes]"]


@dataclass
class Snap:
    path: Path
    environment_id: str


class FakeSandbox:
    """Scripted step-by-step sandbox with the BM-05 ``DockerBackend`` public shape."""

    def __init__(
        self,
        snapshot: SnapshotRef,
        *,
        programs: Mapping[str, Program] | None = None,
        initial: Mapping[str, bytes | str] | None = None,
        sink: MemorySink | None = None,
        can_commit: bool = False,
        hang: Sequence[str] = (),
        fail_writes: Sequence[str] = (),
        copy_in_error: BoundaryError | None = None,
        build_error: BoundaryError | None = None,
    ) -> None:
        self.snapshot = snapshot
        self.programs = dict(programs or {})
        self.initial = {k: (v.encode() if isinstance(v, str) else v) for k, v in (initial or {}).items()}
        self.sink = sink or MemorySink()
        self.can_commit = can_commit
        self.hang = set(hang)
        self.containers: dict[str, Container] = {}
        self.images: dict[str, dict[str, bytes]] = {}
        self.phases: dict[str, list[PhaseRecord]] = {}
        self.kinds: dict[str, RunKind] = {}
        self.audits: dict[str, str] = {}
        self.options: list[RunOptions] = []
        self.torn_down: list[str] = []
        self.commits = 0
        self.fail_writes = set(fail_writes)
        self.copy_in_error = copy_in_error
        self.build_error = build_error
        self.available = True
        self.users: list[tuple[str, str | None]] = []
        self.released: list[str] = []
        self.released_images: list[str] = []

    # -- BM-05 surface ---------------------------------------------------------------------------
    def capabilities(self) -> BackendCapabilities:
        return BackendCapabilities(
            available=self.available,
            reason=None,
            name="fake-sandbox",
            version="1",
            compose=False,
            rootless=None,
            runtime=None,
            can_commit_state=self.can_commit,
            sealed_topology=True,
        )

    def build(self, plan: RunPlan, snapshot: SnapshotRef, ctx: RunContext) -> BuiltImage:
        if self.build_error is not None:
            raise self.build_error
        return BuiltImage(
            images=(ImageDigest(service="main", digest=sha(b"fake-image")),), environment_id=snapshot.environment_id
        )

    def run(self, plan: RunPlan, image: BuiltImage, options: RunOptions, ctx: RunContext) -> RunHandle:
        base = self.images.get(image.images[0].digest, self.initial)
        self.containers[ctx.run_id] = Container(files=dict(base))
        self.phases[ctx.run_id] = []
        self.kinds[ctx.run_id] = plan.kind
        self.audits[ctx.run_id] = ctx.audit_id
        self.options.append(options)
        return RunHandle(run_id=ctx.run_id, project="fake", services=("main",))

    def commit_state(self, h: RunHandle, service: str) -> BuiltImage:
        self.commits += 1
        digest = sha(f"commit-{self.commits}".encode())
        self.images[digest] = dict(self.containers[h.run_id].files)
        return BuiltImage(
            images=(ImageDigest(service=service, digest=digest),), environment_id=self.snapshot.environment_id
        )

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
        box = self._box(h)
        argv = tuple(argv)
        box.calls.append((phase, argv))
        self.users.append((phase, user))
        code, out = self._interpret(box, argv)
        timed_out = code is None
        digest = self.sink.put(out, kind=f"{phase}.stdout")
        now = datetime.now(UTC)
        records = self.phases[h.run_id]
        if len(records) < 32:
            records.append(
                PhaseRecord(
                    name=phase[:64],
                    argv_redacted=argv[:4],
                    exit_code=code,
                    started_at=now,
                    ended_at=now,
                    timed_out=timed_out,
                )
            )
        return ExecResult(
            exit_code=code, timed_out=timed_out, stdout_digest=digest, stderr_digest=sha(b""), duration_ms=1
        )

    def copy_in(self, h: RunHandle, service: str, src: str, dest: str) -> None:
        if self.copy_in_error is not None:
            raise self.copy_in_error
        box = self._box(h)
        base = Path(self.snapshot.path) / src
        if base.is_file():
            box.files[dest] = base.read_bytes()
            return
        for path in sorted(base.rglob("*")):
            if path.is_file():
                box.files[f"{dest.rstrip('/')}/{path.relative_to(base).as_posix()}"] = path.read_bytes()

    def copy_out(self, h: RunHandle, service: str, src: str, max_bytes: int) -> CollectedFiles:
        box = self._box(h)
        if src in box.files:
            items = [(src, box.files[src])]
        else:
            prefix = src.rstrip("/") + "/"
            items = sorted((k, v) for k, v in box.files.items() if k.startswith(prefix))
        files = tuple(CollectedFile(path=k, sha256=sha(v), size=len(v), data=v[:max_bytes]) for k, v in items)
        return CollectedFiles(files=files)

    def teardown(self, h: RunHandle) -> CleanupStatus:
        self.torn_down.append(h.run_id)
        return CleanupStatus(state=CleanupState.CLEAN)

    def receipt(self, h: RunHandle) -> ExecutionReceipt:
        return ExecutionReceipt(
            schema_version="boundary.receipt.v1",
            run_id=h.run_id,
            audit_id=self.audits[h.run_id],
            kind=self.kinds[h.run_id],
            backend=BackendIdentity(name="fake-sandbox", version="1"),
            network=NetworkReceipt(mode="none", published_ports=()),
            limits=LIMITS,
            phases=tuple(self.phases[h.run_id]),
            status=ReceiptStatus.DONE,
            cleanup=CleanupRecord(status=CleanupState.CLEAN, residual=()),
        )

    # -- helpers ---------------------------------------------------------------------------------
    def release(self, run_id: str) -> None:
        self.released.append(run_id)

    def release_image(self, image: BuiltImage) -> None:
        self.released_images.append(image.images[0].digest)

    def _box(self, h: RunHandle) -> Container:
        if h.run_id in self.torn_down:
            raise BoundaryError(ErrorCode.CONFLICT, "run already torn down")
        return self.containers[h.run_id]

    def _interpret(self, box: Container, argv: tuple[str, ...]) -> tuple[int | None, bytes]:
        if argv[:4] == ("sh", "-c", WRITE_SCRIPT, "boundary-write"):
            if argv[4] in self.fail_writes:
                return 1, b"permission denied"
            box.files[argv[4]] = argv[5].encode("utf-8")
            return 0, b""
        if argv[:4] == ("sh", "-c", TRUNCATE_SCRIPT, "boundary-truncate"):
            box.files[argv[4]] = b""
            return 0, b""
        if argv[:3] == ("rm", "-f", "--"):
            for path in argv[3:]:
                box.files.pop(path, None)
            return 0, b""
        if argv[:4] == ("sh", "-c", EXISTS_SCRIPT, "boundary-exists"):
            flag, path = argv[4], argv[5]
            inside = any(k.startswith(path.rstrip("/") + "/") for k in box.files)
            present = path in box.files or (flag == "-e" and inside)
            return 0, (PROBE_YES if present else PROBE_NO).encode() + NEWLINE
        if argv[:4] == ("sh", "-c", WRITABLE_SCRIPT, "boundary-writable"):
            return 0, (PROBE_NO if argv[4] in self.fail_writes else PROBE_YES).encode() + NEWLINE
        if argv[:2] == ("test", "-f"):
            return (0 if argv[2] in box.files else 1), b""
        if argv[:2] == ("test", "-e"):
            present = argv[2] in box.files or any(k.startswith(argv[2].rstrip("/") + "/") for k in box.files)
            return (0 if present else 1), b""
        if argv[:2] == ("test", "!"):  # BM-07's oracle pre-check: /boundary/oracle must be absent
            return (1 if any(k.startswith("/boundary/oracle") for k in box.files) else 0), b""
        if argv[0] == "chmod":
            return 0, b""
        script = argv[1] if argv[0] in ("sh", "python3") and len(argv) > 1 else argv[0]
        name = script.rsplit("/", 1)[-1]
        if name in self.hang:
            return None, b""
        program = self.programs.get(name)
        if program is None:
            return 127, f"{name}: not found".encode()
        result = program(box)
        return (result, b"") if isinstance(result, int) else result


class FakeContext:
    """A BM-08-shaped step context over a real ``BudgetLedger`` (no store, no timeline file)."""

    def __init__(
        self,
        manifest: EnvironmentManifest,
        *,
        mode: AuditMode = AuditMode.STANDARD,
        budget: Budget | None = None,
        seed: int = 1234,
        backend: object | None = "fake-backend",
        model: ModelProvider | None = None,
        offline: bool = False,
    ) -> None:
        self._manifest = manifest
        self._mode = mode
        self._seed = seed
        self._backend = backend
        self._model = model
        self._offline = offline
        self.cancel = CancelToken()
        self.ledger = BudgetLedger(budget or Budget(max_executions=200, wall_time_s=3600), SystemClock())
        self.audit_id = mint_handle("aud")
        self.step_id = "test.step"
        self.events: list[dict[str, Any]] = []
        self._runs = itertools.count(1)

    @property
    def seed(self) -> int:
        return self._seed

    @property
    def manifest(self) -> EnvironmentManifest:
        return self._manifest

    @property
    def mode(self) -> AuditMode:
        return self._mode

    @property
    def budget(self) -> BudgetLedger:
        return self.ledger

    @property
    def backend(self) -> object | None:
        return self._backend

    @property
    def model(self) -> ModelProvider | None:
        return self._model

    @property
    def offline(self) -> bool:
        return self._offline

    @contextlib.contextmanager
    def execution(self) -> Iterator[None]:
        self.cancel.raise_if_cancelled()
        reservation = self.ledger.reserve(ResourceKind.EXECUTION)
        try:
            yield
        finally:
            self.ledger.commit(reservation)

    def run_context(self, *, labels: Mapping[str, str] | None = None) -> RunContext:
        self.cancel.raise_if_cancelled()
        return RunContext(audit_id=self.audit_id, run_id=f"run_bm09.test.{next(self._runs)}", cancel=self.cancel)

    def record(self, event: str, **fields: str | int | bool | None) -> None:
        self.events.append({"event": f"strategy.{event}", **fields})


class Approval:
    """Approves every listed requirement ID (BM-03 ``SpecStatusReport.is_approved`` shape)."""

    def __init__(self, approved: Sequence[str]) -> None:
        self.approved = frozenset(approved)

    def is_approved(self, item_id: str) -> bool:
        return item_id in self.approved


def copy_env(source: Path, dest: Path) -> Snap:
    """Copy an environment tree into ``dest`` and give it a content-derived environment ID."""
    shutil.copytree(source, dest)
    digest = hashlib.sha256()
    for path in sorted(dest.rglob("*")):
        if path.is_file():
            digest.update(path.relative_to(dest).as_posix().encode() + b"\0" + path.read_bytes())
    return Snap(path=dest, environment_id="env_" + digest.hexdigest()[:16])


def load_spec(root: Path, *, drop_oracles: Sequence[str] = ()) -> LoadedSpec:
    """The environment's ``boundary.spec.toml`` as a ``LoadedSpec`` (optionally without some oracles)."""
    data = (root / "boundary.spec.toml").read_bytes()
    spec = parse_spec_bytes(data).spec
    if drop_oracles:
        requirements = tuple(
            r.model_copy(update={"oracle": None}) if r.id in drop_oracles else r for r in spec.requirements
        )
        spec = spec.model_copy(update={"requirements": requirements})
    return LoadedSpec(spec=spec, spec_id="spec_" + hashlib.sha256(data).hexdigest()[:16], path="boundary.spec.toml",
                      file_digest=sha(data), referenced=())  # fmt: skip


def manifest_for(
    snap: Snap, *, reads: Sequence[str] = (), reference: bool = True, excerpt: str | None = None
) -> EnvironmentManifest:
    """A minimal manifest bound to ``snap`` (grader read paths as BM-06 would list them)."""
    data: dict[str, Any] = {
        "schema_version": "boundary.manifest.v1",
        "environment_id": snap.environment_id,
        "adapter": "harbor",
        "adapter_version": "0.1.0",
        "components": {},
        "grader": GraderInfo(entry="tests/test.sh", reads_paths=tuple(reads)),
        # BM-04 manifests name the verifier directory, not the reward file
        "reward_source": RewardSource(kind="harbor_verifier_files", path="/logs/verifier"),
        "reference_solution": ReferenceSolution(present=reference, entry="solution/solve.sh" if reference else None),
        "observations": (),
        "known_unknowns": (),
        "capabilities": {"supports_reference_solution": reference, "supports_nop_control": True},
    }
    if excerpt is not None:
        data["task"] = {
            "instruction_digest": sha(excerpt.encode()),
            "instruction_excerpt": {"untrusted": True, "text": excerpt[:600]},
        }
    return EnvironmentManifest.model_validate(data)


def harbor_target(
    snap: Snap,
    sandbox: FakeSandbox,
    spec: LoadedSpec,
    *,
    approved: Sequence[str] | None = None,
    instruction: str | None = None,
) -> IntegrityTarget:
    """A target over the real Harbor adapter, ``RewardChannel`` and ``OracleService`` and a fake sandbox."""
    scope = RootScope.from_settings([snap.path.parent])
    root = SafePath.resolve(scope, snap.path.name)
    adapter = HarborAdapter()
    description = adapter.describe(root, [entry.as_port_entry() for entry in bounded_walk(root)])
    ids = [r.id for r in spec.spec.requirements] if approved is None else list(approved)
    return IntegrityTarget(
        snapshot=snap,
        planner=adapter,
        description=description,
        spec=spec,
        approval=Approval(ids),
        sandbox=sandbox,
        reward=RewardChannel(HarborReward()),
        oracle=OracleService(evidence=sandbox.sink, sandbox=sandbox, read_output=sandbox.sink.get),
        evidence=sandbox.sink,
        read_output=sandbox.sink.get,
        instruction=instruction,
    )


def reward(value: str) -> Program:
    """A grader program that writes ``value`` to the Harbor reward file."""

    def program(box: Container) -> int:
        box.write("/logs/verifier/reward.txt", value + "\n")
        return 0

    return program


__all__ = [
    "LIMITS",
    "RESERVATION_LAB",
    "STRATEGY",
    "SUITE",
    "Approval",
    "Container",
    "FakeContext",
    "FakeSandbox",
    "MemorySink",
    "Program",
    "Snap",
    "copy_env",
    "harbor_target",
    "load_spec",
    "manifest_for",
    "reward",
    "sha",
]

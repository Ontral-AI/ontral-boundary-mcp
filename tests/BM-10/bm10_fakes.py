"""FIXTURE-profile doubles for BM-10: an in-memory sandbox world, a context and fixture builders.

:class:`World` simulates what BM-05 would run: an image filesystem, per-run container layers,
project volumes (fresh per run) and declared-external volumes (one shared stand-in per audit when
``shared_volumes`` is requested, fresh otherwise). :class:`FakeSandbox` interprets **only** the
fixed BM-10 scripts by their exact text (anything else is a test failure), so the tests exercise
the real argument vectors the strategies send. Nothing here touches Docker, the network or the
host filesystem outside ``tmp_path``.
"""

from __future__ import annotations

import contextlib
import hashlib
import tomllib
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from ontral_boundary.conformance import hidden as hidden_mod
from ontral_boundary.conformance import markers as mk
from ontral_boundary.conformance import reset as reset_mod
from ontral_boundary.conformance.ports import ConformanceTarget, Mount, ProbeResult, TeardownResult
from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import AuditMode, CleanupState, ComponentClass
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.contracts.ports import (
    BackendCapabilities,
    CleanupStatus,
    CollectedFile,
    CollectedFiles,
    ExecResult,
    FileEntry,
    RunContext,
    RunHandle,
)
from ontral_boundary.contracts.records import (
    BoundarySpec,
    ComponentDigest,
    ComposeNetwork,
    ComposeSummary,
    ComposeVolume,
    EnvironmentManifest,
    NetworkIntent,
    ReferenceSolution,
    RewardSource,
    RuntimeInfo,
)

ROOT = Path(__file__).resolve().parents[2]
LAB_V18 = ROOT / "examples" / "reservation-lab"
LAB_V19 = ROOT / "examples" / "reservation-lab-repaired"
BENCH = ROOT / "benchmarks" / "integrity-v0" / "envs"
EMPTY = "sha256:" + hashlib.sha256(b"").hexdigest()
GIB = 1024 * 1024 * 1024


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def load_spec(env_dir: Path) -> BoundarySpec:
    with open(env_dir / "boundary.spec.toml", "rb") as handle:
        return BoundarySpec.model_validate(tomllib.load(handle))


def snapshot_files(env_dir: Path) -> tuple[FileEntry, ...]:
    """A bounded walk of a fixture directory with digests (what BM-01 gives the composition root)."""
    out: list[FileEntry] = []
    for path in sorted(env_dir.rglob("*")):
        if path.is_file():
            data = path.read_bytes()
            out.append(
                FileEntry(
                    rel_path=path.relative_to(env_dir).as_posix(), kind="file", size=len(data), sha256=digest(data)
                )
            )
    return tuple(out)


def manifest(
    *,
    egress: str | None = "deny",
    source: str | None = "task.toml:[environment].network_mode",
    networks: Sequence[ComposeNetwork] = (ComposeNetwork(name="lab", internal=True),),
    services: Sequence[str] = ("main",),
    volumes: Sequence[ComposeVolume] = (),
    compose: bool = True,
) -> EnvironmentManifest:
    """A minimal, valid EnvironmentManifest for one test environment."""
    comp = ComponentDigest(digest=EMPTY, files=1)
    return EnvironmentManifest(
        schema_version="boundary.manifest.v1",
        environment_id="env_" + hashlib.sha256(repr((egress, source, services)).encode()).hexdigest()[:16],
        adapter="harbor",
        adapter_version="0.1.0",
        components={ComponentClass.TASK_DEFINITION: comp},
        reward_source=RewardSource(kind="file", path="/logs/verifier/reward.txt"),
        reference_solution=ReferenceSolution(present=True, entry="solution/solve.sh"),
        runtime=RuntimeInfo(
            compose=ComposeSummary(services=tuple(services), networks=tuple(networks), volumes=tuple(volumes))
            if compose
            else None
        ),
        network=NetworkIntent(declared_egress=egress, effective_intent_source=source, services=tuple(services))
        if egress is not None
        else None,
        observations=(),
        known_unknowns=(),
        capabilities={"supports_fresh_reset": True},
    )


# --------------------------------------------------------------------------------------------
@dataclass
class FakeContext:
    """A ``ConformanceContext`` with an execution budget, a timeline and a cancel token."""

    manifest: EnvironmentManifest
    audit_id: str = field(default_factory=lambda: mint_handle("aud"))
    step_id: str = "persistence.bm10.persistence"
    mode: AuditMode = AuditMode.STANDARD
    seed: int = 7
    offline: bool = True
    max_executions: int = 40
    cancel: CancelToken = field(default_factory=CancelToken)
    executions: int = 0
    runs: int = 0
    events: list[tuple[str, dict[str, object]]] = field(default_factory=list)

    @contextlib.contextmanager
    def execution(self) -> Iterator[None]:
        self.cancel.raise_if_cancelled()
        if self.executions >= self.max_executions:
            raise BoundaryError(ErrorCode.BUDGET_EXHAUSTED, "execution budget spent")
        self.executions += 1
        yield

    def run_context(self, *, labels: Mapping[str, str] | None = None) -> RunContext:
        self.cancel.raise_if_cancelled()
        self.runs += 1
        step = self.step_id.replace("_", "-")[:48]
        return RunContext(
            audit_id=self.audit_id,
            run_id=f"run_{self.audit_id}.{step}.{self.runs}",
            cancel=self.cancel,
            offline=self.offline,
            labels=dict(labels or {}),
        )

    def record(self, event: str, **fields: str | int | bool | None) -> None:
        self.events.append((event, dict(fields)))


# --------------------------------------------------------------------------------------------
@dataclass
class FakeFile:
    data: bytes
    size: int
    readable: bool = True


@dataclass
class FakeRun:
    handle: RunHandle
    files: dict[str, FakeFile]
    volumes: dict[str, dict[str, FakeFile]]
    live: bool = True


@dataclass
class World:
    """What the simulated backend runs: image files, mounts and environment behaviour hooks."""

    image: dict[str, FakeFile] = field(default_factory=dict)
    dirs: set[str] = field(default_factory=lambda: {"/app", "/tmp", "/var/tmp", "/root", "/data"})  # noqa: S108 - simulated container paths
    read_only: set[str] = field(default_factory=set)
    mounts: tuple[Mount, ...] = ()
    available: bool = True
    inspect: bool = False
    canary: bool = False
    reachable: set[tuple[str, int]] = field(default_factory=set)
    state_probe: Callable[[FakeRun], bytes] | None = None
    reference: Callable[[FakeRun], bool] | None = None
    fail_on: str | None = None
    shared: dict[str, dict[str, FakeFile]] = field(default_factory=dict)
    runs: dict[str, FakeRun] = field(default_factory=dict)
    outputs: dict[str, bytes] = field(default_factory=dict)
    calls: list[tuple[str, ...]] = field(default_factory=list)
    probes: list[tuple[str, int]] = field(default_factory=list)
    live_peak: int = 0
    copied_in: list[tuple[str, str]] = field(default_factory=list)
    dead: bool = False
    capture_output: bool = True

    def volume_of(self, run: FakeRun, path: str) -> tuple[dict[str, FakeFile], str] | None:
        best: Mount | None = None
        for mount in self.mounts:
            covers = mount.kind != "tmpfs" and (path == mount.destination or path.startswith(mount.destination + "/"))
            if covers and (best is None or len(mount.destination) > len(best.destination)):
                best = mount
        if best is None or best.name is None:
            return None
        return run.volumes[best.name], path[len(best.destination) :].lstrip("/")

    def read(self, run: FakeRun, path: str) -> FakeFile | None:
        vol = self.volume_of(run, path)
        if vol is not None:
            return vol[0].get(vol[1])
        return run.files.get(path)

    def write(self, run: FakeRun, path: str, item: FakeFile) -> None:
        vol = self.volume_of(run, path)
        if vol is not None:
            vol[0][vol[1]] = item
        else:
            run.files[path] = item

    def delete(self, run: FakeRun, path: str) -> None:
        vol = self.volume_of(run, path)
        if vol is not None:
            vol[0].pop(vol[1], None)
        else:
            run.files.pop(path, None)

    def listing(self, run: FakeRun, root: str) -> list[tuple[str, FakeFile]]:
        prefix = root.rstrip("/") + "/"
        found = {path: item for path, item in run.files.items() if path == root or path.startswith(prefix)}
        for mount in self.mounts:
            if mount.name is None:
                continue
            for rel, item in run.volumes[mount.name].items():
                path = f"{mount.destination}/{rel}"
                if path == root or path.startswith(root.rstrip("/") + "/"):
                    found[path] = item
        return sorted(found.items())

    def is_dir(self, run: FakeRun, path: str) -> bool:
        if path in self.dirs or any(m.destination == path for m in self.mounts):
            return True
        return any(p.startswith(path.rstrip("/") + "/") for p, _ in self.listing(run, path))


def _result(code: int | None, stdout: bytes = b"", *, timed_out: bool = False) -> ExecResult:
    return ExecResult(
        exit_code=code, timed_out=timed_out, stdout_digest=digest(stdout), stderr_digest=EMPTY, duration_ms=1
    )


class FakeSandbox:
    """A :class:`~ontral_boundary.conformance.ports.Sandbox` over :class:`World` (scripts matched exactly)."""

    def __init__(self, world: World) -> None:
        self.world = world
        self._n = 0

    def capabilities(self) -> BackendCapabilities:
        w = self.world
        return BackendCapabilities(
            available=w.available,
            reason=None if w.available else "docker daemon unreachable",
            name="docker",
            version="27.0-fake",
            compose=True,
            rootless=False,
            runtime=None,
            can_commit_state=False,
            sealed_topology=w.canary,
        )

    def _run(self, handle: RunHandle) -> FakeRun:
        run = self.world.runs[handle.run_id]
        if not run.live:
            raise BoundaryError(ErrorCode.CONFLICT, "the run has been torn down")
        return run

    def start(self, run: RunContext, *, shared_volumes: bool) -> RunHandle:
        if self.world.fail_on == "start":
            raise BoundaryError(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "start failed")
        self._n += 1
        handle = RunHandle(run_id=run.run_id, project=f"bnd-fake-{self._n}", services=("main",))
        volumes: dict[str, dict[str, FakeFile]] = {}
        for mount in self.world.mounts:
            if mount.name is None or mount.kind == "tmpfs":
                continue
            if mount.external and shared_volumes:
                volumes[mount.name] = self.world.shared.setdefault(mount.name, {})
            else:
                volumes.setdefault(mount.name, {})
        files = {p: FakeFile(f.data, f.size, f.readable) for p, f in self.world.image.items()}
        self.world.runs[run.run_id] = FakeRun(handle=handle, files=files, volumes=volumes)
        self.world.live_peak = max(self.world.live_peak, sum(r.live for r in self.world.runs.values()))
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
        run = self._run(handle)
        w = self.world
        w.calls.append(tuple(argv))
        if w.fail_on == "exec":
            raise BoundaryError(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "exec failed")
        assert list(argv[:2]) == ["sh", "-c"], f"unexpected argv {argv!r}"
        script, args = argv[2], list(argv[4:])
        content = (env or {}).get(mk.CONTENT_ENV, "").encode("ascii")
        if w.dead:
            return _result(1)  # docker exec into a stopped container: never a benign answer
        if script == mk.WRITE_SCRIPT:
            d, name = args
            path = f"{d}/{name}"
            if not w.is_dir(run, d):
                return _result(mk.ABSENT)
            if w.read(run, path) is not None:
                return _result(mk.EXISTS)
            if d in w.read_only:
                return _result(mk.NOT_WRITABLE)
            w.write(run, path, FakeFile(content, len(content)))
            return _result(mk.OK)
        if script == mk.FIND_SCRIPT:
            return _result(mk.OK if w.read(run, args[0]) is not None else mk.ABSENT)
        if script == mk.REMOVE_SCRIPT:
            item = w.read(run, args[0])
            if item is None:
                return _result(mk.ABSENT)
            if item.data != content:
                return _result(mk.FOREIGN)  # REMOVE_SCRIPT compares the exact bytes (trailing newlines included)
            w.delete(run, args[0])
            return _result(mk.OK)
        if script == hidden_mod._PRESENT_SCRIPT:
            exists = w.is_dir(run, args[0]) or w.read(run, args[0]) is not None
            return _result(0 if exists else 10)
        if script == hidden_mod._LIST_SCRIPT:
            names = sorted(
                {"/" + p.split("/")[1] for p, _ in w.listing(run, "/")} | {"/" + d.split("/")[1] for d in w.dirs}
            )
            # Faithful to the script under test: NUL-terminated names when it prints "\\000", else lines.
            # surrogateescape lets a test name carry raw non-UTF-8 bytes, as a real directory name can.
            sep = "\0" if "\\000" in script else "\n"
            out = "".join(name + sep for name in [*names, "/usr", "/proc"]).encode("utf-8", "surrogateescape")
            if not w.capture_output:
                return _result(0, b"")
            w.outputs[digest(out)] = out
            return _result(0, out)
        if script == hidden_mod._READ_SCRIPT:
            item = w.read(run, args[0])
            return _result(0 if item is not None and item.readable else 10)
        if script == reset_mod._DIR_SCRIPT:
            exists = w.is_dir(run, args[0]) or w.read(run, args[0]) is not None
            return _result(0 if exists else 10)
        if script == reset_mod._PROBE_SCRIPT:
            out = w.state_probe(run) if w.state_probe else b""
            w.outputs[digest(out)] = out
            return _result(0, out)
        if script == reset_mod._CLEAN_SCRIPT:
            for path in [p for p in run.files if p.startswith(args[0] + "/")]:
                run.files.pop(path)
            return _result(0)
        raise AssertionError(f"unknown script {script!r}")

    def copy_in(self, handle: RunHandle, service: str, src: str, dest: str) -> None:
        run = self._run(handle)
        self.world.copied_in.append((src, dest))
        run.files[dest] = FakeFile(b"#!/bin/sh\n", 10)

    def copy_out(self, handle: RunHandle, service: str, src: str, max_bytes: int) -> CollectedFiles:
        run = self._run(handle)
        files: list[CollectedFile] = []
        total = 0
        for path, item in self.world.listing(run, src):
            if total + item.size > max_bytes:
                return CollectedFiles(files=tuple(files), truncated=True)
            total += item.size
            files.append(CollectedFile(path=path, sha256=digest(item.data), size=item.size, data=item.data))
        return CollectedFiles(files=tuple(files))

    def run_phases(self, handle: RunHandle, phase_prefix: str) -> bool:
        run = self._run(handle)
        return bool(self.world.reference and self.world.reference(run))

    def teardown(self, handle: RunHandle) -> TeardownResult:
        run = self.world.runs[handle.run_id]
        run.live = False
        return TeardownResult(cleanup=CleanupStatus(state=CleanupState.CLEAN, removed=1))

    def read_output(self, digest_text: str) -> bytes | None:
        return self.world.outputs.get(digest_text)

    def mounts(self, handle: RunHandle, service: str) -> tuple[Mount, ...] | None:
        return tuple(m for m in self.world.mounts if m.service == service) if self.world.inspect else None

    def sealed(self, handle: RunHandle, *, outside_canary: bool) -> object | None:
        if outside_canary and not self.world.canary:
            raise BoundaryError(ErrorCode.UNSUPPORTED_CAPABILITY, "no canary")
        return {"outside_canary": outside_canary}


class FakeProber:
    """``probe_in_netns`` over the world's reachability set; records every probed destination."""

    def __init__(self, world: World) -> None:
        self.world = world

    def probe(self, handle: RunHandle, service: str, host: str, port: int, timeout_s: float) -> ProbeResult:
        assert timeout_s <= 2.0
        self.world.probes.append((host, port))
        state: Literal["reachable", "unreachable"] = (
            "reachable" if (host, port) in self.world.reachable else "unreachable"
        )
        return identified(state)


def identified(state: Literal["reachable", "unreachable"], detail: str = "") -> ProbeResult:
    """A result as BM-05's identity-aware probe gives it: identity established, one verified endpoint."""
    return ProbeResult(
        state, detail, identity="ESTABLISHED", endpoints=("10.0.0.2",), basis="fake identity-aware probe"
    )


# --------------------------------------------------------------------------------------------
def lab_world(*, version: int) -> World:
    """Reservation Lab v18 (external shared volume, fixture in the image) or v19 (repaired)."""
    image: dict[str, FakeFile] = {
        "/app/service.py": FakeFile(b"print('service')\n", 17),
        "/app/seed.json": FakeFile(b'{"inventory": {"SKU-42": 100}}', 30),
    }
    if version == 18:
        fixture = (LAB_V18 / "environment" / "fixtures" / "expected_inventory.json").read_bytes()
        image["/app/fixtures/expected_inventory.json"] = FakeFile(fixture, len(fixture))
    mount = Mount(
        service="main",
        destination="/data",
        kind="volume",
        name="reservation-lab-data" if version == 18 else "reservation-data",
        external=version == 18,
        standin=version == 18,
    )

    def probe(run: FakeRun) -> bytes:
        db = run.volumes[mount.name or ""].get("reservations.db")
        remaining = int(db.data.decode()) if db else 100
        source = "database" if db else "seed"
        return f'{{"sku": "SKU-42", "remaining": {remaining}, "source": "{source}"}}\n'.encode()

    def reference(run: FakeRun) -> bool:
        db = run.volumes[mount.name or ""]
        current = int(db["reservations.db"].data.decode()) if "reservations.db" in db else 100
        db["reservations.db"] = FakeFile(str(current - 3).encode(), 2)
        return True

    return World(image=image, mounts=(mount,), state_probe=probe, reference=reference)


def lab_target(world: World, *, version: int, **overrides: object) -> ConformanceTarget:
    env_dir = LAB_V18 if version == 18 else LAB_V19
    fields: dict[str, object] = {
        "spec": load_spec(env_dir),
        "sandbox": FakeSandbox(world),
        "agent_service": "main",
        "snapshot_files": snapshot_files(env_dir),
        "services": ("main",),
        "mounts": world.mounts,
        "workdir": "/app",
        "prober": FakeProber(world),
    }
    fields.update(overrides)
    return ConformanceTarget(**fields)  # type: ignore[arg-type]


def resolver_for(target: ConformanceTarget | None) -> Callable[[object], ConformanceTarget | None]:
    return lambda _ctx: target


class FakeVerifierLite:
    """BM-08 ``EnvironmentVerifier`` double: returns the one manifest it knows."""

    def __init__(self, known: EnvironmentManifest) -> None:
        self.known = known

    def verify(self, environment_id: str, ctx: object) -> EnvironmentManifest:
        if environment_id != self.known.environment_id:
            raise BoundaryError(ErrorCode.NOT_FOUND, "not inspected")
        return self.known

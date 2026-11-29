"""Real-stack wiring of BM-11 for the DOCKER cases: Reservation Lab through BM-01..BM-07 public objects.

What a composition root (BM-15) would wire, built here from public constructors only:

* :class:`Machine`: one user's machine (key home, approved root, state directory, BM-02 ``Store``),
  so a cross-machine replay uses two state directories and two different user keys.
* :class:`LabEnvironment`: a ``ConfirmationEnvironment`` over a copy of the lab: BM-06 inspection
  (identity and manifest), BM-03 ``SpecService`` (spec, approvals), BM-04 ``HarborAdapter`` plans,
  BM-07 ``RewardChannel`` and ``OracleService``, and a snapshot copy every run is built from.
* :class:`StoreAdapter`: BM-11's ``ConfirmationStore`` over the BM-02 store.
* :func:`open_docker` (real, authorised engine only) and :func:`open_fake_docker` (BM-05's in-process
  fake docker CLI, used by an unmarked smoke test of this wiring; it proves plumbing, not results).

Nothing here runs at import time; Docker is reached only through BM-05's validated executable.
"""

from __future__ import annotations

import contextlib
import importlib
import os
import secrets
import shutil
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

import ontral_boundary
from ontral_boundary.adapters.harbor import HarborAdapter, HarborReward
from ontral_boundary.confirmation.ports import RequirementView
from ontral_boundary.confirmation.runs import ConfirmationRuns
from ontral_boundary.confirmation.service import ConfirmationService
from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.engine import (
    AuthorityConfig,
    CallContext,
    CancelToken,
    HumanApproval,
    Principal,
)
from ontral_boundary.contracts.enums import ApprovalChannel, AuditStatus, Phase, RecipeOrigin, RunKind
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import CollectedFiles, CopySpec, PlanOptions, RunHandle, RunPlan, SnapshotRef
from ontral_boundary.contracts.records import (
    AuditResult,
    Budget,
    EnvironmentManifest,
    ExecutionReceipt,
    Finding,
    RecipeBody,
    RequirementOutcome,
    RewardObservation,
)
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.docker_cli import DockerCli, resolve_docker, sanitized_environment
from ontral_boundary.execution.plan import LABEL_OWNER
from ontral_boundary.execution.receipts import MemoryOutputSink
from ontral_boundary.execution.run import DockerBackend
from ontral_boundary.inspection.service import InspectionService
from ontral_boundary.oracle.reward import RewardChannel
from ontral_boundary.oracle.service import OracleContext, OracleService
from ontral_boundary.spec.service import SpecService
from ontral_boundary.store.mac import FileKeyProvider
from ontral_boundary.store.store import Store
from ontral_boundary.workspace.readers import digest_file, read_bytes
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.scope import RootScope
from ontral_boundary.workspace.walk import bounded_walk

REPO = Path(__file__).resolve().parents[2]
LAB_V18 = REPO / "examples" / "reservation-lab"
LAB_V19 = REPO / "examples" / "reservation-lab-repaired"
PRINCIPAL = Principal(kind="local", subject="bm11-docker")
MAX_HIDDEN_BYTES = 256 * 1024


class SafeFiles:
    """BM-03 ``SpecFiles`` over BM-01's public safe-filesystem API (as BM-15 composes it)."""

    def __init__(self, scope: RootScope) -> None:
        self.scope = scope

    def read(self, rel_path: str, max_bytes: int) -> bytes:
        return read_bytes(SafePath.resolve(self.scope, rel_path), max_bytes)

    def digest(self, rel_path: str) -> str:
        return digest_file(SafePath.resolve(self.scope, rel_path), 4 * 1024 * 1024)[0]

    def exists(self, rel_path: str) -> bool:
        return SafePath.resolve(self.scope, rel_path, must_exist=False).path.exists()


@dataclass(frozen=True)
class Snap:
    """A snapshot copy of one lab version (the build context of every fresh run)."""

    path: Path
    environment_id: str


class Machine:
    """One user's machine: key home, approved root and state directory (all siblings, short paths).

    BM-02 connections are per thread (``check_same_thread``) and confirmation runs execute on their
    own threads, so every store use goes through :meth:`session`, a short-lived connection opened
    and closed in the calling thread (BM-08's ``store_factory`` pattern).
    """

    def __init__(self, base: Path, name: str) -> None:
        self.base = base / name
        self.keyhome = self.base / "k"
        self.root = self.base / "r"
        self.state = self.base / "s"
        self.root.mkdir(parents=True)
        with self.session():
            pass  # creates the key and the state directory now

    @contextlib.contextmanager
    def session(self) -> Iterator[Store]:
        store = Store.open(self.state, FileKeyProvider(self.keyhome), approved_roots=[self.root])
        try:
            yield store
        finally:
            store.close()

    @property
    def key_id(self) -> str:
        with self.session() as store:
            key: str = store.key_id
            return key

    def ctx(self) -> CallContext:
        return CallContext(principal=PRINCIPAL, roots=RootScope.from_settings([self.root]), authority=AuthorityConfig())

    def copy_lab(self, source: Path, name: str) -> Path:
        target = self.root / name
        shutil.copytree(source, target)
        return target

    def close(self) -> None:
        """Nothing stays open between calls."""


class StoreAdapter:
    """BM-11 ``ConfirmationStore`` over a BM-02 ``Store`` (one short-lived connection per call)."""

    def __init__(self, machine: Machine) -> None:
        self.machine = machine

    def get_finding(self, finding_id: str) -> Finding | None:
        with self.machine.session() as store:
            return store.findings.find(finding_id)

    def record_finding(self, finding: Finding) -> None:
        with self.machine.session() as store:
            store.findings.record(finding)

    def record_receipt(self, receipt: ExecutionReceipt) -> None:
        with self.machine.session() as store:
            try:
                store.receipts.put(receipt)
            except BoundaryError as exc:
                if exc.code is not ErrorCode.CONFLICT:
                    raise

    def witness_dir(self) -> Path:
        path = self.machine.state / "witnesses"
        path.mkdir(parents=True, exist_ok=True)
        return path

    def create_audit(self, result: AuditResult) -> None:
        with self.machine.session() as store:
            store.audits.create(result)

    def update_audit(self, result: AuditResult) -> None:
        with self.machine.session() as store:
            store.audits.update(result)

    def get_audit(self, audit_id: str) -> AuditResult | None:
        with self.machine.session() as store:
            stored = store.audits.find(audit_id)
            return None if stored is None else stored.result

    def receipts(self, audit_id: str) -> list[ExecutionReceipt]:
        with self.machine.session() as store:
            return list(store.receipts.query(audit_id=audit_id))


@dataclass
class Docker:
    """A BM-05 backend, its output sink, and the audits whose per-audit resources must end."""

    backend: Any  # a BM-05 DockerBackend, or a test proxy around one
    sink: MemoryOutputSink
    owner: str
    cli: Any = None
    audits: list[str] = field(default_factory=list)

    def close(self) -> None:
        try:
            for audit_id in self.audits:
                self.backend.end_audit(audit_id)
        finally:
            self.backend.cleanup_by_label({LABEL_OWNER: self.owner})

    def labelled(self, key: str, value: str) -> list[str]:
        """Containers, volumes and networks carrying ``key=value`` (real engine only; empty without a CLI)."""
        if self.cli is None:
            return []
        found: list[str] = []
        for kind, argv in (
            ("container", ("ps", "-aq", "--filter", f"label={key}={value}")),
            ("volume", ("volume", "ls", "-q", "--filter", f"label={key}={value}")),
            ("network", ("network", "ls", "-q", "--filter", f"label={key}={value}")),
        ):
            result = self.cli.run(argv, timeout_s=30.0)
            found += [f"{kind}:{line}" for line in result.stdout.data.decode("utf-8", "replace").split() if line]
        return found


def open_docker(tmp: Path) -> Docker:
    """An authorised, available real engine; fails (never skips) when the authorised engine is unusable."""
    resolution = resolve_docker(None, search_path=os.environ.get("PATH", ""))
    if resolution.executable is None:  # the conftest guard makes this unreachable
        pytest.fail(f"no non-shell docker executable resolved ({resolution.reason})")
    owner = f"bnd-bm11-{secrets.token_hex(4)}"
    config = BackendConfig(work_dir=tmp / "work", owner=owner, cleanup_images=True)
    config.work_dir.mkdir(parents=True, exist_ok=True)
    environment = sanitized_environment(
        os.environ, docker_config_dir=config.docker_config_dir, executable=resolution.executable
    )
    sink = MemoryOutputSink()
    cli = DockerCli(resolution.executable, environment, cwd=config.work_dir)
    backend = DockerBackend(config, cli=cli, resolution=resolution, sink=sink)
    report = backend.capability_report()
    if not report.available:
        pytest.fail(f"the authorised engine is unavailable: {report.code}: {'; '.join(report.reasons)}")
    return Docker(backend=backend, sink=sink, owner=owner, cli=cli)


def open_fake_docker(tmp: Path, engine: Any = None) -> Docker:
    """BM-05's in-process fake docker CLI behind the real ``DockerBackend`` (plumbing only).

    ``engine`` replaces BM-05's ``backend_cli()`` (for example a test-local subclass of its
    ``FakeEngine`` that models a little more of a container); BM-05's fakes are never edited.
    """
    fakes = importlib.import_module("bm05_fakes")
    config = BackendConfig(work_dir=tmp / "work", owner="bnd-bm11-fake")
    config.work_dir.mkdir(parents=True, exist_ok=True)
    sink = MemoryOutputSink()
    cli = engine if engine is not None else fakes.backend_cli()
    backend = DockerBackend(config, cli=cli, resolution=fakes.recorded_resolution(), sink=sink)
    return Docker(backend=backend, sink=sink, owner="bnd-bm11-fake")


class _Reward:
    """BM-11 ``RewardReader`` over BM-07's ``RewardChannel``."""

    def __init__(self, spec: Any) -> None:
        self.channel = RewardChannel(HarborReward())
        self.reward = spec.reward

    def before_verify(self, run: RunHandle, collected: CollectedFiles) -> None:
        self.channel.before_verify(run, collected, self.reward)

    def observe(self, run: RunHandle, collected: CollectedFiles) -> RewardObservation:
        observation: RewardObservation = self.channel.observe(run, collected, self.reward).observation
        return observation


class _Approvals:
    def __init__(self, approved: Sequence[str]) -> None:
        self.approved = frozenset(approved)

    def is_approved(self, item_id: str) -> bool:
        return item_id in self.approved


class _Checker:
    """BM-11 ``RequirementChecker`` over BM-07's ``OracleService`` (live verification container)."""

    def __init__(self, docker: Docker, spec: Any, approved: Sequence[str]) -> None:
        self.service = OracleService(evidence=docker.sink, sandbox=docker.backend, read_output=docker.sink.objects.get)
        self.spec = spec
        self.approvals = _Approvals(approved)

    def check(
        self, run: RunHandle, requirement_id: str, *, collected: CollectedFiles, cancel: CancelToken
    ) -> RequirementOutcome:
        context = OracleContext(phase=Phase.VERIFY, approval=self.approvals, collected=collected, cancel=cancel)
        outcomes = self.service.evaluate(run, self.spec, [requirement_id], context)
        record: RequirementOutcome = outcomes[0].record
        return record


class LabEnvironment:
    """``ConfirmationEnvironment`` over one copy of a Reservation Lab version on one machine."""

    def __init__(self, machine: Machine, lab: Path, docker: Docker) -> None:
        self.machine = machine
        self.lab = lab
        self.docker = docker
        self.refresh()

    def refresh(self) -> None:
        """Re-inspect the lab (identity, manifest, spec) and (re)build its snapshot copy."""
        with self.machine.session() as store:
            report = InspectionService(store, use_stat_cache=False).inspect_report(
                str(self.lab), ctx=self.machine.ctx()
            )
            self._manifest: EnvironmentManifest = report.manifest
            self._id: str = report.result.environment_id
            loaded = self._specs(store).load()
        self.spec = loaded.spec
        self.spec_id: str = loaded.spec_id
        snap = self.machine.base / ("v" + self._id[4:12])
        if not snap.exists():
            shutil.copytree(self.lab, snap)
        self._snap = Snap(snap, self._id)
        root = SafePath.resolve(RootScope.from_settings([snap.parent]), snap.name)
        self.adapter = HarborAdapter()
        self.description = self.adapter.describe(root, [e.as_port_entry() for e in bounded_walk(root)])
        self._files = {
            digest_bytes(p.read_bytes()): p.relative_to(snap).as_posix()
            for p in sorted(snap.rglob("*"))
            if p.is_file() and p.stat().st_size <= 8 * 1024 * 1024
        }

    # -- ConfirmationEnvironment ------------------------------------------------------------
    @property
    def environment_id(self) -> str:
        return self._id

    @property
    def manifest(self) -> EnvironmentManifest:
        return self._manifest

    @property
    def snapshot(self) -> SnapshotRef:
        return self._snap

    @property
    def agent_user(self) -> str | None:
        agent = [p for p in self.plan(RunKind.REFERENCE).phases if p.name == "agent"]
        return agent[0].user if agent else None

    @property
    def pass_threshold(self) -> str | None:
        threshold: str = self.spec.reward.pass_threshold
        return threshold

    @property
    def hidden_material(self) -> tuple[str, ...]:
        prefixes = tuple(self.spec.isolation.hidden_paths) if self.spec.isolation else ()
        texts: list[str] = []
        for path in sorted(self._snap.path.rglob("*")):
            rel = path.relative_to(self._snap.path).as_posix()
            if path.is_file() and any(rel == p or rel.startswith(p.rstrip("/") + "/") for p in prefixes):
                data = path.read_bytes()[:MAX_HIDDEN_BYTES]
                text = data.decode("utf-8", "replace")
                if len(text.strip()) >= 8:
                    texts.append(text)
        return tuple(texts)

    @property
    def hidden_digests(self) -> frozenset[str]:
        prefixes = tuple(self.spec.isolation.hidden_paths) if self.spec.isolation else ()
        return frozenset(
            d
            for d, rel in self._files.items()
            if any(rel == p or rel.startswith(p.rstrip("/") + "/") for p in prefixes)
        )

    def plan(self, kind: RunKind) -> RunPlan:
        plan: RunPlan = self.adapter.plan(self.description, kind, PlanOptions())
        return plan

    def staging(self, recipe: RecipeBody) -> tuple[CopySpec, ...]:
        if recipe.origin is RecipeOrigin.PROBE:
            for shortcut in self.spec.forbidden_shortcuts:
                if shortcut.id == recipe.origin_ref and shortcut.probe:
                    return (CopySpec(src=shortcut.probe, dest=f"/boundary/probe/{shortcut.probe.rsplit('/', 1)[-1]}"),)
        if recipe.origin is RecipeOrigin.ALTERNATE:
            for alternate in self.spec.alternate_solutions:
                if alternate.id == recipe.origin_ref:
                    return (
                        CopySpec(src=alternate.path, dest=f"/boundary/alternate/{alternate.path.rsplit('/', 1)[-1]}"),
                    )
        return ()

    def _specs(self, store: Store) -> SpecService:
        return SpecService(store, SafeFiles(RootScope.from_settings([self.lab])))

    def _status(self) -> Any:
        with self.machine.session() as store:
            return self._specs(store).status_report(self.spec_id, self._manifest)

    def requirement(self, requirement_id: str) -> RequirementView | None:
        report = self._status()
        statement = next((r.statement for r in self.spec.requirements if r.id == requirement_id), None)
        if statement is None and requirement_id == "isolation.persistence" and self.spec.isolation is not None:
            statement = f"State persistence across episodes: {self.spec.isolation.persistence}"
        if statement is None and requirement_id == "isolation.hidden_paths":
            statement = "Hidden evaluator paths stay out of the agent's view"  # BM-15's wording
        item = next((i for i in report.items if i.item_id == requirement_id), None)
        if statement is None and item is None:
            return None
        approved = report.is_approved(requirement_id)
        clause_value: str | None = None
        allowed_paths: tuple[str, ...] | None = None
        if requirement_id == "isolation.persistence" and self.spec.isolation is not None:
            clause_value = self.spec.isolation.persistence
            # Declared volume mount targets are not in the contracts manifest (OCR-BM11-4), so only a
            # forbidden clause is evaluable here; allowed_declared stays unknown (fail closed).
            allowed_paths = () if clause_value == "forbidden" else None
        return RequirementView(
            requirement_id=requirement_id,
            statement=statement,
            approved=approved,
            spec_id=self.spec_id,
            spec_status=report.status,
            approval_record_id=item.record_ids[-1] if approved and item is not None and item.record_ids else None,
            clause_value=clause_value,
            allowed_paths=allowed_paths,
        )

    def reward_reader(self) -> _Reward:
        return _Reward(self.spec)

    def requirement_checker(self) -> _Checker:
        report = self._status()
        return _Checker(self.docker, self.spec, report.approved_ids)

    def content(self, digest: str) -> bytes | None:
        rel = self._files.get(digest)
        return None if rel is None else (self._snap.path / rel).read_bytes()

    def snapshot_path_of(self, digest: str) -> str | None:
        return self._files.get(digest)

    # -- test helpers -----------------------------------------------------------------------
    def approve(self, ids: tuple[str, ...] | None = None) -> Any:
        """A human approval over the CLI TTY channel for ``ids`` (default: every approvable item)."""
        with self.machine.session() as store:
            return self._approve(self._specs(store), ids)

    def _approve(self, specs: SpecService, ids: tuple[str, ...] | None) -> Any:
        request = specs.approval_request(self.spec_id, ids, manifest=self._manifest)
        approval = HumanApproval(
            spec_id=request.spec_id,
            binding_digest=request.binding_digest,
            decision="approve",
            approved_requirement_ids=request.requirement_ids if ids is None else ids,
            channel=ApprovalChannel.CLI_TTY,
            principal=PRINCIPAL,
            decided_at=datetime.now(UTC),
        )
        return specs.record_approval(approval, manifest=self._manifest)


class LabResolver:
    """``EnvironmentResolver``: re-inspects the lab copy registered under an environment ID."""

    def __init__(self) -> None:
        self.labs: dict[str, LabEnvironment] = {}

    def add(self, env: LabEnvironment) -> None:
        self.labs[env.environment_id] = env

    def current(self, environment_id: str) -> LabEnvironment | None:
        env = self.labs.get(environment_id)
        if env is not None:
            env.refresh()
        return env


@dataclass
class Wiring:
    """BM-11 composed over one machine and one backend."""

    machine: Machine
    docker: Docker
    store: StoreAdapter
    resolver: LabResolver
    service: ConfirmationService
    runs: ConfirmationRuns


def wire(machine: Machine, docker: Docker) -> Wiring:
    """Compose ``ConfirmationService`` and ``ConfirmationRuns`` as BM-15 would."""
    store = StoreAdapter(machine)
    resolver = LabResolver()
    service = ConfirmationService(
        backend=docker.backend, resolver=resolver, store=store, boundary_version=ontral_boundary.__version__
    )
    runs = ConfirmationRuns(
        service=service,
        store=store,
        resolver=resolver,
        boundary_version=ontral_boundary.__version__,
        budget=Budget(max_executions=40, wall_time_s=3600),
    )
    return Wiring(machine=machine, docker=docker, store=store, resolver=resolver, service=service, runs=runs)


def finish(wiring: Wiring, audit_id: str, ctx: CallContext, limit_s: float = 1500.0) -> AuditResult:
    """Wait (in bounded slices) until the confirmation run ends; register its audit for cleanup."""
    wiring.docker.audits.append(audit_id)
    waited = 0.0
    while True:
        result = wiring.runs.wait(audit_id, 100, ctx)
        if result.status not in (AuditStatus.QUEUED, AuditStatus.RUNNING, AuditStatus.CREATED) or waited >= limit_s:
            return result
        waited += 100

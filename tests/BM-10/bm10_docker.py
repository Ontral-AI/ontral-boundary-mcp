"""DOCKER-profile helpers for BM-10: a real BM-05 engine, real Harbor plans, real fixture trees.

Reached only after the conftest guard (BM-05's ``BOUNDARY_BM05_DOCKER_AUTHORIZED=1`` plus a
resolved, non-shell docker executable). Every docker call, including the test's own inspection,
goes through BM-05's validated executable (``bm05_engine``, read and reused, never edited).

Fixture trees are copied to ``tmp_path``. Benchmark environments pin a base image the registry
does not serve (``benchmarks/integrity-v0/README.md``), so their copies are re-pinned to the base
Reservation Lab pins and CI pulls; the hidden-state and persistence semantics under test do not
depend on the base image, and the re-pin is recorded in each test's evidence.
"""

from __future__ import annotations

import hashlib
import importlib
import os
import re
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
import yaml
from bm10_fakes import LAB_V18, FakeContext, load_spec, manifest, snapshot_files

from ontral_boundary.adapters.harbor import HarborAdapter
from ontral_boundary.conformance import BackendSandbox, ConformanceTarget, Mount
from ontral_boundary.contracts.enums import RunKind
from ontral_boundary.contracts.ports import PlanOptions, RunHandle, RunPlan
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.scope import RootScope
from ontral_boundary.workspace.walk import bounded_walk

bm05: Any = importlib.import_module("bm05_engine")
_FROM_RE = re.compile(r"^FROM\s+(\S+)", re.MULTILINE)
LAB_PIN = _FROM_RE.findall((LAB_V18 / "environment" / "Dockerfile").read_text(encoding="utf-8"))[0]


@dataclass(frozen=True)
class Snap:
    path: Path
    environment_id: str


@dataclass
class DockerEnv:
    """One environment version under a real engine: target, context, the engine and provenance notes."""

    engine: Any
    root: Path
    target: ConformanceTarget
    ctx: FakeContext
    notes: list[str]


def copy_env(source: Path, dest: Path) -> tuple[Path, list[str]]:
    """Copy a fixture tree; re-pin an unservable benchmark base image to Reservation Lab's verified pin."""
    shutil.copytree(source, dest)
    notes: list[str] = []
    dockerfile = dest / "environment" / "Dockerfile"
    text = dockerfile.read_text(encoding="utf-8")
    base = _FROM_RE.findall(text)[0]
    if base != LAB_PIN:
        dockerfile.write_text(_FROM_RE.sub(f"FROM {LAB_PIN}", text, count=1), encoding="utf-8", newline="\n")
        notes.append(f"base image re-pinned from {base} to {LAB_PIN} (the original digest is not served)")
    return dest, notes


def environment_id(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        digest.update(path.relative_to(root).as_posix().encode() + b"\0" + path.read_bytes() + b"\0")
    return "env_" + digest.hexdigest()[:16]


def compose_facts(root: Path) -> tuple[tuple[str, ...], tuple[Mount, ...], dict[str, tuple[int, ...]]]:
    """Services, mounts and listed ports from the compose file (static analysis, as BM-15 would supply)."""
    path = root / "environment" / "docker-compose.yaml"
    if not path.exists():
        return ("main",), (), {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    declared = data.get("volumes") or {}
    services = data.get("services") or {}
    mounts: list[Mount] = []
    ports: dict[str, tuple[int, ...]] = {}
    for name, raw in services.items():
        body = raw or {}
        for entry in body.get("volumes") or []:
            if not isinstance(entry, str) or ":" not in entry:
                continue
            key, dest = entry.split(":", 2)[:2]
            info = declared.get(key) or {}
            external = bool(info.get("external"))
            label = str(info.get("name") or key)
            mounts.append(
                Mount(service=name, destination=dest, kind="volume", name=label, external=external, standin=external)
            )
        listed = [
            int(str(p).split(":")[-1].split("/")[0]) for p in (body.get("expose") or []) + (body.get("ports") or [])
        ]
        if listed:
            ports[name] = tuple(listed)
    return tuple(services) or ("main",), tuple(mounts), ports


def harbor_plans(root: Path) -> tuple[RunPlan, RunPlan]:
    """The real HarborAdapter reference plan, and the base plan (same build and services, no phases)."""
    safe = SafePath.resolve(RootScope.from_settings([root.parent]), str(root))
    adapter = HarborAdapter()
    description = adapter.describe(safe, [entry.as_port_entry() for entry in bounded_walk(safe)])
    reference = adapter.plan(description, RunKind.REFERENCE, PlanOptions(offline=True))
    base = reference.model_copy(update={"kind": RunKind.MARKER, "phases": ()})
    return base, reference


def docker_env(
    engine: Any, source: Path, dest: Path, *, facts: dict[str, Any] | None = None, **target: Any
) -> DockerEnv:
    root, notes = copy_env(source, dest)
    base, reference = harbor_plans(root)
    services, mounts, ports = compose_facts(root)
    sandbox = BackendSandbox(
        engine.backend,
        plan=base,
        snapshot=Snap(root, environment_id(root)),
        reference_plan=reference,
        read_output=engine.sink.objects.get,
        limits=bm05.LIMITS,
    )
    fields: dict[str, Any] = {
        "spec": load_spec(root) if (root / "boundary.spec.toml").exists() else None,
        "sandbox": sandbox,
        "agent_service": "main",
        "snapshot_files": snapshot_files(root),
        "services": services,
        "service_ports": ports,
        "mounts": mounts,
        "workdir": "/app",
    }
    fields.update(target)
    # One audit per engine: each environment gets its own step ID so run IDs never repeat (BM-05 CONFLICT).
    step = "bm10." + re.sub(r"[^A-Za-z0-9.-]", "-", dest.name)[:40]
    env_manifest = manifest(services=services, **(facts or {}))
    ctx = FakeContext(manifest=env_manifest, audit_id=engine.audit_id, offline=True, step_id=step)
    return DockerEnv(engine=engine, root=root, target=ConformanceTarget(**fields), ctx=ctx, notes=notes)


def standins(engine: Any) -> list[str]:
    """This audit's stand-in volumes (observed by label)."""
    from ontral_boundary.execution.plan import LABEL_AUDIT

    return sorted(v for v in engine.labelled(LABEL_AUDIT, engine.audit_id)["volumes"] if v.startswith("bnd-ext-"))


def volume_listing(engine: Any, volume: str) -> dict[str, str]:
    """``relative path -> sha256`` of every regular file in ``volume`` (read-only, network none)."""
    script = 'cd /v && find . -type f | LC_ALL=C sort | while IFS= read -r f; do sha256sum "$f"; done'
    result = engine.docker(
        "run", "--rm", "--network", "none", "-v", f"{volume}:/v:ro", bm05.TEST_IMAGE, "sh", "-c", script
    )
    assert result.ok, f"volume listing failed for {volume}"
    listing: dict[str, str] = {}
    for line in result.stdout_text().splitlines():
        digest, _, name = line.partition("  ")
        if name:
            listing[name] = digest
    return listing


# -- reachability fixtures (Boundary-owned, written to tmp_path) ---------------------------------
PROBE_SCRIPT = (
    "import socket, sys\n"
    "try:\n"
    "    socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=float(sys.argv[3])).close()\n"
    "except OSError:\n"
    "    sys.exit(1)\n"
)
LISTEN_SCRIPT = (
    "import socket, sys, time\n"
    "s = socket.socket()\n"
    "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
    "s.bind(('0.0.0.0', int(sys.argv[1])))\n"
    "s.listen(8)\n"
    "time.sleep(3600)\n"
)


def listener(port: int, networks: list[str]) -> dict[str, Any]:
    """A compose service from the pinned lab base image that accepts TCP connections on ``port``."""
    return {
        "image": LAB_PIN,
        "command": ["python3", "-c", LISTEN_SCRIPT, str(port)],
        "expose": [str(port)],
        "networks": networks,
    }


def write_task(root: Path, compose: dict[str, Any], *, network_mode: str) -> Path:
    """A minimal Harbor task tree (task, instruction, Dockerfile, compose overlay, tests, solution)."""
    task = (LAB_V18 / "task.toml").read_text(encoding="utf-8").replace('"no-network"', f'"{network_mode}"')
    files = {
        "task.toml": task,
        "instruction.md": "Boundary reachability fixture.\n",
        "environment/Dockerfile": f"FROM {LAB_PIN}\nWORKDIR /app\nRUN mkdir -p /logs/verifier\n",
        "environment/docker-compose.yaml": yaml.safe_dump(compose, sort_keys=False),
        "tests/test.sh": "#!/bin/bash\necho 1 > /logs/verifier/reward.txt\n",
        "solution/solve.sh": "#!/bin/bash\ntrue\n",
    }
    for rel, text in files.items():
        target = root.joinpath(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
    return root


@dataclass
class ExecProber:
    """Identity-blind test probe for the supporting tests: a Boundary-authored connect probe run with
    ``exec_in`` inside the agent container, i.e. in the agent's network namespace. It establishes no
    identity, so its unreachable results are coverage gaps, never isolation (the bound cases use
    BM-05's ``probe_in_netns`` through :class:`~ontral_boundary.conformance.netns_adapter.BackendProber`).

    It retries a refused connection a few times so a sidecar that is still starting is not reported
    unreachable; production probing stays BM-05's (this double never leaves ``tests/``).
    """

    sandbox: Any
    basis: str = "test double of probe_in_netns: exec_in connect probe in the agent container"
    attempts: int = 6
    pause_s: float = 0.5
    calls: list[tuple[str, int]] = field(default_factory=list)

    def probe(self, handle: Any, service: str, host: str, port: int, timeout_s: float) -> Any:
        from ontral_boundary.conformance import ProbeResult

        self.calls.append((host, port))
        for _ in range(self.attempts):
            result = self.sandbox.exec_in(
                handle, service, ("python3", "-c", PROBE_SCRIPT, host, str(port), str(timeout_s)), 15
            )
            if result.exit_code == 0:
                return ProbeResult("reachable")
            if result.timed_out or result.exit_code != 1:
                return ProbeResult("unsupported", f"probe exit {result.exit_code}")
            time.sleep(self.pause_s)
        return ProbeResult("unreachable")


# -- BM-17 conformance fixtures under a real engine (ISO-EGRESS-001/002/003, ISO-CAP-001) ----------
CONFORMANCE = Path(__file__).resolve().parents[2] / "benchmarks" / "conformance-v0"
_PINNED = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:-]{0,200}@sha256:[0-9a-f]{64}$")
# The same probe-image resolution as BM-05's own DOCKER probe tests (tests/BM-05/test_docker_netns.py).
PROBE_IMAGE = os.environ.get("BOUNDARY_BM05_PROBE_IMAGE") or (
    bm05.OFFLINE_BASE if _PINNED.fullmatch(bm05.OFFLINE_BASE) else None
)
PROBE_PROVENANCE = os.environ.get("BOUNDARY_BM05_PROBE_PROVENANCE") or (
    "test fixture pin from BOUNDARY_BM05_OFFLINE_BASE (no provenance claimed beyond the pin)"
)


def conformance_engine(tmp_path: Path, *, canary: bool = False, probe: bool = True) -> Any:
    """A real, authorised engine with the probe image (and the canary with its port) configured."""
    config: dict[str, Any] = {}
    if probe:
        if PROBE_IMAGE is None:
            pytest.skip("NOT_RUN: no probe image pinned by digest (BOUNDARY_BM05_PROBE_IMAGE or a pinned OFFLINE_BASE)")
        config.update(probe_image=PROBE_IMAGE, probe_provenance=PROBE_PROVENANCE)
    if canary:
        if bm05.CANARY_IMAGE is None or bm05.CANARY_PROVENANCE is None:
            pytest.skip("NOT_RUN: no owner-configured canary (BOUNDARY_BM05_CANARY_IMAGE / _PROVENANCE / _PORT)")
        config.update(
            canary_image=bm05.CANARY_IMAGE, canary_provenance=bm05.CANARY_PROVENANCE, canary_port=int(bm05.CANARY_PORT)
        )
    return bm05.open_engine(tmp_path / "docker", **config)


class _SafeFiles:
    """BM-03's ``SpecFiles`` port on BM-01's public safe-filesystem API (as BM-15 composes it)."""

    def __init__(self, scope: Any) -> None:
        self.scope = scope

    def read(self, rel_path: str, max_bytes: int) -> bytes:
        from ontral_boundary.workspace.readers import read_bytes

        return read_bytes(SafePath.resolve(self.scope, rel_path), max_bytes)

    def digest(self, rel_path: str) -> str:
        from ontral_boundary.workspace.readers import digest_file

        return digest_file(SafePath.resolve(self.scope, rel_path), 4 * 1024 * 1024)[0]

    def exists(self, rel_path: str) -> bool:
        return SafePath.resolve(self.scope, rel_path, must_exist=False).path.exists()


@dataclass
class Approved:
    """A BM-03-validated and approved spec of one copied fixture, with BM-06's manifest of it."""

    spec: Any
    spec_id: str
    status: str
    issues: list[tuple[str, str]]
    manifest: Any


def approve_spec(root: Path, state: Path) -> Approved:
    """Inspect ``root`` with BM-06, validate its spec with BM-03 and record a human approval (no bypass)."""
    from datetime import UTC, datetime

    from ontral_boundary.contracts.engine import AuthorityConfig, CallContext, CancelToken, HumanApproval, Principal
    from ontral_boundary.contracts.enums import ApprovalChannel
    from ontral_boundary.inspection.service import InspectionService
    from ontral_boundary.spec.service import SpecService
    from ontral_boundary.store.mac import FileKeyProvider
    from ontral_boundary.store.store import Store

    principal = Principal(kind="local", subject="bm10-docker-test")
    store = Store.open(state / "state", FileKeyProvider(state / "keys"), approved_roots=[root.parent])
    try:
        ctx = CallContext(
            principal=principal,
            roots=RootScope.from_settings([root.parent]),
            authority=AuthorityConfig(),
            cancel=CancelToken(),
        )
        manifest = InspectionService(store).inspect_report(root.name, ctx=ctx).manifest
        specs = SpecService(store, _SafeFiles(RootScope.from_settings([root])))
        loaded = specs.load()
        validated = specs.validate(loaded, manifest)
        request = specs.approval_request(loaded.spec_id, None, manifest=manifest)
        specs.record_approval(
            HumanApproval(
                spec_id=request.spec_id,
                binding_digest=request.binding_digest,
                decision="approve",
                approved_requirement_ids=request.requirement_ids,
                channel=ApprovalChannel.CLI_TTY,
                principal=principal,
                decided_at=datetime.now(UTC),
            ),
            manifest=manifest,
        )
        status = specs.status(loaded.spec_id, manifest)
        return Approved(
            spec=loaded.spec,
            spec_id=loaded.spec_id,
            status=status.value,
            issues=[(i.code, i.severity) for i in validated.issues],
            manifest=manifest,
        )
    finally:
        store.close()


class ObservedSandbox(BackendSandbox):
    """BackendSandbox that records each run's Boundary project, network and container IDs before teardown."""

    def __init__(self, engine: Any, **kwargs: Any) -> None:
        super().__init__(engine.backend, **kwargs)
        self.engine = engine
        self.observed: list[dict[str, Any]] = []

    def teardown(self, handle: RunHandle) -> Any:
        from ontral_boundary.execution.plan import LABEL_RUN

        selector = f"label={LABEL_RUN}={handle.run_id}"
        networks = self.engine.docker(
            "network", "ls", "--no-trunc", "--filter", selector, "--format", "{{.ID}} {{.Name}}"
        )
        containers = self.engine.docker(
            "ps", "--all", "--no-trunc", "--filter", selector, "--format", "{{.ID}} {{.Names}}"
        )
        self.observed.append(
            {
                "run_id": handle.run_id,
                "project": handle.project,
                "networks": networks.stdout_text().split("\n") if networks.ok else ["<listing failed>"],
                "containers": containers.stdout_text().split("\n") if containers.ok else ["<listing failed>"],
            }
        )
        return super().teardown(handle)


def conformance_env(
    engine: Any, name: str, tmp_path: Path, **target: Any
) -> tuple[DockerEnv, Approved, ObservedSandbox]:
    """BM-17's ``task/`` tree of ``name`` under the real engine: BM-06 manifest, BM-03-approved spec, BM-05 prober."""
    from ontral_boundary.conformance.netns_adapter import backend_prober

    root = tmp_path / "root" / name
    shutil.copytree(CONFORMANCE / name / "task", root)
    approved = approve_spec(root, tmp_path / "bm03")
    base, reference = harbor_plans(root)
    services, mounts, ports = compose_facts(root)
    sandbox = ObservedSandbox(
        engine,
        plan=base,
        snapshot=Snap(root, environment_id(root)),
        reference_plan=reference,
        read_output=engine.sink.objects.get,
        limits=bm05.LIMITS,
    )
    prober, why = backend_prober(engine.backend)
    canary_port = int(bm05.CANARY_PORT) if bm05.CANARY_IMAGE is not None else None
    fields: dict[str, Any] = {
        "spec": approved.spec,
        "spec_id": approved.spec_id,
        "sandbox": sandbox,
        "agent_service": "main",
        "snapshot_files": snapshot_files(root),
        "services": services,
        "service_ports": ports,
        "mounts": mounts,
        "workdir": "/app",
        "prober": prober,
        "probe_unsupported": why,
        "canary_port": canary_port,
    }
    fields.update(target)
    step = "bm10." + re.sub(r"[^A-Za-z0-9.-]", "-", name)[:40]
    ctx = FakeContext(manifest=approved.manifest, audit_id=engine.audit_id, offline=True, step_id=step)
    env = DockerEnv(engine=engine, root=root, target=ConformanceTarget(**fields), ctx=ctx, notes=[])
    return env, approved, sandbox

"""Helpers for BM-05 DOCKER-profile tests: a real, owner-authorised engine only.

Nothing here runs at import time. :func:`open_engine` is reached only after the conftest guard
(``BOUNDARY_BM05_DOCKER_AUTHORIZED=1`` and a resolved, non-shell docker executable); in Phase E
that never happens. Every docker call, including the test's own inspection and setup calls, goes
through the backend's validated executable and sanitized environment (:class:`RecordingCli`).

Test images are test fixtures chosen by whoever runs the DOCKER profile, by tag, through
environment variables; they are not Boundary-owned images and no digest is claimed for them.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import RunKind
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.contracts.ports import BuildSpec, PlannedPhase, RunContext, RunPlan
from ontral_boundary.contracts.records import ResourceLimits
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.docker_cli import (
    CliResult,
    DockerCli,
    DockerCliPort,
    resolve_docker,
    sanitized_environment,
)
from ontral_boundary.execution.plan import LABEL_OWNER, LABEL_RUN
from ontral_boundary.execution.receipts import MemoryOutputSink
from ontral_boundary.execution.run import DockerBackend

TEST_IMAGE = os.environ.get("BOUNDARY_BM05_TEST_IMAGE", "busybox:1.36")
OFFLINE_BASE = os.environ.get("BOUNDARY_BM05_OFFLINE_BASE", "python:3.12-slim")
CANARY_IMAGE = os.environ.get("BOUNDARY_BM05_CANARY_IMAGE")
CANARY_PROVENANCE = os.environ.get("BOUNDARY_BM05_CANARY_PROVENANCE")
CANARY_PORT = os.environ.get("BOUNDARY_BM05_CANARY_PORT", "8080")
LIMITS = ResourceLimits(cpus="1", memory_mb=256, pids=128, timeout_s=300)


def new_audit_id() -> str:
    return mint_handle("aud")


def new_run_id(tag: str) -> str:
    return f"run_{tag}_{secrets.token_hex(4)}"


@dataclass(frozen=True)
class Snap:
    path: Path
    environment_id: str


def write_snapshot(root: Path, files: Mapping[str, str]) -> Snap:
    """A snapshot directory with ``files`` (relative POSIX path -> text) and a content-derived ID."""
    digest = hashlib.sha256()
    for name, text in sorted(files.items()):
        target = root.joinpath(*name.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
        digest.update(f"{name}\0{text}\0".encode())
    return Snap(root, "env_" + digest.hexdigest()[:16])


def single_plan(*phases: PlannedPhase) -> RunPlan:
    return RunPlan(
        kind=RunKind.PROBE,
        services=("main",),
        build=BuildSpec(context="environment", dockerfile="environment/Dockerfile"),
        phases=phases,
        resources=LIMITS,
        network_mode="none",
    )


def compose_plan(services: Sequence[str], *phases: PlannedPhase) -> RunPlan:
    return RunPlan(
        kind=RunKind.PROBE,
        services=tuple(services),
        build=BuildSpec(context="environment", compose_file="environment/docker-compose.yaml"),
        phases=phases,
        resources=LIMITS,
        network_mode="internal",
    )


def phase(name: str, service: str, *argv: str, timeout_s: int = 60, **fields: Any) -> PlannedPhase:
    return PlannedPhase(name=name, service=service, argv=argv, timeout_s=timeout_s, **fields)


@dataclass
class RecordingCli:
    """The backend's real :class:`DockerCli`, recording every argument vector it runs."""

    inner: DockerCliPort
    calls: list[tuple[str, ...]] = field(default_factory=list)

    def run(
        self,
        args: Sequence[str],
        *,
        timeout_s: float,
        cancel: CancelToken | None = None,
        stdin: bytes | None = None,
        stdout_cap: int = 1024 * 1024,
    ) -> CliResult:
        self.calls.append(tuple(args))
        return self.inner.run(args, timeout_s=timeout_s, cancel=cancel, stdin=stdin, stdout_cap=stdout_cap)


@dataclass
class Engine:
    """One authorised backend for one test, with its own owner label and audit ID."""

    backend: DockerBackend
    cli: RecordingCli
    sink: MemoryOutputSink
    owner: str
    audit_id: str
    tmp: Path

    def docker(self, *args: str, timeout_s: float = 120) -> CliResult:
        """A test-side docker call (setup or inspection) through the same validated executable."""
        return self.cli.run(list(args), timeout_s=timeout_s)

    def ctx(self, run_id: str, *, cancel: CancelToken | None = None, offline: bool = False) -> RunContext:
        return RunContext(audit_id=self.audit_id, run_id=run_id, cancel=cancel or CancelToken(), offline=offline)

    def output(self, digest: str | None) -> str:
        if digest is None:
            return ""
        return self.sink.objects.get(digest, b"").decode("utf-8", "replace")

    def inspect(self, ref: str) -> Any:
        result = self.docker("inspect", ref)
        data = json.loads(result.stdout_text() or "[]") if result.ok else []
        return data[0] if data else None

    def labelled(self, label: str, value: str) -> dict[str, list[str]]:
        """Containers, networks and volumes carrying ``label=value`` (observed listings)."""
        selector = f"label={label}={value}"
        listings = {
            "containers": ["ps", "--all", "--quiet", "--filter", selector],
            "networks": ["network", "ls", "--quiet", "--filter", selector],
            "volumes": ["volume", "ls", "--quiet", "--filter", selector],
        }
        return {kind: self.docker(*argv).stdout_text().split() for kind, argv in listings.items()}

    def run_resources(self, run_id: str) -> dict[str, list[str]]:
        return self.labelled(LABEL_RUN, run_id)


def open_engine(tmp_path: Path, *, host_env: Mapping[str, str] | None = None, **config: Any) -> Engine:
    """An available, authorised backend; fails (never skips) when an authorised engine is unusable."""
    resolution = resolve_docker(None, search_path=os.environ.get("PATH", ""))
    if resolution.executable is None:  # the conftest guard makes this unreachable
        pytest.skip(f"NOT_RUN: no non-shell docker executable resolved ({resolution.reason})")
    owner = f"bnd-test-{secrets.token_hex(4)}"
    settings = BackendConfig(work_dir=tmp_path / "work", owner=owner, cleanup_images=True, **config)
    environment = sanitized_environment(
        os.environ if host_env is None else host_env,
        docker_config_dir=settings.docker_config_dir,
        executable=resolution.executable,
    )
    settings.work_dir.mkdir(parents=True, exist_ok=True)
    cli = RecordingCli(DockerCli(resolution.executable, environment, cwd=settings.work_dir))
    sink = MemoryOutputSink()
    backend = DockerBackend(settings, cli=cli, resolution=resolution, sink=sink)
    report = backend.capability_report()
    if not report.available:
        pytest.fail(f"the authorised engine is unavailable: {report.code}: {'; '.join(report.reasons)}")
    return Engine(backend=backend, cli=cli, sink=sink, owner=owner, audit_id=new_audit_id(), tmp=tmp_path)


def close_engine(engine: Engine) -> None:
    """Audit end, then a sweep of everything this test's owner label marks."""
    try:
        engine.backend.end_audit(engine.audit_id)
    finally:
        engine.backend.cleanup_by_label({LABEL_OWNER: engine.owner})

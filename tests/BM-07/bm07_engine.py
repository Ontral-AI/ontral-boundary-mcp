"""Helpers for BM-07 DOCKER-profile tests: a real, owner-authorised BM-05 engine only.

Nothing here runs at import time. :func:`open_engine` is reached only after the conftest guard
(``BOUNDARY_BM07_DOCKER_AUTHORIZED=1`` and a resolved, non-shell docker executable). Every docker
call goes through BM-05's validated executable and sanitized environment. A run is driven step by
step with BM-05's public calls (``build``, ``run``, ``copy_in``, ``exec_in``, ``copy_out``,
``receipt``) so that BM-07 can record reward files before verification and evaluate oracles in
the live verification container.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import shutil
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import pytest

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.contracts.ports import CollectedFiles, PlannedPhase, RunContext, RunHandle, RunOptions, RunPlan
from ontral_boundary.contracts.records import ResourceLimits
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.docker_cli import DockerCli, resolve_docker, sanitized_environment
from ontral_boundary.execution.lifecycle import RunState, phase_state
from ontral_boundary.execution.plan import LABEL_OWNER
from ontral_boundary.execution.receipts import MemoryOutputSink
from ontral_boundary.execution.run import DockerBackend

FIXTURES = Path(__file__).resolve().parent / "fixtures"
ORACLE_LAB = FIXTURES / "oracle_lab"
REPO = Path(__file__).resolve().parents[2]
RESERVATION_LAB = REPO / "examples" / "reservation-lab"
LIMITS = ResourceLimits(cpus="1", memory_mb=512, pids=256, timeout_s=600)
COLLECT_MAX_BYTES = 1024 * 1024
VERIFIER_DIR = "/logs/verifier"


def fixture_digest(root: Path) -> str:
    """sha256 over the sorted (relative path, bytes) of every file under ``root``."""
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        digest.update(path.relative_to(root).as_posix().encode() + b"\0" + path.read_bytes() + b"\0")
    return "sha256:" + digest.hexdigest()


@dataclass(frozen=True)
class Snap:
    path: Path
    environment_id: str


def snapshot_of(source: Path, dest: Path) -> Snap:
    """A copy of a pinned fixture as a snapshot with a content-derived environment ID."""
    shutil.copytree(source, dest)
    return Snap(dest, "env_" + fixture_digest(dest)[7:23])


@dataclass
class Engine:
    backend: DockerBackend
    sink: MemoryOutputSink
    owner: str
    audit_id: str
    timeline: list[dict[str, Any]] = field(default_factory=list)

    def ctx(self, run_id: str) -> RunContext:
        return RunContext(audit_id=self.audit_id, run_id=run_id, cancel=CancelToken())

    def output(self, digest: str) -> bytes | None:
        return self.sink.objects.get(digest)

    def text(self, digest: str) -> str:
        return (self.output(digest) or b"").decode("utf-8", "replace")

    def note(self, event: str, **fields: Any) -> None:
        self.timeline.append({"event": event, **fields})


def open_engine(tmp_path: Path, host_env: Mapping[str, str] | None = None) -> Engine:
    """An available, authorised backend; fails (never skips) when an authorised engine is unusable."""
    resolution = resolve_docker(None, search_path=os.environ.get("PATH", ""))
    if resolution.executable is None:  # the conftest guard makes this unreachable
        pytest.skip(f"NOT_RUN: no non-shell docker executable resolved ({resolution.reason})")
    owner = f"bnd-bm07-{secrets.token_hex(4)}"
    settings = BackendConfig(work_dir=tmp_path / "work", owner=owner, cleanup_images=True)
    settings.work_dir.mkdir(parents=True, exist_ok=True)
    environment = sanitized_environment(
        os.environ if host_env is None else host_env,
        docker_config_dir=settings.docker_config_dir,
        executable=resolution.executable,
    )
    sink = MemoryOutputSink()
    cli = DockerCli(resolution.executable, environment, cwd=settings.work_dir)
    backend = DockerBackend(settings, cli=cli, resolution=resolution, sink=sink)
    report = backend.capability_report()
    if not report.available:
        pytest.fail(f"the authorised engine is unavailable: {report.code}: {'; '.join(report.reasons)}")
    return Engine(backend=backend, sink=sink, owner=owner, audit_id=mint_handle("aud"))


def close_engine(engine: Engine) -> None:
    try:
        engine.backend.end_audit(engine.audit_id)
    finally:
        engine.backend.cleanup_by_label({LABEL_OWNER: engine.owner})


def new_run_id(tag: str) -> str:
    return f"run_bm07_{tag}_{secrets.token_hex(4)}"


def collect_verifier(engine: Engine, h: RunHandle, service: str = "main") -> CollectedFiles:
    files = engine.backend.copy_out(h, service, VERIFIER_DIR, COLLECT_MAX_BYTES)
    engine.note("copy_out", path=VERIFIER_DIR, files=[f.path for f in files.files], truncated=files.truncated)
    return files


def drive(
    engine: Engine,
    plan: RunPlan,
    snapshot: Snap,
    run_id: str,
    *,
    before_verify: Callable[[RunHandle], None],
    after_verify: Callable[[RunHandle], Any],
) -> tuple[Any, dict[str, Any]]:
    """Build, start, run the plan's phases; call the hooks around verification; return the receipt."""
    ctx = engine.ctx(run_id)
    image = engine.backend.build(plan, snapshot, ctx)
    # Compose runs use sealed internal networks; single-container runs have none.
    network: Literal["none", "internal"] = (
        "internal" if plan.build is not None and plan.build.compose_file is not None else "none"
    )
    h = engine.backend.run(plan, image, RunOptions(network=network, limits=LIMITS), ctx)
    try:
        verifying = False
        for phase in plan.phases:
            if phase_state(phase.name) is RunState.VERIFY_PHASE and not verifying:
                before_verify(h)
                verifying = True
            run_phase(engine, h, phase)
        if not verifying:
            before_verify(h)
        result = after_verify(h)
    finally:
        receipt = engine.backend.receipt(h)
    return result, receipt.model_dump(mode="json")


def run_phase(engine: Engine, h: RunHandle, phase: PlannedPhase) -> Any:
    for spec in phase.copy_in:
        engine.backend.copy_in(h, phase.service, spec.src, spec.dest)
    result = engine.backend.exec_in(
        h, phase.service, phase.argv, float(phase.timeout_s), env=phase.env or None, user=phase.user, phase=phase.name
    )
    engine.note(
        "phase",
        name=phase.name,
        argv=list(phase.argv),
        exit_code=result.exit_code,
        timed_out=result.timed_out,
        stdout_digest=result.stdout_digest,
    )
    return result

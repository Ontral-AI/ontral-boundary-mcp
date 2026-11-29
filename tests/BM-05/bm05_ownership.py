"""Shared E-R2 test helpers: two simulated Boundary processes over one deterministic fake engine.

Used by ``test_ownership``, ``test_ownership_record`` and ``test_ownership_paths``. A module of its
own (not ``test_ownership``) because ``tests/BM-00`` has a ``test_ownership`` module too. Engine
answers are synthetic (:mod:`bm05_fake_engine`); none of this is evidence about a real engine.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from bm05_fake_engine import FakeEngine, Obj
from bm05_fakes import recorded_resolution

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import CleanupState, RunKind
from ontral_boundary.contracts.ports import BuildSpec, PlannedPhase, RunContext, RunHandle, RunOptions, RunPlan
from ontral_boundary.contracts.records import ResourceLimits
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.run import DockerBackend

AUDIT_A = "aud_01JCDE3FGHJKMNPQRSTVWXYZ0A"
AUDIT_B = "aud_01JCDE3FGHJKMNPQRSTVWXYZ0B"
RUN = "run_shared_1"
OWNER = "bnd-test"
LIMITS = ResourceLimits(memory_mb=256, pids=64, timeout_s=60)
COMPOSE = {
    "services": {
        "main": {"image": "alpine:3.20", "volumes": ["data:/data"], "networks": ["backend"]},
        "db": {"image": "postgres:16", "networks": ["backend"]},
    },
    "volumes": {"data": {"external": True, "name": "reservation-lab-data"}},
    "networks": {"backend": {}},
}


@dataclass(frozen=True)
class Snap:
    path: Path
    environment_id: str = "env_0123456789abcdef"


def _snapshot(root: Path, *, compose: bool) -> Snap:
    env = root / "snapshot" / "environment"
    env.mkdir(parents=True, exist_ok=True)
    (env / "Dockerfile").write_text("FROM alpine:3.20\n", encoding="utf-8")
    if compose:
        (env / "docker-compose.yaml").write_text(yaml.safe_dump(COMPOSE), encoding="utf-8")
    return Snap(root / "snapshot")


def _plan(*, compose: bool) -> RunPlan:
    if compose:
        return RunPlan(
            kind=RunKind.PROBE,
            services=("main", "db"),
            build=BuildSpec(context="environment", compose_file="environment/docker-compose.yaml"),
            phases=(PlannedPhase(name="agent", service="main", argv=("true",), timeout_s=30),),
            resources=LIMITS,
            network_mode="internal",
        )
    return RunPlan(
        kind=RunKind.PROBE,
        services=("main",),
        build=BuildSpec(context="environment", dockerfile="environment/Dockerfile"),
        phases=(PlannedPhase(name="agent", service="main", argv=("true",), timeout_s=30),),
        resources=LIMITS,
        network_mode="none",
    )


def _options(*, compose: bool) -> RunOptions:
    return RunOptions(limits=LIMITS, network="internal" if compose else "none")


RETAINED_IMAGE = re.compile(
    r"image (sha256:[0-9a-f]{64}): retained \(cleanup_images is off; built by dead instance [A-Za-z0-9_.-]+\); "
    r"left in place"
)


def recovered_except_retained_images(status: Any, expected: Any = None) -> list[str]:
    """A recovery under cleanup_images=False removes everything recorded and lists only the dead instance's
    retained images, by full ID (EXEC-ORPHAN-001, R12.3): any other residue still fails. With ``expected``
    the listed IDs must equal it exactly. Returns the listed IDs."""
    matches = [RETAINED_IMAGE.fullmatch(line) for line in status.residual]
    assert status.residual, "the dead instance's retained image is listed"
    assert all(matches), status.residual
    ids = sorted(m.group(1) for m in matches if m)
    if expected is not None:
        assert ids == sorted(expected), (ids, expected)
    assert status.state is CleanupState.RESIDUAL
    return ids


def _backend(root: Path, engine: FakeEngine, **config: Any) -> DockerBackend:
    settings = BackendConfig(work_dir=root / "work", owner=config.pop("owner", OWNER), **config)
    return DockerBackend(settings, cli=engine, resolution=recorded_resolution())


def _ctx(audit: str = AUDIT_A, run: str = RUN, cancel: CancelToken | None = None) -> RunContext:
    return RunContext(audit_id=audit, run_id=run, cancel=cancel or CancelToken())


def _start(
    backend: DockerBackend, root: Path, *, compose: bool, audit: str = AUDIT_A, run: str = RUN, scope: str = "per_run"
) -> RunHandle:
    ctx = _ctx(audit, run)
    snapshot = _snapshot(root, compose=compose)
    image = backend.build(_plan(compose=compose), snapshot, ctx)
    return backend.run(_plan(compose=compose), image, _options(compose=compose), ctx, standin_scope=scope)  # type: ignore[arg-type]


def _resources(engine: FakeEngine) -> dict[str, set[str]]:
    return {kind: engine.ids(kind) for kind in ("container", "network", "volume")}


def _created_by(engine: FakeEngine, before: dict[str, set[str]]) -> dict[str, set[str]]:
    now = _resources(engine)
    return {kind: now[kind] - before[kind] for kind in now}


def _alive(engine: FakeEngine, owned: dict[str, set[str]]) -> bool:
    now = _resources(engine)
    return all(owned[kind] <= now[kind] for kind in owned)


def _real_volume(engine: FakeEngine) -> Obj:
    return engine.plant("volume", "reservation-lab-data", {"com.example": "theirs"})

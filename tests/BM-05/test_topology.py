"""Sealed topologies (planned reachability, the unset canary) and audit-end cleanup.

Every docker answer is synthetic. A planned pair is never evidence that traffic flows, and the
configured-canary test uses a synthetic pin that is never pulled or run: it proves command
construction only (no canary evidence is invented).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml
from bm05_fake_engine import FakeEngine
from bm05_fakes import backend_cli, recorded_resolution, result

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import CleanupState, ReceiptStatus, RunKind
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import BuildSpec, PlannedPhase, RunContext, RunHandle, RunOptions, RunPlan
from ontral_boundary.contracts.records import ResourceLimits
from ontral_boundary.execution.compose_override import analyse
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.lifecycle import RunState
from ontral_boundary.execution.plan import (
    HARDENING_FLAGS,
    LABEL_AUDIT,
    LABEL_EXECUTION,
    LABEL_INSTANCE,
    LABEL_OWNER,
    LABEL_RUN,
    project_name,
)
from ontral_boundary.execution.run import DockerBackend
from ontral_boundary.execution.topology import (
    CANARY_ALIAS,
    CANARY_UNSET_REASON,
    canary_argv,
    network_create_argv,
    outside_network_name,
    outside_sources,
    plan_topology,
)

AUDIT = "aud_01JCDE3FGHJKMNPQRSTVWXYZ01"
RUN = "run_topology_1"
PROJECT = project_name(RUN, "0123456789abcdef" * 2)
LIMITS = ResourceLimits(memory_mb=256, pids=64, timeout_s=60)
CANARY = "registry.invalid/boundary-canary@sha256:" + "c" * 64  # synthetic: never pulled or run
PROVENANCE = "synthetic test pin, never pulled or run"
COMPOSE: dict[str, Any] = {
    "services": {
        "agent": {"image": "alpine:3.20", "networks": ["frontend", "backend"]},
        "db": {"image": "postgres:16", "networks": ["backend"]},
        "web": {"image": "nginx:1.27"},
        "solo": {"image": "alpine:3.20", "network_mode": "none"},
    },
    "networks": {"frontend": {}, "backend": {"internal": True}},
}


@dataclass(frozen=True)
class Snap:
    path: Path
    environment_id: str = "env_0123456789abcdef"


def _snapshot(tmp_path: Path) -> Snap:
    env = tmp_path / "snapshot" / "environment"
    env.mkdir(parents=True)
    (env / "docker-compose.yaml").write_text(yaml.safe_dump(COMPOSE), encoding="utf-8")
    (env / "Dockerfile").write_text("FROM alpine:3.20\n", encoding="utf-8")
    return Snap(tmp_path / "snapshot")


def _compose_plan() -> RunPlan:
    return RunPlan(
        kind=RunKind.PROBE,
        services=("agent", "db", "web", "solo"),
        build=BuildSpec(context="environment", compose_file="environment/docker-compose.yaml"),
        phases=(PlannedPhase(name="agent", service="agent", argv=("true",), timeout_s=30),),
        resources=LIMITS,
        network_mode="internal",
    )


def _single_plan() -> RunPlan:
    return RunPlan(
        kind=RunKind.PROBE,
        services=("main",),
        build=BuildSpec(context="environment", dockerfile="environment/Dockerfile"),
        phases=(PlannedPhase(name="agent", service="main", argv=("true",), timeout_s=30),),
        resources=LIMITS,
        network_mode="none",
    )


def _backend(tmp_path: Path, cli: FakeEngine | None = None, **config: Any) -> tuple[DockerBackend, FakeEngine]:
    recorded = cli if cli is not None else backend_cli()
    backend = DockerBackend(
        BackendConfig(work_dir=tmp_path / "work", owner="bnd-test", **config),
        cli=recorded,
        resolution=recorded_resolution(),
    )
    return backend, recorded


def _ctx(run: str = RUN) -> RunContext:
    return RunContext(audit_id=AUDIT, run_id=run, cancel=CancelToken())


def _started(backend: DockerBackend, snapshot: Snap, plan: RunPlan, run: str = RUN) -> RunHandle:
    ctx = _ctx(run)
    image = backend.build(plan, snapshot, ctx)
    options = RunOptions(limits=LIMITS, network="internal" if len(plan.services) > 1 else "none")
    return backend.run(plan, image, options, ctx)


def _error(call: Any) -> BoundaryError:
    with pytest.raises(BoundaryError) as caught:
        call()
    return caught.value


# --------------------------------------------------------------------------------------------
# Planning
# --------------------------------------------------------------------------------------------
def test_a_single_container_topology_has_no_network() -> None:
    topology = plan_topology(run_id=RUN, project_name=PROJECT, compose=None)
    assert (topology.mode, topology.networks, topology.reachable, topology.observed) == ("none", (), (), False)


def test_internal_planning_lists_networks_members_declared_intent_and_planned_pairs(tmp_path: Path) -> None:
    project = analyse(_snapshot(tmp_path).path, "environment/docker-compose.yaml", ("agent",))
    assert project.declared_internal == frozenset({"backend"})
    assert project.memberships == {
        "agent": ("frontend", "backend"),
        "db": ("backend",),
        "web": ("default",),
        "solo": (),
    }
    topology = plan_topology(run_id=RUN, project_name=PROJECT, compose=project)
    assert topology.mode == "internal"
    assert not topology.observed, "reachability is planned, never observed by BM-05"
    shape = {n.key: (n.name, n.internal, n.declared_internal, n.owner, n.members) for n in topology.networks}
    assert shape == {
        "frontend": (f"{PROJECT}_frontend", True, False, "environment", ("agent",)),
        "backend": (f"{PROJECT}_backend", True, True, "environment", ("agent", "db")),
        "default": (f"{PROJECT}_default", True, False, "environment", ("web",)),
    }
    assert {(p.source, p.target, p.via, p.basis) for p in topology.reachable} == {
        ("agent", "db", "backend", "planned"),
        ("db", "agent", "backend", "planned"),
    }
    assert outside_sources(project) == ("agent", "web"), "only services on networks not declared internal"


def test_sealed_network_and_canary_vectors_are_hardened() -> None:
    labels = {LABEL_AUDIT: AUDIT, LABEL_RUN: RUN, LABEL_OWNER: "bnd-test"}
    network = outside_network_name(PROJECT)
    create = network_create_argv(network, labels)
    assert create[:3] == ["network", "create", "--internal"]
    assert create[-1] == network
    image_id = "sha256:" + "e" * 64
    argv = canary_argv(name=f"{PROJECT}-canary", image_id=image_id, network=network, labels=labels)
    assert all(flag in argv for flag in HARDENING_FLAGS)
    assert argv[argv.index("--network") + 1] == network
    assert argv[argv.index("--network-alias") + 1] == CANARY_ALIAS
    assert argv[-1] == image_id
    assert "--publish" not in argv
    assert "-p" not in argv
    with pytest.raises(BoundaryError):
        canary_argv(name="Bad Name", image_id=image_id, network=network, labels=labels)
    with pytest.raises(BoundaryError):
        network_create_argv("-bad", labels)


# --------------------------------------------------------------------------------------------
# The backend's topology interface
# --------------------------------------------------------------------------------------------
def test_internal_only_topology_works_and_the_outside_canary_is_unsupported_while_unset(tmp_path: Path) -> None:
    backend, cli = _backend(tmp_path)
    assert not backend.capabilities().sealed_topology, "the canary is unset by default (E-A3)"
    handle = _started(backend, _snapshot(tmp_path), _compose_plan())
    topology = backend.topology.sealed(handle, outside_canary=False)
    assert {n.key for n in topology.networks} == {"frontend", "backend", "default"}
    error = _error(lambda: backend.topology.sealed(handle, outside_canary=True))
    assert error.code is ErrorCode.UNSUPPORTED_CAPABILITY
    assert error.detail == CANARY_UNSET_REASON
    assert not any(c[:2] in (("network", "create"), ("network", "connect")) for c in cli.commands())
    backend.teardown(handle)
    outcome = backend.outcome(RUN)
    assert outcome.topology == topology
    assert outcome.receipt.status is ReceiptStatus.DONE


def test_a_configured_canary_builds_the_sealed_outside_network(tmp_path: Path, events: Any) -> None:
    canary_id = "sha256:" + "e" * 64

    def inspect(args: tuple[str, ...]) -> Any:
        return result(canary_id if args[-1] == CANARY else "sha256:" + "b" * 64)

    cli = backend_cli().on(["image", "inspect"], inspect)
    backend, _ = _backend(tmp_path, cli, canary_image=CANARY, canary_provenance=PROVENANCE)
    assert backend.capabilities().sealed_topology
    handle = _started(backend, _snapshot(tmp_path), _compose_plan())
    topology = backend.topology.sealed(handle, outside_canary=True)

    network = outside_network_name(handle.project)
    assert topology.canary is not None
    assert (topology.canary.image, topology.canary.image_id, topology.canary.provenance) == (
        CANARY,
        canary_id,
        PROVENANCE,
    )
    assert topology.canary.reachable_from == ("agent", "web")
    outside = topology.networks[-1]
    assert (outside.name, outside.internal, outside.owner) == (network, True, "boundary")
    assert {(p.source, p.target) for p in topology.reachable if p.target == CANARY_ALIAS} == {
        ("agent", CANARY_ALIAS),
        ("web", CANARY_ALIAS),
    }
    commands = cli.commands()
    assert not any(c[:1] == ("pull",) for c in commands), "the canary is never pulled"
    (create,) = [c for c in commands if c[:2] == ("network", "create")]
    assert create[2] == "--internal"
    (canary,) = [c for c in commands if c[:1] == ("run",)]
    assert canary[-1] == canary_id
    assert canary[canary.index("--network") + 1] == network
    connects = [c for c in commands if c[:2] == ("network", "connect")]
    agent, web = (cli.container_id(f"{handle.project}-{s}-1") for s in ("agent", "web"))
    assert connects == [("network", "connect", network, agent), ("network", "connect", network, web)]
    assert backend.topology.sealed(handle, outside_canary=True) is topology, "sealing is idempotent per run"
    assert events.named("exec.topology")
    (sealed,) = cli.created("network", network)
    canary_container = cli.container_id(f"{handle.project}-canary")
    for argv in (create, canary):
        assert f"{LABEL_INSTANCE}={backend.instance}" in argv, "the sealed network and canary carry identity labels"
        assert any(a.startswith(f"{LABEL_EXECUTION}=") for a in argv)
    status = backend.teardown(handle)
    assert status.state is CleanupState.CLEAN, status.residual
    removed = [c[-1] for c in cli.commands() if c[:1] == ("rm",) or c[:2] == ("network", "rm")]
    assert canary_container in removed, "the canary is recorded and removed by its ID"
    assert sealed.id in removed, "and so is the sealed outside network"
    assert sealed.id not in cli.ids("network")
    assert canary_container not in cli.ids("container")
    receipt = backend.receipt(handle)
    assert (network, True) in {(n.name, n.internal) for n in receipt.network.networks}


def test_a_missing_canary_image_is_unsupported_and_never_pulled(tmp_path: Path) -> None:
    def inspect(args: tuple[str, ...]) -> Any:
        return result(stderr="No such image", exit_code=1) if args[-1] == CANARY else result("sha256:" + "b" * 64)

    cli = backend_cli().on(["image", "inspect"], inspect)
    backend, _ = _backend(tmp_path, cli, canary_image=CANARY, canary_provenance=PROVENANCE)
    handle = _started(backend, _snapshot(tmp_path), _compose_plan())
    error = _error(lambda: backend.topology.sealed(handle, outside_canary=True))
    assert error.code is ErrorCode.UNSUPPORTED_CAPABILITY
    assert "never pulls" in error.detail
    assert not any(c[:1] == ("pull",) or c[:2] == ("network", "create") for c in cli.commands())


def test_a_failed_sealing_step_fails_the_run(tmp_path: Path) -> None:
    cli = backend_cli().on(["network", "connect"], result(stderr="Error response from daemon", exit_code=1))
    cli.on(["image", "inspect"], result("sha256:" + "e" * 64))
    backend, _ = _backend(tmp_path, cli, canary_image=CANARY, canary_provenance=PROVENANCE)
    handle = _started(backend, _snapshot(tmp_path), _compose_plan())
    error = _error(lambda: backend.topology.sealed(handle, outside_canary=True))
    assert error.code is ErrorCode.EXECUTION_BACKEND_UNAVAILABLE
    assert backend.outcome(RUN).state is RunState.FAILED


def test_a_single_container_is_never_attached_to_a_network(tmp_path: Path) -> None:
    backend, _ = _backend(tmp_path, canary_image=CANARY, canary_provenance=PROVENANCE)
    handle = _started(backend, _snapshot(tmp_path), _single_plan())
    assert backend.topology.sealed(handle).mode == "none"
    error = _error(lambda: backend.topology.sealed(handle, outside_canary=True))
    assert error.code is ErrorCode.UNSUPPORTED_CAPABILITY
    assert "network none" in error.detail


def test_a_topology_needs_a_started_run(tmp_path: Path) -> None:
    backend, _ = _backend(tmp_path)
    backend.build(_compose_plan(), _snapshot(tmp_path), _ctx())
    (project,) = [d.name for d in (tmp_path / "work" / "runs").iterdir()]
    handle = RunHandle(run_id=RUN, project=project, services=("agent",))
    assert _error(lambda: backend.topology.sealed(handle)).code is ErrorCode.INVALID_ARGUMENT


# --------------------------------------------------------------------------------------------
# Audit-end cleanup
# --------------------------------------------------------------------------------------------
def test_audit_end_finishes_open_runs_and_sweeps_only_this_audit_and_owner(tmp_path: Path) -> None:
    backend, cli = _backend(tmp_path)
    snapshot = _snapshot(tmp_path)
    handle = _started(backend, snapshot, _single_plan())
    status = backend.end_audit(AUDIT)
    assert status.state is CleanupState.CLEAN
    outcome = backend.outcome(handle.run_id)
    assert outcome.state is RunState.CANCELLED
    assert any("audit ended" in note for note in outcome.notes)
    listings = [c for c in cli.commands() if c[:1] == ("ps",) and f"label={LABEL_AUDIT}={AUDIT}" in c]
    assert listings, "the audit sweep lists by the audit label"
    assert all(f"label={LABEL_OWNER}=bnd-test" in c for c in listings), "and by this backend's owner"
    assert not any(c[:2] == ("image", "ls") for c in cli.commands()), "images stay unless configured"
    backend.build(_single_plan(), snapshot, _ctx("run_topology_2"))
    assert len([c for c in cli.commands() if c[:1] == ("build",)]) == 2, "the audit's image cache was forgotten"


def test_audit_end_removes_only_the_images_this_instance_recorded_as_built(tmp_path: Path) -> None:
    backend, cli = _backend(tmp_path, cleanup_images=True)
    lookalike = cli.plant("image", "lookalike", {LABEL_AUDIT: AUDIT, LABEL_OWNER: "bnd-test"})
    handle = _started(backend, _snapshot(tmp_path), _single_plan())
    backend.teardown(handle)
    (built,) = [o for o in cli.objects("image") if o.labels.get(LABEL_INSTANCE) == backend.instance]
    status = backend.end_audit(AUDIT)
    assert built.id not in cli.ids("image"), "the image this instance built is removed by its recorded ID"
    assert lookalike.id in cli.ids("image"), "an image found only by its labels is never removed"
    assert status.state is CleanupState.RESIDUAL
    assert status.residual == (f"image {lookalike.id}: not recorded by this instance; left in place",)
    assert status.removed == 1
    assert [c for c in cli.commands() if c[:2] == ("image", "rm")] == [("image", "rm", built.id)], "never --force"


def test_audit_end_leaves_images_alone_unless_configured(tmp_path: Path) -> None:
    backend, cli = _backend(tmp_path)
    handle = _started(backend, _snapshot(tmp_path), _single_plan())
    backend.teardown(handle)
    images = cli.ids("image")
    assert images
    assert backend.end_audit(AUDIT).state is CleanupState.CLEAN
    assert cli.ids("image") == images
    assert not any(c[:2] in (("image", "rm"), ("image", "ls")) for c in cli.commands())


def test_audit_end_validates_the_audit_id(tmp_path: Path) -> None:
    backend, cli = _backend(tmp_path)
    assert _error(lambda: backend.end_audit("not-an-audit")).code is ErrorCode.INVALID_ARGUMENT
    assert cli.commands() == []

"""The BM-04 -> BM-05 Harbor compose contract (OCR-BM05-9, root-cause closure BM0708-RC-BM05).

A Harbor compose task is three layers, in this order: Harbor's base ``main`` (built from the
task's Dockerfile), the task overlay ``environment/docker-compose.yaml``, and Boundary's override.
BM-04 reports the base ``main`` build in ``RunPlan.build`` (``BuildSpec.context`` and
``.dockerfile``) next to the overlay (``.compose_file``). BM-05 used to validate and run the overlay
alone, so a task whose overlay gives ``main`` only networks and volumes (Reservation Lab) was refused
as having "neither a build nor a plain image reference". Docker would have been given the same
two files and no build of ``main`` either.

These tests take the **real** ``HarborAdapter`` plan of a copied task tree and push it through
BM-05's production path (``analyse_plan`` and ``DockerBackend`` with the stateful fake engine). No
docker binary is started. They check that:

* the validator analyses exactly the layers docker is given, in docker's order;
* the base layer is generated only from the validated ``BuildSpec``, outside the snapshot, with
  paths that resolve against the pinned project directory to contained inputs;
* every forbidden overlay option is still refused, before any docker call, with the base layer
  present, and the overlay can never replace the approved build of ``main``.

A fake proves command construction and static checks only, never engine behaviour (must-prove 8
and 32 in ``docs/modules/BM-05.md``).
"""

from __future__ import annotations

import hashlib
import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml
from bm05_fake_engine import FakeEngine
from bm05_fakes import backend_cli, compose_subcommand, recorded_resolution, result

from ontral_boundary.adapters.harbor import HarborAdapter, HarborRunPlan
from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import CleanupState, RunKind
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import BuildSpec, PlanOptions, RunContext, RunOptions
from ontral_boundary.contracts.records import ResourceLimits
from ontral_boundary.execution.build import OFFLINE_REASON, build_inputs
from ontral_boundary.execution.compose_override import (
    BaseLayer,
    ComposeProject,
    analyse,
    analyse_plan,
    compose_argv,
    render_base,
    render_override,
    standins,
)
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.lifecycle import RunState
from ontral_boundary.execution.plan import KEEPALIVE_COMMAND, LABEL_EXECUTION, LABEL_INSTANCE, project_name
from ontral_boundary.execution.run import DockerBackend
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.scope import RootScope
from ontral_boundary.workspace.walk import bounded_walk

ROOT = Path(__file__).resolve().parents[2]
RESERVATION_LAB = ROOT / "examples" / "reservation-lab"
BM04_COMPOSE_TASK = ROOT / "tests" / "BM-04" / "fixtures" / "tasks" / "compose"
COMPOSE = "environment/docker-compose.yaml"
AUDIT = "aud_01JCDE3FGHJKMNPQRSTVWXYZ01"
RUN = "run_harbor_contract_1"
EXECUTION = "0123456789abcdef" * 2
INSTANCE = "fedcba9876543210" * 2
PROJECT = project_name(RUN, EXECUTION)
LIMITS = ResourceLimits(cpus="1", memory_mb=512, pids=128, timeout_s=600)
OPTIONS = RunOptions(limits=LIMITS, network="internal")
BASE_IMAGE = "python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"
LAB_OVERLAY: dict[str, Any] = yaml.safe_load((RESERVATION_LAB / COMPOSE).read_text(encoding="utf-8"))


@dataclass(frozen=True)
class Snap:
    path: Path
    environment_id: str = "env_0123456789abcdef"


def _task(
    tmp_path: Path, source: Path = RESERVATION_LAB, *, overlay: Any = None, files: dict[str, str] | None = None
) -> Path:
    """A copy of ``source`` under ``tmp_path`` (the repository's own tree is never written)."""
    root = tmp_path / "snapshot"
    shutil.copytree(source, root)
    for rel, text in (files or {}).items():
        target = root.joinpath(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
    if overlay is not None:
        _write_overlay(root, overlay)
    return root


def _write_overlay(root: Path, overlay: Any) -> None:
    text = overlay if isinstance(overlay, str) else yaml.safe_dump(overlay, sort_keys=False)
    (root / "environment" / "docker-compose.yaml").write_text(text, encoding="utf-8", newline="\n")


def _harbor_plan(root: Path, kind: RunKind = RunKind.REFERENCE, options: PlanOptions | None = None) -> HarborRunPlan:
    """The plan the real HarborAdapter makes for the task tree at ``root`` (describe, then plan)."""
    safe = SafePath.resolve(RootScope.from_settings([root.parent]), str(root))
    adapter = HarborAdapter()
    description = adapter.describe(safe, [entry.as_port_entry() for entry in bounded_walk(safe)])
    plan = adapter.plan(description, kind, options or PlanOptions())
    assert isinstance(plan, HarborRunPlan)
    return plan


def _with_main(**main: Any) -> dict[str, Any]:
    """Reservation Lab's overlay with ``main`` extended (or its keys replaced) by ``main``."""
    overlay: dict[str, Any] = yaml.safe_load(yaml.safe_dump(LAB_OVERLAY))
    overlay["services"]["main"].update(main)
    return overlay


def _digest(root: Path) -> dict[str, str]:
    return {
        p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def _error(call: Any) -> BoundaryError:
    with pytest.raises(BoundaryError) as caught:
        call()
    return caught.value


def _lab_inputs(root: Path, dockerfile: str = "environment/Dockerfile") -> Any:
    return build_inputs(root, "environment", dockerfile)


# --------------------------------------------------------------------------------------------
# The contract: the real HarborAdapter plan through BM-05's production analysis
# --------------------------------------------------------------------------------------------
def test_harbor_reservation_lab_plan_is_analysed_with_its_base_build_overlay_and_override(tmp_path: Path) -> None:
    """OCR-BM05-9: the plan's validated BuildSpec is compose layer 1; the overlay is merged over it."""
    root = _task(tmp_path)
    plan = _harbor_plan(root, RunKind.PROBE, PlanOptions(target_ref="boundary/probes/strip_idempotency.sh"))

    assert plan.build == BuildSpec(context="environment", dockerfile="environment/Dockerfile", compose_file=COMPOSE)
    assert plan.services == ("main",)
    assert [(layer.order, layer.kind) for layer in plan.compose_layers] == [
        (1, "harbor_base"),
        (2, "task_overlay"),
        (3, "boundary_override"),
    ]
    project = analyse_plan(root, plan.build, plan.services)

    inputs = _lab_inputs(root)
    assert project.base == BaseLayer(service="main", context=".", dockerfile="Dockerfile", inputs=inputs)
    assert project.services == ("main",)
    assert dict(project.builds) == {"main": inputs}, "main is built from exactly the approved BuildSpec"
    assert dict(project.images) == {}
    assert project.networks == ("lab",)
    assert project.declared_internal == frozenset({"lab"})
    assert project.volumes == ()
    assert dict(project.external) == {"reservation-data": "reservation-lab-data"}
    assert dict(project.memberships) == {"main": ("lab",)}
    assert project.source == Path(os.path.realpath(root / COMPOSE))
    assert project.directory == Path(os.path.realpath(root / "environment"))
    assert any("compose layer 1" in note and "environment/Dockerfile" in note for note in project.notes)
    assert yaml.safe_load(render_base(project.base)) == {
        "services": {"main": {"build": {"context": ".", "dockerfile": "Dockerfile"}}}
    }


def test_without_the_validated_build_spec_the_overlay_alone_still_fails_closed(tmp_path: Path) -> None:
    """The old overlay-only diagnostic is not forced to pass: without build provenance it refuses."""
    root = _task(tmp_path)
    plan = _harbor_plan(root)
    assert plan.build is not None
    assert plan.build.compose_file is not None

    overlay_only = _error(lambda: analyse(root, COMPOSE, plan.services))
    assert overlay_only.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
    assert "neither a build nor a plain image reference" in overlay_only.detail

    no_base = plan.build.model_copy(update={"dockerfile": None})
    stripped = _error(lambda: analyse_plan(root, no_base, plan.services))
    assert stripped.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
    assert "neither a build nor a plain image reference" in stripped.detail

    missing = plan.build.model_copy(update={"dockerfile": "environment/Dockerfile.absent"})
    assert _error(lambda: analyse_plan(root, missing, plan.services)).code is ErrorCode.INVALID_ARGUMENT

    no_compose = plan.build.model_copy(update={"compose_file": None})
    assert _error(lambda: analyse_plan(root, no_compose, plan.services)).code is ErrorCode.INVALID_ARGUMENT


# --------------------------------------------------------------------------------------------
# Regression matrix: accepted shapes, each planned by the real HarborAdapter
# --------------------------------------------------------------------------------------------
_SIDECAR_ONLY = {
    "services": {"cache": {"image": "redis:7.4", "networks": ["lab"]}},
    "networks": {"lab": {"internal": True}},
}
ACCEPTED: list[tuple[str, Any, dict[str, str], str, tuple[str, ...]]] = [
    ("main-omitted-from-overlay", _SIDECAR_ONLY, {}, "environment/Dockerfile", ("main", "cache")),
    (
        "only-main-explicit-build",
        _with_main(build={"context": ".", "dockerfile": "Dockerfile"}),
        {},
        "environment/Dockerfile",
        ("main",),
    ),
    ("only-main-build-string", _with_main(build="."), {}, "environment/Dockerfile", ("main",)),
    (
        "explicit-alternate-dockerfile",
        _with_main(build={"context": ".", "dockerfile": "Dockerfile.alt"}),
        {"environment/Dockerfile.alt": f"FROM {BASE_IMAGE}\n"},
        "environment/Dockerfile.alt",
        ("main",),
    ),
    (
        "overlay-image-names-the-built-result",
        _with_main(image="reservation-lab:local"),
        {},
        "environment/Dockerfile",
        ("main",),
    ),
]


@pytest.mark.parametrize(
    ("overlay", "files", "dockerfile", "services"),
    [case[1:] for case in ACCEPTED],
    ids=[case[0] for case in ACCEPTED],
)
def test_accepted_harbor_shapes_build_main_from_the_approved_build_spec(
    tmp_path: Path, overlay: Any, files: dict[str, str], dockerfile: str, services: tuple[str, ...]
) -> None:
    root = _task(tmp_path, overlay=overlay, files=files)
    plan = _harbor_plan(root)
    assert plan.build is not None
    assert plan.build.dockerfile == dockerfile
    assert plan.services == services
    project = analyse_plan(root, plan.build, plan.services)
    assert project.services == services, "main first, as in the Harbor topology"
    assert project.base is not None
    assert project.builds["main"] == project.base.inputs == _lab_inputs(root, dockerfile)
    assert "main" not in project.images


def test_a_multi_service_task_keeps_its_legitimately_built_sidecar(tmp_path: Path) -> None:
    root = _task(tmp_path, BM04_COMPOSE_TASK)
    plan = _harbor_plan(root)
    assert plan.build == BuildSpec(context="environment", dockerfile="environment/Dockerfile", compose_file=COMPOSE)
    project = analyse_plan(root, plan.build, plan.services)
    assert project.services == ("main", "api", "db")
    assert set(project.builds) == {"main", "api"}
    assert project.builds["main"] == _lab_inputs(root)
    assert project.builds["api"] == build_inputs(root, "environment/api", "environment/api/Dockerfile")
    assert dict(project.images) == {"db": "postgres:16.4"}
    assert project.ports == ("api",)
    assert project.volumes == ("dbdata",)
    override = yaml.safe_load(
        render_override(
            project,
            project_name=PROJECT,
            labels={"l": "v"},
            image_labels={"i": "v"},
            limits=LIMITS,
            stand_ins=(),
            offline=False,
            reset_ports=True,
        ).replace("!reset", "")
    )
    assert override["services"]["main"]["image"] == f"{PROJECT}-main:boundary"
    assert override["services"]["api"]["image"] == f"{PROJECT}-api:boundary"
    assert override["services"]["db"]["pull_policy"] == "never"
    assert "ports" in override["services"]["api"], "host ports are reset"


# --------------------------------------------------------------------------------------------
# Regression matrix: refusals with the base layer present (the overlay changed after planning)
# --------------------------------------------------------------------------------------------
_UNSUPPORTED = ErrorCode.UNSUPPORTED_CAPABILITY
_MALFORMED = ErrorCode.UNSUPPORTED_ENVIRONMENT
REFUSED: list[tuple[str, Any, dict[str, str], ErrorCode, str]] = [
    (
        "forged-main-dockerfile",
        _with_main(build={"context": ".", "dockerfile": "Dockerfile.evil"}),
        {"environment/Dockerfile.evil": "FROM scratch\n"},
        _UNSUPPORTED,
        "approved build",
    ),
    (
        "forged-main-context",
        _with_main(build={"context": "app"}),
        {"environment/app/Dockerfile": "FROM scratch\n"},
        _UNSUPPORTED,
        "approved build",
    ),
    (
        "inline-main-dockerfile",
        _with_main(build={"dockerfile_inline": "FROM scratch\n"}),
        {},
        _UNSUPPORTED,
        "approved build",
    ),
    ("escaping-main-context", _with_main(build={"context": "../.."}), {}, _UNSUPPORTED, "outside the snapshot"),
    (
        "escaping-main-dockerfile",
        _with_main(build={"context": ".", "dockerfile": "../../outside/Dockerfile"}),
        {},
        _UNSUPPORTED,
        "outside the snapshot",
    ),
    ("remote-main-context", _with_main(build={"context": "https://example.invalid/r.git"}), {}, _UNSUPPORTED, "remote"),
    ("main-build-host-arg", _with_main(build={"context": ".", "args": ["PATH"]}), {}, _UNSUPPORTED, "PATH"),
    ("main-build-ssh", _with_main(build={"context": ".", "ssh": ["default"]}), {}, _UNSUPPORTED, "ssh"),
    ("host-env-interpolation", _with_main(environment={"LEAK": "${PATH}"}), {}, _UNSUPPORTED, "PATH"),
    ("host-env-passthrough", _with_main(environment=["TEMP"]), {}, _UNSUPPORTED, "TEMP"),
    (
        "engine-socket",
        _with_main(volumes=["/var/run/docker.sock:/var/run/docker.sock"]),
        {},
        _UNSUPPORTED,
        "socket",
    ),
    ("host-bind", _with_main(volumes=["./app:/srv/app"]), {}, _UNSUPPORTED, "bind-mounts a host path"),
    (
        "long-bind",
        _with_main(volumes=[{"type": "bind", "source": ".", "target": "/x"}]),
        {},
        _UNSUPPORTED,
        "host paths",
    ),
    ("privileged", _with_main(privileged=True), {}, _UNSUPPORTED, "privileged"),
    ("capabilities", _with_main(cap_add=["SYS_ADMIN"]), {}, _UNSUPPORTED, "capabilities"),
    ("security-opt", _with_main(security_opt=["seccomp=unconfined"]), {}, _UNSUPPORTED, "security"),
    ("host-network", _with_main(network_mode="host"), {}, _UNSUPPORTED, "network mode"),
    ("host-pid", _with_main(pid="host"), {}, _UNSUPPORTED, "process namespace"),
    ("fixed-container-name", _with_main(container_name="lab"), {}, _UNSUPPORTED, "container name"),
    ("reserved-label", _with_main(labels={"ontral.boundary.owner": "x"}), {}, _UNSUPPORTED, "reserved"),
    ("unknown-key", _with_main(x_unknown_key=1), {}, _UNSUPPORTED, "does not verify"),
    (
        "external-network",
        {**_with_main(), "networks": {"lab": {"external": True}}},
        {},
        _UNSUPPORTED,
        "external network",
    ),
    (
        "missing-image-only-sidecar",
        {**_with_main(), "services": {**_with_main()["services"], "cache": {"networks": ["lab"]}}},
        {},
        _MALFORMED,
        "neither a build nor a plain image reference",
    ),
]


@pytest.mark.parametrize(
    ("overlay", "files", "code", "why"), [case[1:] for case in REFUSED], ids=[case[0] for case in REFUSED]
)
def test_forbidden_overlay_content_is_refused_with_the_base_layer_present(
    tmp_path: Path, overlay: Any, files: dict[str, str], code: ErrorCode, why: str
) -> None:
    """Planned from the pristine task, then the overlay is replaced: BM-05 checks on its own."""
    root = _task(tmp_path)
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    plan = _harbor_plan(root)
    assert plan.build is not None
    for rel, text in files.items():
        target = root.joinpath(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    _write_overlay(root, overlay)
    error = _error(lambda: analyse_plan(root, plan.build, plan.services))
    assert error.code is code, error.detail
    assert why.casefold() in error.detail.casefold(), error.detail


def test_host_interpolation_the_adapter_plans_is_still_refused_by_bm05(tmp_path: Path) -> None:
    """Cross-check: BM-04 only notes environment interpolation; BM-05 refuses a host-allowlist name."""
    root = _task(tmp_path, overlay=_with_main(environment={"LEAK": "${PATH}"}))
    plan = _harbor_plan(root)
    assert plan.build is not None
    error = _error(lambda: analyse_plan(root, plan.build, plan.services))
    assert error.code is ErrorCode.UNSUPPORTED_CAPABILITY
    assert "PATH" in error.detail


FORGED_SPECS: list[tuple[str, dict[str, Any], ErrorCode]] = [
    ("escaping-context", {"context": ".."}, ErrorCode.INVALID_ARGUMENT),
    ("absolute-context", {"context": "/environment"}, ErrorCode.INVALID_ARGUMENT),
    ("escaping-dockerfile", {"dockerfile": "../outside/Dockerfile"}, ErrorCode.INVALID_ARGUMENT),
    ("dockerfile-not-a-file", {"dockerfile": "environment/app"}, ErrorCode.INVALID_ARGUMENT),
    ("context-not-a-directory", {"context": "environment/Dockerfile"}, ErrorCode.INVALID_ARGUMENT),
    ("interpolated-context", {"context": "environment/$HOME"}, ErrorCode.UNSUPPORTED_CAPABILITY),
]


@pytest.mark.parametrize(("update", "code"), [c[1:] for c in FORGED_SPECS], ids=[c[0] for c in FORGED_SPECS])
def test_a_forged_build_spec_is_refused(tmp_path: Path, update: dict[str, Any], code: ErrorCode) -> None:
    root = _task(tmp_path)
    plan = _harbor_plan(root)
    assert plan.build is not None
    forged = plan.build.model_copy(update=update)
    assert _error(lambda: analyse_plan(root, forged, plan.services)).code is code


def test_a_symlinked_dockerfile_or_context_escaping_the_snapshot_is_refused(tmp_path: Path) -> None:
    root = _task(tmp_path)
    plan = _harbor_plan(root)
    assert plan.build is not None
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    try:
        (root / "environment" / "Dockerfile.link").symlink_to(outside / "Dockerfile")
        (root / "environment" / "ctx").symlink_to(outside, target_is_directory=True)
    except OSError as exc:  # unprivileged Windows: no symlinks
        pytest.skip(f"symlinks are not available here ({type(exc).__name__})")
    linked = plan.build.model_copy(update={"dockerfile": "environment/Dockerfile.link"})
    assert _error(lambda: analyse_plan(root, linked, plan.services)).code is ErrorCode.SCOPE_VIOLATION
    escaping = plan.build.model_copy(update={"context": "environment/ctx", "dockerfile": "environment/ctx/Dockerfile"})
    assert _error(lambda: analyse_plan(root, escaping, plan.services)).code is ErrorCode.SCOPE_VIOLATION


# --------------------------------------------------------------------------------------------
# The generated layers: order, identities, labels, stand-ins, offline policy
# --------------------------------------------------------------------------------------------
def _lab_project(tmp_path: Path) -> tuple[Path, ComposeProject]:
    root = _task(tmp_path)
    plan = _harbor_plan(root)
    assert plan.build is not None
    return root, analyse_plan(root, plan.build, plan.services)


def test_the_compose_file_order_is_base_overlay_override_and_deterministic(tmp_path: Path) -> None:
    _root, project = _lab_project(tmp_path)
    assert project.base is not None
    first, second = render_base(project.base), render_base(project.base)
    assert first == second
    argv = compose_argv(
        project_name=PROJECT,
        base=tmp_path / "run" / "compose.base.yaml",
        source=project.source,
        override=tmp_path / "run" / "compose.override.yaml",
        directory=project.directory,
        env_file=tmp_path / "run" / "empty.env",
    )
    assert [argv[i + 1] for i, a in enumerate(argv) if a == "--file"] == [
        str(tmp_path / "run" / "compose.base.yaml"),
        str(project.source),
        str(tmp_path / "run" / "compose.override.yaml"),
    ]
    assert argv[argv.index("--project-directory") + 1] == str(project.directory)
    without = compose_argv(
        project_name=PROJECT,
        source=project.source,
        override=tmp_path / "o.yaml",
        directory=project.directory,
        env_file=tmp_path / "e.env",
    )
    assert [without[i + 1] for i, a in enumerate(without) if a == "--file"] == [
        str(project.source),
        str(tmp_path / "o.yaml"),
    ]


def test_the_override_keeps_identities_labels_stand_ins_and_the_offline_policy(tmp_path: Path) -> None:
    _, project = _lab_project(tmp_path)
    labels = {"ontral.boundary.run": RUN, LABEL_EXECUTION: EXECUTION}
    image_labels = {LABEL_INSTANCE: INSTANCE}
    stand_ins = standins(project, audit_id=AUDIT, execution=EXECUTION, instance=INSTANCE, scope="per_run")
    text = render_override(
        project,
        project_name=PROJECT,
        labels=labels,
        image_labels=image_labels,
        limits=LIMITS,
        stand_ins=stand_ins,
        offline=True,
        reset_ports=True,
        keepalive=("main",),
    )
    override = yaml.safe_load(text)
    main = override["services"]["main"]
    assert main["image"] == f"{PROJECT}-main:boundary"
    assert main["build"] == {"labels": image_labels, "network": "none"}, "offline: the base build has no network"
    assert main["labels"] == labels
    assert main["security_opt"] == ["no-new-privileges:true"]
    assert main["cap_drop"] == ["NET_RAW"]
    assert main["privileged"] is False
    assert main["command"] == list(KEEPALIVE_COMMAND)
    assert "pull_policy" not in main, "main is a build service, not an image-only one"
    assert override["networks"] == {"lab": {"internal": True, "name": f"{PROJECT}_lab", "labels": labels}}
    (stand_in,) = stand_ins
    assert override["volumes"] == {"reservation-data": {"external": True, "name": stand_in.name}}
    assert stand_in.name.startswith(f"bnd-ext-{AUDIT.lower()}-reservation-data-r")
    assert "reservation-lab-data" not in text, "the declared external volume is never named"


# --------------------------------------------------------------------------------------------
# End to end through DockerBackend (stateful fake engine; no docker binary is started)
# --------------------------------------------------------------------------------------------
def _backend(tmp_path: Path, cli: FakeEngine | None = None) -> tuple[DockerBackend, FakeEngine]:
    engine = cli if cli is not None else backend_cli()
    config = BackendConfig(work_dir=tmp_path / "work", owner="bnd-test")
    return DockerBackend(config, cli=engine, resolution=recorded_resolution()), engine


def _ctx(*, offline: bool = False) -> RunContext:
    return RunContext(audit_id=AUDIT, run_id=RUN, cancel=CancelToken(), offline=offline)


def _compose_calls(cli: FakeEngine) -> list[tuple[str, ...]]:
    return [c for c in cli.commands() if c[:1] == ("compose",) and "--file" in c]


def test_the_harbor_plan_runs_end_to_end_through_the_backend_without_docker(tmp_path: Path) -> None:
    root = _task(tmp_path)
    plan = _harbor_plan(root)
    before = _digest(root)
    backend, cli = _backend(tmp_path)

    outcome = backend.execute(plan, Snap(root), OPTIONS, _ctx())

    assert outcome.state is RunState.DONE, outcome.notes
    calls = _compose_calls(cli)
    assert [compose_subcommand(c)[:1] for c in calls] == [("build",), ("up",), ("ps",)]
    (project,) = {c[c.index("--project-name") + 1] for c in calls}
    run_dir = tmp_path / "work" / "runs" / project
    layers = [
        (run_dir / "compose.base.yaml").resolve(),
        (root / COMPOSE).resolve(),
        (run_dir / "compose.override.yaml").resolve(),
    ]
    for call in calls:
        assert [Path(call[i + 1]).resolve() for i, a in enumerate(call) if a == "--file"] == layers, (
            "docker gets exactly the layers BM-05 analysed, in Harbor's order"
        )
        assert Path(call[call.index("--project-directory") + 1]).resolve() == (root / "environment").resolve()
    assert yaml.safe_load((run_dir / "compose.base.yaml").read_text(encoding="utf-8")) == {
        "services": {"main": {"build": {"context": ".", "dockerfile": "Dockerfile"}}}
    }
    assert _digest(root) == before, "nothing is written into the environment snapshot"

    tagged = cli.state.find("image", f"{project}-main:boundary")
    assert tagged is not None, "compose build produced main's image under the per-run tag"
    assert [(i.service, i.digest) for i in outcome.receipt.images] == [("main", tagged.id)]
    assert tagged.labels.get(LABEL_INSTANCE) == backend.instance
    assert [(s.declared, s.scope) for s in outcome.receipt.standins] == [("reservation-lab-data", "per_run")]
    assert not any("reservation-lab-data" in arg for c in cli.commands() for arg in c)
    assert [(n.name, n.internal) for n in outcome.receipt.network.networks] == [(f"{project}_lab", True)]
    assert outcome.receipt.cleanup.status is CleanupState.CLEAN, outcome.receipt.cleanup.residual
    assert not cli.objects("container")
    assert not cli.objects("volume"), "the per-run stand-in goes with the run"
    assert any("compose layer 1" in note for note in outcome.notes)


def test_offline_the_base_build_needs_its_local_base_image_and_never_pulls(tmp_path: Path) -> None:
    def inspect(args: tuple[str, ...]) -> Any:
        return result(stderr="No such image", exit_code=1) if args[-1] == BASE_IMAGE else result("sha256:" + "b" * 64)

    root = _task(tmp_path)
    plan = _harbor_plan(root)
    backend, cli = _backend(tmp_path, backend_cli().on(["image", "inspect"], inspect))
    outcome = backend.execute(plan, Snap(root), OPTIONS, _ctx(offline=True))
    assert outcome.unsupported_reason == OFFLINE_REASON
    assert ("image", "inspect", "--format", "{{.Id}}", BASE_IMAGE) in cli.commands()
    assert not any(c[:1] == ("pull",) for c in cli.commands())
    assert not [c for c in _compose_calls(cli) if compose_subcommand(c)[:1] in (("build",), ("up",))]


def test_offline_with_the_base_image_local_builds_main_without_a_network(tmp_path: Path) -> None:
    engine = backend_cli()

    def inspect(args: tuple[str, ...]) -> Any:
        return result("sha256:" + "b" * 64) if args[-1] == BASE_IMAGE else engine._answer(args)

    root = _task(tmp_path)
    plan = _harbor_plan(root)
    backend, cli = _backend(tmp_path, engine.on(["image", "inspect"], inspect))
    outcome = backend.execute(plan, Snap(root), OPTIONS, _ctx(offline=True))
    assert outcome.state is RunState.DONE, outcome.notes
    assert ("image", "inspect", "--format", "{{.Id}}", BASE_IMAGE) in cli.commands()
    (project,) = {c[c.index("--project-name") + 1] for c in _compose_calls(cli)}
    override_file = tmp_path / "work" / "runs" / project / "compose.override.yaml"
    override = yaml.safe_load(override_file.read_text(encoding="utf-8"))
    assert override["services"]["main"]["build"]["network"] == "none"
    assert not any(c[:1] == ("pull",) for c in cli.commands())


@pytest.mark.parametrize(
    "overlay",
    [_with_main(privileged=True), _with_main(build={"context": ".", "dockerfile": "Dockerfile.evil"})],
    ids=["privileged", "forged-main-build"],
)
def test_a_forged_overlay_is_refused_before_any_compose_call(tmp_path: Path, overlay: Any) -> None:
    root = _task(tmp_path)
    plan = _harbor_plan(root)
    (root / "environment" / "Dockerfile.evil").write_text("FROM scratch\n", encoding="utf-8")
    _write_overlay(root, overlay)
    backend, cli = _backend(tmp_path)
    outcome = backend.execute(plan, Snap(root), OPTIONS, _ctx())
    assert outcome.state is RunState.FAILED
    assert _compose_calls(cli) == [], "refused by the static checks: docker compose is never called"
    assert not cli.objects("container")
    assert outcome.receipt.cleanup.status is CleanupState.CLEAN

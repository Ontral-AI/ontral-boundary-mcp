"""Compose projects: static refusal of restricted keys, interpolation, the override and compose runs.

Every docker answer is synthetic (:mod:`bm05_fakes`); nothing here proves what a real engine does
with the override. That is the must-prove-on-engine list in ``docs/modules/BM-05.md``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml
from bm05_fake_engine import FakeEngine
from bm05_fakes import RecordedCli, backend_cli, compose_subcommand, recorded_resolution, result
from jsonschema import Draft202012Validator

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import CleanupState, ReceiptStatus, RunKind
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import BuildSpec, PlannedPhase, RunContext, RunOptions, RunPlan
from ontral_boundary.contracts.records import ResourceLimits
from ontral_boundary.execution.build import OFFLINE_REASON
from ontral_boundary.execution.compose_override import (
    ComposeProject,
    analyse,
    compose_argv,
    render_override,
    resolve_unset,
    standin_name,
    standins,
)
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.lifecycle import RunState
from ontral_boundary.execution.plan import (
    LABEL_AUDIT,
    LABEL_EXECUTION,
    LABEL_INSTANCE,
    LABEL_OWNER,
    LABEL_RUN,
    accept_plan,
    project_name,
)
from ontral_boundary.execution.run import DockerBackend

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / "schemas" / "execution_receipt.schema.json").read_text(encoding="utf-8"))
AUDIT = "aud_01JCDE3FGHJKMNPQRSTVWXYZ01"
RUN = "run_compose_1"
EXECUTION = "0123456789abcdef" * 2
INSTANCE = "fedcba9876543210" * 2
PROJECT = project_name(RUN, EXECUTION)
LIMITS = ResourceLimits(cpus="1.5", memory_mb=512, pids=128, timeout_s=120)
COMPOSE = "environment/docker-compose.yaml"
BASE: dict[str, Any] = {
    "services": {
        "main": {
            "build": {"context": ".", "dockerfile": "Dockerfile"},
            "environment": {"MODE": "${MODE:-test}"},
            "volumes": ["data:/data", "cache:/cache"],
            "networks": ["backend"],
        },
        "db": {"image": "postgres:16", "networks": ["backend"]},
    },
    "volumes": {"data": {"external": True, "name": "reservation-lab-data"}, "cache": {}},
    "networks": {"backend": {}},
}


class _Loader(yaml.SafeLoader):
    pass


_Loader.add_constructor("!reset", lambda loader, node: "!reset")


@dataclass(frozen=True)
class Snap:
    path: Path
    environment_id: str = "env_0123456789abcdef"


def _snapshot(
    tmp_path: Path, document: Any = None, *, raw: str | None = None, files: dict[str, str] | None = None
) -> Snap:
    root = tmp_path / "snapshot"
    env = root / "environment"
    env.mkdir(parents=True, exist_ok=True)
    (env / "Dockerfile").write_text("FROM python:3.12-slim\n", encoding="utf-8")
    text = raw if raw is not None else yaml.safe_dump(BASE if document is None else document, sort_keys=False)
    (env / "docker-compose.yaml").write_text(text, encoding="utf-8")
    for name, content in (files or {}).items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return Snap(root)


def _analyse(tmp_path: Path, document: Any = None, **kwargs: Any) -> ComposeProject:
    return analyse(_snapshot(tmp_path, document, **kwargs).path, COMPOSE, ("main",))


def _with(path: str, value: Any) -> dict[str, Any]:
    """A deep copy of BASE with ``value`` set at the dotted ``path``."""
    document: dict[str, Any] = json.loads(json.dumps(BASE))
    keys = path.split(".")
    node = document
    for key in keys[:-1]:
        node = node.setdefault(key, {})
    node[keys[-1]] = value
    return document


def _error(call: Any) -> BoundaryError:
    with pytest.raises(BoundaryError) as caught:
        call()
    return caught.value


# --------------------------------------------------------------------------------------------
# Interpolation, resolved with every variable unset
# --------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("text", "value", "names"),
    [
        ("plain", "plain", set()),
        ("cost $$5", "cost $5", set()),
        ("$HOME/x", "/x", {"HOME"}),
        ("${A}", "", {"A"}),
        ("${A:-fallback}", "fallback", {"A"}),
        ("${A-fallback}", "fallback", {"A"}),
        ("${A:-${B:-deep}}", "deep", {"A", "B"}),
        ("${A:+set}", "", {"A"}),
        ("${A+set}", "", {"A"}),
    ],
)
def test_interpolation_resolves_as_if_every_variable_were_unset(text: str, value: str, names: set[str]) -> None:
    found: set[str] = set()
    assert resolve_unset(text, found) == value
    assert found == names


@pytest.mark.parametrize("text", ["${A:?required}", "${A?required}", "${A", "$5", "${}", "${A!x}", "trailing $"])
def test_interpolation_that_is_not_static_is_unsupported(text: str) -> None:
    assert _error(lambda: resolve_unset(text, set())).code is ErrorCode.UNSUPPORTED_CAPABILITY


# --------------------------------------------------------------------------------------------
# Static analysis
# --------------------------------------------------------------------------------------------
def test_a_supported_project_is_analysed(tmp_path: Path) -> None:
    project = _analyse(tmp_path, files={"environment/.env": "MODE=prod\n"})
    assert project.services == ("main", "db")
    assert set(project.builds) == {"main"}
    assert project.images == {"db": "postgres:16"}
    assert project.networks == ("backend",)
    assert project.volumes == ("cache",)
    assert project.external == {"data": "reservation-lab-data"}
    assert project.ports == ()
    assert any("MODE" in note for note in project.notes)
    assert any(".env file is not read" in note for note in project.notes)


def test_services_without_networks_join_the_default_network(tmp_path: Path) -> None:
    document = {"services": {"main": {"image": "alpine:3.20"}}, "networks": {"spare": {}}}
    project = _analyse(tmp_path, document)
    assert project.networks == ("spare", "default")
    assert any("still made internal" in note for note in project.notes)


REFUSED: list[tuple[str, Any, str]] = [
    ("services.main.privileged", True, "privileged"),
    ("services.main.cap_add", ["SYS_ADMIN"], "capabilities"),
    ("services.main.devices", ["/dev/kvm"], "devices"),
    ("services.main.gpus", "all", "GPUs"),
    ("services.main.volumes", ["./src:/src"], "bind-mounts"),
    ("services.main.volumes", ["/etc:/host-etc:ro"], "bind-mounts"),
    ("services.main.volumes", ["C:/Users:/u"], "bind-mounts"),
    ("services.main.volumes", ["~/.ssh:/root/.ssh"], "bind-mounts"),
    ("services.main.volumes", [{"type": "bind", "source": "/", "target": "/host"}], "'bind' volume"),
    ("services.main.volumes", ["undeclared:/x"], "undeclared volume"),
    ("services.main.volumes", ["/var/run/docker.sock:/var/run/docker.sock"], "engine socket"),
    ("services.main.network_mode", "host", "network mode"),
    ("services.main.pid", "host", "process namespace"),
    ("services.main.ipc", "host", "IPC"),
    ("services.main.cgroup", "host", "cgroup"),
    ("services.main.uts", "host", "UTS"),
    ("services.main.userns_mode", "host", "user namespace"),
    ("services.main.security_opt", ["seccomp:unconfined"], "security options"),
    ("services.main.sysctls", {"net.ipv4.ip_forward": 1}, "kernel parameters"),
    ("services.main.runtime", "runc", "runtime"),
    ("services.main.container_name", "fixed", "fixes a container name"),
    ("services.main.external_links", ["other:db"], "outside the project"),
    ("services.main.volumes_from", ["db"], "volumes of other"),
    ("services.main.secrets", ["token"], "secrets"),
    ("services.main.extends", {"file": "../common.yml", "service": "x"}, "extends"),
    ("services.main.profiles", ["debug"], "profiles"),
    ("services.main.label_file", "labels.env", "labels from host files"),
    ("services.main.use_api_socket", True, "API socket"),
    ("services.main.extra_hosts", ["host.docker.internal:host-gateway"], "host-gateway"),
    ("services.main.logging", {"driver": "syslog"}, "logging driver"),
    ("services.main.deploy", {"replicas": 3}, "more than one replica"),
    ("services.main.deploy", {"resources": {"reservations": {"devices": [{"capabilities": ["gpu"]}]}}}, "devices"),
    ("services.main.scale", 2, "more than one replica"),
    ("services.main.oom_kill_disable", True, "OOM killer"),
    ("services.main.mystery_key", 1, "does not verify"),
    ("services.main.environment", ["PATH"], "host variable"),
    ("services.main.environment", {"SYSTEMROOT": None}, "host variable"),
    ("services.main.command", "echo ${PATH}", "interpolates PATH"),
    ("services.main.command", "echo ${docker_host:-x}", "interpolates docker_host"),
    ("services.main.env_file", ["../../outside.env"], "outside the snapshot"),
    ("services.main.env_file", ["/etc/environment"], "outside the snapshot"),
    ("services.main.build", {"context": ".", "ssh": ["default"]}, "SSH"),
    ("services.main.build", {"context": ".", "secrets": ["npmrc"]}, "secrets"),
    ("services.main.build", {"context": ".", "additional_contexts": {"x": "/"}}, "contexts outside"),
    ("services.main.build", {"context": ".", "cache_to": ["type=local,dest=/tmp/c"]}, "cache"),
    ("services.main.build", {"context": ".", "network": "host"}, "host or named network"),
    ("services.main.build", {"context": ".", "privileged": True}, "builds privileged"),
    ("services.main.build", {"context": ".", "args": ["PATH"]}, "build arguments"),
    ("services.main.build", "https://github.com/example/repo.git", "remote context"),
    ("services.main.build", "../..", "outside the snapshot"),
    ("services.main.build", {"context": ".", "mystery": 1}, "does not verify"),
    ("networks.backend", {"external": True}, "external network"),
    ("networks.backend", {"driver": "macvlan"}, "network driver"),
    ("networks.backend", {"driver_opts": {"parent": "eth0"}}, "driver options"),
    ("volumes.cache", {"driver_opts": {"type": "none", "o": "bind", "device": "/home"}}, "driver of volume"),
    ("volumes.cache", {"driver": "nfs"}, "driver of volume"),
    ("secrets", {"token": {"file": "./token.txt"}}, "secrets"),
    ("configs", {"cfg": {"file": "./cfg"}}, "configs"),
    ("include", ["other.yaml"], "includes other compose files"),
    ("x-ok", {"fine": True}, ""),
]


@pytest.mark.parametrize(("path", "value", "fragment"), REFUSED)
def test_restricted_compose_content_is_refused_in_the_source_file(
    tmp_path: Path, path: str, value: Any, fragment: str
) -> None:
    """An override cannot delete keys (E-A4 c), so every restricted key in the source is refused."""
    document = _with(path, value)
    if not fragment:
        _analyse(tmp_path, document)  # extension fields are ignored
        return
    error = _error(lambda: _analyse(tmp_path, document))
    assert error.code is ErrorCode.UNSUPPORTED_CAPABILITY, error.detail
    assert fragment.casefold() in error.detail.casefold(), error.detail


@pytest.mark.parametrize(
    ("raw", "code"),
    [
        ("services: !reset {}\n", ErrorCode.UNSUPPORTED_CAPABILITY),
        ("services: [unclosed\n", ErrorCode.UNSUPPORTED_ENVIRONMENT),
        ("- a list\n", ErrorCode.UNSUPPORTED_ENVIRONMENT),
        ("services: {}\n", ErrorCode.UNSUPPORTED_ENVIRONMENT),
        ("services:\n  main:\n    command: x\n", ErrorCode.UNSUPPORTED_ENVIRONMENT),
        ("services:\n  'bad name':\n    image: a\n", ErrorCode.UNSUPPORTED_ENVIRONMENT),
        ("services:\n  main:\n    image: a\n    networks: [nowhere]\n", ErrorCode.UNSUPPORTED_ENVIRONMENT),
    ],
)
def test_malformed_or_tagged_documents_are_refused(tmp_path: Path, raw: str, code: ErrorCode) -> None:
    assert _error(lambda: _analyse(tmp_path, raw=raw)).code is code


def test_alias_bombs_and_oversized_files_are_bounded(tmp_path: Path) -> None:
    lines = ["a0: &a0 [x, x, x, x, x, x, x, x, x, x]"]
    lines += [f"a{i}: &a{i} [*a{i - 1}, *a{i - 1}, *a{i - 1}, *a{i - 1}, *a{i - 1}]" for i in range(1, 12)]
    bomb = "x-bomb:\n" + "\n".join("  " + line for line in lines) + "\nservices:\n  main:\n    image: a\n"
    assert _error(lambda: _analyse(tmp_path, raw=bomb)).code is ErrorCode.INPUT_TOO_LARGE
    big = tmp_path / "big"
    big.mkdir()
    huge = "services:\n  main:\n    image: a\n" + "# " + "x" * (1024 * 1024) + "\n"
    assert _error(lambda: _analyse(big, raw=huge)).code is ErrorCode.INPUT_TOO_LARGE


def test_the_plan_services_must_exist_and_the_compose_file_must_stay_inside(tmp_path: Path) -> None:
    snapshot = _snapshot(tmp_path)
    assert _error(lambda: analyse(snapshot.path, COMPOSE, ("main", "ghost"))).code is ErrorCode.UNSUPPORTED_ENVIRONMENT
    assert _error(lambda: analyse(snapshot.path, "../x.yaml", ("main",))).code is ErrorCode.UNSUPPORTED_CAPABILITY
    assert _error(lambda: analyse(snapshot.path, "missing.yaml", ("main",))).code is ErrorCode.UNSUPPORTED_ENVIRONMENT


def test_env_files_inside_the_snapshot_are_read_and_checked(tmp_path: Path) -> None:
    ok = _with("services.main.env_file", ["app.env", {"path": "absent.env", "required": False}])
    project = _analyse(tmp_path, ok, files={"environment/app.env": "A=1\nB='$literal'\n# c\nexport C=${C:-x}\n"})
    assert any("reads env_file app.env" in note for note in project.notes)
    assert any("optional env_file that is absent" in note for note in project.notes)
    leaky = tmp_path / "leaky"
    leaky.mkdir()
    error = _error(lambda: _analyse(leaky, ok, files={"environment/app.env": "A=${PATH}\n"}))
    assert "interpolates PATH" in error.detail


# --------------------------------------------------------------------------------------------
# Stand-ins and the override
# --------------------------------------------------------------------------------------------
def test_stand_in_names_are_scoped_to_the_audit_and_the_execution_or_the_instance(tmp_path: Path) -> None:
    project = _analyse(tmp_path)
    (shared,) = standins(project, audit_id=AUDIT, execution=EXECUTION, instance=INSTANCE, scope="per_audit")
    (fresh,) = standins(project, audit_id=AUDIT, execution=EXECUTION, instance=INSTANCE, scope="per_run")
    assert shared.name == f"bnd-ext-{AUDIT.lower()}-data-a{INSTANCE[:24]}", "per audit: this instance's only"
    assert fresh.name == f"bnd-ext-{AUDIT.lower()}-data-r{EXECUTION[:24]}", "per run: this execution's only"
    assert (shared.declared, shared.scope, fresh.scope) == ("reservation-lab-data", "per_audit", "per_run")
    assert "reservation-lab-data" not in (shared.name, fresh.name), "the declared volume is never used"
    other = standin_name("aud_01JCDE3FGHJKMNPQRSTVWXYZ02", "data", scope="per_audit", token=INSTANCE)
    assert other != shared.name, "no cross-audit reuse"
    assert standin_name(AUDIT, "data", scope="per_audit", token="1" * 32) != shared.name, "no cross-instance reuse"
    assert standin_name(AUDIT, "data", scope="per_run", token=INSTANCE) != shared.name, "the scopes never meet"
    for bad in (("bad", "data", INSTANCE), (AUDIT, "data", "not-a-token"), (AUDIT, "data", INSTANCE.upper())):
        audit, key, token = bad
        error = _error(lambda: standin_name(audit, key, scope="per_audit", token=token))  # noqa: B023
        assert error.code is ErrorCode.INVALID_ARGUMENT


def _override(project: ComposeProject, **kwargs: Any) -> Any:
    labels = {LABEL_AUDIT: AUDIT, LABEL_RUN: RUN, LABEL_OWNER: "bnd-test"}
    options: dict[str, Any] = {
        "project_name": PROJECT,
        "labels": labels,
        "image_labels": {LABEL_AUDIT: AUDIT, LABEL_OWNER: "bnd-test"},
        "limits": LIMITS,
        "stand_ins": standins(project, audit_id=AUDIT, execution=EXECUTION, instance=INSTANCE, scope="per_audit"),
        "offline": False,
        "reset_ports": False,
    }
    options.update(kwargs)
    text = render_override(project, **options)
    assert "&id" not in text, "no YAML anchors"
    return yaml.load(text, Loader=_Loader)  # noqa: S506 - a SafeLoader subclass that only adds !reset


def test_the_override_adds_hardening_limits_labels_internal_networks_and_stand_ins(tmp_path: Path) -> None:
    override = _override(_analyse(tmp_path))
    main, db = override["services"]["main"], override["services"]["db"]
    for service in (main, db):
        assert service["security_opt"] == ["no-new-privileges:true"]
        assert service["cap_drop"] == ["NET_RAW"]
        assert service["privileged"] is False
        assert (service["mem_limit"], service["memswap_limit"], service["pids_limit"]) == ("512m", "512m", 128)
        assert service["cpus"] == 1.5
        assert service["deploy"]["resources"]["limits"] == {"memory": "512m", "pids": 128, "cpus": 1.5}
        assert service["labels"][LABEL_RUN] == RUN
        assert "ports" not in service
    assert main["image"] == f"{PROJECT}-main:boundary"
    assert main["build"] == {"labels": {LABEL_AUDIT: AUDIT, LABEL_OWNER: "bnd-test"}}
    assert db["pull_policy"] == "never"
    assert override["networks"] == {
        "backend": {"internal": True, "name": f"{PROJECT}_backend", "labels": main["labels"]},
    }
    assert override["volumes"]["cache"] == {"name": f"{PROJECT}_cache", "labels": main["labels"]}
    assert override["volumes"]["data"] == {"external": True, "name": f"bnd-ext-{AUDIT.lower()}-data-a{INSTANCE[:24]}"}


def test_phase_targets_without_a_command_are_kept_alive(tmp_path: Path) -> None:
    override = _override(_analyse(tmp_path), keepalive=("main",))
    assert override["services"]["main"]["command"] == ["sh", "-c", "sleep infinity"]
    assert "command" not in override["services"]["db"], "only phase targets"
    own = _analyse(tmp_path / "own", _with("services.main.command", ["serve"]))
    assert "command" not in _override(own, keepalive=("main",))["services"]["main"], "a service's own command wins"


def test_offline_builds_have_no_network(tmp_path: Path) -> None:
    override = _override(_analyse(tmp_path), offline=True)
    assert override["services"]["main"]["build"]["network"] == "none"


def test_host_ports_need_compose_reset_support(tmp_path: Path) -> None:
    project = _analyse(tmp_path, _with("services.main.ports", ["8080:8080"]))
    assert project.ports == ("main",)
    error = _error(lambda: _override(project))
    assert error.code is ErrorCode.UNSUPPORTED_CAPABILITY
    assert "2.24" in error.detail
    override = _override(project, reset_ports=True)
    assert override["services"]["main"]["ports"] == "!reset"
    assert "ports" not in override["services"]["db"]


def test_the_compose_vector_pins_project_files_and_an_empty_env_file(tmp_path: Path) -> None:
    argv = compose_argv(
        project_name=PROJECT,
        source=tmp_path / "c.yaml",
        override=tmp_path / "o.yaml",
        directory=tmp_path,
        env_file=tmp_path / "empty.env",
    )
    assert argv[:3] == ["compose", "--project-name", PROJECT]
    assert argv[argv.index("--env-file") + 1] == str(tmp_path / "empty.env")
    assert [argv[i + 1] for i, a in enumerate(argv) if a == "--file"] == [
        str(tmp_path / "c.yaml"),
        str(tmp_path / "o.yaml"),
    ]


# --------------------------------------------------------------------------------------------
# Compose runs through the backend (recorded fakes)
# --------------------------------------------------------------------------------------------
def _plan(**fields: Any) -> RunPlan:
    values: dict[str, Any] = {
        "kind": RunKind.REFERENCE,
        "services": ("main", "db"),
        "build": BuildSpec(context="environment", compose_file=COMPOSE),
        "phases": (PlannedPhase(name="agent", service="main", argv=("true",), timeout_s=30),),
        "resources": LIMITS,
        "network_mode": "internal",
    }
    values.update(fields)
    return RunPlan(**values)


OPTIONS = RunOptions(limits=LIMITS, network="internal")


def _backend(tmp_path: Path, cli: FakeEngine | None = None) -> tuple[DockerBackend, FakeEngine]:
    recorded = cli if cli is not None else backend_cli()
    config = BackendConfig(work_dir=tmp_path / "work", owner="bnd-test")
    return DockerBackend(config, cli=recorded, resolution=recorded_resolution()), recorded


def _ctx(*, offline: bool = False, run: str = RUN) -> RunContext:
    return RunContext(audit_id=AUDIT, run_id=run, cancel=CancelToken(), offline=offline)


def _project(cli: RecordedCli) -> str:
    """The token-bearing compose project name the backend chose (``--project-name``)."""
    (name,) = {c[c.index("--project-name") + 1] for c in cli.commands() if c[:2] == ("compose", "--project-name")}
    return name


def _subcommands(cli: RecordedCli) -> list[tuple[str, ...]]:
    return [compose_subcommand(c)[:2] for c in cli.commands() if c[:1] == ("compose",) and "--file" in c]


def test_a_compose_run_builds_starts_execs_and_tears_down_its_project(tmp_path: Path) -> None:
    backend, cli = _backend(tmp_path)
    outcome = backend.execute(_plan(), _snapshot(tmp_path), OPTIONS, _ctx(), standin_scope="per_audit")

    assert outcome.state is RunState.DONE, outcome.notes
    project = _project(cli)
    receipt = outcome.receipt
    assert list(Draft202012Validator(SCHEMA).iter_errors(receipt.model_dump(mode="json"))) == []
    assert receipt.status is ReceiptStatus.DONE
    assert receipt.network.mode == "internal"
    assert [(n.name, n.internal) for n in receipt.network.networks] == [(f"{project}_backend", True)]
    assert receipt.network.published_ports == ()
    assert [(s.declared, s.scope) for s in receipt.standins] == [("reservation-lab-data", "per_audit")]
    main, db = cli.created("container", f"{project}-main-1")[0], cli.created("container", f"{project}-db-1")[0]
    assert [(i.service, i.digest) for i in receipt.images] == [("main", main.image), ("db", db.image)], (
        "images are those docker reports for the running containers"
    )
    assert receipt.cleanup.status is CleanupState.CLEAN

    assert _subcommands(cli) == [("build",), ("up", "--detach"), ("ps", "--all"), ("ps", "--all")], (
        "no compose down: teardown removes the recorded IDs only"
    )
    commands = cli.commands()
    (create,) = [c for c in commands if c[:2] == ("volume", "create")]
    assert create[-1] == f"bnd-ext-{AUDIT.lower()}-data-a{backend.instance[:24]}"
    assert f"{LABEL_RUN}={RUN}" not in create, "a per-audit stand-in outlives the run's teardown"
    assert f"{LABEL_INSTANCE}={backend.instance}" in create
    assert not any("reservation-lab-data" in arg for c in commands for arg in c), "the real volume is never named"
    (agent,) = [c for c in commands if c[:1] == ("exec",)]
    assert agent == ("exec", main.id, "true"), "phases exec into the recorded container ID compose reported"
    removed = {c[-1] for c in commands if c[:1] == ("rm",) or c[1:2] == ("rm",)}
    assert removed == {main.id, db.id, *(o.id for o in cli.created("network", f"{project}_backend"))} | {
        o.id for o in cli.created("volume", f"{project}_cache")
    }, "the containers, the project network and the project volume, each by its recorded ID"
    override = (tmp_path / "work" / "runs" / project / "compose.override.yaml").read_text(encoding="utf-8")
    assert "reservation-lab-data" not in override
    assert f"{LABEL_EXECUTION}:" in override or LABEL_EXECUTION in override
    assert (tmp_path / "work" / "runs" / project / "empty.env").read_text(encoding="utf-8") == ""


def test_a_per_run_stand_in_carries_the_run_and_execution_labels(tmp_path: Path) -> None:
    backend, cli = _backend(tmp_path)
    outcome = backend.execute(_plan(), _snapshot(tmp_path), OPTIONS, _ctx())
    (create,) = [c for c in cli.commands() if c[:2] == ("volume", "create")]
    assert f"{LABEL_RUN}={RUN}" in create
    (execution,) = [a.split("=", 1)[1] for a in create if a.startswith(f"{LABEL_EXECUTION}=")]
    assert create[-1] == f"bnd-ext-{AUDIT.lower()}-data-r{execution[:24]}"
    assert outcome.receipt.cleanup.status is CleanupState.CLEAN
    assert not cli.objects("volume"), "a per-run stand-in goes with its run's teardown"


def test_a_foreign_volume_with_the_stand_in_name_is_never_used(tmp_path: Path) -> None:
    backend, cli = _backend(tmp_path)
    name = f"bnd-ext-{AUDIT.lower()}-data-a{backend.instance[:24]}"
    theirs = cli.plant("volume", name, {"com.example": "theirs"})
    outcome = backend.execute(_plan(), _snapshot(tmp_path), OPTIONS, _ctx(), standin_scope="per_audit")
    assert outcome.state is RunState.FAILED
    assert not any(c[:2] == ("volume", "create") for c in cli.commands())
    assert ("up", "--detach") not in _subcommands(cli)
    assert any("never adopted" in note for note in outcome.notes)
    assert cli.state.find("volume", name) is theirs, "left exactly as it was"
    assert not any(c[:2] == ("volume", "rm") for c in cli.commands())


def test_a_per_audit_stand_in_is_reused_only_from_this_instances_own_record(tmp_path: Path) -> None:
    backend, cli = _backend(tmp_path)
    snapshot = _snapshot(tmp_path)
    first = backend.execute(_plan(), snapshot, OPTIONS, _ctx(), standin_scope="per_audit")
    second = backend.execute(_plan(), snapshot, OPTIONS, _ctx(run="run_compose_2"), standin_scope="per_audit")
    assert (first.state, second.state) == (RunState.DONE, RunState.DONE), second.notes
    assert len([c for c in cli.commands() if c[:2] == ("volume", "create")]) == 1, "created once, then reused"
    (standin,) = [o for o in cli.objects("volume") if o.name.startswith("bnd-ext-")]
    status = backend.end_audit(AUDIT)
    assert status.state is CleanupState.CLEAN, status.residual
    assert standin.id not in cli.ids("volume"), "the audit end removes it, by its recorded identity"


def test_a_missing_compose_plugin_refuses_compose_runs_before_anything_starts(tmp_path: Path) -> None:
    cli = backend_cli().on(
        ["compose", "version"], result(stderr="docker: 'compose' is not a docker command", exit_code=1)
    )
    backend, _ = _backend(tmp_path, cli)
    error = _error(lambda: backend.execute(_plan(), _snapshot(tmp_path), OPTIONS, _ctx()))
    assert error.code is ErrorCode.UNSUPPORTED_CAPABILITY
    assert "compose plugin" in error.detail
    assert not any(c[:1] == ("compose",) and "--file" in c for c in cli.commands())


def test_ports_without_proven_reset_support_fail_the_run_before_it_starts(tmp_path: Path) -> None:
    old = json.dumps({"version": "v2.20.0-fake"})
    cli = backend_cli().on(["compose", "version"], result(old))
    backend, _ = _backend(tmp_path, cli)
    snapshot = _snapshot(tmp_path, _with("services.main.ports", ["8080:8080"]))
    outcome = backend.execute(_plan(), snapshot, OPTIONS, _ctx())
    assert outcome.state is RunState.FAILED
    assert any("2.24" in note for note in outcome.notes)
    assert _subcommands(cli) == [], "nothing was started, so there is no project to take down"


def test_offline_compose_never_pulls_a_missing_image(tmp_path: Path) -> None:
    def inspect(args: tuple[str, ...]) -> Any:
        missing = args[-1] == "postgres:16"
        return result(stderr="No such image", exit_code=1) if missing else result("sha256:" + "b" * 64)

    cli = backend_cli().on(["image", "inspect"], inspect)
    backend, _ = _backend(tmp_path, cli)
    outcome = backend.execute(
        _plan(), _snapshot(tmp_path), RunOptions(limits=LIMITS, network="internal", offline=True), _ctx()
    )
    assert outcome.unsupported_reason == OFFLINE_REASON
    assert not any(c[:1] == ("pull",) for c in cli.commands())
    assert ("up", "--detach") not in _subcommands(cli)


def test_online_compose_pulls_a_missing_image_once_and_observes_its_id(tmp_path: Path) -> None:
    state = {"pulled": False}

    def inspect(args: tuple[str, ...]) -> Any:
        if args[-1] == "postgres:16" and not state["pulled"]:
            return result(stderr="No such image", exit_code=1)
        return result("sha256:" + "b" * 64)

    def pull(args: tuple[str, ...]) -> Any:
        state["pulled"] = True
        return result()

    cli = backend_cli().on(["image", "inspect"], inspect).on(["pull"], pull)
    backend, _ = _backend(tmp_path, cli)
    outcome = backend.execute(_plan(), _snapshot(tmp_path), OPTIONS, _ctx())
    assert outcome.state is RunState.DONE
    assert [c for c in cli.commands() if c[:1] == ("pull",)] == [("pull", "--quiet", "postgres:16")]


def test_a_failed_compose_start_still_removes_what_it_created(tmp_path: Path) -> None:
    cli = backend_cli()

    def compose(args: tuple[str, ...]) -> Any:
        answer = cli._answer(args)
        if compose_subcommand(args)[:1] == ("up",):  # the project half-started, then compose failed
            return result(stderr="Error response from daemon: container exited", exit_code=1)
        return answer

    cli.on(["compose", "--project-name"], compose)
    backend, _ = _backend(tmp_path, cli)
    outcome = backend.execute(_plan(), _snapshot(tmp_path), OPTIONS, _ctx())
    assert outcome.state is RunState.FAILED
    assert outcome.receipt.cleanup.status is CleanupState.CLEAN, outcome.receipt.cleanup.residual
    project = _project(cli)
    assert cli.created("container", f"{project}-main-1"), "the failed up did create containers"
    assert not [
        o for o in cli.state.everything() if o.labels.get(LABEL_INSTANCE) == backend.instance and o.kind != "image"
    ]
    assert ("down", "--volumes") not in _subcommands(cli), "never compose down: recorded IDs only"


def test_an_adapter_plan_subclass_is_accepted_on_its_base_fields() -> None:
    class AdapterPlan(RunPlan):
        adapter_version: str

    plan = AdapterPlan(**_plan().model_dump(), adapter_version="1.0")
    accepted = accept_plan(plan)
    assert type(accepted) is RunPlan
    assert accepted.services == ("main", "db")
    object.__setattr__(plan, "smuggled", "x")
    assert _error(lambda: accept_plan(plan)).code is ErrorCode.INVALID_ARGUMENT

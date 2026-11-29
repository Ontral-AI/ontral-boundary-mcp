"""BM-05 correction pass 1 (review of ``c4d6dc6``): R1 runtime, N1 resolver shadowing, N2 pinned values, N3 ports.

UNIT/FIXTURE tests over the fake engine; never evidence about a real runtime. Names that ``c4d6dc6`` does
not have are imported or used inside the tests, so on that commit each test fails on its own.

* **R1.** Probe-in-netns joins a kernel network namespace. Under a sandboxing runtime (gVisor's
  ``runsc``) the service's network is not there, so a probe would report UNREACHABLE for what it cannot
  see: it must be UNSUPPORTED, and the capability must not be offered.
* **N1.** A by-name probe resolves in the agent's resolver; the environment may not shadow a compose
  service or the canary name with ``extra_hosts``, network aliases or a service named ``boundary-canary``.
* **N2.** The probe self-check pins exact hardening values, not their mere presence.
* **N3.** At most ``MAX_PORTS_PER_HOST`` distinct ports per destination host per run.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml
from bm05_fake_engine import FakeEngine, Obj
from bm05_fakes import info_json, recorded_resolution, result
from bm05_ownership import OWNER, _start

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import RunHandle
from ontral_boundary.execution.compose_override import analyse
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.run import DockerBackend

PROBE_PIN = "python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"
CANARY_PIN = "traefik/whoami@sha256:200689790a0a0ea48ca45992e0450bc26ccab5307375b41c84dfc4f2475937ab"
PROBE = {"probe_image": PROBE_PIN, "probe_provenance": "test fixture pin"}


def _engine(*, runtimes: tuple[str, ...] = ("runc",), default: str = "runc") -> FakeEngine:
    engine = FakeEngine()
    engine.on(["info"], result(info_json(runtimes=runtimes, default=default)))
    engine.state.default_runtime = default or "runc"
    return engine


def _backend(tmp_path: Path, engine: FakeEngine, **config: Any) -> DockerBackend:
    settings = BackendConfig(work_dir=tmp_path / "work", owner=OWNER, **{**PROBE, **config})
    return DockerBackend(settings, cli=engine, resolution=recorded_resolution())


def _creates(engine: FakeEngine) -> list[tuple[str, ...]]:
    return [c for c in engine.commands() if c[:1] == ("create",)]


def _container(engine: FakeEngine, suffix: str) -> Obj:
    (obj,) = [o for o in engine.objects("container") if o.name.endswith(suffix)]
    return obj


def _refused(code: ErrorCode, call: Any) -> BoundaryError:
    with pytest.raises(BoundaryError) as caught:
        call()
    assert caught.value.code is code, caught.value
    return caught.value


def _runtime_limit(limits: tuple[str, ...], runtime: str) -> list[str]:
    return [line for line in limits if line.startswith("probe-in-netns is UNSUPPORTED") and runtime in line]


# --------------------------------------------------------------------------------------------
# R1: the runtime of the namespace a probe joins
# --------------------------------------------------------------------------------------------
def test_a_configured_sandbox_runtime_is_unsupported_and_not_offered(tmp_path: Path) -> None:
    engine = _engine(runtimes=("runc", "runsc"))
    backend = _backend(tmp_path, engine, runtime="runsc")
    report = backend.capability_report()
    assert report.capabilities.runtime == "runsc"
    assert report.probe_in_netns is False
    assert _runtime_limit(report.limits, "runsc"), report.limits
    handle = _start(backend, tmp_path, compose=True)
    engine.state.listeners.add(("db", 5432))
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert probe.status == "UNSUPPORTED"
    assert "runsc" in probe.reason
    assert "kernel-netstack" in probe.reason
    assert _creates(engine) == [], "no probe is started into a namespace it cannot observe"


def test_a_sandbox_daemon_default_runtime_is_unsupported(tmp_path: Path) -> None:
    engine = _engine(runtimes=("runc", "runsc"), default="runsc")
    backend = _backend(tmp_path, engine)
    report = backend.capability_report()
    assert report.default_runtime == "runsc"
    assert report.probe_in_netns is False
    assert _runtime_limit(report.limits, "runsc"), report.limits
    handle = _start(backend, tmp_path, compose=True)
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (probe.status, "runsc" in probe.reason) == ("UNSUPPORTED", True)
    assert _creates(engine) == []


def test_a_target_whose_inspect_shows_a_sandbox_runtime_is_unsupported(tmp_path: Path) -> None:
    engine = _engine()
    backend = _backend(tmp_path, engine)
    assert backend.capability_report().probe_in_netns is True
    handle = _start(backend, tmp_path, compose=True)
    _container(engine, "-main-1").runtime = "runsc"
    engine.state.listeners.add(("main", 80))
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert probe.status == "UNSUPPORTED"
    assert "the target container's runtime is runsc" in probe.reason
    assert _creates(engine) == []
    assert backend.probe_in_netns(handle, "db", "main", 80, 3).status == "REACHABLE", "a runc target still probes"


@pytest.mark.parametrize(("default", "why"), [("kata-runtime", "is kata-runtime"), ("", "is unknown")])
def test_an_unknown_or_unlisted_runtime_is_unsupported(tmp_path: Path, default: str, why: str) -> None:
    engine = _engine(runtimes=("runc", default) if default else ("runc",), default=default)
    backend = _backend(tmp_path, engine)
    report = backend.capability_report()
    assert report.probe_in_netns is False
    assert [line for line in report.limits if line.startswith("probe-in-netns is UNSUPPORTED") and why in line]
    handle = _start(backend, tmp_path, compose=True)
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert probe.status == "UNSUPPORTED"
    assert why in probe.reason
    assert _creates(engine) == []


@pytest.mark.parametrize(("default", "configured"), [("runc", None), ("crun", None), ("runc", "crun")])
def test_kernel_netstack_runtimes_still_probe(tmp_path: Path, default: str, configured: str | None) -> None:
    engine = _engine(runtimes=("runc", "crun"), default=default)
    backend = _backend(tmp_path, engine, **({"runtime": configured} if configured else {}))
    report = backend.capability_report()
    assert report.default_runtime == default
    assert report.probe_in_netns is True
    assert not [line for line in report.limits if line.startswith("probe-in-netns")]
    handle = _start(backend, tmp_path, compose=True)
    engine.state.listeners.add(("db", 5432))
    assert backend.probe_in_netns(handle, "main", "db", 5432, 3).status == "REACHABLE"
    assert len(_creates(engine)) == 1


def test_the_canary_port_check_follows_the_same_runtime_rule(tmp_path: Path) -> None:
    engine = _engine(runtimes=("runc", "runsc"), default="runsc")
    backend = _backend(tmp_path, engine, canary_image=CANARY_PIN, canary_provenance="fixture", canary_port=80)
    handle = _start(backend, tmp_path, compose=True)
    engine.state.listeners.add(("127.0.0.1", 80))
    error = _refused(ErrorCode.UNSUPPORTED_CAPABILITY, lambda: backend.topology.sealed(handle, outside_canary=True))
    assert "could not be verified" in error.detail
    assert "runsc" in error.detail
    assert _creates(engine) == []
    assert not [o for o in engine.objects("container") if o.name.endswith("-canary")], "the canary was removed"


# --------------------------------------------------------------------------------------------
# Cancellation of the canary port verification
# --------------------------------------------------------------------------------------------
def _sealing(tmp_path: Path) -> tuple[DockerBackend, FakeEngine, RunHandle]:
    engine = _engine()
    backend = _backend(tmp_path, engine, canary_image=CANARY_PIN, canary_provenance="fixture", canary_port=80)
    return backend, engine, _start(backend, tmp_path, compose=True)


def test_a_cancelled_seal_creates_nothing(tmp_path: Path) -> None:
    backend, engine, handle = _sealing(tmp_path)
    token = CancelToken()
    token.cancel("test")
    before = len(engine.calls)
    _refused(ErrorCode.AUDIT_CANCELLED, lambda: backend.topology.sealed(handle, outside_canary=True, cancel=token))
    assert len(engine.calls) == before


def test_a_seal_cancelled_during_the_canary_port_check_removes_the_canary(tmp_path: Path) -> None:
    backend, engine, handle = _sealing(tmp_path)
    token = CancelToken()

    def cancelled(args: tuple[str, ...]) -> Any:
        token.cancel("test: cancel during the canary port check")
        return result(cancelled=True)

    engine.on(["start", "--attach"], cancelled)
    _refused(ErrorCode.AUDIT_CANCELLED, lambda: backend.sealed(handle, True, token))
    assert not [o for o in engine.objects("container") if o.name.endswith(("-canary", "-probe1"))]
    assert not [o for o in engine.objects("network") if o.name.endswith("_bnd-outside")]
    assert not [c for c in engine.commands() if c[:2] == ("network", "connect")]


# --------------------------------------------------------------------------------------------
# N1: resolver shadowing is refused at compose validation
# --------------------------------------------------------------------------------------------
COMPOSE = "environment/docker-compose.yaml"
BASE: dict[str, Any] = {
    "services": {
        "main": {"image": "alpine:3.20", "networks": ["backend"]},
        "db": {"image": "postgres:16", "networks": ["backend"]},
    },
    "networks": {"backend": {}},
}


@dataclass(frozen=True)
class _Snap:
    path: Path


def _document(path: str, value: Any) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(json.dumps(BASE))
    node = document
    keys = path.split(".")
    for key in keys[:-1]:
        node = node.setdefault(key, {})
    node[keys[-1]] = value
    return document


def _analyse(tmp_path: Path, document: dict[str, Any]) -> Any:
    env = tmp_path / "snapshot" / "environment"
    env.mkdir(parents=True, exist_ok=True)
    (env / "docker-compose.yaml").write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return analyse(tmp_path / "snapshot", COMPOSE, ("main",))


SHADOWING = {
    "a service named boundary-canary": (
        _document("services.boundary-canary", {"image": "alpine:3.20", "networks": ["backend"]}),
        "reserved for Boundary's sealed canary",
    ),
    "a service named BOUNDARY-CANARY": (
        _document("services.BOUNDARY-CANARY", {"image": "alpine:3.20", "networks": ["backend"]}),
        "reserved for Boundary's sealed canary",
    ),
    "a network alias boundary-canary": (
        _document("services.db.networks", {"backend": {"aliases": ["boundary-canary"]}}),
        "network alias 'boundary-canary'",
    ),
    "a network alias naming another service": (
        _document("services.db.networks", {"backend": {"aliases": ["main"]}}),
        "network alias 'main'",
    ),
    "extra_hosts shadowing a service (list, colon)": (
        _document("services.main.extra_hosts", ["db:10.0.0.9"]),
        "maps 'db' in extra_hosts",
    ),
    "extra_hosts shadowing a service (list, equals)": (
        _document("services.main.extra_hosts", ["DB=10.0.0.9"]),
        "maps 'DB' in extra_hosts",
    ),
    "extra_hosts shadowing a service (mapping)": (
        _document("services.main.extra_hosts", {"db": "10.0.0.9"}),
        "maps 'db' in extra_hosts",
    ),
    "extra_hosts shadowing the canary": (
        _document("services.main.extra_hosts", ["boundary-canary:127.0.0.1"]),
        "maps 'boundary-canary' in extra_hosts",
    ),
    "extra_hosts shadowing its own service name": (
        _document("services.db.extra_hosts", ["db:127.0.0.1"]),
        "maps 'db' in extra_hosts",
    ),
}


@pytest.mark.parametrize("case", sorted(SHADOWING))
def test_resolver_shadowing_is_refused_at_compose_validation(tmp_path: Path, case: str) -> None:
    document, why = SHADOWING[case]
    error = _refused(ErrorCode.UNSUPPORTED_CAPABILITY, lambda: _analyse(tmp_path, document))
    assert why in error.detail, error.detail


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("services.main.extra_hosts", ["registry.example:10.0.0.9"]),
        ("services.main.extra_hosts", {"other.example": "10.0.0.9"}),
        ("services.db.networks", {"backend": {"aliases": ["database", "db"]}}),
    ],
)
def test_names_that_shadow_nothing_are_still_accepted(tmp_path: Path, path: str, value: Any) -> None:
    project = _analyse(tmp_path, _document(path, value))
    assert project.services == ("main", "db")


# --------------------------------------------------------------------------------------------
# N2: the probe self-check pins exact values
# --------------------------------------------------------------------------------------------
TARGET = "b" * 64


def _options() -> list[str]:
    return [
        "create",
        "--rm",
        "--name",
        "bnd-x-0123456789abcdef01234567-probe1",
        "--network",
        f"container:{TARGET}",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        "65534:65534",
        "--pids-limit",
        "16",
        "--memory",
        "64m",
        "--memory-swap",
        "64m",
        "--label",
        "ontral.boundary.run=run_x",
        "--entrypoint",
        "python3",
    ]


def _set(option: str, value: str) -> list[str]:
    options = _options()
    options[options.index(option) + 1] = value
    return options


UNPINNED = {
    "user 00:00": ("--user", "00:00"),
    "user +0": ("--user", "+0"),
    "user 1000:1000": ("--user", "1000:1000"),
    "pids-limit 0": ("--pids-limit", "0"),
    "pids-limit 100000": ("--pids-limit", "100000"),
    "memory 64g": ("--memory", "64g"),
    "memory-swap 64g": ("--memory-swap", "64g"),
    "memory-swap -1 form": ("--memory-swap", "0"),
    "a name with a slash": ("--name", "bnd-x/../probe1"),
    "a name that is not a probe": ("--name", "bnd-x-0123456789abcdef01234567-main-1"),
    "a name outside the project scheme": ("--name", "someone-probe1"),
}


@pytest.mark.parametrize("case", sorted(UNPINNED))
def test_the_probe_self_check_pins_exact_hardening_values(case: str) -> None:
    from ontral_boundary.execution.netns import check_probe_options

    check_probe_options(_options(), target=TARGET)
    option, value = UNPINNED[case]
    _refused(ErrorCode.INTERNAL_ERROR, lambda: check_probe_options(_set(option, value), target=TARGET))


# --------------------------------------------------------------------------------------------
# N3: distinct ports per destination host
# --------------------------------------------------------------------------------------------
def test_distinct_ports_per_destination_are_bounded(tmp_path: Path) -> None:
    from ontral_boundary.execution.netns import MAX_PORTS_PER_HOST

    engine = _engine()
    backend = _backend(tmp_path, engine)
    handle = _start(backend, tmp_path, compose=True)
    for port in range(1, MAX_PORTS_PER_HOST + 1):
        backend.probe_in_netns(handle, "main", "db", port, 1)
    before = len(engine.calls)
    error = _refused(
        ErrorCode.BUDGET_EXHAUSTED, lambda: backend.probe_in_netns(handle, "main", "db", MAX_PORTS_PER_HOST + 1, 1)
    )
    assert "distinct ports" in error.detail
    assert len(engine.calls) == before, "refused before any docker call"
    assert backend.probe_in_netns(handle, "db", "db", 1, 1).status != "UNSUPPORTED", "a probed port may be repeated"
    assert backend.probe_in_netns(handle, "db", "main", 1, 1).status == "UNREACHABLE", "another host has its own cap"

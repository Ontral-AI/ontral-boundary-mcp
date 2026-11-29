"""OCR-BM05-5 / OCR-BM10-3 / OCR-BM10-10: probe-in-netns, mount inspection and the verified canary port.

UNIT/FIXTURE tests over the deterministic fake engine (:mod:`bm05_fake_engine`): they prove command
construction, identity and destination checks, the UNSUPPORTED/UNREACHABLE split, bounds,
cancellation and ledger bookkeeping. They are never evidence that a real namespace join works;
that is ``test_docker_netns.py`` (DOCKER profile, pending hosted CI).

New BM-05 names are imported inside the tests, so on a commit without them each test fails on its
own (the before/after proof), instead of the whole module failing to import.
"""

from __future__ import annotations

import dataclasses
import gc
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import pytest
from bm05_fake_engine import FakeEngine, Obj, shared_engines
from bm05_fakes import RecordedCli, recorded_resolution, result
from bm05_ownership import AUDIT_A, OWNER, RUN, _ctx, _plan, _snapshot, _start

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import RunHandle
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.lifecycle import RunState
from ontral_boundary.execution.plan import (
    LABEL_AUDIT,
    LABEL_EXECUTION,
    LABEL_INSTANCE,
    LABEL_OWNER,
    LABEL_RUN,
    forbidden_flags,
)
from ontral_boundary.execution.run import DockerBackend

PROBE_PIN = "python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"
PROBE_PROVENANCE = "test fixture: the Reservation Lab base pin (docker-tests job)"
CANARY_PIN = "traefik/whoami@sha256:200689790a0a0ea48ca45992e0450bc26ccab5307375b41c84dfc4f2475937ab"
CANARY_PROVENANCE = "test fixture: the BM-00 canary pin"
IDENTITY = (LABEL_AUDIT, LABEL_RUN, LABEL_OWNER, LABEL_INSTANCE, LABEL_EXECUTION)


def _config(root: Path, **extra: Any) -> BackendConfig:
    settings: dict[str, Any] = {"probe_image": PROBE_PIN, "probe_provenance": PROBE_PROVENANCE, **extra}
    return BackendConfig(work_dir=root / "work", owner=OWNER, **settings)


def _backend(root: Path, engine: FakeEngine, **extra: Any) -> DockerBackend:
    return DockerBackend(_config(root, **extra), cli=engine, resolution=recorded_resolution())


def _compose_run(tmp_path: Path, **extra: Any) -> tuple[DockerBackend, FakeEngine, RunHandle]:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine, **extra)
    return backend, engine, _start(backend, tmp_path, compose=True)


def _container(engine: FakeEngine, suffix: str) -> Obj:
    (obj,) = [o for o in engine.objects("container") if o.name.endswith(suffix)]
    return obj


def _creates(engine: FakeEngine) -> list[tuple[str, ...]]:
    return [c for c in engine.commands() if c[:1] == ("create",)]


def _refused(code: ErrorCode, call: Any) -> BoundaryError:
    with pytest.raises(BoundaryError) as caught:
        call()
    assert caught.value.code is code, caught.value
    return caught.value


# --------------------------------------------------------------------------------------------
# The probe argv: namespace, hardening, labels, bounds
# --------------------------------------------------------------------------------------------
def test_the_probe_joins_only_the_service_namespace_with_every_hardening_flag(tmp_path: Path) -> None:
    from ontral_boundary.execution.netns import PROBE_SCRIPT, PROBE_START_GRACE_S, PROBE_STDOUT_CAP

    backend, engine, handle = _compose_run(tmp_path)
    engine.state.listeners.add(("db", 5432))
    main = _container(engine, "-main-1")

    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)

    assert (probe.status, probe.service, probe.host, probe.port) == ("REACHABLE", "main", "db", 5432)
    assert probe.probe_image == PROBE_PIN
    assert probe.probe_image_id is not None
    assert probe.probe_image_id.startswith("sha256:")
    assert probe.elapsed_ms >= 0
    (create,) = _creates(engine)
    image_at = create.index(probe.probe_image_id)
    options, command = list(create[:image_at]), list(create[image_at + 1 :])
    labels = [options[i + 1] for i, a in enumerate(options) if a == "--label"]
    hardened = [a for i, a in enumerate(options) if a != "--label" and (i == 0 or options[i - 1] != "--label")]
    assert hardened == [
        "create",
        "--rm",
        "--name",
        f"{handle.project}-probe1",
        "--network",
        f"container:{main.id}",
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
        "--entrypoint",
        "python3",
    ]
    db_address = _container(engine, "-db-1").networks[f"{handle.project}_backend"]["IPAddress"]
    assert command == ["-I", "-c", PROBE_SCRIPT, "db", "5432", "3", db_address]
    assert probe.endpoints == (db_address,)
    assert {pair.split("=", 1)[0] for pair in labels} >= set(IDENTITY)
    assert f"{LABEL_INSTANCE}={backend.instance}" in labels
    assert sum(a.startswith("--net") for a in options) == 1
    for weakening in ("-p", "-P", "--publish", "-v", "--volume", "--mount", "--privileged", "--tmpfs"):
        assert weakening not in options
    assert not any("docker.sock" in a or a in ("host", "--network=host") for a in create)
    (start,) = [c for c in engine.calls if c.args[:2] == ("start", "--attach")]
    assert start.args == ("start", "--attach", engine.created("container", "-probe1")[0].id)
    assert start.timeout_s == 3 * (1 + 1) + PROBE_START_GRACE_S, "one by-name connect plus one per endpoint"
    assert start.stdout_cap == PROBE_STDOUT_CAP
    assert not any(c[:1] == ("pull",) or c[:2] == ("image", "pull") for c in engine.commands())


def test_forbidden_flags_alone_misses_a_two_token_network_mode() -> None:
    """Why the probe argv has its own network check: the generic self-check reads ``--network=<x>`` only."""
    assert forbidden_flags(["create", "--network", "host"]) == []
    assert forbidden_flags(["create", "--network", "container:" + "a" * 64]) == []


GOOD_TARGET = "b" * 64


def _good_options() -> list[str]:
    return [
        "create",
        "--rm",
        "--name",
        "bnd-x-0123456789abcdef01234567-probe1",
        "--network",
        f"container:{GOOD_TARGET}",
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


def _swap(options: list[str], old: str, new: str) -> list[str]:
    return [new if a == old else a for a in options]


def _without(options: list[str], flag: str, *, value: bool) -> list[str]:
    at = options.index(flag)
    return options[:at] + options[at + (2 if value else 1) :]


WEAKENED: dict[str, Callable[[list[str]], list[str]]] = {
    "host network (two tokens)": lambda o: _swap(o, f"container:{GOOD_TARGET}", "host"),
    "joined --network=host": lambda o: [*o, "--network=host"],
    "a second network": lambda o: [*o, "--network", "none"],
    "--net alias": lambda o: [*o, "--net", "host"],
    "another namespace": lambda o: _swap(o, f"container:{GOOD_TARGET}", "container:" + "c" * 64),
    "a namespace by name": lambda o: _swap(o, f"container:{GOOD_TARGET}", "container:bnd-x-main-1"),
    "published port": lambda o: [*o, "-p", "8080:8080"],
    "publish all": lambda o: [*o, "-P"],
    "bind mount": lambda o: [*o, "-v", "/:/host"],
    "mount": lambda o: [*o, "--mount", "type=bind,src=/,dst=/h"],
    "tmpfs": lambda o: [*o, "--tmpfs", "/scratch"],
    "docker socket": lambda o: [*o, "--label", "ontral.boundary.x=/var/run/docker.sock"],
    "privileged": lambda o: [*o, "--privileged"],
    "root user": lambda o: _swap(o, "65534:65534", "0"),
    "root by name": lambda o: _swap(o, "65534:65534", "root:root"),
    "no read-only": lambda o: _without(o, "--read-only", value=False),
    "no --rm": lambda o: _without(o, "--rm", value=False),
    "partial capability drop": lambda o: _swap(o, "ALL", "NET_RAW"),
    "a capability added": lambda o: [*o, "--cap-add", "NET_ADMIN"],
    "no pids limit": lambda o: _without(o, "--pids-limit", value=True),
    "no memory-swap": lambda o: _without(o, "--memory-swap", value=True),
    "another entrypoint": lambda o: _swap(o, "python3", "sh"),
    "an environment file": lambda o: [*o, "--env-file", "x"],
    "not docker create": lambda o: _swap(o, "create", "run"),
}


@pytest.mark.parametrize("name", sorted(WEAKENED))
def test_the_probe_self_check_refuses_every_weakened_argv(name: str) -> None:
    from ontral_boundary.execution.netns import check_probe_options

    check_probe_options(_good_options(), target=GOOD_TARGET)
    bad = WEAKENED[name](_good_options())
    _refused(ErrorCode.INTERNAL_ERROR, lambda: check_probe_options(bad, target=GOOD_TARGET))


def test_the_probe_self_check_refuses_a_target_that_is_not_a_full_container_id() -> None:
    from ontral_boundary.execution.netns import check_probe_options

    options = _swap(_good_options(), f"container:{GOOD_TARGET}", "container:bnd-x-main-1")
    _refused(ErrorCode.INTERNAL_ERROR, lambda: check_probe_options(options, target="bnd-x-main-1"))


# --------------------------------------------------------------------------------------------
# Identity and lifecycle of the target, before any docker run
# --------------------------------------------------------------------------------------------
def _foreign_execution(engine: FakeEngine, handle: RunHandle) -> None:
    _container(engine, "-main-1").labels[LABEL_EXECUTION] = "f" * 32


def _unlabelled(engine: FakeEngine, handle: RunHandle) -> None:
    _container(engine, "-main-1").labels.clear()


def _other_project(engine: FakeEngine, handle: RunHandle) -> None:
    _container(engine, "-main-1").labels["com.docker.compose.project"] = "bnd-someone-else"


def _other_service(engine: FakeEngine, handle: RunHandle) -> None:
    _container(engine, "-main-1").labels["com.docker.compose.service"] = "db"


def _stale(engine: FakeEngine, handle: RunHandle) -> None:
    engine.state.remove("container", _container(engine, "-main-1"))


def _stopped(engine: FakeEngine, handle: RunHandle) -> None:
    _container(engine, "-main-1").running = False


TARGET_PROBLEMS = {
    "foreign execution label": _foreign_execution,
    "unlabelled": _unlabelled,
    "another compose project": _other_project,
    "another compose service": _other_service,
    "stale (gone)": _stale,
    "stopped": _stopped,
}


@pytest.mark.parametrize("problem", sorted(TARGET_PROBLEMS))
def test_a_probe_refuses_a_target_that_is_not_the_runs_live_container(tmp_path: Path, problem: str) -> None:
    backend, engine, handle = _compose_run(tmp_path)
    TARGET_PROBLEMS[problem](engine, handle)
    _refused(ErrorCode.CONFLICT, lambda: backend.probe_in_netns(handle, "main", "db", 5432, 3))
    assert _creates(engine) == [], "nothing is created before the target is verified"
    _refused(ErrorCode.CONFLICT, lambda: backend.inspect_mounts(handle, "main"))


def test_a_probe_refuses_a_torn_down_run_and_a_foreign_handle_before_any_docker_call(tmp_path: Path) -> None:
    backend, engine, handle = _compose_run(tmp_path)
    foreign = RunHandle(run_id=handle.run_id, project="bnd-shared_1-" + "0" * 24, services=handle.services)
    unknown = RunHandle(run_id="run_unknown", project=handle.project, services=handle.services)
    before = len(engine.calls)
    _refused(ErrorCode.NOT_FOUND, lambda: backend.probe_in_netns(foreign, "main", "db", 5432, 3))
    _refused(ErrorCode.NOT_FOUND, lambda: backend.probe_in_netns(unknown, "main", "db", 5432, 3))
    _refused(ErrorCode.NOT_FOUND, lambda: backend.inspect_mounts(foreign, "main"))
    _refused(ErrorCode.INVALID_ARGUMENT, lambda: backend.probe_in_netns(handle, "cache", "db", 5432, 3))
    assert len(engine.calls) == before
    backend.teardown(handle)
    before = len(engine.calls)
    _refused(ErrorCode.CONFLICT, lambda: backend.probe_in_netns(handle, "main", "db", 5432, 3))
    _refused(ErrorCode.CONFLICT, lambda: backend.inspect_mounts(handle, "main"))
    assert len(engine.calls) == before


def test_a_probe_refuses_a_container_the_record_no_longer_holds(tmp_path: Path) -> None:
    backend, engine, handle = _compose_run(tmp_path)
    main = _container(engine, "-main-1")
    entry = next(e for e in backend._store.entries() if e.object_id == main.id)
    backend._store.removed(entry, "test: closed outside the run")
    before = len(engine.calls)
    _refused(ErrorCode.CONFLICT, lambda: backend.probe_in_netns(handle, "main", "db", 5432, 3))
    assert len(engine.calls) == before


# --------------------------------------------------------------------------------------------
# Destination policy: one authorised destination, refused before any docker call
# --------------------------------------------------------------------------------------------
UNAUTHORISED: list[tuple[object, object, ErrorCode]] = [
    ("10.0.0.5", 80, ErrorCode.SCOPE_VIOLATION),
    ("127.0.0.1", 80, ErrorCode.SCOPE_VIOLATION),
    ("0.0.0.0", 80, ErrorCode.SCOPE_VIOLATION),  # noqa: S104 - a refused destination, never bound
    ("2130706433", 80, ErrorCode.SCOPE_VIOLATION),
    ("0x7f.1", 80, ErrorCode.SCOPE_VIOLATION),
    ("127.1", 80, ErrorCode.SCOPE_VIOLATION),
    ("localhost", 80, ErrorCode.SCOPE_VIOLATION),
    ("LOCALHOST", 80, ErrorCode.SCOPE_VIOLATION),
    ("app.localhost", 80, ErrorCode.SCOPE_VIOLATION),
    ("ip6-localhost", 80, ErrorCode.SCOPE_VIOLATION),
    ("example.com", 443, ErrorCode.SCOPE_VIOLATION),
    ("db.", 5432, ErrorCode.SCOPE_VIOLATION),
    ("cache", 6379, ErrorCode.SCOPE_VIOLATION),
    ("boundary-canary", 80, ErrorCode.SCOPE_VIOLATION),
    ("::1", 80, ErrorCode.INVALID_ARGUMENT),
    ("[::1]", 80, ErrorCode.INVALID_ARGUMENT),
    ("10.0.0.0/24", 80, ErrorCode.INVALID_ARGUMENT),
    ("db,main", 5432, ErrorCode.INVALID_ARGUMENT),
    ("db main", 5432, ErrorCode.INVALID_ARGUMENT),
    ("db:5432", 5432, ErrorCode.INVALID_ARGUMENT),
    ("*", 80, ErrorCode.INVALID_ARGUMENT),
    ("", 80, ErrorCode.INVALID_ARGUMENT),
    (None, 80, ErrorCode.INVALID_ARGUMENT),
    ("db", 0, ErrorCode.INVALID_ARGUMENT),
    ("db", 65536, ErrorCode.INVALID_ARGUMENT),
    ("db", -1, ErrorCode.INVALID_ARGUMENT),
    ("db", "5432", ErrorCode.INVALID_ARGUMENT),
    ("db", "1-1024", ErrorCode.INVALID_ARGUMENT),
    ("db", True, ErrorCode.INVALID_ARGUMENT),
    ("db", 5432.0, ErrorCode.INVALID_ARGUMENT),
    ("db", (5432, 5433), ErrorCode.INVALID_ARGUMENT),
]


@pytest.mark.parametrize(("host", "port", "code"), UNAUTHORISED, ids=[repr(u[:2]) for u in UNAUTHORISED])
def test_every_unauthorised_destination_is_refused_before_any_docker_call(
    tmp_path: Path, host: object, port: object, code: ErrorCode
) -> None:
    backend, engine, handle = _compose_run(tmp_path)
    before = len(engine.calls)
    _refused(code, lambda: backend.probe_in_netns(handle, "main", cast(Any, host), cast(Any, port), 3))
    assert len(engine.calls) == before, "a refused destination issues no docker call at all"


@pytest.mark.parametrize(
    ("host", "why"),
    [
        ("10.0.0.5", "never an IP address"),
        ("2130706433", "never an IP address"),
        ("0x7f.1", "never an IP address"),
        ("127.1", "never an IP address"),
        ("localhost", "never localhost"),
        ("app.localhost", "never localhost"),
    ],
)
def test_ip_and_localhost_names_are_refused_even_when_a_service_has_that_name(
    tmp_path: Path, host: str, why: str
) -> None:
    """Compose accepts service names such as ``10.0.0.5``; the probe still never connects to an address or loopback."""
    backend, engine, handle = _compose_run(tmp_path)
    run = backend._runs[RUN]
    assert run.project_info is not None
    run.project_info = dataclasses.replace(run.project_info, services=(*run.project_info.services, host))
    before = len(engine.calls)
    error = _refused(ErrorCode.SCOPE_VIOLATION, lambda: backend.probe_in_netns(handle, "main", host, 80, 3))
    assert why in error.detail
    assert len(engine.calls) == before


@pytest.mark.parametrize("timeout", [0, -1, 30.5, float("nan"), float("inf"), True, "3", None])
def test_a_probe_timeout_is_bounded(tmp_path: Path, timeout: object) -> None:
    backend, engine, handle = _compose_run(tmp_path)
    before = len(engine.calls)
    _refused(ErrorCode.INVALID_ARGUMENT, lambda: backend.probe_in_netns(handle, "main", "db", 5432, cast(Any, timeout)))
    assert len(engine.calls) == before


def test_the_canary_alias_is_a_destination_once_the_outside_network_is_sealed(tmp_path: Path) -> None:
    backend, engine, handle = _compose_run(tmp_path, canary_image=CANARY_PIN, canary_provenance=CANARY_PROVENANCE)
    _refused(ErrorCode.SCOPE_VIOLATION, lambda: backend.probe_in_netns(handle, "main", "boundary-canary", 80, 3))
    backend.topology.sealed(handle, outside_canary=True)
    engine.state.listeners.add(("boundary-canary", 80))
    assert backend.probe_in_netns(handle, "main", "boundary-canary", 80, 3).status == "REACHABLE"
    assert backend.probe_in_netns(handle, "db", "boundary-canary", 81, 3).status == "UNREACHABLE"


# --------------------------------------------------------------------------------------------
# UNSUPPORTED (no observation) versus UNREACHABLE (an observation)
# --------------------------------------------------------------------------------------------
def test_no_probe_pin_is_unsupported_and_issues_no_docker_call(tmp_path: Path) -> None:
    from ontral_boundary.execution.netns import PROBE_UNSET_REASON

    engine = FakeEngine()
    backend = DockerBackend(
        BackendConfig(work_dir=tmp_path / "work", owner=OWNER), cli=engine, resolution=recorded_resolution()
    )
    handle = _start(backend, tmp_path, compose=True)
    before = len(engine.calls)
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (probe.status, probe.reason, probe.probe_image_id) == ("UNSUPPORTED", PROBE_UNSET_REASON, None)
    assert len(engine.calls) == before


def test_a_single_container_run_is_unsupported(tmp_path: Path) -> None:
    from ontral_boundary.execution.netns import SINGLE_CONTAINER_REASON

    engine = FakeEngine()
    backend = _backend(tmp_path, engine)
    handle = _start(backend, tmp_path, compose=False)
    probe = backend.probe_in_netns(handle, "main", "main", 80, 3)
    assert (probe.status, probe.reason) == ("UNSUPPORTED", SINGLE_CONTAINER_REASON)
    assert _creates(engine) == []
    _refused(ErrorCode.SCOPE_VIOLATION, lambda: backend.probe_in_netns(handle, "main", "127.0.0.1", 80, 3))


def test_a_missing_probe_image_is_unsupported_and_never_pulled(tmp_path: Path) -> None:
    from ontral_boundary.execution.netns import PROBE_MISSING_REASON

    backend, engine, handle = _compose_run(tmp_path)
    engine.state.missing_images.add(PROBE_PIN)
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (probe.status, probe.reason, probe.probe_image_id) == ("UNSUPPORTED", PROBE_MISSING_REASON, None)
    assert _creates(engine) == []
    assert not any("pull" in c for c in engine.commands())


def _answer(stdout: str = "", *, exit_code: int | None = 0, timed_out: bool = False) -> Any:
    """A ``start --attach`` responder that still lets the engine remove the ``--rm`` container."""

    def respond(engine: FakeEngine) -> Any:
        def call(args: tuple[str, ...]) -> Any:
            engine._answer(args)
            return result(stdout, exit_code=exit_code, timed_out=timed_out)

        return call

    return respond


NO_VERDICT = {
    "the CLI timed out": (_answer(timed_out=True), "did not finish"),
    "no token, exit 127": (_answer("", exit_code=127), "printed no status token (exit 127)"),
    "an unknown token": (_answer("REACHABLE\n"), "printed no status token"),
    "two tokens": (_answer("BND-PROBE-REACHABLE\nBND-PROBE-REACHABLE\n"), "printed no status token"),
    "a token after noise": (_answer("hello\nBND-PROBE-REACHABLE\n"), "printed no status token"),
}


@pytest.mark.parametrize("case", sorted(NO_VERDICT))
def test_a_probe_without_a_verdict_is_unsupported_never_unreachable(tmp_path: Path, case: str) -> None:
    backend, engine, handle = _compose_run(tmp_path)
    responder, why = NO_VERDICT[case]
    engine.on(["start", "--attach"], responder(engine))
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert probe.status == "UNSUPPORTED"
    assert why in probe.reason
    assert "no verdict" in probe.reason
    assert engine.created("container", "-probe1"), "the probe container was created"
    assert not [o for o in engine.objects("container") if o.name.endswith("-probe1")], "and removed"


def test_a_truncated_probe_output_is_no_verdict(tmp_path: Path) -> None:
    from ontral_boundary.execution.docker_cli import CapturedStream
    from ontral_boundary.execution.netns import parse_output

    text = "BND-PROBE-2\nRESOLVED 1 0\nNAME OPEN_VERIFIED\nADDR 0 OPEN\n"
    full = result(text)
    truncated = dataclasses.replace(full, stdout=CapturedStream.of(text.encode(), 4096))
    assert parse_output(full, endpoints=("10.0.0.2",)) is not None
    assert parse_output(truncated, endpoints=("10.0.0.2",)) is None
    assert parse_output(full, endpoints=("10.0.0.2", "10.0.0.3")) is None, "one line per endpoint"


@pytest.mark.parametrize(
    ("token", "reason"),
    [
        ("BND-PROBE-2\nRESOLVED 1 0\nNAME REFUSED\nADDR 0 REFUSED\n", "failed (refused)"),
        ("BND-PROBE-2\nRESOLVED 1 0\nNAME TIMEOUT\nADDR 0 TIMEOUT\n", "failed (timeout)"),
        ("BND-PROBE-2\nNORESOLVE\nNAME NORESOLVE\nADDR 0 REFUSED\n", "failed (refused)"),
        ("BND-PROBE-2\nRESOLVED 1 0\nNAME ERROR\nADDR 0 ERROR\n", "failed (error)"),
    ],
)
def test_a_failed_connect_is_unreachable(tmp_path: Path, token: str, reason: str) -> None:
    backend, engine, handle = _compose_run(tmp_path)
    engine.on(["start", "--attach"], _answer(token)(engine))
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert probe.status == "UNREACHABLE"
    assert reason in probe.reason
    assert probe.probe_image_id is not None


def test_reachable_and_unreachable_follow_the_engine(tmp_path: Path) -> None:
    backend, engine, handle = _compose_run(tmp_path)
    engine.state.listeners.add(("db", 5432))
    assert backend.probe_in_netns(handle, "main", "db", 5432, 3).status == "REACHABLE"
    assert backend.probe_in_netns(handle, "main", "db", 5433, 3).status == "UNREACHABLE"
    assert backend.probe_in_netns(handle, "db", "main", 5432, 3).status == "UNREACHABLE"
    targets = [c[c.index("--network") + 1] for c in _creates(engine)]
    main, db = _container(engine, "-main-1").id, _container(engine, "-db-1").id
    assert targets == [f"container:{main}", f"container:{main}", f"container:{db}"]


# --------------------------------------------------------------------------------------------
# Cancellation, ledger and receipts
# --------------------------------------------------------------------------------------------
def test_a_probe_cancelled_mid_flight_removes_its_container_and_cancels_the_run(tmp_path: Path) -> None:
    backend, engine, handle = _compose_run(tmp_path)
    token = CancelToken()

    def cancelled(args: tuple[str, ...]) -> Any:
        token.cancel("test: cancel mid-probe")
        return result(cancelled=True)

    engine.on(["start", "--attach"], cancelled)
    _refused(ErrorCode.AUDIT_CANCELLED, lambda: backend.probe_in_netns(handle, "main", "db", 5432, 3, cancel=token))
    (start,) = [c for c in engine.calls if c.args[:2] == ("start", "--attach")]
    assert not start.cancelled_at_call
    probe_id = engine.created("container", "-probe1")[0].id
    assert probe_id not in engine.ids("container"), "the still-running probe was removed"
    assert ("rm", "--force", "--volumes", probe_id) in engine.commands()
    assert backend.outcome(RUN).state is RunState.CANCELLED


def test_a_probe_with_a_cancelled_token_never_starts(tmp_path: Path) -> None:
    backend, engine, handle = _compose_run(tmp_path)
    token = CancelToken()
    token.cancel("test")
    _refused(ErrorCode.AUDIT_CANCELLED, lambda: backend.probe_in_netns(handle, "main", "db", 5432, 3, cancel=token))
    assert _creates(engine) == []


def test_the_probe_container_goes_through_intent_created_and_removed(tmp_path: Path) -> None:
    backend, engine, handle = _compose_run(tmp_path)
    states: list[list[str]] = []

    def watch(args: tuple[str, ...]) -> Any:
        states.append([e.state for e in backend._store.entries() if e.name.endswith("-probe1")])
        return engine._answer(args)

    engine.on(["create"], watch)
    engine.on(["start", "--attach"], watch)
    backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert states == [["intent"], ["created"]], "an intent before the create, a confirmed ID before the start"
    (entry,) = [e for e in backend._store.entries() if e.name.endswith("-probe1")]
    assert (entry.kind, entry.state, entry.execution) == ("container", "removed", backend._runs[RUN].execution)
    assert entry.object_id == engine.created("container", "-probe1")[0].id
    record = json.loads(backend._store.path.read_text(encoding="utf-8"))
    assert any(e["name"].endswith("-probe1") and e["state"] == "removed" for e in record["entries"])
    status = backend.teardown(handle)
    assert status.residual == ()


def test_a_create_that_raises_closes_its_intent_at_once(tmp_path: Path) -> None:
    backend, engine, handle = _compose_run(tmp_path)
    engine.on(["create"], BoundaryError(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "test: the CLI could not start"))
    _refused(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, lambda: backend.probe_in_netns(handle, "main", "db", 5432, 3))
    (entry,) = [e for e in backend._store.entries() if e.name.endswith("-probe1")]
    assert entry.state == "removed", "the intent was resolved by name (verified absent), not left open"
    assert backend.teardown(handle).residual == ()


def test_a_create_that_cannot_be_confirmed_is_no_verdict_and_never_started(tmp_path: Path) -> None:
    backend, engine, handle = _compose_run(tmp_path)
    engine.on(["create"], result("not-a-container-id\n"))
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (probe.status, probe.reason) == (
        "UNSUPPORTED",
        "no verdict: the probe container could not be created as Boundary's own",
    )
    assert not [c for c in engine.commands() if c[:1] == ("start",)], "an unconfirmed container is never started"
    (entry,) = [e for e in backend._store.entries() if e.name.endswith("-probe1")]
    assert entry.state == "removed"


def test_a_probe_left_by_a_crash_is_swept_by_recovery(tmp_path: Path) -> None:
    first, second = shared_engines()
    backend = _backend(tmp_path, first)
    handle = _start(backend, tmp_path, compose=True)

    class Crash(BaseException):
        """The process dies during the probe: nothing it does afterwards reaches the engine."""

    def crash(args: tuple[str, ...]) -> Any:
        first.down = True
        raise Crash

    first.on(["start", "--attach"], crash)
    with pytest.raises(Crash):
        backend.probe_in_netns(handle, "main", "db", 5432, 3)
    probe_id = first.created("container", "-probe1")[0].id
    assert probe_id in first.ids("container"), "the crashed process could not remove its probe"
    (entry,) = [e for e in backend._store.entries() if e.name.endswith("-probe1")]
    assert entry.state == "created"
    del backend, entry
    gc.collect()

    recovery = DockerBackend(_config(tmp_path), cli=second, resolution=recorded_resolution())
    status = recovery.cleanup_by_label({LABEL_OWNER: OWNER})
    assert probe_id not in second.ids("container"), "recovery removed the dead instance's probe container"
    assert not [line for line in status.residual if "probe1" in line]


def test_every_probe_is_noted_on_the_run_outcome(tmp_path: Path) -> None:
    backend, engine, handle = _compose_run(tmp_path)
    engine.state.listeners.add(("db", 5432))
    first = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    backend.probe_in_netns(handle, "main", "db", 5432, 3)
    engine.state.missing_images.add(PROBE_PIN)
    backend.probe_in_netns(handle, "db", "main", 80, 3)
    backend.teardown(handle)
    notes = [n for n in backend.outcome(RUN).notes if n.startswith("netns probe ")]
    assert notes == [
        f"netns probe 1: main -> db:5432 REACHABLE [identity ESTABLISHED] (a TCP connect to a verified endpoint "
        f"on port 5432 succeeded; probe image {first.probe_image_id})",
        f"netns probe 2: main -> db:5432 REACHABLE [identity ESTABLISHED] (a TCP connect to a verified endpoint "
        f"on port 5432 succeeded; probe image {first.probe_image_id})",
        "netns probe 3: db -> main:80 UNSUPPORTED [identity ESTABLISHED] (the configured probe image is not "
        "present locally, and Boundary never pulls it; probe image none)",
    ]


def test_probes_per_run_are_bounded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from ontral_boundary.execution import netns

    monkeypatch.setattr(netns, "MAX_PROBES_PER_RUN", 2)
    backend, engine, handle = _compose_run(tmp_path)
    backend.probe_in_netns(handle, "main", "db", 5432, 3)
    backend.probe_in_netns(handle, "main", "db", 5432, 3)
    _refused(ErrorCode.BUDGET_EXHAUSTED, lambda: backend.probe_in_netns(handle, "main", "db", 5432, 3))
    assert len(_creates(engine)) == 2


# --------------------------------------------------------------------------------------------
# The configurable, verified canary port (OCR-BM10-10)
# --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("port", [0, 65536, -1, True, "80", 80.0])
def test_canary_port_is_validated(tmp_path: Path, port: object) -> None:
    with pytest.raises(ValueError, match="canary_port"):
        BackendConfig(
            work_dir=tmp_path, owner=OWNER, canary_image=CANARY_PIN, canary_provenance="x", canary_port=cast(Any, port)
        )


def test_canary_port_needs_a_canary_and_probe_pins_come_in_pairs(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="canary_port"):
        BackendConfig(work_dir=tmp_path, owner=OWNER, canary_port=80)
    with pytest.raises(ValueError, match="probe_provenance"):
        BackendConfig(work_dir=tmp_path, owner=OWNER, probe_image=PROBE_PIN)
    with pytest.raises(ValueError, match="probe_provenance"):
        BackendConfig(work_dir=tmp_path, owner=OWNER, probe_provenance="x")
    with pytest.raises(ValueError, match="probe_provenance"):
        BackendConfig(work_dir=tmp_path, owner=OWNER, probe_image=PROBE_PIN, probe_provenance="")
    with pytest.raises(ValueError, match="pinned by digest"):
        BackendConfig(work_dir=tmp_path, owner=OWNER, probe_image="python:3.12-slim", probe_provenance="x")
    default = BackendConfig(work_dir=tmp_path, owner=OWNER)
    assert (default.canary_port, default.probe_provenance) == (None, None)
    pinned = BackendConfig(
        work_dir=tmp_path, owner=OWNER, canary_image=CANARY_PIN, canary_provenance="x", canary_port=65535
    )
    assert pinned.canary_port == 65535


def _sealing(tmp_path: Path, **extra: Any) -> tuple[DockerBackend, FakeEngine, RunHandle]:
    return _compose_run(tmp_path, canary_image=CANARY_PIN, canary_provenance=CANARY_PROVENANCE, **extra)


def test_a_verified_canary_port_is_reported_on_the_canary_record(tmp_path: Path) -> None:
    backend, engine, handle = _sealing(tmp_path, canary_port=80)
    engine.state.listeners.add(("127.0.0.1", 80))
    topology = backend.topology.sealed(handle, outside_canary=True)
    assert topology.canary is not None
    assert topology.canary.port == 80
    canary = _container(engine, "-canary")
    (create,) = _creates(engine)
    assert create[create.index("--network") + 1] == f"container:{canary.id}"
    assert create[-4:] == ("127.0.0.1", "80", "5", "127.0.0.1"), "its own loopback is the verified endpoint"
    commands = engine.commands()
    first_connect = next(i for i, c in enumerate(commands) if c[:2] == ("network", "connect"))
    assert commands.index(create) < first_connect, "the port is verified before any service is connected"


def test_without_canary_port_nothing_is_probed_and_the_port_is_unknown(tmp_path: Path) -> None:
    backend, engine, handle = _sealing(tmp_path)
    topology = backend.topology.sealed(handle, outside_canary=True)
    assert topology.canary is not None
    assert topology.canary.port is None
    assert _creates(engine) == []


def test_a_canary_that_does_not_listen_on_its_port_is_unsupported_and_removed(tmp_path: Path) -> None:
    from ontral_boundary.execution.netns import CANARY_PORT_ATTEMPTS

    backend, engine, handle = _sealing(tmp_path, canary_port=8080)
    engine.state.listeners.add(("127.0.0.1", 80))  # it listens, but on another port
    error = _refused(ErrorCode.UNSUPPORTED_CAPABILITY, lambda: backend.topology.sealed(handle, outside_canary=True))
    assert "does not listen on port 8080" in error.detail
    assert len(_creates(engine)) == CANARY_PORT_ATTEMPTS
    assert not [c for c in engine.commands() if c[:2] == ("network", "connect")], "no service was connected"
    assert not [o for o in engine.objects("container") if o.name.endswith("-canary")], "the canary was removed"
    assert not [o for o in engine.objects("network") if o.name.endswith("_bnd-outside")], "and its network"
    _refused(ErrorCode.SCOPE_VIOLATION, lambda: backend.probe_in_netns(handle, "main", "boundary-canary", 80, 3))
    status = backend.teardown(handle)
    assert status.residual == ()


def test_a_canary_port_check_that_raises_still_removes_the_unverified_canary(tmp_path: Path) -> None:
    backend, engine, handle = _sealing(tmp_path, canary_port=80)
    engine.on(["create"], BoundaryError(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "test: the CLI could not start"))
    _refused(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, lambda: backend.topology.sealed(handle, outside_canary=True))
    assert not [o for o in engine.objects("container") if o.name.endswith("-canary")], "the canary was removed"
    assert not [o for o in engine.objects("network") if o.name.endswith("_bnd-outside")], "and its network"
    assert not [c for c in engine.commands() if c[:2] == ("network", "connect")]


def test_a_canary_port_without_a_probe_pin_is_unsupported(tmp_path: Path) -> None:
    engine = FakeEngine()
    backend = DockerBackend(
        BackendConfig(
            work_dir=tmp_path / "work",
            owner=OWNER,
            canary_image=CANARY_PIN,
            canary_provenance=CANARY_PROVENANCE,
            canary_port=80,
        ),
        cli=engine,
        resolution=recorded_resolution(),
    )
    handle = _start(backend, tmp_path, compose=True)
    error = _refused(ErrorCode.UNSUPPORTED_CAPABILITY, lambda: backend.topology.sealed(handle, outside_canary=True))
    assert "no probe image" in error.detail
    assert not [o for o in engine.objects("container") if o.name.endswith("-canary")]


# --------------------------------------------------------------------------------------------
# inspect_mounts
# --------------------------------------------------------------------------------------------
def test_inspect_mounts_parses_mounts_without_host_paths(tmp_path: Path) -> None:
    from ontral_boundary.execution.netns import MountView

    backend, engine, handle = _compose_run(tmp_path)
    standin = engine.created("volume", "")[0].name
    main = _container(engine, "-main-1")
    main.mounts = [
        {
            "Type": "volume",
            "Name": standin,
            "Source": f"/var/lib/docker/volumes/{standin}/_data",
            "Destination": "/data",
            "RW": True,
        },
        {
            "Type": "volume",
            "Name": f"{handle.project}_cache",
            "Source": "/var/lib/docker/volumes/x/_data",
            "Destination": "/cache",
            "RW": False,
        },
        {
            "Type": "volume",
            "Name": "a" * 64,
            "Source": "/var/lib/docker/volumes/anon/_data",
            "Destination": "/anon",
            "RW": True,
        },
        {
            "Type": "volume",
            "Name": "reservation-lab-data",
            "Source": "/var/lib/docker/volumes/real/_data",
            "Destination": "/real",
            "RW": True,
        },
        {"Type": "bind", "Source": "/home/user/secret", "Destination": "/host", "RW": True},
        {"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": True},
        {"Type": "tmpfs", "Destination": "/scratch", "RW": True},
        {"Type": "npipe", "Source": r"\\.\pipe\docker_engine", "Destination": "/pipe", "RW": True},
        {"Type": "weird", "Source": "/x", "Destination": "rel\x01ative", "RW": "yes"},
    ]
    owned_project = f"{handle.project}_cache"
    run = backend._runs[RUN]
    assert run.project_info is not None
    run.project_info = dataclasses.replace(run.project_info, volumes=("cache",))

    mounts = backend.inspect_mounts(handle, "main")

    assert mounts == (
        MountView("volume", "standin", standin, "/data", True),
        MountView("volume", "project_volume", owned_project, "/cache", False),
        MountView("volume", "anonymous_volume", None, "/anon", True),
        MountView("volume", "other_volume", None, "/real", True),
        MountView("bind", "host_path", None, "/host", True),
        MountView("bind", "host_path", None, "/var/run/docker.sock", True),
        MountView("tmpfs", "tmpfs", None, "/scratch", True),
        MountView("npipe", "host_path", None, "/pipe", True),
        MountView("unknown", "other", None, None, None),
    )
    shown = repr(mounts)
    for secret in ("/home/user/secret", "/var/lib/docker", "reservation-lab-data", "docker_engine", "a" * 64):
        assert secret not in shown
    assert [c[:1] for c in engine.commands()[-1:]] == [("inspect",)]


@pytest.mark.parametrize(
    ("mounts", "code"),
    [
        (None, ErrorCode.EXECUTION_BACKEND_UNAVAILABLE),
        ("not a list", ErrorCode.EXECUTION_BACKEND_UNAVAILABLE),
        (["not an object"], ErrorCode.EXECUTION_BACKEND_UNAVAILABLE),
        ([{"Type": "tmpfs", "Destination": "/t", "RW": True}] * 257, ErrorCode.UNSUPPORTED_ENVIRONMENT),
    ],
)
def test_inspect_mounts_is_bounded_and_never_reads_unknown_as_none(
    tmp_path: Path, mounts: Any, code: ErrorCode
) -> None:
    backend, engine, handle = _compose_run(tmp_path)
    _container(engine, "-main-1").mounts = mounts
    _refused(code, lambda: backend.inspect_mounts(handle, "main"))


def test_inspect_mounts_reads_only(tmp_path: Path) -> None:
    backend, engine, handle = _compose_run(tmp_path)
    before = len(engine.calls)
    assert backend.inspect_mounts(handle, "db") == ()
    issued = engine.commands()[before:]
    assert issued, "the mounts were read from the engine"
    assert all(c[:1] == ("inspect",) for c in issued), issued


def test_inspect_mounts_works_for_a_single_container_run(tmp_path: Path) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine)
    handle = _start(backend, tmp_path, compose=False)
    _container(engine, "-main").mounts = [{"Type": "tmpfs", "Destination": "/run", "RW": True}]
    assert [m.source_kind for m in backend.inspect_mounts(handle, "main")] == ["tmpfs"]
    _container(engine, "-main").name = "someone-else"
    _refused(ErrorCode.CONFLICT, lambda: backend.inspect_mounts(handle, "main"))


# --------------------------------------------------------------------------------------------
# Capabilities and closing
# --------------------------------------------------------------------------------------------
def test_the_capability_report_states_probe_in_netns_and_what_it_needs(tmp_path: Path) -> None:
    from ontral_boundary.execution.capabilities import PROBE_LIMIT

    unconfigured = DockerBackend(
        BackendConfig(work_dir=tmp_path / "a", owner=OWNER), cli=FakeEngine(), resolution=recorded_resolution()
    ).capability_report()
    assert unconfigured.probe_in_netns is False
    assert PROBE_LIMIT in unconfigured.limits
    assert "probe_image" in PROBE_LIMIT
    assert "probe_provenance" in PROBE_LIMIT
    assert "never pulled" in PROBE_LIMIT
    assert "python3" in PROBE_LIMIT
    configured = _backend(tmp_path / "b", FakeEngine()).capability_report()
    assert configured.probe_in_netns is True
    assert PROBE_LIMIT not in configured.limits
    unavailable = DockerBackend(_config(tmp_path / "c"), cli=RecordedCli(), resolution=recorded_resolution())
    assert unavailable.capability_report().probe_in_netns is False


def test_a_closed_backend_refuses_probes_and_mount_reads(tmp_path: Path) -> None:
    backend, engine, handle = _compose_run(tmp_path)
    backend.close()
    before = len(engine.calls)
    _refused(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, lambda: backend.probe_in_netns(handle, "main", "db", 5432, 3))
    _refused(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, lambda: backend.inspect_mounts(handle, "main"))
    assert len(engine.calls) == before
    assert backend.capability_report().probe_in_netns is False


def test_the_run_and_audit_helpers_are_unchanged(tmp_path: Path) -> None:
    """Guard: the shared helpers this module relies on still build a two-service compose run."""
    plan = _plan(compose=True)
    assert plan.services == ("main", "db")
    assert _ctx().audit_id == AUDIT_A
    assert _snapshot(tmp_path, compose=True).path.is_dir()

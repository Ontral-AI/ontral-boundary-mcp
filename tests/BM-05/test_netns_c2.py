"""BM-05 correction pass 2 (FU-BM05-1): identity-aware probing, static resolver refusals, FU-BM05-2.

UNIT/FIXTURE tests over the fake engine, which models name resolution, per-container addresses and
listeners synthetically; none of this is evidence about a real resolver. The architect's ruling: a
negative probe outcome supports isolation only when the destination's identity is established, so a
name-only probe cannot be UNREACHABLE. New names are imported inside the tests, so on ``df86fe2``
each test fails on its own (controls, which pass on both, say so).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

import pytest
import yaml
from bm05_fake_engine import FakeEngine, Obj
from bm05_fakes import info_json, recorded_resolution, result
from bm05_ownership import OWNER, RUN, _start

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import BuildSpec, RunHandle
from ontral_boundary.execution.compose_override import analyse, analyse_plan
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.plan import LABEL_EXECUTION
from ontral_boundary.execution.run import DockerBackend

PROBE_PIN = "python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"
CANARY_PIN = "traefik/whoami@sha256:200689790a0a0ea48ca45992e0450bc26ccab5307375b41c84dfc4f2475937ab"
FIXTURE_COMMIT = "02d0e82ad7e7575951a85d2d9f73629f7e77952a"
UNVERIFIED = "10.99.0.9"


def _engine(*, runtimes: tuple[str, ...] = ("runc",), default: str = "runc") -> FakeEngine:
    engine = FakeEngine()
    engine.on(["info"], result(info_json(runtimes=runtimes, default=default)))
    engine.state.default_runtime = default
    return engine


def _backend(tmp_path: Path, engine: FakeEngine, **config: Any) -> DockerBackend:
    settings = BackendConfig(
        work_dir=tmp_path / "work", owner=OWNER, probe_image=PROBE_PIN, probe_provenance="fixture", **config
    )
    return DockerBackend(settings, cli=engine, resolution=recorded_resolution())


def _run(tmp_path: Path, **config: Any) -> tuple[DockerBackend, FakeEngine, RunHandle]:
    engine = _engine()
    backend = _backend(tmp_path, engine, **config)
    return backend, engine, _start(backend, tmp_path, compose=True)


def _container(engine: FakeEngine, suffix: str) -> Obj:
    (obj,) = [o for o in engine.objects("container") if o.name.endswith(suffix)]
    return obj


def _address(engine: FakeEngine, suffix: str, network: str) -> str:
    return _container(engine, suffix).networks[network]["IPAddress"]


def _creates(engine: FakeEngine) -> list[tuple[str, ...]]:
    return [c for c in engine.commands() if c[:1] == ("create",)]


def _refused(code: ErrorCode, call: Any) -> BoundaryError:
    with pytest.raises(BoundaryError) as caught:
        call()
    assert caught.value.code is code, caught.value
    return caught.value


# --------------------------------------------------------------------------------------------
# Destination identity and the result contract
# --------------------------------------------------------------------------------------------
def test_a_matching_name_is_established_and_carries_its_verified_endpoints(tmp_path: Path) -> None:
    backend, engine, handle = _run(tmp_path)
    engine.state.listeners.add(("db", 5432))
    db = _address(engine, "-db-1", f"{handle.project}_backend")
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (probe.status, probe.identity, probe.identity_problem) == ("REACHABLE", "ESTABLISHED", None)
    assert probe.endpoints == (db,)
    assert [(r.address, r.result) for r in probe.by_address] == [(db, "OPEN")]
    assert (probe.by_name, probe.resolved_verified, probe.resolved_unverified) == ("OPEN_VERIFIED", 1, 0)
    (create,) = _creates(engine)
    assert create[-1] == db, "the verified endpoint is Boundary data appended to the fixed program's argv"


def test_a_run_time_hosts_change_is_disclosed_and_the_address_still_decides(tmp_path: Path) -> None:
    backend, engine, handle = _run(tmp_path)
    engine.state.listeners.add(("db", 5432))
    engine.state.resolve["db"] = [UNVERIFIED]  # the agent rewrote its /etc/hosts at run time
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (probe.status, probe.identity) == ("REACHABLE", "SHADOWED")
    assert (probe.resolved_verified, probe.resolved_unverified, probe.by_name) == (0, 1, "REFUSED")
    assert "shadowed" in probe.reason
    assert UNVERIFIED not in probe.reason, "an agent-controlled address is never echoed"


def test_a_shadowed_name_that_reaches_elsewhere_is_not_destination_reachable(tmp_path: Path) -> None:
    backend, engine, handle = _run(tmp_path)
    engine.state.resolve["db"] = [UNVERIFIED]
    engine.state.listeners.add((UNVERIFIED, 5432))  # something else answers on the shadowed name
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (probe.status, probe.identity, probe.by_name) == ("UNREACHABLE", "SHADOWED", "OPEN_UNVERIFIED")
    assert [r.result for r in probe.by_address] == ["REFUSED"]
    assert "not the destination" in probe.reason


def test_a_failing_name_never_decides_alone(tmp_path: Path) -> None:
    backend, engine, handle = _run(tmp_path)
    engine.state.listeners.add(("db", 5432))
    engine.state.resolve["db"] = []  # the name does not resolve in the agent's view
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (probe.status, probe.identity, probe.by_name) == ("REACHABLE", "ESTABLISHED", "NORESOLVE")
    assert (probe.resolved_verified, probe.resolved_unverified) == (None, None)


def test_a_mixed_resolution_is_shadowed_even_when_reachable(tmp_path: Path) -> None:
    backend, engine, handle = _run(tmp_path)
    engine.state.listeners.add(("db", 5432))
    db = _address(engine, "-db-1", f"{handle.project}_backend")
    engine.state.resolve["db"] = [db, UNVERIFIED]
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (probe.status, probe.identity, probe.resolved_verified, probe.resolved_unverified) == (
        "REACHABLE",
        "SHADOWED",
        1,
        1,
    )


def _observation(verified: int | None, unverified: int | None, name: str, *addresses: str) -> Any:
    from ontral_boundary.execution.netns import EndpointResult, Observation

    results = tuple(EndpointResult(f"10.0.0.{i + 2}", a) for i, a in enumerate(addresses))  # type: ignore[arg-type]
    return Observation(verified, unverified, name, results)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("observation", "status", "identity"),
    [
        (("1", "0", "REFUSED", "OPEN"), "REACHABLE", "ESTABLISHED"),
        (("1", "0", "REFUSED", "REFUSED", "OPEN"), "REACHABLE", "ESTABLISHED"),
        (("1", "0", "OPEN_VERIFIED", "REFUSED"), "REACHABLE", "ESTABLISHED"),
        (("1", "1", "OPEN_VERIFIED", "REFUSED"), "REACHABLE", "SHADOWED"),  # a verified handshake (pass 3, B1)
        (("0", "1", "OPEN_UNVERIFIED", "TIMEOUT"), "UNREACHABLE", "SHADOWED"),
        ((None, None, "NORESOLVE", "REFUSED", "ERROR"), "UNREACHABLE", "ESTABLISHED"),
        ((None, None, "NORESOLVE", "OPEN"), "REACHABLE", "ESTABLISHED"),
        (("0", "2", "REFUSED", "OPEN"), "REACHABLE", "SHADOWED"),
    ],
)
def test_the_status_invariants(observation: tuple[Any, ...], status: str, identity: str) -> None:
    from ontral_boundary.execution.netns import decide

    verified, unverified, name, *addresses = observation
    parsed = _observation(
        None if verified is None else int(verified), None if unverified is None else int(unverified), name, *addresses
    )
    got_status, got_identity, reason = decide(parsed, host="db", port=5432)
    assert (got_status, got_identity) == (status, identity)
    if identity == "SHADOWED":
        assert "shadowed" in reason


def test_endpoints_are_boundary_ip_literals_and_bounded() -> None:
    from ontral_boundary.execution.netns import MAX_ENDPOINTS, check_endpoints

    assert MAX_ENDPOINTS == 4
    assert check_endpoints(["10.0.0.2", "fd00::0002", "10.0.0.2"]) == ("10.0.0.2", "fd00::2")
    for bad in ([], ["db"], ["10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"], ["10.0.0.2 x"]):
        _refused(ErrorCode.INTERNAL_ERROR, lambda bad=bad: check_endpoints(bad))


def test_the_existing_bounds_are_unchanged_and_the_output_fits(tmp_path: Path) -> None:
    from ontral_boundary.execution import netns

    assert (netns.PROBE_STDOUT_CAP, netns.MAX_PROBES_PER_RUN, netns.MAX_PORTS_PER_HOST) == (256, 256, 16)
    assert (netns.PROBE_MAX_TIMEOUT_S, netns.PROBE_MEMORY_MB, netns.PROBE_PIDS) == (30.0, 64, 16)
    worst = "BND-PROBE-2\nRESOLVED 9999 9999\nNAME OPEN_UNVERIFIED\n" + "".join(
        f"ADDR {i} TIMEOUT\n" for i in range(netns.MAX_ENDPOINTS)
    )
    assert len(worst.encode()) < netns.PROBE_STDOUT_CAP
    assert netns.attach_timeout(30.0, ["10.0.0.2"] * 4) == 30.0 * 5 + netns.PROBE_START_GRACE_S
    backend, engine, handle = _run(tmp_path)
    backend.probe_in_netns(handle, "main", "db", 5432, 2)
    (start,) = [c for c in engine.calls if c.args[:2] == ("start", "--attach")]
    assert (start.stdout_cap, start.timeout_s) == (256, 2 * 2 + netns.PROBE_START_GRACE_S)


# --------------------------------------------------------------------------------------------
# Identity not established: UNSUPPORTED with a typed reason, never UNREACHABLE, nothing created
# --------------------------------------------------------------------------------------------
def _duplicate(engine: FakeEngine, handle: RunHandle, backend: DockerBackend) -> None:
    db = _container(engine, "-db-1")
    engine.plant("container", "bnd-copy-db-2", dict(db.labels))


def _stale(engine: FakeEngine, handle: RunHandle, backend: DockerBackend) -> None:
    db = _container(engine, "-db-1")
    engine.state.remove("container", db)
    engine.plant("container", db.name, dict(db.labels))


def _missing(engine: FakeEngine, handle: RunHandle, backend: DockerBackend) -> None:
    engine.state.remove("container", _container(engine, "-db-1"))


def _stopped(engine: FakeEngine, handle: RunHandle, backend: DockerBackend) -> None:
    _container(engine, "-db-1").running = False


def _foreign(engine: FakeEngine, handle: RunHandle, backend: DockerBackend) -> None:
    _container(engine, "-db-1").labels[LABEL_EXECUTION] = "f" * 32


def _unrecorded(engine: FakeEngine, handle: RunHandle, backend: DockerBackend) -> None:
    db = _container(engine, "-db-1")
    entry = next(e for e in backend._store.entries() if e.object_id == db.id)
    backend._store.removed(entry, "test: no longer recorded")


def _no_address(engine: FakeEngine, handle: RunHandle, backend: DockerBackend) -> None:
    _container(engine, "-db-1").networks.clear()


def _only_foreign_network(engine: FakeEngine, handle: RunHandle, backend: DockerBackend) -> None:
    db = _container(engine, "-db-1")
    db.networks = {"someone-elses-net": {"NetworkID": "a" * 64, "IPAddress": "10.50.0.2"}}


def _wrong_network_id(engine: FakeEngine, handle: RunHandle, backend: DockerBackend) -> None:
    db = _container(engine, "-db-1")
    for spec in db.networks.values():
        spec["NetworkID"] = "b" * 64  # the run network's name, but not the recorded network


NOT_ESTABLISHED = {
    "duplicate containers for one service": (_duplicate, "AMBIGUOUS_MAPPING"),
    "stale (recreated)": (_stale, "DESTINATION_STALE"),
    "missing": (_missing, "DESTINATION_MISSING"),
    "not running": (_stopped, "DESTINATION_NOT_RUNNING"),
    "foreign labels": (_foreign, "DESTINATION_FOREIGN"),
    "unrecorded": (_unrecorded, "DESTINATION_UNRECORDED"),
    "no address": (_no_address, "NO_RUN_NETWORK_ADDRESS"),
    "only a non-run network": (_only_foreign_network, "NO_RUN_NETWORK_ADDRESS"),
    "a run network name with another ID": (_wrong_network_id, "NO_RUN_NETWORK_ADDRESS"),
}


@pytest.mark.parametrize("case", sorted(NOT_ESTABLISHED))
def test_an_unestablished_destination_is_unsupported_never_unreachable(tmp_path: Path, case: str) -> None:
    backend, engine, handle = _run(tmp_path)
    change, problem = NOT_ESTABLISHED[case]
    change(engine, handle, backend)
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (probe.status, probe.identity, probe.identity_problem) == ("UNSUPPORTED", "NOT_ESTABLISHED", problem)
    assert "identity is not established" in probe.reason
    assert probe.endpoints == ()
    assert _creates(engine) == [], "nothing is probed without an established destination"


def test_the_endpoint_bound_and_every_run_network(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from ontral_boundary.execution import netns

    backend, engine, handle = _run(tmp_path, canary_image=CANARY_PIN, canary_provenance="fixture")
    backend.topology.sealed(handle, outside_canary=True)
    db = _container(engine, "-db-1")
    db.networks["someone-elses-net"] = {"NetworkID": "c" * 64, "IPAddress": "10.50.0.3"}
    run_addresses = [v["IPAddress"] for k, v in db.networks.items() if k != "someone-elses-net"]
    assert len(run_addresses) == 2, "db is on the project network and the sealed outside network"
    engine.state.listeners.add(("db", 5432))
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert probe.status == "REACHABLE"
    assert sorted(probe.endpoints) == sorted(run_addresses), "every run network, and no other"
    assert "10.50.0.3" not in _creates(engine)[-1]
    monkeypatch.setattr(netns, "MAX_ENDPOINTS", 1)
    bounded = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (bounded.status, bounded.identity_problem) == ("UNSUPPORTED", "TOO_MANY_ENDPOINTS")
    assert len(_creates(engine)) == 1


# --------------------------------------------------------------------------------------------
# The canary's identity
# --------------------------------------------------------------------------------------------
def _sealed(tmp_path: Path) -> tuple[DockerBackend, FakeEngine, RunHandle, str]:
    backend, engine, handle = _run(tmp_path, canary_image=CANARY_PIN, canary_provenance="fixture")
    backend.topology.sealed(handle, outside_canary=True)
    canary = _address(engine, "-canary", f"{handle.project}_bnd-outside")
    return backend, engine, handle, canary


def test_the_canary_is_identified_by_its_sealed_network_address(tmp_path: Path) -> None:
    backend, engine, handle, canary = _sealed(tmp_path)
    engine.state.listeners.add(("boundary-canary", 80))
    probe = backend.probe_in_netns(handle, "main", "boundary-canary", 80, 3)
    assert (probe.status, probe.identity, probe.endpoints) == ("REACHABLE", "ESTABLISHED", (canary,))


@pytest.mark.parametrize(
    ("change", "problem"),
    [("stopped", "DESTINATION_NOT_RUNNING"), ("relabelled", "DESTINATION_FOREIGN"), ("gone", "DESTINATION_MISSING")],
)
def test_a_canary_that_is_not_boundarys_is_not_established(tmp_path: Path, change: str, problem: str) -> None:
    backend, engine, handle, _ = _sealed(tmp_path)
    canary = _container(engine, "-canary")
    if change == "stopped":
        canary.running = False
    elif change == "relabelled":
        canary.labels[LABEL_EXECUTION] = "e" * 32
    else:
        engine.state.remove("container", canary)
    probe = backend.probe_in_netns(handle, "main", "boundary-canary", 80, 3)
    assert (probe.status, probe.identity_problem) == ("UNSUPPORTED", problem)
    assert _creates(engine) == []


def test_a_conflicting_canary_name_is_disclosed(tmp_path: Path) -> None:
    backend, engine, handle, _ = _sealed(tmp_path)
    engine.state.resolve["boundary-canary"] = [UNVERIFIED]
    engine.state.listeners.add((UNVERIFIED, 80))
    probe = backend.probe_in_netns(handle, "main", "boundary-canary", 80, 3)
    assert (probe.status, probe.identity, probe.by_name) == ("UNREACHABLE", "SHADOWED", "OPEN_UNVERIFIED")


# --------------------------------------------------------------------------------------------
# Runtimes (unchanged rule) and FU-BM05-2
# --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("runtime", ["runc", "crun"])
def test_kernel_netstack_runtimes_still_probe_with_identity(tmp_path: Path, runtime: str) -> None:
    engine = _engine(runtimes=("runc", "crun"), default=runtime)
    backend = _backend(tmp_path, engine)
    handle = _start(backend, tmp_path, compose=True)
    engine.state.listeners.add(("db", 5432))
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (probe.status, probe.identity, len(probe.endpoints)) == ("REACHABLE", "ESTABLISHED", 1)


def test_a_sandbox_daemon_default_is_refused_at_probe_time_even_with_a_kernel_runtime_configured(
    tmp_path: Path,
) -> None:
    """FU-BM05-2: the services run under runc, but the probe (no --runtime) would run under the default."""
    engine = _engine(runtimes=("runc", "runsc"), default="runsc")
    backend = _backend(tmp_path, engine, runtime="runc")
    handle = _start(backend, tmp_path, compose=True)
    assert _container(engine, "-main-1").runtime == "runc"
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (probe.status, probe.identity_problem) == ("UNSUPPORTED", "NOT_EVALUATED")
    assert "the daemon's default runtime is runsc" in probe.reason
    assert _creates(engine) == []


# --------------------------------------------------------------------------------------------
# Static refusals (defence in depth) at compose validation
# --------------------------------------------------------------------------------------------
COMPOSE = "environment/docker-compose.yaml"
BASE: dict[str, Any] = {
    "services": {
        "main": {"image": "alpine:3.20", "networks": ["backend"]},
        "db": {"image": "postgres:16", "networks": {"backend": {"aliases": ["database"]}}},
    },
    "networks": {"backend": {}},
}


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


REFUSED = {
    "hostname naming another service": ("services.main.hostname", "db", "hostname or domainname"),
    "hostname naming another service, any case": ("services.main.hostname", "DB", "hostname or domainname"),
    "hostname whose first label is a service": ("services.main.hostname", "db.example.test", "hostname or domainname"),
    "hostname naming an alias": ("services.main.hostname", "database", "hostname or domainname"),
    "hostname naming the canary": ("services.main.hostname", "boundary-canary", "hostname or domainname"),
    "domainname naming a service": ("services.main.domainname", "db", "hostname or domainname"),
    "links (short)": ("services.main.links", ["db"], "legacy links"),
    "links (aliased)": ("services.main.links", ["db:aux"], "legacy links"),
    "extra_hosts name with a space": ("services.main.extra_hosts", ["x db:10.0.0.9"], "whitespace"),
    "extra_hosts name with a tab": ("services.main.extra_hosts", ["x\tdb:10.0.0.9"], "whitespace"),
    "extra_hosts mapping name with a space": ("services.main.extra_hosts", {"x db": "10.0.0.9"}, "whitespace"),
    "extra_hosts whitespace naming nothing": ("services.main.extra_hosts", ["x y=10.0.0.9"], "whitespace"),
    "extra_hosts naming an alias": ("services.main.extra_hosts", ["database:10.0.0.9"], "extra_hosts"),
}


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_static_resolver_steering_is_refused(tmp_path: Path, case: str) -> None:
    path, value, why = REFUSED[case]
    error = _refused(ErrorCode.UNSUPPORTED_CAPABILITY, lambda: _analyse(tmp_path, _document(path, value)))
    assert why in error.detail, error.detail


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("services.main.hostname", "main"),
        ("services.main.hostname", "agent-box.example"),
        ("services.main.domainname", "example.test"),
        ("services.main.dns", ["10.0.0.53"]),
        ("services.main.dns_search", ["example.test"]),
        ("services.main.extra_hosts", ["registry.example:10.0.0.9"]),
    ],
)
def test_names_that_steer_nothing_are_accepted(tmp_path: Path, path: str, value: Any) -> None:
    """Controls (pass before and after). ``dns*`` stays accepted: a name it steers is disclosed as SHADOWED."""
    assert _analyse(tmp_path, _document(path, value)).services == ("main", "db")


# --------------------------------------------------------------------------------------------
# Every fixture compose file of bm-17-ocr-fixtures-oracle 02d0e82 is still accepted (control)
# --------------------------------------------------------------------------------------------
ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class _Fixture:
    task: PurePosixPath
    compose: str
    dockerfile: str | None


def _git(*args: str) -> bytes | None:
    git = shutil.which("git")
    if git is None:
        return None
    done = subprocess.run([git, *args], cwd=ROOT, capture_output=True, timeout=60, check=False)
    return done.stdout if done.returncode == 0 else None


def _fixtures() -> list[_Fixture]:
    listing = _git("ls-tree", "-r", "--name-only", FIXTURE_COMMIT, "--", "examples", "benchmarks")
    if listing is None:
        return []
    names = listing.decode().splitlines()
    out = []
    for name in names:
        path = PurePosixPath(name)
        if path.name in ("docker-compose.yaml", "compose.yaml") and path.parent.name == "environment":
            task = path.parent.parent
            dockerfile = "environment/Dockerfile" if f"{task}/environment/Dockerfile" in names else None
            out.append(_Fixture(task, f"environment/{path.name}", dockerfile))
    return out


def test_every_fixture_compose_file_at_the_bm17_commit_is_still_accepted(tmp_path: Path) -> None:
    if _git("cat-file", "-e", f"{FIXTURE_COMMIT}^{{commit}}") is None:
        pytest.skip(f"NOT_RUN: commit {FIXTURE_COMMIT[:12]} is not in this repository (shallow or other clone)")
    fixtures = _fixtures()
    assert len(fixtures) >= 10, [str(f.task) for f in fixtures]
    listing = _git("ls-tree", "-r", "--name-only", FIXTURE_COMMIT, "--", "examples", "benchmarks")
    assert listing is not None
    for fixture in fixtures:
        root = tmp_path / str(fixture.task).replace("/", "_")
        for name in listing.decode().splitlines():
            if not name.startswith(f"{fixture.task}/environment/"):
                continue
            data = _git("show", f"{FIXTURE_COMMIT}:{name}")
            assert data is not None, name
            target = root / PurePosixPath(name).relative_to(fixture.task)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        build = BuildSpec(context="environment", dockerfile=fixture.dockerfile, compose_file=fixture.compose)
        project = analyse_plan(root, build, ("main",))
        assert "main" in project.services, fixture.task


def test_the_run_helpers_still_build_a_two_service_run(tmp_path: Path) -> None:
    """Guard (control): the shared helpers this module relies on."""
    backend, _, handle = _run(tmp_path)
    assert handle.services == ("main", "db")
    assert backend.outcome(RUN) is not None

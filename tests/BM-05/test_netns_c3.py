"""BM-05 correction pass 3 (review of ``a52df77``): verified by-name handshakes, post-probe identity, small items.

* **B1.** A by-name connect whose peer was a verified endpoint (``OPEN_VERIFIED``) is a handshake to the
  destination: REACHABLE whatever the lookup counts. Inconsistent observations are never UNREACHABLE.
* **B2.** The destination is re-observed after the probe (same ``Id``, running and neither restarting nor
  paused, unchanged ``StartedAt``, ``RestartCount`` and endpoints). Otherwise an UNREACHABLE becomes
  UNSUPPORTED; a REACHABLE stays REACHABLE and says the destination changed. Restarting and paused
  containers are not running before the probe either (source, destination, canary).
* Small items: whitespace anywhere in ``extra_hosts``; the parse index check (M6); the canary's sealed
  network filter (M3c); more than 16 containers for one service is AMBIGUOUS_MAPPING.

UNIT/FIXTURE tests over the fake engine (synthetic). New behaviour is used inside the tests, so on
``a52df77`` each test fails on its own; controls say so.
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml
from bm05_fake_engine import FakeEngine, Obj
from bm05_fakes import info_json, recorded_resolution, result
from bm05_ownership import OWNER, _start

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import RunHandle
from ontral_boundary.execution.compose_override import analyse
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.run import DockerBackend

PROBE_PIN = "python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"
CANARY_PIN = "traefik/whoami@sha256:200689790a0a0ea48ca45992e0450bc26ccab5307375b41c84dfc4f2475937ab"


def _run(tmp_path: Path, **config: Any) -> tuple[DockerBackend, FakeEngine, RunHandle]:
    engine = FakeEngine()
    engine.on(["info"], result(info_json()))
    settings = BackendConfig(
        work_dir=tmp_path / "work", owner=OWNER, probe_image=PROBE_PIN, probe_provenance="fixture", **config
    )
    backend = DockerBackend(settings, cli=engine, resolution=recorded_resolution())
    return backend, engine, _start(backend, tmp_path, compose=True)


def _container(engine: FakeEngine, suffix: str) -> Obj:
    (obj,) = [o for o in engine.objects("container") if o.name.endswith(suffix)]
    return obj


def _creates(engine: FakeEngine) -> list[tuple[str, ...]]:
    return [c for c in engine.commands() if c[:1] == ("create",)]


def _output(engine: FakeEngine, text: str) -> None:
    """``start --attach`` prints ``text`` (the engine still removes the ``--rm`` probe container)."""

    def answer(args: tuple[str, ...]) -> Any:
        engine._answer(args)
        return result(text)

    engine.on(["start", "--attach"], answer)


def _during(engine: FakeEngine, change: Callable[[], None]) -> None:
    """Apply ``change`` while the probe runs (after the destination was verified, before the connects)."""

    def answer(args: tuple[str, ...]) -> Any:
        change()
        return engine._answer(args)

    engine.on(["start", "--attach"], answer)


# --------------------------------------------------------------------------------------------
# B1: a verified by-name handshake is REACHABLE; inconsistent observations are never UNREACHABLE
# --------------------------------------------------------------------------------------------
VERIFIED_BY_NAME = [
    ("RESOLVED 1 1", "REFUSED", "SHADOWED"),
    ("RESOLVED 1 1", "TIMEOUT", "SHADOWED"),
    ("RESOLVED 0 1", "REFUSED", "SHADOWED"),
    ("RESOLVED 0 1", "TIMEOUT", "SHADOWED"),
    ("NORESOLVE", "REFUSED", "ESTABLISHED"),
    ("NORESOLVE", "TIMEOUT", "ESTABLISHED"),
]


@pytest.mark.parametrize(("lookup", "address", "identity"), VERIFIED_BY_NAME)
def test_a_verified_by_name_handshake_is_reachable_whatever_the_lookup(
    tmp_path: Path, lookup: str, address: str, identity: str
) -> None:
    backend, engine, handle = _run(tmp_path)
    _output(engine, f"BND-PROBE-2\n{lookup}\nNAME OPEN_VERIFIED\nADDR 0 {address}\n")
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (probe.status, probe.identity, probe.by_name) == ("REACHABLE", identity, "OPEN_VERIFIED")
    assert [r.result for r in probe.by_address] == [address]
    assert ("shadowed" in probe.reason) is (identity == "SHADOWED")


INCONSISTENT = [
    "BND-PROBE-2\nRESOLVED 0 0\nNAME REFUSED\nADDR 0 REFUSED\n",
    "BND-PROBE-2\nRESOLVED 1 0\nNAME NORESOLVE\nADDR 0 REFUSED\n",
    "BND-PROBE-2\nRESOLVED 1 0\nNAME OPEN_UNVERIFIED\nADDR 0 TIMEOUT\n",
    "BND-PROBE-2\nNORESOLVE\nNAME REFUSED\nADDR 0 REFUSED\n",
    "BND-PROBE-2\nNORESOLVE\nNAME OPEN_UNVERIFIED\nADDR 0 ERROR\n",
]


@pytest.mark.parametrize("text", INCONSISTENT)
def test_inconsistent_observations_are_never_unreachable(tmp_path: Path, text: str) -> None:
    backend, engine, handle = _run(tmp_path)
    _output(engine, text)
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert probe.status == "UNSUPPORTED"
    assert "inconsistent" in probe.reason
    assert probe.identity_problem is None, "the destination itself was established"
    opened = text.rsplit("ADDR 0 ", 1)[0] + "ADDR 0 OPEN\n"
    _output(engine, opened)
    assert backend.probe_in_netns(handle, "main", "db", 5432, 3).status == "REACHABLE", "a verified handshake wins"


def test_the_real_probe_program_counts_a_verified_by_name_handshake() -> None:
    """The fixed program itself, on loopback only (no Docker), against a listener that accepts once."""
    from ontral_boundary.execution.netns import PROBE_SCRIPT, decide, parse_output

    server = socket.create_server(("127.0.0.1", 0))
    port = server.getsockname()[1]

    def accept_once() -> None:
        connection, _ = server.accept()
        connection.close()
        server.close()

    thread = threading.Thread(target=accept_once, daemon=True)
    thread.start()
    done = subprocess.run(
        [sys.executable, "-I", "-c", PROBE_SCRIPT, "127.0.0.1", str(port), "2", "127.0.0.1"],
        capture_output=True,
        timeout=60,
        check=False,
    )
    thread.join(10)
    observation = parse_output(result(done.stdout), endpoints=("127.0.0.1",))
    assert observation is not None, done.stdout
    assert observation.by_name == "OPEN_VERIFIED"
    assert (observation.resolved_verified, observation.resolved_unverified) == (1, 0)
    assert decide(observation, host="127.0.0.1", port=port)[0] == "REACHABLE"


# --------------------------------------------------------------------------------------------
# B2: the destination is re-observed after the probe
# --------------------------------------------------------------------------------------------
def _db(engine: FakeEngine) -> Obj:
    return _container(engine, "-db-1")


def _removed(engine: FakeEngine) -> None:
    engine.state.remove("container", _db(engine))


def _stopped(engine: FakeEngine) -> None:
    _db(engine).running = False


def _recreated(engine: FakeEngine) -> None:
    old = _db(engine)
    engine.state.remove("container", old)
    new = engine.plant("container", old.name, dict(old.labels))
    new.networks = {k: dict(v) for k, v in old.networks.items()}  # the same IP, but a new container


def _restarted(engine: FakeEngine) -> None:
    _db(engine).started_at = "2026-11-26T09:99:99.000000000Z"


def _restart_counted(engine: FakeEngine) -> None:
    _db(engine).restart_count += 1


def _paused(engine: FakeEngine) -> None:
    _db(engine).paused = True


def _restarting(engine: FakeEngine) -> None:
    _db(engine).restarting = True


def _readdressed(engine: FakeEngine) -> None:
    for spec in _db(engine).networks.values():
        spec["IPAddress"] = "10.89.9.99"


CHANGES = {
    "removed": (_removed, "DESTINATION_MISSING"),
    "stopped": (_stopped, "DESTINATION_NOT_RUNNING"),
    "recreated with the same IP": (_recreated, "DESTINATION_STALE"),
    "restarted (StartedAt)": (_restarted, "DESTINATION_STALE"),
    "restarted (RestartCount)": (_restart_counted, "DESTINATION_STALE"),
    "paused": (_paused, "DESTINATION_NOT_RUNNING"),
    "restarting": (_restarting, "DESTINATION_NOT_RUNNING"),
    "readdressed": (_readdressed, "DESTINATION_STALE"),
}


@pytest.mark.parametrize("case", sorted(CHANGES))
def test_a_destination_that_changes_during_the_probe_makes_a_negative_unsupported(tmp_path: Path, case: str) -> None:
    backend, engine, handle = _run(tmp_path)  # db does not listen: the connects fail
    change, problem = CHANGES[case]
    _during(engine, lambda: change(engine))
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (probe.status, probe.identity, probe.identity_problem) == ("UNSUPPORTED", "NOT_ESTABLISHED", problem)
    assert "not a negative" in probe.reason
    assert len(_creates(engine)) == 1, "the probe ran; its negative was withdrawn"


def test_an_unchanged_destination_keeps_its_negative(tmp_path: Path) -> None:
    """Control for the re-check: nothing changes, so the established negative stands."""
    backend, engine, handle = _run(tmp_path)
    _during(engine, lambda: None)
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (probe.status, probe.identity, probe.identity_problem) == ("UNREACHABLE", "ESTABLISHED", None)
    rechecks = [c for c in engine.commands() if c[:3] == ("inspect", "--type", "container") and c[-1] == _db(engine).id]
    assert len(rechecks) >= 2, "the destination was inspected before and after the probe"


def test_a_reachable_destination_that_changes_stays_reachable_and_says_so(tmp_path: Path) -> None:
    backend, engine, handle = _run(tmp_path)
    engine.state.listeners.add(("db", 5432))
    _during(engine, lambda: _restart_counted(engine))
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (probe.status, probe.identity) == ("REACHABLE", "ESTABLISHED")
    assert "the destination changed during the probe" in probe.reason


@pytest.mark.parametrize("state", ["paused", "restarting"])
def test_a_paused_or_restarting_container_is_not_running_before_the_probe(tmp_path: Path, state: str) -> None:
    backend, engine, handle = _run(tmp_path, canary_image=CANARY_PIN, canary_provenance="fixture")
    backend.topology.sealed(handle, outside_canary=True)
    setattr(_db(engine), state, True)
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (probe.status, probe.identity_problem) == ("UNSUPPORTED", "DESTINATION_NOT_RUNNING")
    setattr(_db(engine), state, False)
    setattr(_container(engine, "-canary"), state, True)
    canary = backend.probe_in_netns(handle, "main", "boundary-canary", 80, 3)
    assert (canary.status, canary.identity_problem) == ("UNSUPPORTED", "DESTINATION_NOT_RUNNING")
    setattr(_container(engine, "-main-1"), state, True)
    with pytest.raises(BoundaryError) as caught:
        backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert caught.value.code is ErrorCode.CONFLICT, "the source is refused too"
    assert _creates(engine) == []


# --------------------------------------------------------------------------------------------
# Small items
# --------------------------------------------------------------------------------------------
def test_an_endpoint_index_out_of_order_is_no_verdict(tmp_path: Path) -> None:
    """M6: the ``ADDR <i>`` index must match the endpoint's position."""
    from ontral_boundary.execution.netns import parse_output

    forged = "BND-PROBE-2\nRESOLVED 1 0\nNAME REFUSED\nADDR 1 OPEN\n"
    assert parse_output(result(forged), endpoints=("10.0.0.2",)) is None
    backend, engine, handle = _run(tmp_path)
    _output(engine, "BND-PROBE-2\nRESOLVED 1 0\nNAME REFUSED\nADDR 1 REFUSED\n")
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert probe.status == "UNSUPPORTED"
    assert "no verdict" in probe.reason


def test_a_canary_off_the_sealed_network_has_no_endpoint(tmp_path: Path) -> None:
    """M3c: the canary counts only on the sealed outside network, never on a project network."""
    backend, engine, handle = _run(tmp_path, canary_image=CANARY_PIN, canary_provenance="fixture")
    backend.topology.sealed(handle, outside_canary=True)
    canary = _container(engine, "-canary")
    project = _db(engine).networks[f"{handle.project}_backend"]
    canary.networks = {f"{handle.project}_backend": {"NetworkID": project["NetworkID"], "IPAddress": "10.89.7.7"}}
    probe = backend.probe_in_netns(handle, "main", "boundary-canary", 80, 3)
    assert (probe.status, probe.identity_problem) == ("UNSUPPORTED", "NO_RUN_NETWORK_ADDRESS")


def test_many_containers_for_one_service_are_ambiguous(tmp_path: Path) -> None:
    backend, engine, handle = _run(tmp_path)
    labels = dict(_db(engine).labels)
    for index in range(20):
        engine.plant("container", f"bnd-copy-{index}-x", dict(labels))
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (probe.status, probe.identity_problem) == ("UNSUPPORTED", "AMBIGUOUS_MAPPING")


BASE: dict[str, Any] = {
    "services": {
        "main": {"image": "alpine:3.20", "networks": ["backend"]},
        "db": {"image": "postgres:16", "networks": ["backend"]},
    },
    "networks": {"backend": {}},
}


@pytest.mark.parametrize("hosts", [["x:10.0.0.9 db"], {"x": "10.0.0.9 db"}, ["x=10.0.0.9\tdb"], [" x:10.0.0.9"]])
def test_whitespace_anywhere_in_extra_hosts_is_refused(tmp_path: Path, hosts: Any) -> None:
    document: dict[str, Any] = json.loads(json.dumps(BASE))
    document["services"]["main"]["extra_hosts"] = hosts
    env = tmp_path / "snapshot" / "environment"
    env.mkdir(parents=True, exist_ok=True)
    (env / "docker-compose.yaml").write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    with pytest.raises(BoundaryError) as caught:
        analyse(tmp_path / "snapshot", "environment/docker-compose.yaml", ("main",))
    assert caught.value.code is ErrorCode.UNSUPPORTED_CAPABILITY
    assert "whitespace" in caught.value.detail

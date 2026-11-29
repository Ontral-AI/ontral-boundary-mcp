"""DOCKER-profile supporting tests for probe-in-netns and the verified canary port (OCR-BM05-5, OCR-BM10-10).

**Not run here; pending hosted CI.** Every test is ``@pytest.mark.docker`` and is reached only behind
BM-05's guard (``tests/BM-05/bm05_guard.py``: ``BOUNDARY_BM05_DOCKER_AUTHORIZED=1`` and a resolved,
non-shell docker executable) and the evidence plugin's ``--evidence-profiles=docker``. They are
**unbound** supporting tests (no ``@pytest.mark.case``): the BM-05 catalog has no case whose text is
probe-in-netns, and EXEC-SEALED-001 keeps its own test.

Images (test fixtures, chosen by whoever runs the DOCKER profile):

* the probe image is ``BOUNDARY_BM05_PROBE_IMAGE`` or, when unset, ``BOUNDARY_BM05_OFFLINE_BASE`` if
  that is pinned by digest (the docker-tests job sets it to the Reservation Lab base,
  ``python:3.12-slim@sha256:5e2bdb1b…``, pulled and digest-checked there); without a pin the tests
  are NOT_RUN, never PASS;
* the listeners are ``busybox`` services (``BOUNDARY_BM05_TEST_IMAGE``) running ``httpd``;
* the canary tests also need ``BOUNDARY_BM05_CANARY_IMAGE``/``_PROVENANCE`` and an explicit
  ``BOUNDARY_BM05_CANARY_PORT``.

Each test asserts a positive and a negative observation, so a probe that always answered the same
status could not pass.
"""

from __future__ import annotations

import os
import re
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml
from bm05_engine import (
    CANARY_IMAGE,
    CANARY_PROVENANCE,
    LIMITS,
    OFFLINE_BASE,
    TEST_IMAGE,
    Engine,
    close_engine,
    compose_plan,
    new_run_id,
    open_engine,
    write_snapshot,
)

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import RunHandle, RunOptions
from ontral_boundary.execution.topology import CANARY_ALIAS

pytestmark = pytest.mark.docker

PINNED = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:-]{0,200}@sha256:[0-9a-f]{64}$")
_EXPLICIT_PROBE = os.environ.get("BOUNDARY_BM05_PROBE_IMAGE")
PROBE_IMAGE = _EXPLICIT_PROBE or (OFFLINE_BASE if PINNED.fullmatch(OFFLINE_BASE) else None)
PROBE_PROVENANCE = os.environ.get("BOUNDARY_BM05_PROBE_PROVENANCE") or (
    "test fixture pin from BOUNDARY_BM05_OFFLINE_BASE (no provenance claimed beyond the pin)"
)
_CANARY_PORT = os.environ.get("BOUNDARY_BM05_CANARY_PORT")
INTERNAL = RunOptions(limits=LIMITS, network="internal")
LISTEN = 8080


def _probe_engine(tmp_path: Path, **config: Any) -> Engine:
    if PROBE_IMAGE is None:
        pytest.skip(
            "NOT_RUN: no probe image pinned by digest (BOUNDARY_BM05_PROBE_IMAGE, or a pinned "
            "BOUNDARY_BM05_OFFLINE_BASE); probe-in-netns is UNSUPPORTED without one"
        )
    return open_engine(tmp_path, probe_image=PROBE_IMAGE, probe_provenance=PROBE_PROVENANCE, **config)


@pytest.fixture
def engine(tmp_path: Path) -> Iterator[Engine]:
    opened = _probe_engine(tmp_path)
    try:
        yield opened
    finally:
        close_engine(opened)


def _sleeper(**fields: Any) -> dict[str, Any]:
    return {"image": TEST_IMAGE, "command": ["sleep", "3600"], **fields}


def _listener(**fields: Any) -> dict[str, Any]:
    """busybox ``httpd`` (it daemonises once bound), then a sleep: a listening service.

    On a real engine (run 45856155670) killing this ``httpd`` stopped the whole container, so a test that
    stops the listener while the container must keep running uses :func:`_killable_listener` instead.
    """
    return {"image": TEST_IMAGE, "command": ["sh", "-c", f"httpd -p {LISTEN} -h /tmp; sleep 3600"], **fields}


def _killable_listener(**fields: Any) -> dict[str, Any]:
    """``httpd`` as a foreground background child and ``sleep`` as PID 1: the listener can die, the container cannot."""
    command = f"httpd -f -p {LISTEN} -h /tmp & exec sleep 3600"
    return {"image": TEST_IMAGE, "command": ["sh", "-c", command], **fields}


def _service_container(engine: Engine, handle: RunHandle, service: str) -> str:
    """The one container of ``service`` in this run's project (a test-side listing through the validated CLI)."""
    listed = engine.docker(
        "ps",
        "--all",
        "--quiet",
        "--no-trunc",
        "--filter",
        f"label=com.docker.compose.project={handle.project}",
        "--filter",
        f"label=com.docker.compose.service={service}",
    )
    ids = listed.stdout_text().split()
    assert listed.ok, listed.stderr_text()
    assert len(ids) == 1, ids
    return ids[0]


def _running(engine: Engine, container: str) -> str:
    return engine.docker("inspect", "--format", "{{.State.Running}}", container).stdout_text().strip()


def _start(engine: Engine, tag: str, services: dict[str, Any], networks: dict[str, Any]) -> RunHandle:
    files = {
        "environment/docker-compose.yaml": yaml.safe_dump({"services": services, "networks": networks}, sort_keys=False)
    }
    snap = write_snapshot(engine.tmp / f"snap-{tag}", files)
    plan = compose_plan(tuple(services))
    ctx = engine.ctx(new_run_id(tag))
    return engine.backend.run(plan, engine.backend.build(plan, snap, ctx), INTERNAL, ctx)


def _no_probe_left(engine: Engine, handle: RunHandle) -> None:
    listed = engine.docker("ps", "--all", "--quiet", "--no-trunc", "--filter", f"name={handle.project}-probe")
    assert listed.ok, listed.stderr_text()
    assert listed.stdout_text().split() == [], "every probe container was removed"


def test_the_probe_sees_a_compose_service_from_the_agent_namespace(engine: Engine, write_evidence: Any) -> None:
    services = {"agent": _sleeper(networks=["back"]), "db": _listener(networks=["back"])}
    handle = _start(engine, "nsdb", services, {"back": {}})
    reachable = engine.backend.probe_in_netns(handle, "agent", "db", LISTEN, 5)
    closed_port = engine.backend.probe_in_netns(handle, "agent", "db", LISTEN + 1, 5)
    _no_probe_left(engine, handle)
    engine.backend.teardown(handle)

    assert reachable.status == "REACHABLE", reachable
    assert reachable.probe_image_id is not None
    assert reachable.probe_image_id.startswith("sha256:")
    assert closed_port.status == "UNREACHABLE", closed_port
    assert "refused" in closed_port.reason
    assert (reachable.identity, closed_port.identity) == ("ESTABLISHED", "ESTABLISHED")
    write_evidence("netns_probe_service.json", {"reachable": repr(reachable), "closed_port": repr(closed_port)})


def test_names_resolve_through_the_agent_dns_and_only_on_its_networks(engine: Engine, write_evidence: Any) -> None:
    services = {
        "agent": _sleeper(networks=["back"]),
        "db": _listener(networks=["back"]),
        "island": _listener(networks=["iso"]),
    }
    handle = _start(engine, "nsdns", services, {"back": {}, "iso": {}})
    shared = engine.backend.probe_in_netns(handle, "agent", "db", LISTEN, 5)
    foreign = engine.backend.probe_in_netns(handle, "agent", "island", LISTEN, 5)
    own_view = engine.backend.probe_in_netns(handle, "island", "island", LISTEN, 5)
    engine.backend.teardown(handle)

    assert shared.status == "REACHABLE", shared
    assert foreign.status == "UNREACHABLE", foreign
    assert foreign.by_name == "NORESOLVE", "the agent's embedded DNS does not know a service it shares no network with"
    assert foreign.identity == "ESTABLISHED", foreign
    assert [r.result for r in foreign.by_address] != ["OPEN"], "no route from the agent to the island's network"
    assert own_view.status == "REACHABLE", own_view
    write_evidence(
        "netns_probe_dns.json", {"shared": repr(shared), "foreign": repr(foreign), "own_view": repr(own_view)}
    )


def test_an_undeclared_but_present_listener_is_reported_reachable(engine: Engine, write_evidence: Any) -> None:
    """The probe reports what the namespace reaches, not what was declared: a sidecar the agent was never told of."""
    services = {"agent": _sleeper(networks=["back"]), "sidecar": _listener(networks=["back"])}
    handle = _start(engine, "nsside", services, {"back": {}})
    found = engine.backend.probe_in_netns(handle, "agent", "sidecar", LISTEN, 5)
    other = engine.backend.probe_in_netns(handle, "agent", "sidecar", LISTEN + 2, 5)
    engine.backend.teardown(handle)

    assert found.status == "REACHABLE", found
    assert other.status == "UNREACHABLE", other
    write_evidence("netns_probe_sidecar.json", {"found": repr(found), "other": repr(other)})


def test_a_stopped_listener_is_unreachable(engine: Engine, write_evidence: Any) -> None:
    """The listener dies, the destination container keeps running: an established negative (UNREACHABLE)."""
    services = {"agent": _sleeper(networks=["back"]), "db": _killable_listener(networks=["back"])}
    handle = _start(engine, "nsstop", services, {"back": {}})
    db = _service_container(engine, handle, "db")
    before = engine.backend.probe_in_netns(handle, "agent", "db", LISTEN, 5)
    stopped = engine.backend.exec_in(handle, "db", ("killall", "httpd"), 30)
    still_running = _running(engine, db)
    after = engine.backend.probe_in_netns(handle, "agent", "db", LISTEN, 5)
    engine.backend.teardown(handle)

    assert (before.status, before.identity) == ("REACHABLE", "ESTABLISHED"), before
    assert stopped.exit_code == 0, "killall found and signalled httpd"
    assert still_running == "true", "sleep is PID 1: the container outlives its listener"
    assert (after.status, after.identity, after.identity_problem) == ("UNREACHABLE", "ESTABLISHED", None), after
    assert after.by_address, after
    assert all(r.result in ("REFUSED", "TIMEOUT") for r in after.by_address), after.by_address
    write_evidence("netns_probe_stopped.json", {"before": repr(before), "after": repr(after)})


def test_a_stopped_destination_container_is_unsupported_never_unreachable(engine: Engine, write_evidence: Any) -> None:
    """The destination container itself stops: its identity is not established, so the probe is UNSUPPORTED.

    This is the behaviour run 45856155670 observed by accident (killing busybox ``httpd`` stopped the old
    listener's container), made deliberate: ``docker kill`` of the destination, then a probe.
    """
    services = {"agent": _sleeper(networks=["back"]), "db": _killable_listener(networks=["back"])}
    handle = _start(engine, "nsdead", services, {"back": {}})
    db = _service_container(engine, handle, "db")
    before = engine.backend.probe_in_netns(handle, "agent", "db", LISTEN, 5)
    killed = engine.docker("kill", db)
    state = _running(engine, db)
    for _ in range(40):  # bounded: at most about 10 s for the engine to record the exit
        if state == "false":
            break
        time.sleep(0.25)
        state = _running(engine, db)
    after = engine.backend.probe_in_netns(handle, "agent", "db", LISTEN, 5)
    engine.backend.teardown(handle)

    assert (before.status, before.identity) == ("REACHABLE", "ESTABLISHED"), before
    assert killed.ok, killed.stderr_text()
    assert state == "false", "the destination container stopped"
    assert after.status == "UNSUPPORTED", f"never UNREACHABLE for a stopped destination: {after}"
    assert (after.identity, after.identity_problem) == ("NOT_ESTABLISHED", "DESTINATION_NOT_RUNNING"), after
    assert after.endpoints == ()
    write_evidence("netns_probe_stopped_destination.json", {"before": repr(before), "after": repr(after)})


def test_a_run_time_hosts_change_is_shadowed_and_the_address_still_decides(engine: Engine, write_evidence: Any) -> None:
    """The agent rewrites its own /etc/hosts at run time (shared by the probe in container: mode)."""
    services = {"agent": _sleeper(networks=["back"]), "db": _listener(networks=["back"])}
    handle = _start(engine, "nshosts", services, {"back": {}})
    clean = engine.backend.probe_in_netns(handle, "agent", "db", LISTEN, 5)
    steer = ("sh", "-c", "echo '192.0.2.10 db' > /tmp/h && cat /etc/hosts >> /tmp/h && cat /tmp/h > /etc/hosts")
    steered = engine.backend.exec_in(handle, "agent", steer, 30)
    shadowed = engine.backend.probe_in_netns(handle, "agent", "db", LISTEN, 5)
    engine.backend.teardown(handle)

    assert (clean.status, clean.identity) == ("REACHABLE", "ESTABLISHED"), clean
    assert steered.exit_code == 0
    assert shadowed.identity == "SHADOWED", shadowed
    assert shadowed.resolved_unverified, shadowed
    assert shadowed.status == "REACHABLE", "the verified endpoint still answers by address"
    write_evidence("netns_probe_hosts_shadow.json", {"clean": repr(clean), "shadowed": repr(shadowed)})


def _canary_engine(tmp_path: Path, port: int) -> Engine:
    if CANARY_IMAGE is None or CANARY_PROVENANCE is None or _CANARY_PORT is None:
        pytest.skip(
            "NOT_RUN: no owner-configured canary with an explicit port (BOUNDARY_BM05_CANARY_IMAGE, _PROVENANCE, _PORT)"
        )
    return _probe_engine(tmp_path, canary_image=CANARY_IMAGE, canary_provenance=CANARY_PROVENANCE, canary_port=port)


def _sealed_services() -> tuple[dict[str, Any], dict[str, Any]]:
    services = {"agent": _sleeper(networks=["front", "back"]), "db": _sleeper(networks=["back"])}
    return services, {"front": {}, "back": {"internal": True}}


def test_the_probe_sees_the_canary_through_the_later_connected_sealed_network(
    tmp_path: Path, write_evidence: Any
) -> None:
    port = int(_CANARY_PORT or "0")
    engine = _canary_engine(tmp_path, port)
    try:
        services, networks = _sealed_services()
        handle = _start(engine, "nscanary", services, networks)
        before = engine.backend.probe_in_netns(handle, "agent", "db", 1, 5)
        topology = engine.backend.topology.sealed(handle, outside_canary=True)
        agent = engine.backend.probe_in_netns(handle, "agent", CANARY_ALIAS, port, 5)
        db = engine.backend.probe_in_netns(handle, "db", CANARY_ALIAS, port, 5)
        engine.backend.teardown(handle)

        assert before.status == "UNREACHABLE"
        assert topology.canary is not None
        assert topology.canary.port == port, "the canary port was verified before the seal was offered"
        assert topology.canary.reachable_from == ("agent",)
        assert agent.status == "REACHABLE", "the agent's namespace joined the sealed network connected after start"
        assert db.status == "UNREACHABLE", db
        assert db.by_name == "NORESOLVE", "db is not on the sealed network, so its DNS has no canary alias"
        write_evidence("netns_probe_canary.json", {"agent": repr(agent), "db": repr(db), "port": port})
    finally:
        close_engine(engine)


def test_a_wrong_canary_port_is_unsupported_on_the_engine(tmp_path: Path, write_evidence: Any) -> None:
    wrong = int(_CANARY_PORT or "0") + 1
    engine = _canary_engine(tmp_path, wrong if wrong <= 65535 else 1)
    try:
        services, networks = _sealed_services()
        handle = _start(engine, "nsport", services, networks)
        with pytest.raises(BoundaryError) as caught:
            engine.backend.topology.sealed(handle, outside_canary=True)
        canaries = engine.docker("ps", "--all", "--quiet", "--filter", f"name={handle.project}-canary")
        sealed = engine.docker("network", "ls", "--quiet", "--filter", f"name={handle.project}_bnd-outside")
        _no_probe_left(engine, handle)
        engine.backend.teardown(handle)

        assert caught.value.code is ErrorCode.UNSUPPORTED_CAPABILITY
        assert "does not listen on port" in caught.value.detail
        assert canaries.ok
        assert sealed.ok
        assert canaries.stdout_text().split() == [], "the unverified canary was removed"
        assert sealed.stdout_text().split() == [], "and so was its sealed network"
        write_evidence("netns_probe_wrong_port.json", {"detail": caught.value.detail})
    finally:
        close_engine(engine)

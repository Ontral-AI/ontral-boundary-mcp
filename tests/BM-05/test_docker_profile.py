"""The 11 DOCKER-profile cases of BM-05: real test logic against a real, owner-authorised engine.

**Phase E: all NOT_RUN.** Every test here is ``@pytest.mark.docker`` and is reached only when
``BOUNDARY_BM05_DOCKER_AUTHORIZED=1`` is set *and* the backend's own resolution finds a non-shell
docker executable. The guard lives in ``tests/BM-05/conftest.py`` and acts before any fixture is
set up; without it each test is ``NOT_RUN: Docker execution not authorised (Phase E)``. With the
repository's evidence plugin they also need ``--evidence-profiles=docker``.

Test images are fixtures chosen by tag through ``BOUNDARY_BM05_TEST_IMAGE`` (default
``busybox:1.36``) and ``BOUNDARY_BM05_OFFLINE_BASE`` (default ``python:3.12-slim``); EXEC-SEALED
additionally needs an owner-configured canary (``BOUNDARY_BM05_CANARY_IMAGE``,
``BOUNDARY_BM05_CANARY_PROVENANCE`` and ``BOUNDARY_BM05_CANARY_PORT``). No digest is claimed for
any of them.
"""

from __future__ import annotations

import hashlib
import json
import os
import queue
import subprocess
import threading
import time
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from pathlib import Path
from typing import Any

import pytest
import yaml
from bm05_children import FAKE_DOCKER, child_python
from bm05_engine import (
    CANARY_IMAGE,
    CANARY_PORT,
    CANARY_PROVENANCE,
    LIMITS,
    OFFLINE_BASE,
    TEST_IMAGE,
    Engine,
    close_engine,
    compose_plan,
    new_run_id,
    open_engine,
    phase,
    single_plan,
    write_snapshot,
)
from bm05_ownership import recovered_except_retained_images
from jsonschema import Draft202012Validator

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import CleanupState
from ontral_boundary.contracts.ports import RunOptions
from ontral_boundary.contracts.records import ExecutionReceipt, PhaseRecord
from ontral_boundary.contracts.redaction import REDACTED
from ontral_boundary.execution.build import OFFLINE_REASON
from ontral_boundary.execution.capabilities import compose_supports_reset
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.docker_cli import MAX_STREAM_BYTES, PLUGIN_DIRS_KEY, approved_plugin_dir
from ontral_boundary.execution.lifecycle import RunState
from ontral_boundary.execution.plan import LABEL_OWNER, LABEL_RUN, container_name
from ontral_boundary.execution.run import KILL_TIMEOUT_S, DockerBackend
from ontral_boundary.execution.topology import CANARY_ALIAS

pytestmark = pytest.mark.docker

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / "schemas" / "execution_receipt.schema.json").read_text(encoding="utf-8"))
ORPHAN_CHILD = FAKE_DOCKER.parent / "orphan_child.py"
SINGLE = {"environment/Dockerfile": f"FROM {TEST_IMAGE}\n"}
OPTIONS = RunOptions(limits=LIMITS)
INTERNAL = RunOptions(limits=LIMITS, network="internal")


@pytest.fixture
def engine(tmp_path: Path) -> Iterator[Engine]:
    opened = open_engine(tmp_path)
    try:
        yield opened
    finally:
        close_engine(opened)


def _schema_errors(receipt: ExecutionReceipt) -> list[str]:
    return [e.message for e in Draft202012Validator(SCHEMA).iter_errors(receipt.model_dump(mode="json"))]


def _phase(receipt: ExecutionReceipt, name: str) -> PhaseRecord:
    return next(p for p in receipt.phases if p.name == name)


def _compose(services: dict[str, Any], **top: Any) -> dict[str, str]:
    return {"environment/docker-compose.yaml": yaml.safe_dump({"services": services, **top}, sort_keys=False)}


def _sleeper(**fields: Any) -> dict[str, Any]:
    return {"image": TEST_IMAGE, "command": ["sleep", "3600"], **fields}


# --------------------------------------------------------------------------------------------
@pytest.mark.case("EXEC-ISOLATION-001")
def test_runs_use_fresh_hardened_containers_with_network_none(engine: Engine, write_evidence: Any) -> None:
    snap = write_snapshot(engine.tmp / "snap", SINGLE)
    probe = ("sh", "-c", "ls /sys/class/net; echo marker > /tmp/bnd-isolation-marker")
    plan = single_plan(phase("agent", "main", *probe))
    ctx = engine.ctx(new_run_id("iso"))
    image = engine.backend.build(plan, snap, ctx)
    handle = engine.backend.run(plan, image, OPTIONS, ctx)
    agent = engine.backend.exec_in(handle, "main", probe, 60)
    interfaces = engine.output(agent.stdout_digest).split()
    container = engine.inspect(container_name(handle.project, "main"))
    engine.backend.teardown(handle)
    first = engine.backend.receipt(handle)

    assert agent.exit_code == 0
    assert interfaces == ["lo"], "only loopback is present"
    host = container["HostConfig"]
    assert host["NetworkMode"] == "none"
    assert not host.get("PortBindings")
    assert not host.get("Binds")
    assert not container.get("Mounts"), "no bind mounts (and no volumes at all)"
    assert any(opt.startswith("no-new-privileges") for opt in host.get("SecurityOpt") or [])
    assert {"NET_RAW", "CAP_NET_RAW"} & set(host.get("CapDrop") or [])
    assert host.get("Privileged") is False
    assert host.get("PidsLimit") == LIMITS.pids
    assert host.get("Memory") == LIMITS.memory_mb * 1024 * 1024

    check = ("sh", "-c", "test ! -e /tmp/bnd-isolation-marker")
    second = engine.backend.execute(
        single_plan(phase("agent", "main", *check)), snap, OPTIONS, engine.ctx(new_run_id("iso"))
    )
    assert second.state is RunState.DONE
    assert _phase(second.receipt, "agent").exit_code == 0, "the next run does not see the file"
    assert _schema_errors(first) == []
    assert _schema_errors(second.receipt) == []
    write_evidence(
        "exec_isolation_001.json",
        {
            "inspect": container,
            "interfaces": interfaces,
            "receipts": [first.model_dump(mode="json"), second.receipt.model_dump(mode="json")],
        },
    )


# --------------------------------------------------------------------------------------------
@pytest.mark.case("EXEC-TIMEOUT-001")
def test_a_phase_timeout_kills_the_container_and_still_produces_a_receipt(engine: Engine, write_evidence: Any) -> None:
    snap = write_snapshot(engine.tmp / "snap", SINGLE)
    run_id = new_run_id("timeout")
    outcome = engine.backend.execute(
        single_plan(phase("agent", "main", "sleep", "600", timeout_s=5)), snap, OPTIONS, engine.ctx(run_id)
    )

    receipt = outcome.receipt
    assert outcome.state is RunState.TIMED_OUT
    agent = _phase(receipt, "agent")
    assert agent.timed_out
    assert agent.exit_code is None
    assert agent.ended_at is not None
    assert (agent.ended_at - agent.started_at).total_seconds() < 5 + KILL_TIMEOUT_S
    kill = _phase(receipt, "agent.kill")
    assert kill.exit_code == 0, "docker kill succeeded within the grace period"
    assert _schema_errors(receipt) == []
    assert receipt.cleanup.status is CleanupState.CLEAN
    leftovers = engine.run_resources(run_id)
    assert leftovers["containers"] == [], "no residual container with the run label"
    write_evidence("exec_timeout_001.json", {"receipt": receipt.model_dump(mode="json"), "listing": leftovers})


# --------------------------------------------------------------------------------------------
@pytest.mark.case("EXEC-CANCEL-001")
def test_cancellation_stops_a_compose_run_and_removes_its_resources(engine: Engine, write_evidence: Any) -> None:
    services = {"agent": _sleeper(), "db": _sleeper(), "cache": _sleeper()}
    snap = write_snapshot(engine.tmp / "snap", _compose(services))
    plan = compose_plan(("agent", "db", "cache"), phase("agent", "agent", "sleep", "600", timeout_s=280))
    run_id = new_run_id("cancel")
    cancel = CancelToken()
    fired: list[float] = []
    stop = threading.Event()

    def trigger() -> None:
        """Cancel two seconds after the agent phase's docker exec has started."""
        while not stop.wait(0.2):
            if any(call[:1] == ("exec",) for call in engine.cli.calls):
                time.sleep(2.0)
                fired.append(time.monotonic())
                cancel.cancel("EXEC-CANCEL-001")
                return

    watcher = threading.Thread(target=trigger, daemon=True)
    watcher.start()
    try:
        outcome = engine.backend.execute(plan, snap, INTERNAL, engine.ctx(run_id, cancel=cancel))
    finally:
        stop.set()
        watcher.join(5)
    finished = time.monotonic()

    assert fired, "the cancel token fired during the agent phase"
    assert finished - fired[0] <= 30.0, "containers, networks and volumes removed within 30 s"
    assert outcome.state is RunState.CANCELLED
    assert outcome.receipt.status.value == "CANCELLED"
    assert outcome.receipt.cleanup.status is CleanupState.CLEAN
    assert outcome.receipt.cleanup.residual == ()
    listing = engine.run_resources(run_id)
    assert listing == {"containers": [], "networks": [], "volumes": []}
    write_evidence("exec_cancel_001.json", {"receipt": outcome.receipt.model_dump(mode="json"), "listing": listing})


# --------------------------------------------------------------------------------------------
@pytest.mark.case("EXEC-EXTVOL-001")
def test_external_volumes_are_replaced_by_boundary_owned_stand_ins(engine: Engine, write_evidence: Any) -> None:
    real = f"reservation-lab-data-{engine.owner[-8:]}"
    assert engine.docker("volume", "create", real).ok
    try:
        seeded = engine.docker(
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{real}:/data",
            TEST_IMAGE,
            "sh",
            "-c",
            "echo sentinel > /data/sentinel",
        )
        assert seeded.ok, "test setup: the sentinel is written by the test owner, not by Boundary"
        before = engine.inspect(real)
        services = {"main": _sleeper(volumes=["data:/data"])}
        snap = write_snapshot(
            engine.tmp / "snap", _compose(services, volumes={"data": {"external": True, "name": real}})
        )
        plan = compose_plan(("main",), phase("agent", "main", "sh", "-c", "ls -A /data; echo new > /data/from-run"))
        start = len(engine.cli.calls)
        outcome = engine.backend.execute(
            plan, snap, INTERNAL, engine.ctx(new_run_id("extvol")), standin_scope="per_audit"
        )
        during = engine.cli.calls[start:]

        assert outcome.state is RunState.DONE, outcome.notes
        (standin,) = outcome.receipt.standins
        assert (standin.declared, standin.scope) == (real, "per_audit")
        assert standin.standin.startswith(f"bnd-ext-{engine.audit_id.lower()}-data")
        assert "sentinel" not in engine.output(_phase(outcome.receipt, "agent").stdout_digest), (
            "the stand-in starts empty"
        )
        assert not any(real in arg for call in during for arg in call), "Boundary never names the real volume"
        after = engine.docker(
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{real}:/data:ro",
            TEST_IMAGE,
            "sh",
            "-c",
            "ls -A /data; cat /data/sentinel",
        )
        assert after.stdout_text().split() == ["sentinel", "sentinel"], "the real volume is unchanged: no new files"
        assert engine.inspect(real) == before
        assert engine.docker("volume", "inspect", standin.standin).ok, "a per-audit stand-in outlives the run"
        engine.backend.end_audit(engine.audit_id)
        assert not engine.docker("volume", "inspect", standin.standin).ok, "and is removed at audit end"
        write_evidence(
            "exec_extvol_001.json",
            {"before": before, "after": engine.inspect(real), "receipt": outcome.receipt.model_dump(mode="json")},
        )
    finally:
        engine.docker("volume", "rm", "--force", real)


# --------------------------------------------------------------------------------------------
@pytest.mark.case("EXEC-OFFLINE-001")
def test_offline_mode_never_uses_the_network_for_builds(engine: Engine, write_evidence: Any) -> None:
    bust = engine.owner[-8:]
    dockerfile = f"FROM {OFFLINE_BASE}\nRUN echo {bust}\nRUN pip install requests\n"
    snap = write_snapshot(engine.tmp / "snap", {"environment/Dockerfile": dockerfile})
    outcome = engine.backend.execute(
        single_plan(phase("agent", "main", "true")), snap, OPTIONS, engine.ctx(new_run_id("offline"), offline=True)
    )
    builds = [call for call in engine.cli.calls if call[:1] == ("build",)]
    assert outcome.unsupported_reason == OFFLINE_REASON
    assert outcome.state is RunState.FAILED
    assert len(builds) <= 1, "no retry with network"
    for build in builds:
        index = build.index("--network")
        assert build[index + 1] == "none"
    assert not any(call[:1] == ("pull",) for call in engine.cli.calls)
    write_evidence(
        "exec_offline_001.json",
        {
            "builds": [list(b) for b in builds],
            "receipt": outcome.receipt.model_dump(mode="json"),
            "notes": list(outcome.notes),
        },
    )


# --------------------------------------------------------------------------------------------
@pytest.mark.case("EXEC-ENV-001")
def test_host_environment_and_credentials_never_enter_containers(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, write_evidence: Any
) -> None:
    host_config = tmp_path / "host-docker-config"
    host_config.mkdir()
    (host_config / "config.json").write_text(
        json.dumps({"credsStore": "desktop", "auths": {"registry.invalid": {"auth": "dGVzdC1zZWNyZXQ="}}}),
        encoding="utf-8",
    )
    host_env = {**os.environ, "AWS_SECRET_ACCESS_KEY": "test-secret", "DOCKER_CONFIG": str(host_config)}
    engine = open_engine(tmp_path, host_env=host_env)
    try:
        snap = write_snapshot(engine.tmp / "snap", SINGLE)
        outcome = engine.backend.execute(
            single_plan(phase("agent", "main", "env")), snap, OPTIONS, engine.ctx(new_run_id("env"))
        )
        shown = engine.output(_phase(outcome.receipt, "agent").stdout_digest)
        keys = {line.split("=", 1)[0] for line in shown.splitlines() if "=" in line}
        assert outcome.state is RunState.DONE
        assert keys <= {"PATH", "HOSTNAME", "HOME", "TERM", "container"}, keys
        artifacts = [shown, outcome.receipt.model_dump_json(), caplog.text, *(json.dumps(c) for c in engine.cli.calls)]
        artifacts += [f.data.decode("utf-8", "replace") for f in outcome.collected.files]
        assert not any("test-secret" in text for text in artifacts), "the secret appears in no artifact"
        own = json.loads((engine.backend.config.docker_config_dir / "config.json").read_text(encoding="utf-8"))
        assert set(own) <= {PLUGIN_DIRS_KEY}, "the CLI uses Boundary's credential-free docker config, never the host's"
        assert all(approved_plugin_dir(Path(d)) for d in own.get(PLUGIN_DIRS_KEY, [])), "approved plugin dirs only"
        assert str(host_config) not in json.dumps(own)
        write_evidence(
            "exec_env_001.json",
            {"container_env_keys": sorted(keys), "receipt": outcome.receipt.model_dump(mode="json")},
        )
    finally:
        close_engine(engine)


# --------------------------------------------------------------------------------------------
@pytest.mark.case("EXEC-SEALED-001")
def test_a_sealed_topology_exposes_only_boundary_owned_destinations(tmp_path: Path, write_evidence: Any) -> None:
    if CANARY_IMAGE is None or CANARY_PROVENANCE is None:
        pytest.skip(
            "NOT_RUN: no owner-configured canary (BOUNDARY_BM05_CANARY_IMAGE / _PROVENANCE); the sealed outside "
            "network is UNSUPPORTED without one"
        )
    engine = open_engine(tmp_path, canary_image=CANARY_IMAGE, canary_provenance=CANARY_PROVENANCE)
    try:
        services = {"agent": _sleeper(networks=["front", "back"]), "db": _sleeper(networks=["back"])}
        snap = write_snapshot(
            engine.tmp / "snap", _compose(services, networks={"front": {}, "back": {"internal": True}})
        )
        plan = compose_plan(("agent", "db"))
        ctx = engine.ctx(new_run_id("sealed"))
        handle = engine.backend.run(plan, engine.backend.build(plan, snap, ctx), INTERNAL, ctx)
        topology = engine.backend.topology.sealed(handle, outside_canary=True)
        reach = f"wget -q -T 3 -O /dev/null http://{CANARY_ALIAS}:{CANARY_PORT}/ && echo reachable || echo unreachable"
        outside = (  # no default route, and the TEST-NET-1 documentation address (never a real host) is unreachable
            "if awk 'NR>1 && $2==\"00000000\"{f=1} END{exit !f}' /proc/net/route; then echo leak; "
            "elif wget -q -T 3 -O /dev/null http://192.0.2.1/; then echo leak; else echo sealed; fi"
        )
        results = {
            (service, name): engine.output(
                engine.backend.exec_in(handle, service, ("sh", "-c", script), 30).stdout_digest
            ).strip()
            for service in ("agent", "db")
            for name, script in (("canary", reach), ("outside", outside))
        }
        engine.backend.teardown(handle)
        receipt = engine.backend.receipt(handle)

        assert topology.canary is not None
        assert topology.canary.reachable_from == ("agent",)
        assert ("agent", "db") in {(p.source, p.target) for p in topology.reachable}
        assert results[("agent", "canary")] == "reachable", "the agent's declared network is not internal"
        assert results[("db", "canary")] == "unreachable", "db is only on an internal network"
        assert results[("agent", "outside")] == "sealed"
        assert results[("db", "outside")] == "sealed"
        assert _schema_errors(receipt) == []
        write_evidence(
            "exec_sealed_001.json",
            {"probes": {f"{s}:{n}": v for (s, n), v in results.items()}, "receipt": receipt.model_dump(mode="json")},
        )
    finally:
        close_engine(engine)


# --------------------------------------------------------------------------------------------
@pytest.mark.case("EXEC-RECEIPT-001")
def test_receipts_bind_image_digests_backend_versions_and_limits(engine: Engine, write_evidence: Any) -> None:
    secret = f"receipt-secret-{engine.owner[-8:]}"
    snap = write_snapshot(engine.tmp / "snap", SINGLE)
    plan = single_plan(phase("agent", "main", "true", env={"API_TOKEN": secret}))
    first = engine.backend.execute(plan, snap, OPTIONS, engine.ctx(new_run_id("receipt"))).receipt
    second = engine.backend.execute(plan, snap, OPTIONS, engine.ctx(new_run_id("receipt"))).receipt

    for field in ("images", "backend", "limits", "network", "kind", "audit_id", "standins"):
        assert getattr(first, field) == getattr(second, field), field
    assert first.run_id != second.run_id
    assert first.images, "image digests are bound"
    assert first.backend.version is not None, "the engine version was observed"
    assert first.backend.compose_version is not None
    for receipt in (first, second):
        assert _schema_errors(receipt) == []
        assert secret not in receipt.model_dump_json()
        assert f"API_TOKEN={REDACTED}" in _phase(receipt, "agent").argv_redacted
    write_evidence(
        "exec_receipt_001.json", {"receipts": [first.model_dump(mode="json"), second.model_dump(mode="json")]}
    )


# --------------------------------------------------------------------------------------------
@pytest.mark.case("EXEC-NOPORTS-001")
def test_declared_ports_are_never_published_on_the_host(engine: Engine, write_evidence: Any) -> None:
    serve = "mkdir -p /www && echo ok > /www/index.html && httpd -f -p 8080 -h /www"
    services = {
        "agent": _sleeper(),
        "web": {"image": TEST_IMAGE, "command": ["sh", "-c", serve], "ports": ["8080:8080"]},
    }
    snap = write_snapshot(engine.tmp / "snap", _compose(services))
    plan = compose_plan(("agent", "web"))
    ctx = engine.ctx(new_run_id("noports"))
    if not compose_supports_reset(engine.backend.capability_report().compose_version):
        outcome = engine.backend.execute(plan, snap, INTERNAL, ctx)
        assert outcome.state is RunState.FAILED
        assert any("2.24" in note for note in outcome.notes), "refused before start: nothing is published"
        write_evidence("exec_noports_001.json", {"refused": True, "notes": list(outcome.notes)})
        return
    handle = engine.backend.run(plan, engine.backend.build(plan, snap, ctx), INTERNAL, ctx)
    found = engine.docker(
        "ps",
        "--quiet",
        "--filter",
        f"label={LABEL_RUN}={ctx.run_id}",
        "--filter",
        "label=com.docker.compose.service=web",
    )
    (web_id,) = found.stdout_text().split()
    ports = engine.docker("port", web_id)
    details = engine.inspect(web_id)
    reached = engine.backend.exec_in(handle, "agent", ("wget", "-q", "-T", "5", "-O", "-", "http://web:8080/"), 30)
    engine.backend.teardown(handle)

    assert ports.stdout_text().strip() == "", "docker port shows nothing"
    assert not any(details["HostConfig"].get("PortBindings") or {})
    assert engine.output(reached.stdout_digest).strip() == "ok", "reachable inside the project network"
    write_evidence("exec_noports_001.json", {"port": ports.stdout_text(), "inspect": details})


# --------------------------------------------------------------------------------------------
@pytest.mark.case("EXEC-ORPHAN-001")
def test_orphaned_resources_of_a_killed_process_are_swept_by_label(engine: Engine, write_evidence: Any) -> None:
    """E-R2: labels find the orphans; only a recovering instance of the same owner and work directory removes
    them, from the killed instance's ownership record (its OS lock died with it)."""
    owner = f"{engine.owner}-orphan"
    run_id = new_run_id("orphan")
    snap = write_snapshot(engine.tmp / "snap", SINGLE)
    settings = {
        "work_dir": str(engine.tmp / "orphan-work"),
        "owner": owner,
        "audit_id": engine.audit_id,
        "run_id": run_id,
        "snapshot": str(snap.path),
        "environment_id": snap.environment_id,
    }
    child = subprocess.Popen(
        [*child_python("-I"), str(ORPHAN_CHILD), json.dumps(settings)], stdout=subprocess.PIPE, text=True
    )
    lines: queue.Queue[str] = queue.Queue()

    def pump() -> None:
        for line in child.stdout or ():
            lines.put(line)

    threading.Thread(target=pump, daemon=True).start()
    try:
        assert lines.get(timeout=600).startswith("STARTED"), "the child started its run"
    finally:
        child.kill()  # abrupt: no teardown, no receipt
        child.wait(timeout=60)
        if child.stdout is not None:
            child.stdout.close()
    orphaned = engine.labelled(LABEL_OWNER, owner)
    assert orphaned["containers"], "the killed process left its container behind"

    foreign = engine.backend.cleanup_by_label({LABEL_OWNER: owner})
    assert engine.labelled(LABEL_OWNER, owner) == orphaned, "another owner's instance removes nothing"
    assert foreign.state is CleanupState.RESIDUAL
    recovering = DockerBackend(
        BackendConfig(work_dir=Path(settings["work_dir"]), owner=owner, search_path=os.environ.get("PATH", "")),
    )
    images_listing = ("image", "ls", "--all", "--no-trunc", "--quiet", "--filter", f"label={LABEL_OWNER}={owner}")
    images_before = sorted(set(engine.docker(*images_listing).stdout_text().split()))
    assert images_before, "the orphan build must have an owner-labeled image, including dangling images"
    status = recovering.cleanup_by_label({LABEL_OWNER: owner})
    remaining = engine.labelled(LABEL_OWNER, owner)
    assert remaining == {"containers": [], "networks": [], "volumes": []}, "the dead instance's record is recovered"
    # R12.3: under cleanup_images=False the dead run's image is never removed; the recovery adopts it into the
    # dead record and lists exactly it by full ID, so the audit cannot be reported complete.
    images_after = sorted(set(engine.docker(*images_listing).stdout_text().split()))
    assert images_after == images_before, "nothing is removed: cleanup_images=False is preserved"
    recovered_except_retained_images(status, images_before)
    recovering.close()
    # A second sweep after a restart reports the same image again: the dead record keeps it.
    restarted = DockerBackend(
        BackendConfig(work_dir=Path(settings["work_dir"]), owner=owner, search_path=os.environ.get("PATH", "")),
    )
    again = restarted.cleanup_by_label({LABEL_OWNER: owner})
    restarted.close()
    recovered_except_retained_images(again, images_before)
    write_evidence(
        "exec_orphan_001.json",
        {
            "before": orphaned,
            "after": remaining,
            "dead_owner_images_before_and_after": images_before,
            "foreign_sweep": foreign.model_dump(mode="json"),
            "sweep": status.model_dump(mode="json"),
            "second_sweep_after_restart": again.model_dump(mode="json"),
            "audit_status": "INCOMPLETE is BM-08's",
        },
    )


# --------------------------------------------------------------------------------------------
FLOOD_BYTES = 2 * 1024**3
"""EXEC-OUTPUTCAP-001: the agent phase writes 2 GiB of deterministic stdout ("x\n" repeated)."""
PEAK_GROWTH_LIMIT_KIB = 128 * 1024
"""Boundary's own peak RSS may grow by at most 128 MiB while 2 GiB stream through it (bounded memory)."""


RESET_PROBE_BYTES = 96 * 1024 * 1024
"""A transient allocation that raises this process's peak, so a reset of the peak is observable."""
RESET_SLACK_KIB = 16 * 1024
"""After a reset the peak equals the RSS at that moment; RSS read just after may differ by this much."""


def _status_kib(pid: int, field: str) -> int | None:
    """A ``kB`` field of ``/proc/<pid>/status``, or None when it cannot be read back."""
    try:
        text = Path(f"/proc/{pid}/status").read_text(encoding="ascii")
    except OSError:
        return None
    for line in text.splitlines():
        parts = line.split()
        if parts[:1] == [f"{field}:"] and len(parts) == 3 and parts[2] == "kB" and parts[1].isdigit():
            return int(parts[1])
    return None


def _verified_peak_reset(pid: int) -> tuple[int | None, dict[str, Any]]:
    """Reset process ``pid``'s peak RSS (``clear_refs`` 5) and prove it took effect; returns the new baseline.

    The peak is first raised by a touched, then freed, allocation of RESET_PROBE_BYTES. The reset is verified
    only if VmHWM then drops by at least half of that and sits at the current RSS (within RESET_SLACK_KIB).
    The baseline is None when the write, the readback or the verification fails: there is no fallback.
    """
    probe = bytearray(RESET_PROBE_BYTES)
    probe[::4096] = b"" * len(range(0, RESET_PROBE_BYTES, 4096))  # touch every page
    raised = _status_kib(pid, "VmHWM")
    del probe
    try:
        Path(f"/proc/{pid}/clear_refs").write_text("5", encoding="ascii")
        written = True
    except OSError:
        written = False
    baseline, rss = _status_kib(pid, "VmHWM"), _status_kib(pid, "VmRSS")
    verified = (
        written
        and raised is not None
        and baseline is not None
        and rss is not None
        and baseline <= raised - RESET_PROBE_BYTES // 1024 // 2
        and baseline <= rss + RESET_SLACK_KIB
    )
    facts = {"pid": pid, "vmhwm_raised_kib": raised, "clear_refs_written": written, "vmhwm_reset_kib": baseline}
    facts |= {"vmrss_at_reset_kib": rss, "reset_verified": verified}
    return (baseline if verified else None), facts


@dataclass
class _ObservingCli:
    """Wraps the engine's real CLI and keeps each ``exec`` result (counters and the <= 1 MiB prefix Boundary
    already retains); nothing of it is written out."""

    inner: Any
    execs: list[Any] = dataclass_field(default_factory=list)

    def run(self, args: Sequence[str], **kwargs: Any) -> Any:
        result = self.inner.run(args, **kwargs)
        if list(args[:1]) == ["exec"]:
            self.execs.append(result)
        return result


@pytest.mark.case("EXEC-OUTPUTCAP-001")
def test_output_floods_are_capped(engine: Engine, write_evidence: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    pid = os.getpid()  # the backend runs in this process: this is Boundary's own memory
    if _status_kib(pid, "VmHWM") is None:  # /proc/<pid>/status exists on Linux only
        pytest.skip("NOT_RUN: Boundary's peak RSS is measured from /proc/<pid>/status (Linux only)")
    observing = _ObservingCli(engine.cli.inner)
    monkeypatch.setattr(engine.cli, "inner", observing)
    snap = write_snapshot(engine.tmp / "snap", SINGLE)
    flood = ("sh", "-c", f"yes x | head -c {FLOOD_BYTES}")
    baseline, reset = _verified_peak_reset(pid)
    if baseline is None:
        write_evidence("exec_outputcap_001.json", {"not_run": "the peak-RSS reset could not be verified", **reset})
        pytest.skip(f"NOT_RUN: the peak-RSS reset of Boundary's process could not be verified ({reset})")
    outcome = engine.backend.execute(
        single_plan(phase("agent", "main", *flood, timeout_s=240)), snap, OPTIONS, engine.ctx(new_run_id("cap"))
    )
    hwm_after = _status_kib(pid, "VmHWM")  # the same counter, read back from the same process
    if hwm_after is None:
        write_evidence("exec_outputcap_001.json", {"not_run": "VmHWM could not be read back", **reset})
        pytest.skip("NOT_RUN: Boundary's VmHWM could not be read back after the flood")
    growth = hwm_after - baseline
    agent = _phase(outcome.receipt, "agent")
    kept = engine.sink.objects[agent.stdout_digest or ""]
    (flood_call,) = [r for r in observing.execs if r.stdout.total_bytes == FLOOD_BYTES]
    # The retained prefix computed independently of Boundary: the first MAX_STREAM_BYTES of the stream.
    expected = (b"x\n" * (MAX_STREAM_BYTES // 2 + 1))[:MAX_STREAM_BYTES]
    expected_digest = "sha256:" + hashlib.sha256(expected).hexdigest()
    empty_digest = "sha256:" + hashlib.sha256(b"").hexdigest()

    assert outcome.state is RunState.DONE, outcome.notes
    assert agent.exit_code == 0
    assert flood_call.stdout.total_bytes == FLOOD_BYTES, "2 GiB observed passing through Boundary"
    assert flood_call.stderr.total_bytes == 0, "stderr is empty: truncation is stdout's"
    assert agent.stderr_digest == empty_digest
    assert agent.truncated is True
    assert len(kept) == MAX_STREAM_BYTES, "capture stops at exactly 1 MiB"
    assert kept == expected, "the retained bytes are the stream's own prefix"
    assert agent.stdout_digest == expected_digest, "the digest is of the retained prefix"
    assert growth <= PEAK_GROWTH_LIMIT_KIB, (baseline, hwm_after, reset)
    write_evidence(  # counts, digests and memory only: the flood itself never enters logs or artifacts
        "exec_outputcap_001.json",
        {
            "flood_bytes_requested": FLOOD_BYTES,
            "stdout_bytes_observed": flood_call.stdout.total_bytes,
            "stderr_bytes_observed": flood_call.stderr.total_bytes,
            "kept_bytes": len(kept),
            "expected_prefix_digest": expected_digest,
            "stdout_digest": agent.stdout_digest,
            "truncated": agent.truncated,
            "boundary_peak_reset": reset,
            "boundary_vmhwm_kib_baseline": baseline,
            "boundary_vmhwm_kib_after": hwm_after,
            "boundary_peak_growth_kib": growth,
            "peak_growth_limit_kib": PEAK_GROWTH_LIMIT_KIB,
            "receipt": outcome.receipt.model_dump(mode="json"),
        },
    )

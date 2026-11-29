"""``boundary audit --offline`` makes no network connections (CLI-OFFLINE-001).

Setup, before the audit window and with the network allowed: ``boundary doctor --prepare`` pulls the
lab's digest-pinned images (the job's pinned pulls are the other permitted source).

The audit window: ``boundary audit <lab> --offline --json`` runs as a **child process inside a fresh
Linux network namespace** whose only interface is ``lo`` (down). Boundary's whole process tree
(Python, the docker CLI and Compose) lives in it. The Docker daemon stays reachable through its Unix
socket, which a network namespace does not affect. The namespace comes from the first mechanism that
works on the runner:

1. ``unshare --user --map-root-user --net`` (unprivileged user and network namespaces);
2. ``sudo -n unshare --net`` with ``setpriv`` back to this user and its groups (non-interactive sudo).

Neither works: the test is skipped as NOT_RUN with both reasons; it never passes on a proxy.

Inside the child, a small driver runs ``ontral_boundary.cli.main.run``. It records, without
changing them, BM-05's compose overrides and ``exec.build`` events (``bm15_offline.recording``),
and reads the namespace's ``/proc/net/snmp`` and ``/proc/net/snmp6`` counters before and after.

What the evidence (``BM-15/CLI-OFFLINE-001.json``) proves:

* **Boundary's process tree attempted no IP connection** during the audit, loopback included: every
  IPv4/IPv6 output counter of the namespace is unchanged. That is ``Ip OutRequests``, ``Ip
  OutNoRoutes`` (a failed route lookup, which any connection attempt in this namespace would be),
  ``Tcp ActiveOpens``, ``Udp/UdpLite OutDatagrams`` and the ``Ip6``/``Udp6`` equivalents. The
  driver also shows ``/proc/net/dev`` lists only ``lo``, so the counters are the namespace's.
* **Every build ran with the network denied**: each receipt phase *named* ``build`` (at least one
  is required) is a ``docker compose ... build`` whose override, as BM-05 rendered it, gives every
  built service ``build.network: none``, or a ``docker build --network none``. Each ``exec.build``
  event says ``offline=True`` and exit 0.
* **The daemon reported no image pull while the audit ran**. ``t0`` is taken (nanoseconds) only
  after ``doctor --prepare`` returned, so the setup's own pulls are before it. A live subscription,
  ``docker events --since t0 --filter type=image``, starts before the audit child and stops after
  the child exited and the stream went quiet. Its ``--since`` replays anything between ``t0`` and
  the subscription, so a late start loses nothing, and it reads the live stream, not the daemon's
  bounded event buffer after the fact. Every image event with ``timeNano >= t0`` is recorded, the
  subscription must still be running when it is stopped, and no recorded event may be a ``pull``.
* The result is COMPLETED, ``profile.offline`` and ``subject.offline`` are true, there are no model
  calls and no model identity, and every run network is ``none`` or ``internal``.

What it does not prove: the daemon's own network use other than image pulls (for example a registry
metadata lookup by BuildKit, which emits no image event) is not observable from an unprivileged
runner; BM-05's offline pre-check (base images present locally) and ``build.network: none`` are
what deny it.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Final

import pytest
from bm15_env import python_flags, write_evidence
from bm15_offline import BuildRecord, EventStream, build_offline_problems, events_argv, image_events, pulls
from bm15_system import DockerLayout

pytestmark = [pytest.mark.docker, pytest.mark.timeout(2400)]

HELPERS: Final = Path(__file__).resolve().parents[1] / "BM-15"
CHILD_TIMEOUT_S: Final = 1800.0
# USER/LOGNAME keep the child's principal (getpass) equal to this process's, so the audit's handle
# is readable here; nothing else from this environment (no tokens) reaches the child.
ENV_KEYS: Final = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "DOCKER_HOST")
# Counters that move when anything in the namespace sends, or tries to send, an IP packet.
COUNTERS: Final = (
    ("Ip", "OutRequests"),
    ("Ip", "OutNoRoutes"),
    ("Tcp", "ActiveOpens"),
    ("Udp", "OutDatagrams"),
    ("UdpLite", "OutDatagrams"),
    ("Ip6", "OutRequests"),
    ("Ip6", "OutNoRoutes"),
    ("Udp6", "OutDatagrams"),
)
DRIVER: Final = """
import json, sys
sys.path.insert(0, sys.argv[1])
from bm15_offline import recording

def read(name):
    try:
        with open(name, encoding="ascii") as handle:
            return handle.read()
    except OSError:
        return None

def interfaces():
    text = read("/proc/net/dev") or ""
    return [line.split(":", 1)[0].strip() for line in text.splitlines()[2:] if ":" in line]

out_path, argv = sys.argv[2], sys.argv[3:]
links = interfaces()
before = {"snmp": read("/proc/net/snmp"), "snmp6": read("/proc/net/snmp6")}
from ontral_boundary.cli.main import run
with recording() as record:
    code = run(argv)
after = {"snmp": read("/proc/net/snmp"), "snmp6": read("/proc/net/snmp6")}
with open(out_path, "w", encoding="utf-8") as handle:
    json.dump({"exit": code, "interfaces": links, "before": before, "after": after, **record.to_json()}, handle)
raise SystemExit(code)
"""


def _child_env() -> dict[str, str]:
    """Only what the CLI child needs; never tokens (the sudo mechanism puts these on its command line)."""
    env = {key: os.environ[key] for key in ENV_KEYS if key in os.environ}
    env.update(PYTHONIOENCODING="utf-8", NO_COLOR="1")
    return env


def _mechanisms(env: dict[str, str]) -> list[tuple[str, list[str]]]:
    getuid, getgid = getattr(os, "getuid", None), getattr(os, "getgid", None)
    if getuid is None or getgid is None:
        return []
    uid, gid = int(getuid()), int(getgid())
    pairs = [f"{key}={value}" for key, value in env.items()]
    return [
        ("unshare --user --map-root-user --net", ["unshare", "--user", "--map-root-user", "--net", "--"]),
        (
            "sudo -n unshare --net + setpriv to this user",
            [
                *("sudo", "-n", "unshare", "--net", "--", "setpriv", f"--reuid={uid}", f"--regid={gid}"),
                *("--init-groups", "--", "env", "-i", *pairs),
            ],
        ),
    ]


def _isolation(docker: list[str], env: dict[str, str]) -> tuple[str, list[str]] | str:
    """The first namespace mechanism that isolates the network and still reaches the daemon, or why none did."""
    platform: str = str(sys.platform)  # a plain value: the check is made at run time on every OS
    if not platform.startswith("linux"):
        return f"NOT_RUN: network namespaces need Linux (this is {platform})"
    reasons: list[str] = []
    for name, prefix in _mechanisms(env):
        if shutil.which(prefix[0]) is None:
            reasons.append(f"{name}: {prefix[0]} is not installed")
            continue
        try:
            links = subprocess.run(
                [*prefix, "cat", "/proc/net/dev"], capture_output=True, env=env, timeout=60, check=False
            )
            daemon = subprocess.run(
                [*prefix, *docker, "version", "--format", "{{.Server.Version}}"],
                capture_output=True,
                env=env,
                timeout=120,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            reasons.append(f"{name}: {type(exc).__name__}")
            continue
        names = [line.split(":", 1)[0].strip() for line in links.stdout.decode().splitlines()[2:] if ":" in line]
        if links.returncode != 0 or names != ["lo"]:
            reasons.append(f"{name}: no isolated namespace ({links.stderr.decode(errors='replace')[:160].strip()})")
        elif daemon.returncode != 0 or not daemon.stdout.strip():
            reasons.append(f"{name}: the daemon socket is unreachable ({daemon.stderr.decode(errors='replace')[:160]})")
        else:
            return name, prefix
    return "NOT_RUN: no network-namespace mechanism works on this runner: " + "; ".join(reasons)


def _counters(snmp: str | None, snmp6: str | None) -> dict[str, int]:
    values: dict[str, int] = {}
    lines = (snmp or "").splitlines()
    for header, row in zip(lines[::2], lines[1::2], strict=False):
        group, names = header.split(":", 1)
        _, numbers = row.split(":", 1)
        for name, number in zip(names.split(), numbers.split(), strict=False):
            values[f"{group}.{name}"] = int(number)
    for line in (snmp6 or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("-").isdigit():
            for group in ("Udp6", "Ip6"):
                if parts[0].startswith(group):
                    values[f"{group}.{parts[0][len(group) :]}"] = int(parts[1])
                    break
    return values


def _docker_env(layout: DockerLayout, executable: Any) -> dict[str, str]:
    """BM-05's sanitized docker CLI environment for this layout (its docker config directory)."""
    from ontral_boundary.app.compose import compose
    from ontral_boundary.execution.docker_cli import sanitized_environment

    composition = compose(layout.settings())
    try:
        config = composition.backend_config
        assert config is not None
        environment = sanitized_environment(
            os.environ, docker_config_dir=config.docker_config_dir, executable=executable
        )
        return dict(environment.variables)
    finally:
        composition.engine.close()


def _moved(driven: dict[str, Any]) -> tuple[dict[str, int], dict[str, int], dict[str, Any]]:
    """The namespace's counters before and after the audit, and those of :data:`COUNTERS` that moved."""
    before = _counters(driven["before"]["snmp"], driven["before"]["snmp6"])
    after = _counters(driven["after"]["snmp"], driven["after"]["snmp6"])
    keys = [f"{group}.{name}" for group, name in COUNTERS]
    return before, after, {k: (before.get(k), after.get(k)) for k in keys if before.get(k) != after.get(k)}


def _record_and_receipts(layout: DockerLayout, audit_id: str) -> tuple[Any, list[Any]]:
    from ontral_boundary.app.compose import compose

    composition = compose(layout.settings())
    try:
        record = composition.engine.audits.record(audit_id, composition.context())
        with composition.engine.sessions.open() as store:
            receipts = list(store.receipts.query(audit_id=audit_id))
    finally:
        composition.engine.close()
    return record, receipts


def _audit_observed(
    prefix: list[str], env: dict[str, str], executable: Any, layout: DockerLayout, *, out: Path, argv: list[str]
) -> tuple[subprocess.CompletedProcess[bytes], EventStream, list[str], int]:
    """Run the audit child while a live image-event subscription from ``t0`` (taken now) records the daemon."""
    t0_ns = time.time_ns()  # after prepare returned: its pulls are before t0
    docker = list(executable.prefix)  # BM-05's validated argv prefix (a DockerExecutable is not a path)
    stream = EventStream(
        events_argv(docker, t0_ns), _docker_env(layout, executable), out.with_name("image-events.jsonl")
    )
    stream.start()  # live, before the audit child; --since t0 replays anything between t0 and now
    try:
        child = subprocess.run(
            [*prefix, sys.executable, *python_flags(), "-c", DRIVER, str(HELPERS), str(out), *argv],
            capture_output=True,
            env=env,
            cwd=out.parent,
            timeout=CHILD_TIMEOUT_S,
            check=False,
        )
    finally:
        lines = stream.stop()
    return child, stream, lines, t0_ns


@pytest.mark.case("CLI-OFFLINE-001")
def test_offline_audit_uses_local_images_and_makes_no_connections(tmp_path: Path, evidence_dir: Path | None) -> None:
    from ontral_boundary.execution.docker_cli import resolve_docker

    resolution = resolve_docker(None, search_path=os.environ.get("PATH", ""))
    assert resolution.executable is not None, "BM-05's guard authorized this test, so docker resolves"
    env = _child_env()
    isolation = _isolation(list(resolution.executable.prefix), env)
    if isinstance(isolation, str):
        pytest.skip(isolation)
    mechanism, prefix = isolation

    layout = DockerLayout(tmp_path)
    layout.approve("v18")
    lab = layout.env_dir("v18")
    prepared = layout.cli("doctor", "--prepare", str(lab / "IMAGES.toml"), "--json")
    assert prepared.code == 0, prepared.stdout[-3000:]
    assert all(item["result"] == "pulled" for item in prepared.json()["prepare"])

    out = tmp_path / "offline-driver.json"
    argv = ["audit", str(lab), "--offline", "--json", "--no-evidence", *layout.flags()]
    child, stream, lines, t0_ns = _audit_observed(prefix, env, resolution.executable, layout, out=out, argv=argv)
    stderr = child.stderr.decode("utf-8", "replace")
    assert out.is_file(), f"the driver wrote no evidence (exit {child.returncode}): {stderr[-3000:]}"
    driven = json.loads(out.read_text(encoding="utf-8"))
    result = json.loads(child.stdout.decode("utf-8"))
    before, after, moved = _moved(driven)
    events, malformed = image_events(lines, t0_ns)
    pulled = pulls(events)
    record, receipts = _record_and_receipts(layout, result["audit_id"])
    builds = BuildRecord(overrides=driven["overrides"], events=driven["build_events"])
    checked, problems = build_offline_problems(receipts, builds)
    write_evidence(
        evidence_dir,
        "CLI-OFFLINE-001.json",
        {
            "mechanism": mechanism,
            "namespace_interfaces": driven["interfaces"],
            "connection_counters": {"before": before, "after": after, "moved": moved, "checked": list(COUNTERS)},
            "builds": {"checked": checked, "problems": problems, **builds.to_json()},
            "daemon_image_events": {
                "t0_ns": t0_ns,
                "subscription": stream.argv,
                "alive_at_stop": stream.alive_at_stop,
                "lines": len(lines),
                "malformed": malformed,
                "events_at_or_after_t0": events,
                "pulls": pulled,
            },
            "child_exit": child.returncode,
            "result": result,
        },
    )
    assert driven["interfaces"] == ["lo"], driven["interfaces"]
    for group, name in COUNTERS[:4]:
        assert f"{group}.{name}" in before, f"/proc/net/snmp has no {group} {name} counter"
    assert moved == {}, f"Boundary's process tree attempted IP connections: {moved}"
    assert result["status"] == "COMPLETED", result
    assert child.returncode == driven["exit"]
    assert result["profile"]["offline"] is True
    assert result["consumption"]["model_calls"] == 0
    assert record.subject.offline is True, "the subject records offline = true"
    assert record.subject.model is None, "no model identity: no model calls"
    assert checked, "at least one build phase is checked"
    assert problems == [], problems
    assert stream.alive_at_stop, f"the events subscription ended early (exit {stream.exit_code}): window unobserved"
    assert malformed == 0, f"{malformed} unreadable event lines"
    assert pulled == [], f"the daemon pulled images during the offline audit: {pulled}"
    assert all(r.network.mode in ("none", "internal") for r in receipts), [r.network for r in receipts]

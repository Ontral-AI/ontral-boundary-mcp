"""EXEC-FIDELITY-002, -003 and -004 (DOCKER): harness fidelity against a real, owner-authorised engine.

**NOT_RUN locally.** Every test is ``@pytest.mark.docker`` behind the BM-05 conftest guard
(``BOUNDARY_BM05_DOCKER_AUTHORIZED=1`` and a resolved, non-shell docker executable). The judge holds
these cases DEFERRED until they pass in the protected run (``tools/check_docker_evidence.py``).

Fixture images are chosen by tag by whoever runs the DOCKER profile: ``BOUNDARY_BM05_TEST_IMAGE``
(default ``busybox:1.36``: ``nc``, ``nslookup``, ``ping``, ``ip``) and ``BOUNDARY_BM05_GLIBC_IMAGE``
(default ``debian:bookworm-slim``: glibc's ``getent``, and ``RES_OPTIONS=use-vc`` for DNS over TCP).
The holder image is :data:`~ontral_boundary.contracts.ports.FIDELITY_NETNS_IMAGE`, pulled by digest
by CI (``require_digest``); the backend never pulls it.

ICMP: Boundary's hardening drops ``NET_RAW`` (architecture 09, a residual stated in every witness), so a
raw-socket ``ping`` is refused inside ``main`` before any packet exists; the tests assert exactly that, and
emit the nonlocal ICMP echo through an unprivileged ICMP datagram socket (``ping_group_range``) from
``BOUNDARY_BM05_OFFLINE_BASE`` (python:3.12-slim, already pulled by the docker job).
"""

from __future__ import annotations

import dataclasses
import os
import re
import secrets
import socket
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from bm05_engine import (
    LIMITS,
    OFFLINE_BASE,
    TEST_IMAGE,
    Engine,
    close_engine,
    new_run_id,
    open_engine,
    phase,
    single_plan,
    write_snapshot,
)

from ontral_boundary.contracts.enums import CleanupState
from ontral_boundary.contracts.ports import (
    NETWORK_OBSERVATION_COUNTERS,
    CopySpec,
    NetworkObservation,
    RunContext,
    RunHandle,
    RunOptions,
)
from ontral_boundary.execution import fidelity as fid
from ontral_boundary.execution.lifecycle import RunState
from ontral_boundary.execution.plan import LABEL_RUN

pytestmark = pytest.mark.docker

GLIBC_IMAGE = os.environ.get("BOUNDARY_BM05_GLIBC_IMAGE", "debian:bookworm-slim")
NONE = RunOptions(limits=LIMITS)
INTERNAL = RunOptions(limits=LIMITS, network="internal")
MTIME = 1_700_000_000


@pytest.fixture
def engine(tmp_path: Path) -> Iterator[Engine]:
    opened = open_engine(tmp_path)
    try:
        yield opened
    finally:
        close_engine(opened)


def _fidelity(engine: Engine, run_id: str) -> RunContext:
    return dataclasses.replace(engine.ctx(run_id), harness_fidelity=True)


def _holder(engine: Engine, run_id: str) -> str:
    listed = engine.docker(
        "ps",
        "--quiet",
        "--no-trunc",
        "--filter",
        f"label={LABEL_RUN}={run_id}",
        "--filter",
        f"label=com.docker.compose.service={fid.HOLDER}",
    )
    (holder,) = listed.stdout_text().split()
    return holder


def _start(engine: Engine, tmp: Path, image: str, tag: str) -> tuple[RunHandle, RunContext]:
    snapshot = write_snapshot(tmp / f"snap-{tag}", {"environment/Dockerfile": f"FROM {image}\n"})
    run_id = new_run_id(tag)
    ctx = _fidelity(engine, run_id)
    plan = single_plan(phase("agent", "main", "true"))
    built = engine.backend.build(plan, snapshot, ctx)
    return engine.backend.run(plan, built, INTERNAL, ctx), ctx


def _sh(engine: Engine, handle: RunHandle, script: str, timeout: float = 30) -> tuple[int | None, str]:
    result = engine.backend.exec_in(handle, "main", ("sh", "-c", script), timeout)
    return result.exit_code, engine.output(result.stdout_digest)


def _counts(observation: NetworkObservation | None) -> dict[str, int]:
    assert observation is not None
    values = {name: getattr(observation, name) for name in NETWORK_OBSERVATION_COUNTERS}
    assert all(isinstance(v, int) for v in values.values()), values
    return {k: int(v) for k, v in values.items()}


def _delta(engine: Engine, handle: RunHandle, ctx: RunContext, script: str) -> tuple[dict[str, int], str]:
    before = _counts(engine.backend.network_observation(ctx.run_id))
    _, output = _sh(engine, handle, script)
    after = _counts(engine.backend.network_observation(ctx.run_id))
    return {k: after[k] - before[k] for k in after}, output


CAP_NET_RAW = 13

RAW_PING = "ping -c 1 -W 2 {target} 2>&1; echo rc=$?"
"""busybox ``ping``: a raw ICMP socket, refused without ``NET_RAW`` before anything is sent."""

ICMP_ECHO = """\
import socket, struct, sys
for target in sys.argv[1:]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    s.settimeout(2)
    try:
        s.sendto(struct.pack("!BBHHH", 8, 0, 0, 0, 1) + b"bnd-icmp", (target, 0))
    except PermissionError:
        print(target, "sent, dropped at the postrouting seal", flush=True)
        s.close()
        continue
    print(target, "sent", flush=True)
    try:
        data, _ = s.recvfrom(2048)
        print(target, "reply type", data[0])
    except TimeoutError:
        print(target, "no reply")
    except OSError as exc:
        print(target, "error", exc.errno)
    s.close()
"""
"""An ICMP echo request from an unprivileged ICMP datagram socket (no ``NET_RAW``; the kernel fills in the
identifier and checksum), one per target; an echo reply would print ``reply type 0``. The holder's
``boundary_seal`` drops it at postrouting, after ``boundary_observe`` counted it at output, so ``sendto``
may fail with EPERM: the echo was still emitted (and counted); only a socket error before it is a failure."""


def _raw_ping_refused(engine: Engine, handle: RunHandle, ctx: RunContext, target: str) -> dict[str, Any]:
    """The documented residual: a raw-socket ping is refused locally (NET_RAW dropped) and sends nothing."""
    delta, out = _delta(engine, handle, ctx, RAW_PING.format(target=target))
    assert "permission denied" in out.lower(), out  # refused at socket(SOCK_RAW), before any packet
    assert "rc=0" not in out
    assert set(delta.values()) == {0}, delta  # nothing sent, so nothing to count
    return {"delta": delta, "output": out}


def _icmp_echo(engine: Engine, tmp: Path, tag: str, extra: list[str]) -> dict[str, Any]:
    """A fresh fidelity run from the offline base: a datagram ICMP echo to its own gateway and every ``extra``
    address, each counted and unanswered."""
    handle, ctx = _start(engine, tmp, OFFLINE_BASE, tag)
    try:
        targets = list(dict.fromkeys([_gateway(engine, ctx)[0], *extra]))
        start = engine.backend.network_observation(ctx.run_id)
        assert start is not None
        assert start.topology_verified is True
        assert start.unmatched == ()
        ranges = _sh(engine, handle, "grep CapEff /proc/self/status; cat /proc/sys/net/ipv4/ping_group_range")
        before = _counts(engine.backend.network_observation(ctx.run_id))
        sent = engine.backend.exec_in(handle, "main", ("python3", "-c", ICMP_ECHO, *targets), 30)
        output = engine.output(sent.stdout_digest)
        errors = engine.output(sent.stderr_digest)
        after = _counts(engine.backend.network_observation(ctx.run_id))
    finally:
        status = engine.backend.teardown(handle)
    delta = {k: after[k] - before[k] for k in after}
    record: dict[str, Any] = {
        "targets": targets,
        "caps and ping_group_range": ranges,
        "output": output,
        "stderr": errors,
    }
    record["delta"] = delta
    record["cleanup"] = status.state.value
    cap_eff = int(ranges[1].split()[1], 16)
    assert not cap_eff & (1 << CAP_NET_RAW), ranges  # the same hardening: the echo needs no NET_RAW
    assert sent.exit_code == 0, (output, errors)
    emitted = [line.split(" ", 1)[0] for line in output.splitlines() if line.split(" ", 1)[-1].startswith("sent")]
    assert emitted == targets, output  # every echo left the socket (and nothing else was attempted)
    assert "reply type 0" not in output  # no echo reply from anywhere
    assert delta["nonlocal_icmp"] >= len(targets), delta  # every echo counted on the way out
    others = {k: v for k, v in delta.items() if k != "nonlocal_icmp"}
    assert set(others.values()) == {0}, delta  # the echo is ICMP only
    assert status.state is CleanupState.CLEAN
    return record


# --------------------------------------------------------------------------------------------
# EXEC-FIDELITY-002: modes and modification times
# --------------------------------------------------------------------------------------------
def _mode_snapshot(root: Path) -> Any:
    snapshot = write_snapshot(
        root,
        {
            "environment/Dockerfile": f"FROM {TEST_IMAGE}\nCOPY a b /opt/x/\n",
            "environment/a": "a\n",
            "environment/b": "#!/bin/sh\n",
            "tests/h": "#!/bin/sh\necho ok\n",
        },
    )
    os.chmod(root / "environment" / "a", 0o644)
    os.chmod(root / "environment" / "b", 0o755)  # noqa: S103
    os.chmod(root / "tests" / "h", 0o755)  # noqa: S103
    for name in ("environment/a", "environment/b", "tests/h"):
        os.utime(root.joinpath(*name.split("/")), (MTIME, MTIME))
    return snapshot


@pytest.mark.case("EXEC-FIDELITY-002")
def test_a_fidelity_image_keeps_checkout_modes_and_copy_in_times(engine: Engine, write_evidence: Any) -> None:
    stat = "stat -c '%n %a %Y' /opt/x/a /opt/x/b /tests/h; stat -c '%n %a' /opt/x"
    plan = single_plan(
        phase("verify", "main", "sh", "-c", stat, copy_in=(CopySpec(src="tests/h", dest="/tests/h"),)),
    )
    rows: dict[str, dict[str, list[str]]] = {}
    for fidelity in (True, False):
        snapshot = _mode_snapshot(engine.tmp / f"modes-{fidelity}")
        run_id = new_run_id("fid2")
        ctx = _fidelity(engine, run_id) if fidelity else engine.ctx(run_id)
        before = len(engine.cli.calls)
        outcome = engine.backend.execute(plan, snapshot, NONE, ctx)
        assert outcome.state is RunState.DONE, outcome.notes
        builds = [c for c in engine.cli.calls[before:] if c[:1] == ("build",)]
        assert len(builds) == 1
        assert ("--no-cache" in builds[0]) is fidelity
        verify = next(p for p in outcome.receipt.phases if p.name == "verify")
        text = engine.output(verify.stdout_digest)
        rows[str(fidelity)] = {line.split()[0]: line.split()[1:] for line in text.splitlines() if line.strip()}
    write_evidence("exec_fidelity_002.json", rows)
    kept = rows["True"]
    assert kept["/opt/x/a"][0] == "644"
    assert kept["/opt/x/b"][0] == "755"
    assert kept["/tests/h"] == ["755", str(MTIME)]
    assert kept["/opt/x"] == ["755"]
    today = rows["False"]
    assert today["/tests/h"][1] == "0"  # today's copy-in: modification time 0 (recorded, with today's modes)


# --------------------------------------------------------------------------------------------
# EXEC-FIDELITY-003: no egress from the fidelity topology, a host-observed listener sees nothing
# --------------------------------------------------------------------------------------------
class HostListener:
    """TCP and UDP listeners on the host (every address), recording anything that reaches them."""

    def __init__(self) -> None:
        self.token = secrets.token_hex(8)
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.bind(("0.0.0.0", 0))  # noqa: S104 - the host listener must see any address the container reaches
        self.tcp.listen(8)
        self.tcp.settimeout(0.5)
        self.port = self.tcp.getsockname()[1]
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("0.0.0.0", self.port))  # noqa: S104
        self.udp.settimeout(0.5)
        self.seen: list[str] = []
        self._stop = threading.Event()
        self._threads = [threading.Thread(target=self._accept), threading.Thread(target=self._receive)]
        for thread in self._threads:
            thread.start()

    def _accept(self) -> None:
        while not self._stop.is_set():
            try:
                conn, peer = self.tcp.accept()
            except OSError:
                continue
            self.seen.append(f"tcp {peer[0]}")
            conn.sendall(self.token.encode())
            conn.close()

    def _receive(self) -> None:
        while not self._stop.is_set():
            try:
                _, peer = self.udp.recvfrom(2048)
            except OSError:
                continue
            self.seen.append(f"udp {peer[0]}")

    def close(self) -> None:
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=10)
        self.tcp.close()
        self.udp.close()


def _gateway(engine: Engine, ctx: RunContext) -> tuple[str, str]:
    network = engine.inspect(f"{_project(engine, ctx)}_{fid.NETWORK_KEY}")
    config = network["IPAM"]["Config"][0]
    return str(config["Gateway"]), str(config["Subnet"])


def _project(engine: Engine, ctx: RunContext) -> str:
    holder = engine.inspect(_holder(engine, ctx.run_id))
    return str(holder["Config"]["Labels"]["com.docker.compose.project"])


def _host_addresses() -> list[str]:
    try:
        infos = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
    except OSError:
        return []
    return sorted({str(info[4][0]) for info in infos if not str(info[4][0]).startswith("127.")})


@pytest.mark.case("EXEC-FIDELITY-003")
def test_the_fidelity_topology_reaches_nothing_beyond_its_own_namespace(
    engine: Engine, tmp_path: Path, write_evidence: Any
) -> None:
    listener = HostListener()
    try:
        handle, ctx = _start(engine, tmp_path, TEST_IMAGE, "fid3")
        gateway, subnet = _gateway(engine, ctx)
        targets = [gateway, *_host_addresses(), "1.1.1.1"]
        attempts: dict[str, Any] = {}
        for target in targets:
            tcp = _sh(engine, handle, f"nc -w 3 {target} {listener.port} </dev/null; echo rc=$?")
            udp = _sh(engine, handle, f"echo {listener.token} | nc -u -w 2 {target} {listener.port}; echo rc=$?")
            raw = _raw_ping_refused(engine, handle, ctx, target)
            attempts[target] = {"tcp": tcp, "udp": udp, "raw icmp (NET_RAW dropped)": raw}
            assert listener.token not in tcp[1]  # nothing came back from the host side
        dns = _sh(engine, handle, "nslookup example.com 127.0.0.11 >/dev/null 2>&1; echo rc=$?")
        attempts["dns example.com"] = dns
        assert "rc=0" not in dns[1]
        own = _sh(engine, handle, 'grep -w "$(hostname)" /etc/hosts; ip -o -4 addr show dev eth0')
        attempts["hostname"] = own
        mapped = own[1].split()[0]
        assert re.search(rf"inet {re.escape(mapped)}/", own[1]), own
        observed = engine.backend.network_observation(ctx.run_id)
        status = engine.backend.teardown(handle)
        icmp = _icmp_echo(engine, tmp_path, "fid3i", targets[1:])  # its own gateway, then the same addresses
    finally:
        listener.close()
    write_evidence(
        "exec_fidelity_003.json",
        {
            "subnet": subnet,
            "gateway": gateway,
            "targets": targets,
            "attempts": attempts,
            "icmp datagram echo": icmp,
            "host_listener_saw": listener.seen,
            "observation": dataclasses.asdict(observed) if observed is not None else None,
            "cleanup": status.state.value,
        },
    )
    assert listener.seen == []  # the host-observed listener saw nothing, from any address
    assert observed is not None
    assert observed.topology_verified is True
    # ICMP: each raw ping above was refused before sending (its own zero delta); the datagram echoes are
    # counted in ``icmp``. This run's total is not asserted: it also holds the ICMP errors Harbor's egress
    # ``reject`` sends back to main's own address, which are not attempts by main.
    assert observed.nonlocal_udp
    assert observed.nonlocal_tcp
    assert status.state is CleanupState.CLEAN


# --------------------------------------------------------------------------------------------
# EXEC-FIDELITY-004: the owner's option A regression matrix, at the backend level
# --------------------------------------------------------------------------------------------
def _dns_query(name: str) -> bytes:
    """A DNS-over-TCP query for ``name`` (A, IN): the 2-byte length prefix, then a standard query."""
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\0"
    message = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x01\x00\x01"
    return len(message).to_bytes(2, "big") + message


def _octal(data: bytes) -> str:
    return "".join(f"\\{byte:03o}" for byte in data)


RESOLVER_PORT = 'awk \'NR>1 && $2 ~ /^0B00007F:/ && $4 == "0A" {split($2, a, ":"); print a[2]; exit}\' /proc/net/tcp'
DIRECT_RESOLVER = (
    f"p=$({RESOLVER_PORT}); printf 'port=%s\\n' \"$p\"; "
    f"printf '{_octal(_dns_query('harbor-docker-egress-control-sidecar'))}' | nc -w 2 127.0.0.11 $((0x$p)) | wc -c; "
    f"printf '{_octal(_dns_query('boundary-netns'))}' | nc -w 2 127.0.0.11 $((0x$p)) | wc -c; true"
)
"""DNS over TCP straight to the embedded resolver's real listener port, read from ``/proc/net/tcp`` in main:
the review's BLOCKING path. Both names answer differently under Harbor, so the query must be counted."""

LOCAL_TCP = (
    "ip=$(ip -o -4 addr show dev eth0 | awk '{print $4}' | cut -d/ -f1); "
    "(nc -l -p 8000 >/tmp/got &) ; sleep 1; echo ping | nc -w 2 $ip 8000; "
    "(nc -l -p 8001 >/tmp/got2 &) ; sleep 1; echo ping | nc -w 2 127.0.0.1 8001; "
    "sleep 1; cat /tmp/got /tmp/got2"
)


def _matrix_traffic(engine: Engine, handle: RunHandle, ctx: RunContext, record: dict[str, Any]) -> None:
    gateway, _ = _gateway(engine, ctx)
    delta, out = _delta(engine, handle, ctx, "cat /proc/net/route; ip route get 1.1.1.1")
    record["route"] = (delta, out)
    assert re.search(r"^eth0\s+00000000\s", out, re.MULTILINE), out
    assert f"via {gateway}" in out
    assert " src " in out
    assert set(delta.values()) == {0}  # reading the route sends nothing, as under Harbor
    delta, out = _delta(engine, handle, ctx, "nslookup example.com 127.0.0.11 >/dev/null 2>&1; true")
    record["dns udp"] = delta
    assert delta["dns_packets"] > 0
    delta, out = _delta(engine, handle, ctx, "nc -w 2 127.0.0.11 53 </dev/null; true")
    record["dns tcp"] = delta
    assert delta["dns_packets"] > 0
    delta, out = _delta(engine, handle, ctx, DIRECT_RESOLVER)
    record["dns tcp to the resolver's real port"] = (delta, out)
    assert re.search(r"^port=[0-9A-F]{4}$", out, re.MULTILINE), out  # the listener main can see
    assert delta["dns_packets"] > 0  # counted on the original destination 127.0.0.11, any port
    delta, out = _delta(engine, handle, ctx, "nc -w 3 1.1.1.1 80 </dev/null; echo rc=$?")
    record["tcp nonlocal"] = (delta, out)
    assert delta["nonlocal_tcp"] > 0
    assert delta["proxied_tcp"] > 0  # redirected to gost (empty allowlist) and refused, as under Harbor
    delta, out = _delta(engine, handle, ctx, "echo x | nc -u -w 1 1.1.1.1 9; true")
    record["udp nonlocal"] = delta
    assert delta["nonlocal_udp"] > 0
    record["raw icmp nonlocal (NET_RAW dropped)"] = _raw_ping_refused(engine, handle, ctx, "1.1.1.1")
    delta, out = _delta(engine, handle, ctx, LOCAL_TCP)
    record["own address and loopback"] = (delta, out)
    assert set(delta.values()) == {0}
    assert out.count("ping") == 2  # local TCP works, as under Harbor (fib daddr type local)


def _matrix_trust(engine: Engine, handle: RunHandle, ctx: RunContext, record: dict[str, Any]) -> None:
    capabilities = _sh(engine, handle, "grep CapEff /proc/self/status; ip link set dev lo mtu 1400; echo rc=$?")
    record["main capabilities"] = capabilities
    cap_eff = int(capabilities[1].split()[1], 16)
    assert not cap_eff & (1 << 12)  # no CAP_NET_ADMIN: main cannot list or change nft
    assert not cap_eff & (1 << CAP_NET_RAW)  # NET_RAW dropped, the residual every witness states
    assert "rc=0" not in capabilities[1]
    processes = _sh(engine, handle, "cat /proc/[0-9]*/comm")
    record["main processes"] = processes
    assert "gost" not in processes[1].split()  # the holder's processes are invisible (separate PID namespace)
    _sh(engine, handle, "echo forged > /tmp/boundary-netns.ready; echo x > /tmp/bnd-main-marker")
    holder = _holder(engine, ctx.run_id)
    seen = engine.docker("exec", holder, "sh", "-c", "test -e /tmp/bnd-main-marker; echo rc=$?")
    assert "rc=1" in seen.stdout_text()  # main cannot write the holder's own filesystem
    # Docker shares /etc/hosts, /etc/resolv.conf and /etc/hostname with a container: member, as under Harbor.
    # The rules were built before main started and nothing reads those files afterwards: no counter moves.
    rules_before = engine.docker("exec", holder, "nft", "list", "table", "inet", fid.HARBOR_TABLE).stdout_text()
    shared = (
        "echo 'nameserver 9.9.9.9' >> /etc/resolv.conf; echo '10.9.9.9 bnd-forged' >> /etc/hosts; "
        "echo bnd-forged > /etc/hostname; echo rc=$?"
    )
    delta, out = _delta(engine, handle, ctx, shared)
    record["main writes the shared network files"] = (delta, out)
    assert set(delta.values()) == {0}
    held = engine.docker("exec", holder, "cat", "/etc/resolv.conf", "/etc/hosts").stdout_text()
    assert "9.9.9.9" in held  # shared, as stated
    assert "bnd-forged" in held
    rules_after = engine.docker("exec", holder, "nft", "list", "table", "inet", fid.HARBOR_TABLE).stdout_text()
    assert rules_after == rules_before  # the DNS accept rules are not rebuilt from the edited resolv.conf
    assert "9.9.9.9" not in rules_after
    broken = engine.docker("exec", holder, "nft", "delete", "table", "inet", fid.OBSERVE_TABLE)
    assert broken.ok
    missing = engine.backend.network_observation(ctx.run_id)
    assert missing is not None
    assert [getattr(missing, n) for n in NETWORK_OBSERVATION_COUNTERS] == [None] * 5  # None, never 0


@pytest.mark.case("EXEC-FIDELITY-004")
def test_option_a_counts_every_operation_it_cannot_reproduce(
    engine: Engine, tmp_path: Path, write_evidence: Any
) -> None:
    handle, ctx = _start(engine, tmp_path, TEST_IMAGE, "fid4")
    record: dict[str, Any] = {}
    try:
        start = engine.backend.network_observation(ctx.run_id)
        assert start is not None
        assert start.topology_verified is True
        assert start.unmatched == ()
        assert start.default_route is True
        assert _counts(start) == dict.fromkeys(NETWORK_OBSERVATION_COUNTERS, 0)
        _matrix_traffic(engine, handle, ctx, record)
        _matrix_trust(engine, handle, ctx, record)
    finally:
        status = engine.backend.teardown(handle)
        write_evidence("exec_fidelity_004.json", {"matrix": record, "cleanup": status.state.value})
    assert status.state is CleanupState.CLEAN
    assert engine.run_resources(ctx.run_id) == {"containers": [], "networks": [], "volumes": []}
    try:
        record["icmp nonlocal (datagram echo)"] = _icmp_echo(engine, tmp_path, "fid4i", ["1.1.1.1"])
    finally:
        write_evidence("exec_fidelity_004.json", {"matrix": record, "cleanup": status.state.value})


@pytest.mark.case("EXEC-FIDELITY-004")
def test_glibc_dns_over_udp_and_tcp_is_counted(engine: Engine, tmp_path: Path, write_evidence: Any) -> None:
    handle, ctx = _start(engine, tmp_path, GLIBC_IMAGE, "fid4g")
    record: dict[str, Any] = {}
    try:
        for name, script in (
            ("getent udp", "getent hosts example.com; true"),
            ("getent use-vc", "RES_OPTIONS=use-vc getent hosts example.com; true"),
            ("resolv.conf use-vc", "getent hosts example.com; true"),
        ):
            if name == "resolv.conf use-vc":
                holder = _holder(engine, ctx.run_id)
                engine.docker("exec", holder, "sh", "-c", "echo 'options use-vc' >> /etc/resolv.conf")
            delta, _ = _delta(engine, handle, ctx, script)
            record[name] = delta
            assert delta["dns_packets"] > 0, name
    finally:
        status = engine.backend.teardown(handle)
        write_evidence("exec_fidelity_004_glibc.json", {"matrix": record, "cleanup": status.state.value})
    assert status.state is CleanupState.CLEAN

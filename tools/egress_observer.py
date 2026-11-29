"""Trusted host-network egress observer for ISO-EGRESS-002 (BM-00; standard library only).

Usage (CI ``docker-tests`` job; the base revision's copy, on the runner's system Python)::

    /usr/bin/python3 -I -S egress_observer.py observe \\
        --record docker-evidence/egress-observation.json \\
        --observed-report docker-evidence/observed-report.json \\
        --child-timeout-s 720 -- uv run pytest -m "docker and host_observation" ...
    python egress_observer.py ruleset --control-iface br-0123456789ab   # print only; no privilege

``observe`` is one wrapper around one observed pytest child. In order it:

1. creates the labelled control bridge network and the control cgroup slice;
2. loads the nftables table ``inet bnd_egress_obs`` with ``sudo -n nft -f`` and records that it
   is active (forward hook: packets from ``docker0``/``br-*`` to a non-local destination are
   counted per input interface and dropped; output hook: Docker daemon and containerd packets to
   a non-local destination are counted);
3. runs the exclusion, forward and output controls, reading the counters after each;
4. runs the observed child (bounded by ``--child-timeout-s``; SIGINT/SIGTERM are passed on to it);
5. reads the counters with ``sudo -n nft -j list table``;
6. always deletes the table and the control resources;
7. writes the bounded record (``boundary.egress-observation.v1``, at most 64 KiB).

Every policy decision is a pure function (ruleset text, counter parsing, control evaluation,
record status and size cap); the host is reached only through :class:`Host`, so the whole flow is
tested with a fake host. The record stores counts and interface names only, plus the documented
control addresses. ``status`` is ``ACTIVE`` only when every step and control succeeded;
``UNSUPPORTED`` when this host lacks a capability; ``FAILED`` otherwise, always with reasons.
``tools/check_docker_evidence.py`` (the judge) decides what the record proves.

Exit codes of ``observe``: the child's exit code when it ran (124 when it timed out, 130 when it
was cancelled, 127 when it could not be started); 69 only when the observation could not be
established, so the child was not run; 71 when the observer failed once the child was started or
attempted (running it raised, or the counters could not be read or went backwards), so the record
is FAILED; 70 when the record could not be
written. The CI step accepts only 0, 5 and 69. Nothing here sends a packet to a third party: the control
datagrams go to TEST-NET-1 (RFC 5737) or a private address and are dropped on the runner.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

RECORD_SCHEMA = "boundary.egress-observation.v1"
KIND = "host_egress"
RECORD_MAX_BYTES = 64 * 1024
MAX_REASONS = 20
MAX_TEXT = 300
TABLE_FAMILY = "inet"
TABLE_NAME = "bnd_egress_obs"
TABLE = f"{TABLE_FAMILY} {TABLE_NAME}"
PRIORITY = -10  # before Docker's iptables(-nft) filter chains at priority 0; Docker's tables are untouched
CHILD_TIMEOUT_DEFAULT_S = 720
CHILD_TIMEOUT_MAX_S = 840  # the observed CI step has timeout-minutes: 15
COMMAND_TIMEOUT_S = 60
CONTROL_LABEL = "ontral.boundary.egress-observer"
CONTROL_NETWORK = "bnd-egress-obs-ctl"
CONTROL_SLICE = "system-bndegressobs.slice"  # a child of system.slice, the same depth as docker.service
CONTROL_CGROUP = f"system.slice/{CONTROL_SLICE}"
CONTROL_HOLD_UNIT = "bnd-egress-obs-hold"
FORWARD_CONTROL_DEST = "192.0.2.1"  # RFC 5737 TEST-NET-1: counted, then dropped by the table
EXCLUSION_CONTROL_DEST = "10.255.255.254"  # RFC 1918: routed through the forward hook, excluded, dropped
OUTPUT_CONTROL_DEST = "192.0.2.1"
CONTROL_PORT = 9  # discard
DOCKER_CGROUP = "system.slice/docker.service"
DAEMON_CGROUPS = (DOCKER_CGROUP, "system.slice/containerd.service")
CGROUP_ROOT = "/sys/fs/cgroup"
# "Local" destinations (design 3.1): loopback, link-local, RFC 1918, IPv6 ULA and link-local,
# multicast and broadcast. Nothing else is excluded.
LOCAL_V4 = (
    "10.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
)
LOCAL_V6 = ("::1/128", "fc00::/7", "fe80::/10", "ff00::/8")
BRIDGE_IFNAMES = ("docker0", "br-*")
COUNTERS = ("fwd_external_total", "ctl_excluded", "ctl_output", "daemon_external")
EXIT_NOT_ESTABLISHED = 69
EXIT_RECORD_UNWRITTEN = 70
EXIT_AFTER_CHILD_FAILED = 71
EXIT_CHILD_NOT_STARTED = 127
EXIT_TIMEOUT = 124
EXIT_CANCELLED = 130
SUDO = "/usr/bin/sudo"
DOCKER = "/usr/bin/docker"
SYSTEM_PYTHON = "/usr/bin/python3"


class UnsupportedError(Exception):
    """This host lacks a capability the observation needs; the record is UNSUPPORTED."""


class StepFailedError(Exception):
    """An observation step failed; the record is FAILED."""


# ------------------------------------------------------------------ pure policy functions


def _quote(name: str) -> str:
    if not name or any(c in name for c in '"\\\n\r\t ;{}') or len(name) > 64:
        raise ValueError(f"unsafe nft identifier {name!r}")
    return f'"{name}"'


def build_ruleset(*, control_iface: str, daemon_cgroups: Sequence[str], control_cgroup: str = CONTROL_CGROUP) -> str:
    """The complete ``nft -f`` text for the observation table (pure; no host access)."""
    v4 = ", ".join(LOCAL_V4)
    v6 = ", ".join(LOCAL_V6)
    lines = [
        f"table {TABLE} {{",
        f"\tset local_v4 {{ type ipv4_addr; flags interval; elements = {{ {v4} }}; }}",
        f"\tset local_v6 {{ type ipv6_addr; flags interval; elements = {{ {v6} }}; }}",
        "\tset fwd_external { type ifname; size 4096; flags dynamic; }",
        *(f"\tcounter {name} {{ }}" for name in COUNTERS),
        "\tchain forward {",
        f"\t\ttype filter hook forward priority {PRIORITY}; policy accept;",
        *(f"\t\tiifname {_quote(name)} jump from_bridge" for name in BRIDGE_IFNAMES),
        "\t}",
        "\tchain from_bridge {",
        "\t\tip daddr @local_v4 jump to_local",
        "\t\tip6 daddr @local_v6 jump to_local",
        '\t\tcounter name "fwd_external_total"',
        "\t\tupdate @fwd_external { iifname counter }",
        "\t\tdrop",
        "\t}",
        "\tchain to_local {",
        f'\t\tiifname {_quote(control_iface)} ip daddr {EXCLUSION_CONTROL_DEST} counter name "ctl_excluded" drop',
        "\t\taccept",
        "\t}",
        "\tchain output {",
        f"\t\ttype filter hook output priority {PRIORITY}; policy accept;",
        f"\t\tsocket cgroupv2 level 2 {_quote(control_cgroup)} jump control_out",
        *(f"\t\tsocket cgroupv2 level 2 {_quote(cg)} jump daemon_out" for cg in daemon_cgroups),
        "\t}",
        "\tchain daemon_out {",
        "\t\tip daddr @local_v4 accept",
        "\t\tip6 daddr @local_v6 accept",
        '\t\tcounter name "daemon_external"',
        "\t}",
        "\tchain control_out {",
        "\t\tip daddr @local_v4 accept",
        "\t\tip6 daddr @local_v6 accept",
        '\t\tcounter name "ctl_output" drop',
        "\t}",
        "}",
    ]
    return "\n".join(lines) + "\n"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Counters:
    """One reading of the table's counters."""

    per_iface: dict[str, int]
    named: dict[str, int]


def _int(value: Any) -> int | None:
    return value if type(value) is int and value >= 0 else None


def parse_counters(text: str) -> Counters:
    """Parse ``nft -j list table`` output; anything unrecognised raises :class:`StepFailedError`."""
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise StepFailedError(f"nft -j output is not JSON: {exc}") from exc
    items = doc.get("nftables") if isinstance(doc, dict) else None
    if not isinstance(items, list):
        raise StepFailedError("nft -j output has no 'nftables' list")
    per_iface: dict[str, int] = {}
    named: dict[str, int] = {}
    saw_set = False
    for item in items:
        if not isinstance(item, dict):
            continue
        counter = item.get("counter")
        if isinstance(counter, dict) and counter.get("table") == TABLE_NAME and counter.get("name") in COUNTERS:
            packets = _int(counter.get("packets"))
            if packets is None:
                raise StepFailedError(f"counter {counter.get('name')!r} has no packet count")
            named[str(counter["name"])] = packets
        nft_set = item.get("set")
        if isinstance(nft_set, dict) and nft_set.get("table") == TABLE_NAME and nft_set.get("name") == "fwd_external":
            saw_set = True
            for elem in nft_set.get("elem", []) or []:
                inner = elem.get("elem") if isinstance(elem, dict) else None
                value = inner.get("val") if isinstance(inner, dict) else None
                stats = inner.get("counter") if isinstance(inner, dict) else None
                packets = _int(stats.get("packets")) if isinstance(stats, dict) else None
                if not isinstance(value, str) or packets is None:
                    raise StepFailedError(f"fwd_external element without an interface and a counter: {elem!r}")
                per_iface[value] = per_iface.get(value, 0) + packets
    missing = [n for n in COUNTERS if n not in named]
    if missing or not saw_set:
        raise StepFailedError(f"nft -j output lacks the observation counters {missing} or the fwd_external set")
    return Counters(per_iface, named)


def delta(before: Counters, after: Counters) -> Counters:
    """``after - before``; a counter that went backwards raises :class:`StepFailedError`."""
    per_iface: dict[str, int] = {}
    for iface in sorted(set(before.per_iface) | set(after.per_iface)):
        diff = after.per_iface.get(iface, 0) - before.per_iface.get(iface, 0)
        if diff < 0 or iface not in after.per_iface:
            raise StepFailedError(f"the counter for {iface!r} went backwards or disappeared")
        per_iface[iface] = diff
    named: dict[str, int] = {}
    for name in COUNTERS:
        diff = after.named[name] - before.named[name]
        if diff < 0:
            raise StepFailedError(f"counter {name!r} went backwards")
        named[name] = diff
    return Counters(per_iface, named)


def evaluate_controls(controls: dict[str, Any]) -> list[str]:
    """Reasons the controls do not prove a live observation (empty when they all hold)."""
    reasons: list[str] = []
    fwd = controls.get("forward_positive", {})
    excl = controls.get("exclusion", {})
    out = controls.get("output_positive", {})
    if not (_int(fwd.get("count")) or 0) >= 1:
        reasons.append("forward positive control counted 0: the forward hook did not count a control datagram")
    if _int(excl.get("external_count")) != 0:
        reasons.append("exclusion control was counted as external: the local-destination exclusion failed")
    if not (_int(excl.get("excluded_count")) or 0) >= 1:
        reasons.append("exclusion control was not seen in the forward hook's local branch")
    if not (_int(out.get("count")) or 0) >= 1:
        reasons.append("output positive control counted 0: the cgroup-matched output rule did not count")
    return reasons


def utc_stamp(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _text(value: Any) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ").strip()
    return text if len(text) <= MAX_TEXT else text[: MAX_TEXT - 3] + "..."


def empty_record(observer_sha256: str) -> dict[str, Any]:
    """A record in which nothing has been established yet."""
    return {
        "schema": RECORD_SCHEMA,
        "kind": KIND,
        "status": "FAILED",
        "reasons": [],
        "unsupported": False,
        "observer_sha256": observer_sha256,
        "ruleset_sha256": None,
        "table": {"name": TABLE, "loaded": False, "active_before_child": False, "deleted": False},
        "environment": {"nft_version": None, "kernel": None, "daemon_cgroups": []},
        "window": {
            "table_loaded_at": None,
            "child_started_at": None,
            "child_ended_at": None,
            "counters_read_at": None,
            "table_deleted_at": None,
        },
        "child": {"ran": False, "exit_code": None, "timed_out": False, "cancelled": False, "timeout_s": None},
        "observed_report": {"sha256": None},
        "controls": {
            "interface": None,
            "forward_positive": {"destination": FORWARD_CONTROL_DEST, "count": None},
            "exclusion": {"destination": EXCLUSION_CONTROL_DEST, "excluded_count": None, "external_count": None},
            "output_positive": {"destination": OUTPUT_CONTROL_DEST, "cgroup": CONTROL_CGROUP, "count": None},
        },
        "counts": {"window": "child", "forward_external": {}, "forward_external_total": None, "daemon_external": None},
    }


def finalize(record: dict[str, Any]) -> dict[str, Any]:
    """Set ``status`` from the reasons: ACTIVE only with no reason at all."""
    reasons = [_text(r) for r in record["reasons"]]
    if len(reasons) > MAX_REASONS:
        reasons = [*reasons[: MAX_REASONS - 1], f"{len(reasons) - MAX_REASONS + 1} further reason(s) omitted"]
    record["reasons"] = reasons
    unsupported = bool(record.pop("unsupported", False))
    record["status"] = "UNSUPPORTED" if unsupported else ("FAILED" if reasons else "ACTIVE")
    return record


def encode_record(record: dict[str, Any]) -> bytes:
    """The record as canonical UTF-8 JSON, capped at 64 KiB (an oversized record becomes FAILED)."""
    data = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(data) <= RECORD_MAX_BYTES:
        return data
    smaller = dict(record)
    smaller["counts"] = {**record["counts"], "forward_external": {}}
    smaller["reasons"] = [*record["reasons"][: MAX_REASONS - 1], "record exceeded 64 KiB; per-interface counts dropped"]
    smaller["status"] = "FAILED"
    data = (json.dumps(smaller, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(data) > RECORD_MAX_BYTES:  # pragma: no cover - every remaining field is bounded
        raise ValueError("the record cannot be bounded to 64 KiB")
    return data


def child_exit_code(child: ChildResult) -> int:
    """The observer's exit code for a child that was started."""
    if child.timed_out:
        return EXIT_TIMEOUT
    if child.cancelled:
        return EXIT_CANCELLED
    return EXIT_CHILD_NOT_STARTED if child.exit_code is None else child.exit_code


def control_send_script(destination: str) -> str:
    """BusyBox ``sh`` that sends one datagram (``nc -u``, else one ICMP echo) and never fails."""
    return (
        f"printf x | nc -u -w 1 {destination} {CONTROL_PORT} >/dev/null 2>&1"
        f" || ping -c 1 -W 1 {destination} >/dev/null 2>&1; exit 0"
    )


def output_send_code(destination: str) -> str:
    return (
        "import socket\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        f"try:\n    s.sendto(b'x', ({destination!r}, {CONTROL_PORT}))\n"
        "except OSError:\n    pass\n"
    )


# ------------------------------------------------------------------ the host port


@dataclass(frozen=True)
class Proc:
    returncode: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class ChildResult:
    exit_code: int | None
    timed_out: bool
    cancelled: bool


class Host(Protocol):
    def run(self, argv: Sequence[str], *, stdin: str | None = None) -> Proc: ...
    def run_child(self, argv: Sequence[str], timeout_s: float) -> ChildResult: ...
    def now(self) -> datetime: ...
    def is_dir(self, path: str) -> bool: ...
    def which(self, path: str) -> bool: ...
    def read_bytes(self, path: str) -> bytes | None: ...
    def kernel(self) -> str: ...
    def is_linux(self) -> bool: ...


@dataclass
class SystemHost:
    """The real runner: argument vectors only, bounded commands, cancellation passed to the child."""

    cancelled: bool = False
    _child: subprocess.Popen[bytes] | None = field(default=None, repr=False)

    def run(self, argv: Sequence[str], *, stdin: str | None = None) -> Proc:
        try:
            done = subprocess.run(
                list(argv), input=stdin, capture_output=True, text=True, timeout=COMMAND_TIMEOUT_S, check=False
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return Proc(127, "", f"{type(exc).__name__}: {exc}")
        return Proc(done.returncode, done.stdout, done.stderr)

    def _signal_child(self, sig: int) -> None:
        child = self._child
        if child is None or child.poll() is not None:
            return
        if sys.platform == "win32":
            child.terminate()
        else:
            try:
                os.killpg(child.pid, sig)
            except OSError:
                child.send_signal(sig)

    def on_signal(self, signum: int, _frame: Any) -> None:
        self.cancelled = True
        self._signal_child(signum)

    def run_child(self, argv: Sequence[str], timeout_s: float) -> ChildResult:
        if self.cancelled:  # cancelled while the observation was being set up: never start the child
            return ChildResult(None, False, True)
        try:
            self._child = subprocess.Popen(list(argv), start_new_session=True)
        except OSError:
            return ChildResult(None, False, self.cancelled)
        child, deadline, timed_out = self._child, time.monotonic() + timeout_s, False
        while child.poll() is None:
            if time.monotonic() > deadline and not timed_out:
                timed_out = True
                self._signal_child(signal.SIGINT)
            with contextlib.suppress(subprocess.TimeoutExpired):
                child.wait(timeout=1)
            if (timed_out or self.cancelled) and child.poll() is None:
                self._escalate(child)
        return ChildResult(child.returncode, timed_out, self.cancelled)

    def _escalate(self, child: subprocess.Popen[bytes]) -> None:
        for sig_name, grace in (("SIGTERM", 10.0), ("SIGKILL", 5.0)):
            try:
                child.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                self._signal_child(getattr(signal, sig_name, signal.SIGTERM))
            else:
                return
        child.wait()

    def now(self) -> datetime:
        return datetime.now(UTC)

    def is_dir(self, path: str) -> bool:
        return Path(path).is_dir()

    def which(self, path: str) -> bool:
        return Path(path).is_file() or shutil.which(path) is not None

    def read_bytes(self, path: str) -> bytes | None:
        try:
            return Path(path).read_bytes()
        except OSError:
            return None

    def kernel(self) -> str:
        return platform.release()

    def is_linux(self) -> bool:
        return sys.platform.startswith("linux")


# ------------------------------------------------------------------ the observation flow


def _nft(host: Host, *args: str, stdin: str | None = None) -> Proc:
    return host.run([SUDO, "-n", "nft", *args], stdin=stdin)


def _read(host: Host) -> Counters:
    listed = _nft(host, "-j", "list", "table", TABLE_FAMILY, TABLE_NAME)
    if listed.returncode != 0:
        raise StepFailedError(f"nft -j list table failed (exit {listed.returncode}): {listed.stderr}")
    return parse_counters(listed.stdout)


def _check(proc: Proc, what: str) -> None:
    if proc.returncode != 0:
        raise StepFailedError(f"{what} failed (exit {proc.returncode}): {proc.stderr or proc.stdout}")


def _preflight(host: Host, record: dict[str, Any]) -> list[str]:
    """Capabilities; raises :class:`UnsupportedError`. Returns the daemon cgroups present."""
    if not host.is_linux():
        raise UnsupportedError("the observer runs only on a Linux runner")
    for tool in (SUDO, DOCKER, SYSTEM_PYTHON):
        if not host.which(tool):
            raise UnsupportedError(f"{tool} is not installed")
    version = _nft(host, "--version")
    if version.returncode != 0:
        raise UnsupportedError(f"sudo -n nft --version failed (exit {version.returncode}): {version.stderr}")
    record["environment"]["nft_version"] = _text(version.stdout)
    record["environment"]["kernel"] = _text(host.kernel())
    if not host.is_dir(f"{CGROUP_ROOT}/system.slice"):
        raise UnsupportedError("no unified cgroup v2 hierarchy with system.slice")
    present = [cg for cg in DAEMON_CGROUPS if host.is_dir(f"{CGROUP_ROOT}/{cg}")]
    if DOCKER_CGROUP not in present:
        raise UnsupportedError(f"the Docker daemon is not in the cgroup {DOCKER_CGROUP}")
    record["environment"]["daemon_cgroups"] = present
    return present


def _setup_controls(host: Host, busybox: str, record: dict[str, Any]) -> str:
    """The control slice holder and the labelled control network; returns the bridge interface."""
    if not busybox:
        raise StepFailedError("no pinned BusyBox fixture (BM00_FIXTURE_BUSYBOX) for the forward controls")
    _remove_controls(host)  # leftovers of a cancelled run would make the names below collide
    hold = host.run(
        [
            SUDO,
            "-n",
            "systemd-run",
            "--quiet",
            "--collect",
            f"--unit={CONTROL_HOLD_UNIT}",
            f"--slice={CONTROL_SLICE}",
            "--property=RuntimeMaxSec=1200",
            "/bin/sleep",
            "1200",
        ]
    )
    if hold.returncode != 0:
        raise UnsupportedError(f"sudo -n systemd-run cannot create the control slice: {hold.stderr}")
    if not host.is_dir(f"{CGROUP_ROOT}/{CONTROL_CGROUP}"):
        raise UnsupportedError(f"the control slice cgroup {CONTROL_CGROUP} did not appear")
    created = host.run([DOCKER, "network", "create", "--driver", "bridge", "--label", CONTROL_LABEL, CONTROL_NETWORK])
    _check(created, "docker network create (control)")
    network_id = created.stdout.strip()
    if len(network_id) < 12 or any(c not in "0123456789abcdef" for c in network_id):
        raise StepFailedError(f"docker network create returned an unexpected ID {network_id!r}")
    iface = "br-" + network_id[:12]
    record["controls"]["interface"] = iface
    return iface


def _send_from_container(host: Host, busybox: str, destination: str) -> None:
    sent = host.run(
        [
            DOCKER,
            "run",
            "--rm",
            "--pull",
            "never",
            "--network",
            CONTROL_NETWORK,
            "--label",
            CONTROL_LABEL,
            busybox,
            "sh",
            "-c",
            control_send_script(destination),
        ]
    )
    _check(sent, f"control container datagram to {destination}")


def _run_controls(host: Host, busybox: str, iface: str, record: dict[str, Any]) -> Counters:
    controls = record["controls"]
    s0 = _read(host)
    _send_from_container(host, busybox, EXCLUSION_CONTROL_DEST)
    s1 = _read(host)
    d1 = delta(s0, s1)
    controls["exclusion"]["excluded_count"] = d1.named["ctl_excluded"]
    controls["exclusion"]["external_count"] = d1.per_iface.get(iface, 0)
    _send_from_container(host, busybox, FORWARD_CONTROL_DEST)
    s2 = _read(host)
    controls["forward_positive"]["count"] = delta(s1, s2).per_iface.get(iface, 0)
    sent = host.run(
        [
            SUDO,
            "-n",
            "systemd-run",
            "--quiet",
            "--scope",
            f"--slice={CONTROL_SLICE}",
            SYSTEM_PYTHON,
            "-I",
            "-S",
            "-c",
            output_send_code(OUTPUT_CONTROL_DEST),
        ]
    )
    _check(sent, "output control datagram")
    s3 = _read(host)
    controls["output_positive"]["count"] = delta(s2, s3).named["ctl_output"]
    failed = evaluate_controls(controls)
    if failed:
        raise StepFailedError("; ".join(failed))
    return s3


def _remove_controls(host: Host) -> list[str]:
    listed = host.run([DOCKER, "ps", "-aq", "--filter", f"label={CONTROL_LABEL}"])
    problems = [
        f"control container {cid[:12]} was not removed"
        for cid in listed.stdout.split()
        if host.run([DOCKER, "rm", "-f", cid]).returncode != 0
    ]
    networks = host.run([DOCKER, "network", "ls", "-q", "--filter", f"label={CONTROL_LABEL}"])
    problems.extend(
        f"control network {nid[:12]} was not removed"
        for nid in networks.stdout.split()
        if host.run([DOCKER, "network", "rm", nid]).returncode != 0
    )
    host.run([SUDO, "-n", "systemctl", "stop", f"{CONTROL_HOLD_UNIT}.service"])
    return problems


def _table_present(host: Host) -> bool:
    return _nft(host, "list", "table", TABLE_FAMILY, TABLE_NAME).returncode == 0


@dataclass(frozen=True)
class Config:
    child_argv: tuple[str, ...]
    observed_report: str
    child_timeout_s: int
    busybox: str
    observer_sha256: str


def _load_table(host: Host, ruleset: str, record: dict[str, Any]) -> None:
    _nft(host, "delete", "table", TABLE_FAMILY, TABLE_NAME)  # a leftover table from a cancelled run
    loaded = _nft(host, "-f", "-", stdin=ruleset)
    if loaded.returncode != 0:
        text = loaded.stderr or loaded.stdout
        if "cgroupv2" in text or "socket" in text:
            raise UnsupportedError(f"nft cannot load the cgroup-matched output rules: {text}")
        raise StepFailedError(f"sudo -n nft -f failed (exit {loaded.returncode}): {text}")
    record["table"]["loaded"] = True
    record["window"]["table_loaded_at"] = utc_stamp(host.now())


def _require_table(host: Host) -> None:
    if not _table_present(host):
        raise StepFailedError("the observation table is not active before the observed child")


def _establish(host: Host, cfg: Config, record: dict[str, Any]) -> Counters:
    """Steps 1-3: capabilities, controls, the loaded table; returns the counters before the child."""
    daemon_cgroups = _preflight(host, record)
    iface = _setup_controls(host, cfg.busybox, record)
    ruleset = build_ruleset(control_iface=iface, daemon_cgroups=daemon_cgroups)
    record["ruleset_sha256"] = sha256_hex(ruleset.encode("utf-8"))
    _load_table(host, ruleset, record)
    before_child = _run_controls(host, cfg.busybox, iface, record)
    record["reasons"].extend(_remove_controls(host))
    _require_table(host)
    record["table"]["active_before_child"] = True
    return before_child


def _observe_child(host: Host, cfg: Config, record: dict[str, Any], before_child: Counters) -> int:
    """Steps 4-5: the bounded child, then the counters for exactly its window."""
    record["window"]["child_started_at"] = utc_stamp(host.now())
    child = host.run_child(cfg.child_argv, cfg.child_timeout_s)
    record["window"]["child_ended_at"] = utc_stamp(host.now())
    # ``ran`` only for a child that actually started (refused after cancellation or not startable: false).
    record["child"].update(
        ran=child.exit_code is not None, exit_code=child.exit_code, timed_out=child.timed_out, cancelled=child.cancelled
    )
    if child.timed_out:
        record["reasons"].append(f"the observed child exceeded {cfg.child_timeout_s} s and was stopped")
    if child.cancelled:
        record["reasons"].append("the observed child was cancelled")
    if child.exit_code is None:
        record["reasons"].append("the observed child could not be started")
    after = _read(host)
    record["window"]["counters_read_at"] = utc_stamp(host.now())
    window = delta(before_child, after)
    record["counts"]["forward_external"] = window.per_iface
    record["counts"]["forward_external_total"] = window.named["fwd_external_total"]
    record["counts"]["daemon_external"] = window.named["daemon_external"]
    return child_exit_code(child)


def _teardown(host: Host, record: dict[str, Any]) -> None:
    """Step 6, always: delete the table and every control resource."""
    if record["table"]["loaded"] or _table_present(host):
        deleted = _nft(host, "delete", "table", TABLE_FAMILY, TABLE_NAME)
        record["table"]["deleted"] = deleted.returncode == 0 and not _table_present(host)
        record["window"]["table_deleted_at"] = utc_stamp(host.now())
        if not record["table"]["deleted"]:
            record["reasons"].append("the observation table could not be deleted")
    leftovers = _remove_controls(host)
    record["reasons"].extend(p for p in leftovers if p not in record["reasons"])


def observe(host: Host, cfg: Config) -> tuple[dict[str, Any], int]:
    """Run the whole observation; returns the finalized record and the exit code."""
    record = empty_record(cfg.observer_sha256)
    record["child"]["timeout_s"] = cfg.child_timeout_s
    exit_code = EXIT_NOT_ESTABLISHED
    try:
        before_child = _establish(host, cfg, record)
        exit_code = _observe_child(host, cfg, record, before_child)
    except UnsupportedError as exc:
        record["unsupported"] = True
        record["reasons"].append(f"UNSUPPORTED: {exc}")
    except StepFailedError as exc:
        record["reasons"].append(str(exc))
    except Exception as exc:  # noqa: BLE001 - fail closed with a visible reason
        record["reasons"].append(f"internal error {type(exc).__name__}: {exc}")
    finally:
        _teardown(host, record)
    if record["window"]["child_started_at"] is not None and record["counts"]["daemon_external"] is None:
        exit_code = EXIT_AFTER_CHILD_FAILED  # the child was started or attempted, then the observer failed
    if record["child"]["ran"]:
        report = host.read_bytes(cfg.observed_report)
        record["observed_report"]["sha256"] = sha256_hex(report) if report is not None else None
        if report is None:
            record["reasons"].append(f"the observed report {cfg.observed_report} was not written")
    elif record["window"]["child_started_at"] is None:
        record["reasons"].append("the observed child was not run: the observation was not established")
    elif record["window"]["child_ended_at"] is None:
        record["reasons"].append("the observed child's outcome is unknown: the observer failed while running it")
    else:
        record["reasons"].append("the observed child was not run (refused after a cancellation, or not startable)")
    return finalize(record), exit_code


# ------------------------------------------------------------------ command line


def _observer_sha256() -> str:
    try:
        return sha256_hex(Path(__file__).read_bytes())
    except OSError:
        return ""


def main(argv: list[str] | None = None, host: Host | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    obs = sub.add_parser("observe", help="observe one pytest child and write the record")
    obs.add_argument("--record", type=Path, required=True)
    obs.add_argument("--observed-report", required=True)
    obs.add_argument("--child-timeout-s", type=int, default=CHILD_TIMEOUT_DEFAULT_S)
    obs.add_argument("child", nargs=argparse.REMAINDER, help="-- then the observed command")
    rules = sub.add_parser("ruleset", help="print the ruleset for a control interface (no privilege)")
    rules.add_argument("--control-iface", required=True)
    args = parser.parse_args(argv)
    if args.command == "ruleset":
        sys.stdout.write(build_ruleset(control_iface=args.control_iface, daemon_cgroups=DAEMON_CGROUPS))
        return 0
    child = list(args.child)
    if child[:1] == ["--"]:
        child = child[1:]
    if not child:
        parser.error("observe needs '-- <command>'")
    if not 1 <= args.child_timeout_s <= CHILD_TIMEOUT_MAX_S:
        parser.error(f"--child-timeout-s must be 1..{CHILD_TIMEOUT_MAX_S}")
    if host is None:
        system = SystemHost()
        if sys.platform != "win32":
            signal.signal(signal.SIGINT, system.on_signal)
            signal.signal(signal.SIGTERM, system.on_signal)
        host = system
    cfg = Config(
        child_argv=tuple(child),
        observed_report=args.observed_report,
        child_timeout_s=args.child_timeout_s,
        busybox=os.environ.get("BM00_FIXTURE_BUSYBOX", ""),
        observer_sha256=_observer_sha256(),
    )
    record, code = observe(host, cfg)
    try:
        args.record.parent.mkdir(parents=True, exist_ok=True)
        args.record.write_bytes(encode_record(record))
    except (OSError, ValueError) as exc:
        print(f"::error title=egress observer::the record was not written: {exc}")
        return EXIT_RECORD_UNWRITTEN
    print(f"egress observation: {record['status']} (child exit {record['child']['exit_code']})")
    for reason in record["reasons"]:
        print("::warning title=egress observer::" + reason.replace("%", "%25"))
    return code


if __name__ == "__main__":
    sys.exit(main())

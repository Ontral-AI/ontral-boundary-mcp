"""EXEC-FIDELITY-001 (FIXTURE): harness-fidelity builds, copies, topology, refusals and parsers.

Design section 11, decision D1a as superseded by the owner's option A, D7 and H7. Every docker answer
here is synthetic (an in-process :class:`~bm05_fake_engine.FakeEngine`, recorded shape only): a fake
proves command construction, rendering, refusals and parsing, never what an engine or a kernel does.
The engine behaviour is EXEC-FIDELITY-002/003/004 (DOCKER, ``test_docker_fidelity.py``).
"""

from __future__ import annotations

import dataclasses
import io
import itertools
import json
import os
import tarfile
from collections.abc import Callable
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any, Final

import pytest
import yaml
from bm05_fake_engine import FakeEngine
from bm05_fakes import recorded_resolution, result

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import CleanupState, ControlResult, RunKind
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import (
    FIDELITY_NETNS_IMAGE,
    NETWORK_OBSERVATION_COUNTERS,
    TOPOLOGY_ELEMENTS,
    BackendCapabilities,
    BackendPlatform,
    BuildSpec,
    BuiltImage,
    CopySpec,
    HarnessFidelityBackend,
    ImageInspector,
    ImageStartup,
    NetworkObservation,
    NetworkObserver,
    PlannedPhase,
    PlatformReporter,
    RunContext,
    RunOptions,
    RunPlan,
    network_parity_result,
)
from ontral_boundary.contracts.records import ImageDigest, ResourceLimits
from ontral_boundary.execution import fidelity as fid
from ontral_boundary.execution.build import BuildInputs, build_argv
from ontral_boundary.execution.compose_override import render_override
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.copy import build_copy_in_tar
from ontral_boundary.execution.lifecycle import RunState
from ontral_boundary.execution.plan import (
    HARDENING_FLAGS,
    KEEPALIVE_COMMAND,
    run_container_argv,
    validate_run,
)
from ontral_boundary.execution.run import DockerBackend

pytestmark = pytest.mark.case("EXEC-FIDELITY-001")

AUDIT = "aud_01JCDE3FGHJKMNPQRSTVWXYZ01"
LIMITS = ResourceLimits(cpus="1", memory_mb=512, pids=128, timeout_s=120)
NONE = RunOptions(limits=LIMITS)
INTERNAL = RunOptions(limits=LIMITS, network="internal")
SUBNET, GATEWAY, ADDRESS = "172.18.0.0/16", "172.18.0.1", "172.18.0.2"
COUNTERS = dict.fromkeys(NETWORK_OBSERVATION_COUNTERS, 0)
IMAGE = "sha256:" + "a" * 64


@dataclass(frozen=True)
class Snap:
    path: Path
    environment_id: str = "env_0123456789abcdef"


def _snapshot(tmp_path: Path) -> Snap:
    root = tmp_path / "snapshot"
    (root / "environment").mkdir(parents=True)
    (root / "environment" / "Dockerfile").write_text("FROM busybox:1.36\n", encoding="utf-8")
    (root / "tests").mkdir()
    helper = root / "tests" / "h"
    helper.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    os.chmod(helper, 0o755)  # noqa: S103 - a test helper's executable bit
    os.utime(helper, (1_700_000_000, 1_700_000_000))
    os.utime(root / "tests", (1_700_000_100, 1_700_000_100))
    return Snap(root)


def _plan(*, compose: bool = False) -> RunPlan:
    build = (
        BuildSpec(context="environment", compose_file="environment/docker-compose.yaml")
        if compose
        else BuildSpec(context="environment", dockerfile="environment/Dockerfile")
    )
    return RunPlan(
        kind=RunKind.REFERENCE,
        services=("main",),
        build=build,
        phases=(
            PlannedPhase(
                name="verify",
                service="main",
                argv=("sh", "/tests/h"),
                timeout_s=30,
                copy_in=(CopySpec(src="tests", dest="/tests"),),
            ),
        ),
        resources=LIMITS,
        network_mode="internal" if compose else "none",
    )


def _ctx(run: str = "run_fid_1", *, fidelity: bool = False) -> RunContext:
    return RunContext(audit_id=AUDIT, run_id=run, cancel=CancelToken(), harness_fidelity=fidelity)


# --------------------------------------------------------------------------------------------
# A synthetic view of Harbor's sidecar namespace, as the read scripts print it
# --------------------------------------------------------------------------------------------
TCP_ROWS = (
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
    "   0: 0B00007F:A1B2 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11111 1 0 100 0 0 10 0",
    "   1: 00000000:3039 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 22222 1 0 100 0 0 10 0",
)
ROUTE_ROWS = (
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT",
    "eth0\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\t0\t0\t0",
    "eth0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0",
)
OBSERVE_RESOLVER = '\t\tip daddr 127.0.0.11 meta l4proto { tcp, udp } counter name "dns_packets" return'
INET6_LO = "00000000000000000000000000000001 01 80 10 80       lo"
INET6_ETH0 = "fe800000000000000000000000000002 02 40 20 80     eth0"
ROUTE6_LO = (
    "00000000000000000000000000000001 80 00000000000000000000000000000000 00 "
    "00000000000000000000000000000000 00000000 00000002 00000000 80200001       lo",
    "00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
    "00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo",
)
ROUTE6_ETH0 = (
    "fe800000000000000000000000000000 40 00000000000000000000000000000000 00 "
    "00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0"
)
RULESET = (
    "table inet gost_egress {",
    "\tchain output {",
    "\t\ttype nat hook output priority dstnat; policy accept;",
    "\t\tmeta mark 0x0001bf52 return",
    "\t\tfib daddr type local return",
    "\t\tip daddr 127.0.0.11 udp dport 53 return",
    "\t\tmeta l4proto tcp redirect to :12345",
    "\t}",
    "\tchain egress {",
    "\t\ttype filter hook output priority filter; policy accept;",
    "\t\tfib daddr type local accept",
    "\t\tip protocol icmp accept",
    "\t\tmeta l4proto != tcp reject",
    "\t}",
    "}",
    "table inet boundary_observe {",
    "\tchain output {",
    "\t\ttype filter hook output priority -310; policy accept;",
    OBSERVE_RESOLVER,
    '\t\tmeta l4proto { tcp, udp } th dport 53 counter name "dns_packets"',
    "\t\tfib daddr type local return",
    '\t\tmeta l4proto tcp counter name "nonlocal_tcp"',
    '\t\tmeta l4proto { udp, udplite } counter name "nonlocal_udp"',
    '\t\tmeta l4proto { icmp, ipv6-icmp } counter name "nonlocal_icmp"',
    "\t}",
    "\tchain proxied {",
    "\t\ttype filter hook output priority -50; policy accept;",
    '\t\tmeta l4proto tcp ct state new ct status dnat th dport 12345 counter name "proxied_tcp"',
    "\t}",
    "}",
    "table inet boundary_seal {",
    "\tchain postrouting {",
    "\t\ttype filter hook postrouting priority 400; policy accept;",
    '\t\toifname "lo" accept',
    "\t\tdrop",
    "\t}",
    "}",
)


def holder_view(hostname: str, /, **override: tuple[str, ...]) -> str:
    parts: dict[str, tuple[str, ...]] = {
        "route": ROUTE_ROWS,
        "routeget": (f"1.1.1.1 via {GATEWAY} dev eth0  src {ADDRESS} ",),
        "addr": (
            "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever",
            f"2: eth0    inet {ADDRESS}/16 brd 172.18.255.255 scope global eth0\\       valid_lft forever",
        ),
        "links": ("eth0", "lo", "tunl0"),
        "hostname": (hostname,),
        "hosts": ("127.0.0.1\tlocalhost", "::1\tlocalhost ip6-localhost ip6-loopback", f"{ADDRESS}\t{hostname}"),
        "resolv": ("# Generated by Docker Engine.", "nameserver 127.0.0.11", "options ndots:0"),
        "tcp": TCP_ROWS,
        "nft": RULESET,
        "procs": ("tini", "sh", "gost", "sh"),
        "inet6": (INET6_LO,),
        "route6": ROUTE6_LO,
        "iproute6": ("::1 dev lo  metric 256",),
    }
    parts.update(override)
    return "".join(f"##{name}\n" + "".join(line + "\n" for line in lines) for name, lines in parts.items())


def without(text: str, section: str) -> str:
    """``text`` with one ``##section`` removed (the read never printed it)."""
    parts = fid.sections(text)
    parts.pop(section)
    return "".join(f"##{name}\n" + "".join(line + "\n" for line in lines) for name, lines in parts.items())


def main_view(hostname: str, /, **override: tuple[str, ...]) -> str:
    sections = fid.sections(holder_view(hostname))
    parts = {name: tuple(sections[name]) for name in ("route", "hostname", "hosts", "resolv", "tcp", "inet6", "route6")}
    parts["procs"] = ("sleep", "sh")
    parts.update(override)
    return "".join(f"##{name}\n" + "".join(line + "\n" for line in lines) for name, lines in parts.items())


HOLDER_ID = "b" * 64
HOLDER: Final = "boundary-netns"


def facts(**override: Any) -> fid.NetworkFacts:
    values: dict[str, Any] = {
        "internal": True,
        "subnet": SUBNET,
        "gateway": GATEWAY,
        "holder_id": HOLDER_ID,
        "main_network_mode": f"container:{HOLDER_ID}",
        "main_pid_mode": "",
        "main_cap_add": (),
    }
    values.update(override)
    return fid.NetworkFacts(**values)


def counters_json(values: dict[str, Any]) -> str:
    rows = [
        {"counter": {"family": "inet", "name": k, "table": fid.OBSERVE_TABLE, "handle": 1, "packets": v, "bytes": 0}}
        for k, v in values.items()
    ]
    return json.dumps({"nftables": [{"metainfo": {"json_schema_version": 1}}, *rows]})


class FidelityEngine(FakeEngine):
    """The fake engine plus the fidelity project's answers: IPAM, ``container:`` modes, the read scripts."""

    def __init__(self) -> None:
        super().__init__()
        self.internal = True
        self.network_inspect_ok = True
        self.holder_present = True
        self.holder_text: Callable[[str], str] = holder_view
        self.main_text: Callable[[str], str] = main_view
        self.counters: str = counters_json(COUNTERS)
        self.counters_ok = True
        self.holder_inspect_ok = True
        self.overrides: list[str] = []
        # Real compose (v5.2 always; the hosted v2 for BM-11's GFN runs) replaces a created ``network_mode:
        # service:`` member on ``up`` unless ``--no-recreate``; ``honours_no_recreate`` False models an engine
        # that replaces it anyway.
        self.recreates_on_up = True
        self.honours_no_recreate = True

    def _holder(self) -> Any:
        return next((o for o in self.objects("container") if o.name.endswith(f"-{fid.HOLDER}-1")), None)

    def _answer(self, args: tuple[str, ...]) -> Any:
        if args[:3] == ("image", "inspect", "--format") and args[-1] == FIDELITY_NETNS_IMAGE:
            if not self.holder_present:
                return result(stderr="Error: No such image", exit_code=1)
            return result("sha256:" + "c" * 64 + "\n")
        if args[:2] == ("network", "inspect"):
            if not self.network_inspect_ok:
                return result(stderr="Error: No such network", exit_code=1)
            answer = super()._answer(args)
            data = json.loads(answer.stdout_text())
            for row in data:
                row["Internal"] = row["Internal"] and self.internal
                row["IPAM"] = {"Driver": "default", "Config": [{"Subnet": SUBNET, "Gateway": GATEWAY}]}
            return result(json.dumps(data))
        if args[:1] == ("compose",) and "up" in args:
            self.overrides.append(
                Path(args[max(i for i, a in enumerate(args) if a == "--file") + 1]).read_text("utf-8")
            )
            kept = "--no-recreate" in args and self.honours_no_recreate
            if "--no-start" not in args and self.recreates_on_up and not kept:
                for member in [o for o in self.objects("container") if o.name.endswith(f"-{fid.MAIN}-1")]:
                    self.state.remove("container", member)  # super() creates it again, under a new ID
        if args[:1] == ("inspect",) and len(args) == 2:
            holder = self._holder()
            if not self.holder_inspect_ok and holder is not None and args[1] == holder.id:
                return result("not json")
            answer = super()._answer(args)
            data = json.loads(answer.stdout_text() or "[]")
            holder = self._holder()
            for row in data:
                if row["Name"].endswith(f"-{fid.MAIN}-1") and holder is not None:
                    row["HostConfig"].update({"NetworkMode": f"container:{holder.id}", "PidMode": "", "CapAdd": None})
            return result(json.dumps(data), exit_code=answer.exit_code)
        if args[:1] == ("exec",):
            holder = self._holder()
            hostname = holder.id[:12] if holder is not None else ""
            if fid.READ_HOLDER_SCRIPT in args:
                return result(self.holder_text(hostname))
            if fid.READ_MAIN_SCRIPT in args:
                return result(self.main_text(hostname))
            if args[-len(fid.READ_COUNTERS_ARGV) :] == fid.READ_COUNTERS_ARGV:
                return result(self.counters) if self.counters_ok else result(stderr="nft: error", exit_code=1)
        return super()._answer(args)


def _backend(tmp_path: Path, engine: FakeEngine | None = None) -> tuple[DockerBackend, FakeEngine]:
    cli = engine if engine is not None else FidelityEngine()
    backend = DockerBackend(
        BackendConfig(work_dir=tmp_path / "work", owner="bnd-test"), cli=cli, resolution=recorded_resolution()
    )
    return backend, cli


def _builds(cli: FakeEngine) -> list[tuple[str, ...]]:
    return [c for c in cli.commands() if c[:1] == ("build",)]


def _members(archive: bytes) -> dict[str, tarfile.TarInfo]:
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        return {m.name: m for m in tar.getmembers()}


# --------------------------------------------------------------------------------------------
# Design section 11, items 1 to 5
# --------------------------------------------------------------------------------------------
def test_without_fidelity_the_build_argv_key_and_copy_bytes_are_unchanged(tmp_path: Path) -> None:
    snapshot = _snapshot(tmp_path)
    inputs = BuildInputs(context=snapshot.path / "environment", dockerfile=snapshot.path / "environment/Dockerfile")
    labels = {"ontral.boundary.owner": "bnd-test"}
    plain = build_argv(inputs=inputs, labels=labels, iidfile=tmp_path / "i", offline=False)
    assert plain == build_argv(inputs=inputs, labels=labels, iidfile=tmp_path / "i", offline=False, no_cache=False)
    assert "--no-cache" not in plain
    assert build_copy_in_tar(snapshot.path, "tests", "/tests") == build_copy_in_tar(
        snapshot.path, "tests", "/tests", keep_mtime=False
    )
    assert {m.mtime for m in _members(build_copy_in_tar(snapshot.path, "tests", "/tests").archive).values()} == {0}
    backend, cli = _backend(tmp_path)
    first = backend.build(_plan(), snapshot, _ctx("run_fid_a"))
    second = backend.build(_plan(), snapshot, _ctx("run_fid_b"))
    assert first == second
    assert len(_builds(cli)) == 1  # the regular key reuses, as before
    assert "--no-cache" not in _builds(cli)[0]


def test_with_fidelity_the_build_is_uncached_under_its_own_key(tmp_path: Path) -> None:
    snapshot = _snapshot(tmp_path)
    backend, cli = _backend(tmp_path)
    backend.build(_plan(), snapshot, _ctx("run_fid_a"))
    backend.build(_plan(), snapshot, _ctx("run_fid_b", fidelity=True))
    backend.build(_plan(), snapshot, _ctx("run_fid_c", fidelity=True))
    builds = _builds(cli)
    assert len(builds) == 2  # a fidelity build after a regular one builds again; a second fidelity build reuses
    assert "--no-cache" not in builds[0]
    argv = list(builds[1])
    assert "--no-cache" in argv
    last_label = max(i for i, a in enumerate(argv) if a == "--label")
    assert argv.index("--no-cache") == last_label + 2  # right after the labels


def test_a_fidelity_run_state_is_fixed_at_registration(tmp_path: Path) -> None:
    snapshot = _snapshot(tmp_path)
    backend, _ = _backend(tmp_path)
    backend.build(_plan(), snapshot, _ctx("run_fid_a", fidelity=True))
    with pytest.raises(BoundaryError) as caught:
        backend.build(_plan(), snapshot, _ctx("run_fid_a"))
    assert caught.value.code is ErrorCode.CONFLICT


def test_a_compose_plan_is_refused_under_fidelity(tmp_path: Path) -> None:
    snapshot = _snapshot(tmp_path)
    backend, cli = _backend(tmp_path)
    with pytest.raises(BoundaryError) as caught:
        backend.build(_plan(compose=True), snapshot, _ctx(fidelity=True))
    assert caught.value.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
    assert caught.value.detail == "harness-fidelity runs build a single image"
    assert not [c for c in cli.commands() if c[:1] == ("build",) or (c[:1] == ("compose",) and "build" in c)]
    with pytest.raises(BoundaryError) as refused:
        validate_run(_plan(compose=True), INTERNAL, fidelity=True)
    assert refused.value.code is ErrorCode.UNSUPPORTED_ENVIRONMENT


def test_fidelity_copy_in_keeps_modes_and_modification_times(tmp_path: Path) -> None:
    snapshot = _snapshot(tmp_path)
    kept = _members(build_copy_in_tar(snapshot.path, "tests", "/tests", keep_mtime=True).archive)
    helper = snapshot.path / "tests" / "h"
    assert kept["tests/h"].mode == (0o755 if os.name != "nt" else kept["tests/h"].mode)
    assert kept["tests/h"].mtime == int(helper.stat().st_mtime) == 1_700_000_000
    assert kept["tests"].isdir()
    assert kept["tests"].mtime == int((snapshot.path / "tests").stat().st_mtime) == 1_700_000_100
    plain = _members(build_copy_in_tar(snapshot.path, "tests", "/tests").archive)
    assert {n: m.mode for n, m in plain.items()} == {n: m.mode for n, m in kept.items()}  # the mode rule is unchanged


def test_execute_copies_in_with_mtimes_only_under_fidelity(tmp_path: Path) -> None:
    snapshot = _snapshot(tmp_path)
    for fidelity, expected in ((False, {0}), (True, {1_700_000_000, 1_700_000_100})):
        backend, cli = _backend(tmp_path / str(fidelity))
        backend.execute(_plan(), snapshot, NONE, _ctx(fidelity=fidelity))
        (sent,) = [c.stdin for c in cli.calls if c.args[:2] == ("cp", "-")]
        assert sent is not None
        assert {m.mtime for m in _members(sent).values()} == expected
        if not fidelity:
            assert sent == build_copy_in_tar(snapshot.path, "tests", "/tests").archive


def test_capabilities_are_unchanged_and_the_shape_is_bm00s(tmp_path: Path) -> None:
    backend, cli = _backend(tmp_path)
    caps = backend.capabilities()
    assert [f.name for f in fields(BackendCapabilities)] == [
        "available",
        "reason",
        "name",
        "version",
        "compose",
        "rootless",
        "runtime",
        "can_commit_state",
        "sealed_topology",
    ]
    assert caps.available
    assert [c[:2] for c in cli.commands()] == [("version", "--format"), ("info", "--format"), ("compose", "version")]


# --------------------------------------------------------------------------------------------
# H7 and D7
# --------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (json.dumps({"Architecture": "x86_64", "SecurityOptions": ["name=seccomp", "name=userns"]}), ("x86_64", True)),
        (json.dumps({"Architecture": "aarch64", "SecurityOptions": ["name=seccomp"]}), ("aarch64", False)),
        (json.dumps({"Architecture": "x86 64; rm", "SecurityOptions": "name=userns"}), (None, None)),
        (json.dumps({"Architecture": 7, "SecurityOptions": [1]}), (None, None)),
        ("not json", (None, None)),
        ("[]", (None, None)),
    ],
)
def test_platform_parses_architecture_and_userns_or_none(text: str, expected: tuple[Any, Any]) -> None:
    assert fid.parse_platform(text) == BackendPlatform(*expected)


def test_the_backend_reports_its_platform_and_never_raises(tmp_path: Path) -> None:
    engine = FidelityEngine()
    engine.on(["info"], result(json.dumps({"Architecture": "x86_64", "SecurityOptions": ["name=userns"]})))
    backend, _ = _backend(tmp_path, engine)
    assert backend.platform() == BackendPlatform("x86_64", True)
    engine.on(["info"], RuntimeError("the CLI broke"))
    assert backend.platform() == BackendPlatform(None, None)


@pytest.mark.parametrize(
    ("config", "expected"),
    [
        ({"Entrypoint": None, "Healthcheck": None}, ((), False)),
        ({"Entrypoint": ["/docker-entrypoint.sh"]}, (("/docker-entrypoint.sh",), False)),
        ({"Entrypoint": None, "Healthcheck": {"Test": ["NONE"]}}, ((), False)),
        ({"Entrypoint": None, "Healthcheck": {"Test": ["CMD", "true"]}}, ((), True)),
        ({"Entrypoint": None, "Healthcheck": {"Interval": 1}}, ((), False)),
        ({"Entrypoint": "sh", "Healthcheck": {"Test": "CMD"}}, (None, None)),
        ({"Entrypoint": [1], "Healthcheck": {"Test": [1]}}, (None, None)),
    ],
)
def test_image_startup_parses_entrypoint_and_healthcheck(config: dict[str, Any], expected: tuple[Any, Any]) -> None:
    assert fid.parse_startup(json.dumps(config)) == ImageStartup(*expected)


def test_image_startup_is_unknown_for_unparsable_or_foreign_images(tmp_path: Path) -> None:
    assert fid.parse_startup("nope") == ImageStartup(None, None)
    snapshot = _snapshot(tmp_path)
    engine = FidelityEngine()
    engine.on(["image", "inspect", "--format", "{{json .Config}}"], result(json.dumps({"Entrypoint": None})))
    backend, _ = _backend(tmp_path, engine)
    built = backend.build(_plan(), snapshot, _ctx())
    assert backend.inspect_startup(built, _ctx()) == ImageStartup((), False)
    foreign = BuiltImage(images=(ImageDigest(service="main", digest=IMAGE),), environment_id=snapshot.environment_id)
    assert backend.inspect_startup(foreign, _ctx()) == ImageStartup(None, None)
    calls = [c for c in engine.commands() if c[:2] == ("image", "inspect") and "{{json .Config}}" in c]
    assert len(calls) == 1  # the foreign image was never inspected
    assert not [c for c in engine.commands() if c[:1] in (("run",), ("create",))]  # 0 executions


def test_the_backend_implements_the_four_optional_ports(tmp_path: Path) -> None:
    backend, _ = _backend(tmp_path)
    for port in (PlatformReporter, ImageInspector, NetworkObserver, HarnessFidelityBackend):
        assert isinstance(backend, port)
    assert backend.harness_fidelity_supported() is True  # available, Linux containers, the compose plugin
    backend.close()
    assert backend.harness_fidelity_supported() is False  # a closed backend supports nothing


# --------------------------------------------------------------------------------------------
# D1a / option A: rendering equality, privileges and refusals
# --------------------------------------------------------------------------------------------
def _single_profile(argv: list[str]) -> dict[str, Any]:
    """The hardening fields of a single-container ``docker run`` argv (everything but the network)."""
    out: dict[str, Any] = {"labels": {}, "cap_add": [], "privileged": False}
    index = 0
    while index < len(argv):
        arg = argv[index]
        value = argv[index + 1] if index + 1 < len(argv) else ""
        if arg == "--security-opt":
            out.setdefault("security_opt", []).append(value.replace("no-new-privileges", "no-new-privileges:true"))
        elif arg == "--cap-drop":
            out.setdefault("cap_drop", []).append(value)
        elif arg == "--pids-limit":
            out["pids_limit"] = int(value)
        elif arg == "--memory":
            out["mem_limit"] = value
        elif arg == "--memory-swap":
            out["memswap_limit"] = value
        elif arg == "--cpus":
            out["cpus"] = float(value)
        elif arg == "--runtime":
            out["runtime"] = value
        elif arg == "--label":
            key, _, val = value.partition("=")
            out["labels"][key] = val
        elif arg == "--network":
            out["network"] = value
        else:
            index += 1
            continue
        index += 2
    out["image"], out["command"] = argv[-4], list(argv[-3:])
    out.update({"user": None, "environment": None, "working_dir": None, "entrypoint": None})
    return out


def _compose_profile(layer: dict[str, Any], override: dict[str, Any], service: str) -> dict[str, Any]:
    merged = {**layer["services"][service], **override["services"][service]}
    return {
        "security_opt": merged.get("security_opt"),
        "cap_drop": merged.get("cap_drop"),
        "cap_add": merged.get("cap_add", []),
        "privileged": merged.get("privileged"),
        "pids_limit": merged.get("pids_limit"),
        "mem_limit": merged.get("mem_limit"),
        "memswap_limit": merged.get("memswap_limit"),
        "cpus": merged.get("cpus"),
        **({"runtime": merged["runtime"]} if "runtime" in merged else {}),
        "labels": merged.get("labels"),
        "network": merged.get("network_mode"),
        "image": merged.get("image"),
        "command": merged.get("command"),
        "user": merged.get("user"),
        "environment": merged.get("environment"),
        "working_dir": merged.get("working_dir"),
        "entrypoint": merged.get("entrypoint"),
    }


EQUALITY_FIELDS = (
    "security_opt",
    "cap_drop",
    "cap_add",
    "privileged",
    "pids_limit",
    "mem_limit",
    "memswap_limit",
    "cpus",
    "runtime",
    "labels",
    "image",
    "command",
    "user",
    "environment",
    "working_dir",
    "entrypoint",
)


@pytest.mark.parametrize("runtime", [None, "runc"])
def test_main_has_exactly_the_single_containers_hardening_and_only_the_network_differs(
    tmp_path: Path, runtime: str | None
) -> None:
    labels = {
        "ontral.boundary.audit": AUDIT,
        "ontral.boundary.owner": "bnd-test",
        "ontral.boundary.run": "run_fid_1",
        "ontral.boundary.instance": "1" * 32,
        "ontral.boundary.execution": "2" * 32,
    }
    single = _single_profile(
        run_container_argv(name="bnd-run-main", image_id=IMAGE, labels=labels, limits=LIMITS, runtime=runtime)
    )
    layer = yaml.safe_load(fid.render_layer(IMAGE))
    project = fid.fidelity_project(tmp_path / "layer.yaml", tmp_path, IMAGE)
    override = yaml.safe_load(
        render_override(
            project,
            project_name="bnd-run-0123",
            labels=labels,
            image_labels={},
            limits=LIMITS,
            stand_ins=(),
            offline=True,
            reset_ports=True,
            runtime=runtime,
            keepalive=("main",),
        )
    )
    main = _compose_profile(layer, override, "main")
    table = {name: (single.get(name), main.get(name)) for name in EQUALITY_FIELDS}
    assert {name: pair for name, pair in table.items() if pair[0] != pair[1]} == {}, table
    assert single["network"] == "none"
    assert main["network"] == "service:boundary-netns"
    assert single["command"] == list(KEEPALIVE_COMMAND)
    assert tuple(a for a in HARDENING_FLAGS if a.startswith("--")) == ("--security-opt", "--cap-drop")
    assert layer["services"]["main"]["depends_on"] == {"boundary-netns": {"condition": "service_healthy"}}
    assert override["services"]["main"]["pull_policy"] == "never"
    assert override["networks"] == {
        "default": {"internal": True, "name": "bnd-run-0123_default", "labels": labels}
    }  # the one network, internal through the existing override
    holder = _compose_profile(layer, override, "boundary-netns")
    assert holder["cap_add"] == ["NET_ADMIN"]  # only NET_ADMIN, and only the holder
    assert {k: holder[k] for k in ("security_opt", "cap_drop", "privileged", "pids_limit", "mem_limit")} == {
        k: main[k] for k in ("security_opt", "cap_drop", "privileged", "pids_limit", "mem_limit")
    }
    assert holder["image"] == FIDELITY_NETNS_IMAGE
    assert override["services"]["boundary-netns"]["pull_policy"] == "never"
    text = fid.render_layer(IMAGE) + yaml.safe_dump(override)
    for forbidden in ("privileged: true", "network_mode: host", "docker.sock", "pid: host", "ports:"):
        assert forbidden not in text


def test_the_layer_escapes_dollar_signs_for_compose(tmp_path: Path) -> None:
    layer = yaml.safe_load(fid.render_layer(IMAGE))
    (script,) = layer["services"][fid.HOLDER]["command"]
    assert script.replace("$$", "$") == fid.HOLDER_SCRIPT
    assert "$" not in script.replace("$$", "")


def test_internal_on_a_single_container_is_refused_outside_fidelity() -> None:
    with pytest.raises(BoundaryError) as caught:
        validate_run(_plan(), INTERNAL)
    assert caught.value.code is ErrorCode.UNSUPPORTED_CAPABILITY
    assert caught.value.detail == "a single-container run always has network none"
    assert validate_run(_plan(), INTERNAL, fidelity=True).fidelity_topology
    assert not validate_run(_plan(), NONE, fidelity=True).fidelity_topology  # TU keeps --network none
    assert not validate_run(_plan(), NONE).fidelity_topology


def test_tu_under_fidelity_keeps_the_byte_identical_single_container(tmp_path: Path) -> None:
    snapshot = _snapshot(tmp_path)
    runs = []
    for fidelity in (False, True):
        backend, cli = _backend(tmp_path / str(fidelity))
        outcome = backend.execute(_plan(), snapshot, NONE, _ctx(fidelity=fidelity))
        assert outcome.state is RunState.DONE
        (start,) = [c for c in cli.commands() if c[:1] == ("run",)]
        runs.append([a for a in start if not a.startswith(("ontral.boundary.instance=", "ontral.boundary.execution="))])
        assert tuple(start[start.index("--network") : start.index("--network") + 2]) == ("--network", "none")
    assert [a for a in runs[0] if not a.startswith("bnd-")] == [a for a in runs[1] if not a.startswith("bnd-")]


def _fidelity_names(cli: FakeEngine) -> list[str]:
    return [o.name for kind in ("container", "network") for o in cli.objects(kind)]


def test_a_fidelity_run_starts_verifies_observes_and_tears_down(tmp_path: Path) -> None:
    snapshot = _snapshot(tmp_path)
    engine = FidelityEngine()
    backend, _ = _backend(tmp_path, engine)
    ctx = _ctx(fidelity=True)
    built = backend.build(_plan(), snapshot, ctx)
    handle = backend.run(_plan(), built, INTERNAL, ctx)
    compose = [c for c in engine.commands() if c[:1] in (("compose",), ("network",))]
    subs = [
        c[c.index("up") :][:3] if "up" in c else c[:2] for c in compose if "up" in c or c[:2] == ("network", "inspect")
    ]
    assert subs == [("up", "--no-start", "--no-build"), ("network", "inspect"), ("up", "--detach", "--no-build")]
    (start,) = [c for c in compose if "--detach" in c]
    assert start[start.index("up") :] == ("up", "--detach", "--no-build", "--no-recreate")
    observed = backend.network_observation(ctx.run_id)
    assert observed == NetworkObservation(0, 0, 0, 0, 0, True, True, (), "boundary-netns")
    assert network_parity_result(backend, ctx.run_id, in_container_counters_zero=True) is ControlResult.PASSED
    engine.counters = counters_json({**COUNTERS, "dns_packets": 2})
    assert backend.network_observation(ctx.run_id) == NetworkObservation(0, 0, 0, 2, 0, True, True, (), HOLDER)
    status = backend.teardown(handle)
    assert status.state is CleanupState.CLEAN
    assert _fidelity_names(engine) == []
    assert backend.network_observation(ctx.run_id) == NetworkObservation(0, 0, 0, 2, 0, True, True, (), HOLDER)
    reads = [
        c
        for c in engine.commands()
        if c[:1] == ("exec",) and c[-len(fid.READ_COUNTERS_ARGV) :] == fid.READ_COUNTERS_ARGV
    ]
    assert len(reads) == 4  # three reads by the caller (one inside network_parity_result), one before teardown
    for call in reads:
        assert ("-e", "PATH=" + fid.MEASURE_PATH) in list(itertools.pairwise(call))
        assert ("-e", "BASH_ENV=") in list(itertools.pairwise(call))


def test_an_unreadable_counter_is_none_never_zero(tmp_path: Path) -> None:
    snapshot = _snapshot(tmp_path)
    engine = FidelityEngine()
    engine.counters_ok = False
    backend, _ = _backend(tmp_path, engine)
    outcome = backend.execute(_plan(), snapshot, INTERNAL, _ctx(fidelity=True))
    assert outcome.state is RunState.DONE
    observed = backend.network_observation("run_fid_1")
    assert observed is not None
    assert [getattr(observed, n) for n in NETWORK_OBSERVATION_COUNTERS] == [None] * 5
    assert network_parity_result(backend, "run_fid_1", in_container_counters_zero=True) is ControlResult.FAILED


@pytest.mark.parametrize(
    "breakage",
    ["not internal", "inspect fails", "holder image absent", "profile mismatch"],
)
def test_the_topology_fails_closed_and_is_torn_down_on_failure(tmp_path: Path, breakage: str) -> None:
    snapshot = _snapshot(tmp_path)
    engine = FidelityEngine()
    if breakage == "not internal":
        engine.internal = False
    elif breakage == "inspect fails":
        engine.network_inspect_ok = False
    elif breakage == "holder image absent":
        engine.holder_present = False
    else:
        engine.holder_text = lambda h: holder_view(h, route=ROUTE_ROWS[:1] + ROUTE_ROWS[2:])  # no default route
    backend, _ = _backend(tmp_path, engine)
    outcome = backend.execute(_plan(), snapshot, INTERNAL, _ctx(fidelity=True))
    assert outcome.state is RunState.FAILED
    assert outcome.unsupported_reason == fid.FIDELITY_NETWORK_REASON
    assert outcome.receipt.cleanup.status is CleanupState.CLEAN
    assert _fidelity_names(engine) == []  # torn down on failure: both services and the network
    phases = [c for c in engine.commands() if c[:1] == ("exec",) and "/tests/h" in c]
    assert phases == []  # main never executed the task's phase
    observed = backend.network_observation("run_fid_1")
    if breakage == "profile mismatch":
        assert observed is not None
        assert observed.topology_verified is False
        assert "route" in observed.unmatched
        assert network_parity_result(backend, "run_fid_1", in_container_counters_zero=True) is ControlResult.FAILED
    if breakage in ("not internal", "inspect fails"):
        assert not [c for c in engine.commands() if "--detach" in c]  # never started


def test_the_step_by_step_refusal_raises_unsupported_environment(tmp_path: Path) -> None:
    snapshot = _snapshot(tmp_path)
    engine = FidelityEngine()
    engine.internal = False
    backend, _ = _backend(tmp_path, engine)
    ctx = _ctx(fidelity=True)
    built = backend.build(_plan(), snapshot, ctx)
    with pytest.raises(BoundaryError) as caught:
        backend.run(_plan(), built, INTERNAL, ctx)
    assert caught.value.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
    receipt = backend.outcome(ctx.run_id)
    assert receipt.receipt.cleanup.status is CleanupState.CLEAN
    assert _fidelity_names(engine) == []


# --------------------------------------------------------------------------------------------
# Pure parsers: the counters and the Harbor profile
# --------------------------------------------------------------------------------------------
def test_counters_parse_exactly_or_give_none() -> None:
    assert fid.parse_counters(counters_json({**COUNTERS, "nonlocal_udp": 3})) == {**COUNTERS, "nonlocal_udp": 3}
    assert fid.parse_counters("garbage") == dict.fromkeys(COUNTERS)
    missing = {k: v for k, v in COUNTERS.items() if k != "proxied_tcp"}
    assert fid.parse_counters(counters_json(missing))["proxied_tcp"] is None
    for bad in (-1, "0", 1.0, True, None):
        assert fid.parse_counters(counters_json({**COUNTERS, "nonlocal_tcp": bad}))["nonlocal_tcp"] is None
    doubled = json.loads(counters_json(COUNTERS))
    doubled["nftables"].append(doubled["nftables"][1])
    assert fid.parse_counters(json.dumps(doubled))["nonlocal_tcp"] is None
    other = json.loads(counters_json(COUNTERS))
    for row in other["nftables"][1:]:
        row["counter"]["table"] = "gost_egress"
    assert fid.parse_counters(json.dumps(other)) == dict.fromkeys(COUNTERS)


def test_the_profile_matches_harbors() -> None:
    hostname = HOLDER_ID[:12]
    assert fid.verify_profile(holder_view(hostname), main_view(hostname), facts()) == (True, ())


PERTURBATIONS: dict[str, tuple[dict[str, tuple[str, ...]], dict[str, tuple[str, ...]], dict[str, Any]]] = {
    "route": ({"route": ROUTE_ROWS[:1] + ROUTE_ROWS[2:]}, {"route": ROUTE_ROWS[:1] + ROUTE_ROWS[2:]}, {}),
    "routeget": ({"routeget": ("1.1.1.1 dev eth0 src 172.18.0.2",)}, {}, {}),
    "addresses": ({"addr": ("2: eth0    inet 10.0.0.2/8 scope global eth0",)}, {}, {}),
    "interfaces": ({"links": ("eth0", "lo", "eth1")}, {}, {}),
    "hostname": ({}, {"hostname": ("other",)}, {}),
    "hosts": ({}, {"hosts": ("127.0.0.1\tlocalhost",)}, {}),
    "resolv": ({}, {"resolv": ("nameserver 8.8.8.8",)}, {}),
    "listeners": ({}, {"tcp": TCP_ROWS[:2]}, {}),
    "ruleset": ({"nft": RULESET[15:]}, {}, {}),
    "seal": ({"nft": tuple(line for line in RULESET if line.strip() != "drop")}, {}, {}),
    "namespaces": ({}, {"procs": ("gost", "sleep")}, {}),
    "network": ({}, {}, {"internal": False}),
    "ipv6 address": ({"inet6": (INET6_LO, INET6_ETH0)}, {"inet6": (INET6_LO, INET6_ETH0)}, {}),
    "ipv6 address seen only in main": ({}, {"inet6": (INET6_LO, INET6_ETH0)}, {}),
    "ipv6 route": ({"route6": (*ROUTE6_LO, ROUTE6_ETH0)}, {"route6": (*ROUTE6_LO, ROUTE6_ETH0)}, {}),
    "ipv6 route seen only in main": ({}, {"route6": (*ROUTE6_LO, ROUTE6_ETH0)}, {}),
    "ipv6 default route": ({"iproute6": ("default via fe80::1 dev eth0 metric 1024",)}, {}, {}),
    "observe resolver rule missing": ({"nft": tuple(line for line in RULESET if line != OBSERVE_RESOLVER)}, {}, {}),
    "observe resolver after the local return": (
        {"nft": (*tuple(line for line in RULESET if line != OBSERVE_RESOLVER), OBSERVE_RESOLVER)},
        {},
        {},
    ),
    "observe nonlocal counter missing": (
        {"nft": tuple(line for line in RULESET if '"nonlocal_tcp"' not in line)},
        {},
        {},
    ),
}
EXPECTED_ELEMENT = {
    "seal": "ruleset",
    "network": "interfaces",
    "ipv6 address": "addresses",
    "ipv6 address seen only in main": "addresses",
    "ipv6 route": "route",
    "ipv6 route seen only in main": "route",
    "ipv6 default route": "route",
    "observe resolver rule missing": "ruleset",
    "observe resolver after the local return": "ruleset",
    "observe nonlocal counter missing": "ruleset",
}


@pytest.mark.parametrize("element", sorted(PERTURBATIONS))
def test_each_profile_element_is_checked(element: str) -> None:
    hostname = HOLDER_ID[:12]
    holder_change, main_change, fact_change = PERTURBATIONS[element]
    verified, unmatched = fid.verify_profile(
        holder_view(hostname, **holder_change), main_view(hostname, **main_change), facts(**fact_change)
    )
    assert verified is False
    assert EXPECTED_ELEMENT.get(element, element) in unmatched
    assert set(unmatched) <= set(TOPOLOGY_ELEMENTS)  # the frozen vocabulary only


@pytest.mark.parametrize(("section", "element"), [("inet6", "addresses"), ("route6", "route"), ("iproute6", "route")])
def test_an_ipv6_state_the_holder_did_not_read_is_unmatched(section: str, element: str) -> None:
    hostname = HOLDER_ID[:12]
    verified, unmatched = fid.verify_profile(without(holder_view(hostname), section), main_view(hostname), facts())
    assert verified is False
    assert element in unmatched


def test_the_profile_keys_are_bm00s_frozen_vocabulary() -> None:
    assert tuple(fid.HARBOR_PROFILE) == TOPOLOGY_ELEMENTS


@pytest.mark.parametrize(
    "fact_change",
    [
        {"main_network_mode": "default"},
        {"main_pid_mode": "host"},
        {"main_cap_add": ("NET_ADMIN",)},
        {"main_cap_add": None},
        {"gateway": "10.0.0.1"},
    ],
)
def test_namespace_and_privilege_facts_fail_closed(fact_change: dict[str, Any]) -> None:
    hostname = HOLDER_ID[:12]
    verified, unmatched = fid.verify_profile(holder_view(hostname), main_view(hostname), facts(**fact_change))
    assert verified is False
    assert unmatched


def test_empty_reads_match_nothing() -> None:
    verified, unmatched = fid.verify_profile("", "", facts())
    assert verified is False
    assert unmatched == TOPOLOGY_ELEMENTS


def test_the_holder_script_reproduces_harbors_rules_and_counts_before_them() -> None:
    script = fid.HOLDER_SCRIPT
    for fragment in (
        "type nat hook output priority dstnat; policy accept;",
        "meta mark 114514 return",
        "fib daddr type local return",
        "meta l4proto tcp redirect to :12345",
        "type filter hook output priority filter; policy accept;",
        "ip protocol icmp accept",
        "ip6 nexthdr icmpv6 accept",
        "meta l4proto != tcp reject",
        'meta l4proto { tcp, udp } th dport 53 counter name "dns_packets"',
        "type filter hook output priority -310;",
        "ct status dnat th dport 12345",
        'oifname "lo" accept',
        'ip route replace default via "$gw" dev eth0',
        'touch "$READY"',
    ):
        assert fragment in script, fragment
    assert script.index("th dport 53 counter") < script.index("fib daddr type local return\n    icmpv6")
    assert fid.GOST_YAML in script


def test_the_observe_chain_counts_the_embedded_resolver_on_any_port_before_the_local_return() -> None:
    chain = fid.HOLDER_SCRIPT.split("table inet boundary_observe {", 1)[1].split("table inet boundary_seal", 1)[0]
    output = chain.split("chain output {", 1)[1].split("chain proxied {", 1)[0]
    resolver = 'ip daddr 127.0.0.11 meta l4proto { tcp, udp } counter name "dns_packets" return'
    assert resolver in output
    assert output.index(resolver) < output.index("fib daddr type local return")
    assert output.index("th dport 53") < output.index("fib daddr type local return")
    assert "dport 53" not in resolver  # any port on the resolver, not only 53
    assert "priority -310;" in output  # before Docker's DNAT (-100): the original destination


def test_a_holder_whose_facts_cannot_be_read_lists_every_element(tmp_path: Path) -> None:
    snapshot = _snapshot(tmp_path)
    engine = FidelityEngine()
    engine.holder_inspect_ok = False
    backend, _ = _backend(tmp_path, engine)
    outcome = backend.execute(_plan(), snapshot, INTERNAL, _ctx(fidelity=True))
    assert outcome.state is RunState.FAILED
    observed = backend.network_observation("run_fid_1")
    assert observed is not None
    assert observed.topology_verified is False
    assert observed.unmatched == TOPOLOGY_ELEMENTS


def test_the_verified_members_are_the_ones_started_never_a_recreated_main(tmp_path: Path) -> None:
    """Compose replaces a created ``network_mode: service:`` member on ``up`` unless told not to: the run
    starts the two containers it verified at creation, and inspects, reads and observes exactly those."""
    snapshot = _snapshot(tmp_path)
    engine = FidelityEngine()
    backend, _ = _backend(tmp_path, engine)
    ctx = _ctx(fidelity=True)
    built = backend.build(_plan(), snapshot, ctx)
    backend.run(_plan(), built, INTERNAL, ctx)
    (main,) = [o for o in engine.objects("container") if o.name.endswith(f"-{fid.MAIN}-1")]
    created = [c for c in engine.commands() if c[:1] == ("inspect",) and c[-1] == main.id]
    assert created  # the started main is the one inspected for the network facts
    observed = backend.network_observation(ctx.run_id)
    assert observed is not None
    assert observed.topology_verified is True
    assert observed.unmatched == ()


def test_a_member_replaced_at_start_is_refused_and_torn_down(tmp_path: Path) -> None:
    """An engine that replaces ``main`` despite ``--no-recreate``: never verified, never executed in, and
    the replacement (never in this run's ledger) reported as residual, never removed as if it were ours."""
    snapshot = _snapshot(tmp_path)
    engine = FidelityEngine()
    engine.honours_no_recreate = False
    backend, _ = _backend(tmp_path, engine)
    ctx = _ctx(fidelity=True)
    built = backend.build(_plan(), snapshot, ctx)
    with pytest.raises(BoundaryError) as caught:
        backend.run(_plan(), built, INTERNAL, ctx)
    assert caught.value.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
    assert "replaced" in caught.value.detail
    assert not [c for c in engine.commands() if c[:1] == ("exec",)]  # nothing read or run in either member
    receipt = backend.outcome(ctx.run_id)
    assert receipt.unsupported_reason == fid.FIDELITY_NETWORK_REASON
    (replacement,) = [o for o in engine.objects("container") if o.name.endswith(f"-{fid.MAIN}-1")]
    assert _fidelity_names(engine) == [replacement.name]  # the holder, the verified main and the network went
    assert receipt.receipt.cleanup.status is CleanupState.RESIDUAL
    assert any(replacement.id in ref or replacement.name in ref for ref in receipt.receipt.cleanup.residual)


def _argv_labels(argv: tuple[str, ...]) -> dict[str, str]:
    return dict(argv[i + 1].split("=", 1) for i, a in enumerate(argv) if a == "--label")


def test_fidelity_merges_options_and_context_labels_as_the_single_container_does(tmp_path: Path) -> None:
    snapshot = _snapshot(tmp_path)
    labels = {"ontral.boundary.probe": "options", "ontral.boundary.both": "options"}
    context = {"ontral.boundary.both": "context", "ontral.boundary.ctx": "context"}
    seen = []
    for fidelity in (False, True):
        engine = FidelityEngine()
        backend, _ = _backend(tmp_path / str(fidelity), engine)
        options = RunOptions(limits=LIMITS, network="internal" if fidelity else "none", labels=labels)
        ctx = dataclasses.replace(_ctx(fidelity=fidelity), labels=context)
        assert backend.execute(_plan(), snapshot, options, ctx).state is RunState.DONE
        if fidelity:
            (override,) = engine.overrides[-1:]
            got = dict(yaml.safe_load(override)["services"]["main"]["labels"])
        else:
            (start,) = [c for c in engine.commands() if c[:1] == ("run",)]
            got = _argv_labels(start)
        seen.append(
            {k: v for k, v in got.items() if k not in ("ontral.boundary.instance", "ontral.boundary.execution")}
        )
    assert seen[0] == seen[1]
    assert seen[1]["ontral.boundary.probe"] == "options"
    assert seen[1]["ontral.boundary.both"] == "context"  # the context wins, as on every path
    assert seen[1]["ontral.boundary.ctx"] == "context"

"""FIXTURE host for ``tools/egress_observer.py``: simulates ``sudo nft``, ``docker`` and ``systemd-run``.

Nothing here has privilege or touches a network: the fake keeps the table, its counters, the
control network and the control slice in memory, and answers ``nft -j list table`` in the JSON
shape nftables prints. Each control and the observed child change the counters as configured,
so every observer and judge path can be produced without a Linux host.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

REPO = Path(__file__).resolve().parents[2]
OBSERVER_PATH = REPO / "tools" / "egress_observer.py"
JUDGE_PATH = REPO / "tools" / "check_docker_evidence.py"


def _load(name: str, path: Path) -> ModuleType:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


obs = _load("bm00_egress_observer", OBSERVER_PATH)
NETWORK_ID = "0123456789ab" + "cd" * 26
IFACE = "br-0123456789ab"
OBSERVER_SHA256 = hashlib.sha256(OBSERVER_PATH.read_bytes()).hexdigest()
REPORT_BYTES = b'{"schema": "boundary.test-evidence.v1"}\n'


class FakeHost:
    """An in-memory runner; keyword arguments select each behaviour (defaults: every step works)."""

    def __init__(self, **kw: Any) -> None:
        self.linux: bool = kw.get("linux", True)
        self.tools: bool = kw.get("tools", True)
        self.nft_version_rc: int = kw.get("nft_version_rc", 0)
        self.system_slice: bool = kw.get("system_slice", True)
        self.daemon_cgroups: tuple[str, ...] = kw.get("daemon_cgroups", obs.DAEMON_CGROUPS)
        self.hold_rc: int = kw.get("hold_rc", 0)
        self.load_rc: int = kw.get("load_rc", 0)
        self.load_err: str = kw.get("load_err", "")
        self.excl_seen: int = kw.get("excl_seen", 1)
        self.excl_external: int = kw.get("excl_external", 0)
        self.fwd: int = kw.get("fwd", 1)
        self.out: int = kw.get("out", 1)
        self.child: Any = kw.get("child", obs.ChildResult(0, False, False))
        self.child_effect: Callable[[FakeHost], None] | None = kw.get("child_effect")
        self.report: bytes | None = kw.get("report", REPORT_BYTES)
        self.drop_table_before_child: bool = kw.get("drop_table_before_child", False)
        self.delete_rc: int = kw.get("delete_rc", 0)
        self.listing: Callable[[FakeHost], str] | None = kw.get("listing")
        self.step = timedelta(seconds=kw.get("step_s", 1))
        self.clock = datetime(2026, 11, 26, 8, 0, 0, tzinfo=UTC)
        self.table = False
        self.slice_active = False
        self.networks: set[str] = set()
        self.per_iface: dict[str, int] = {}
        self.named: dict[str, int] = dict.fromkeys(obs.COUNTERS, 0)
        self.calls: list[list[str]] = []
        self.ruleset = ""
        self.child_argv: list[str] = []
        self.child_saw_table: bool | None = None

    # -- helpers the tests use
    def bump(self, iface: str, packets: int) -> None:
        self.per_iface[iface] = self.per_iface.get(iface, 0) + packets
        self.named["fwd_external_total"] += packets

    def listing_json(self) -> str:
        elems = [{"elem": {"val": i, "counter": {"packets": n, "bytes": 28 * n}}} for i, n in self.per_iface.items()]
        fwd_set: dict[str, Any] = {
            "family": "inet",
            "name": "fwd_external",
            "table": obs.TABLE_NAME,
            "type": "ifname",
            "handle": 3,
            "size": 4096,
            "flags": ["dynamic"],
        }
        if elems:
            fwd_set["elem"] = elems
        items: list[dict[str, Any]] = [
            {"metainfo": {"version": "1.0.9", "release_name": "Old Doc Yak #3", "json_schema_version": 1}},
            {"table": {"family": "inet", "name": obs.TABLE_NAME, "handle": 1}},
            {"set": fwd_set},
            *(
                {"counter": {"family": "inet", "name": n, "table": obs.TABLE_NAME, "handle": 4 + k, "packets": v}}
                for k, (n, v) in enumerate(self.named.items())
            ),
        ]
        return json.dumps({"nftables": items})

    # -- the Host protocol
    def run(self, argv: Sequence[str], *, stdin: str | None = None) -> Any:
        a = list(argv)
        self.calls.append(a)
        proc = obs.Proc
        if a[:3] == [obs.SUDO, "-n", "nft"]:
            return self._nft(a[3:], stdin)
        if a[:3] == [obs.SUDO, "-n", "systemd-run"]:
            if "--scope" in a:
                self.named["ctl_output"] += self.out
                return proc(0, "", "")
            self.slice_active = self.hold_rc == 0
            return proc(self.hold_rc, "", "" if self.hold_rc == 0 else "Failed to start transient service unit")
        if a[:3] == [obs.SUDO, "-n", "systemctl"]:
            self.slice_active = False
            return proc(0, "", "")
        if a[:3] == [obs.DOCKER, "network", "create"]:
            self.networks.add(NETWORK_ID)
            return proc(0, NETWORK_ID + "\n", "")
        if a[:3] == [obs.DOCKER, "network", "ls"]:
            return proc(0, "".join(n + "\n" for n in sorted(self.networks)), "")
        if a[:3] == [obs.DOCKER, "network", "rm"]:
            self.networks.discard(a[3])
            return proc(0, a[3] + "\n", "")
        if a[:2] == [obs.DOCKER, "run"]:
            if obs.EXCLUSION_CONTROL_DEST in a[-1]:
                self.named["ctl_excluded"] += self.excl_seen
                if self.excl_external:
                    self.bump(IFACE, self.excl_external)
            elif obs.FORWARD_CONTROL_DEST in a[-1] and self.fwd:
                self.bump(IFACE, self.fwd)
            return proc(0, "", "")
        if a[:2] in ([obs.DOCKER, "ps"], [obs.DOCKER, "rm"]):
            return proc(0, "", "")
        raise AssertionError(f"unexpected command {a!r}")

    def _nft(self, rest: list[str], stdin: str | None) -> Any:
        proc = obs.Proc
        if rest == ["--version"]:
            ok = self.nft_version_rc == 0
            return proc(
                self.nft_version_rc,
                "nftables v1.0.9 (Old Doc Yak #3)\n" if ok else "",
                "" if ok else "sudo: a password is required",
            )
        if rest == ["-f", "-"]:
            self.ruleset = stdin or ""
            self.table = self.load_rc == 0
            return proc(self.load_rc, "", self.load_err)
        if rest[:2] == ["delete", "table"]:
            if not self.table:
                return proc(1, "", "Error: No such file or directory")
            if self.delete_rc == 0:
                self.table = False
            return proc(self.delete_rc, "", "")
        if rest[:2] == ["list", "table"]:
            return proc(0 if self.table else 1, "", "" if self.table else "Error: No such file or directory")
        if rest[:3] == ["-j", "list", "table"]:
            if not self.table:
                return proc(1, "", "Error: No such file or directory")
            return proc(0, self.listing(self) if self.listing else self.listing_json(), "")
        raise AssertionError(f"unexpected nft call {rest!r}")

    def run_child(self, argv: Sequence[str], timeout_s: float) -> Any:
        self.child_argv = list(argv)
        if self.drop_table_before_child:
            self.table = False
        self.child_saw_table = self.table
        if self.child_effect is not None:
            self.child_effect(self)
        return self.child

    def now(self) -> datetime:
        self.clock += self.step
        return self.clock

    def is_dir(self, path: str) -> bool:
        root = obs.CGROUP_ROOT
        if path == f"{root}/system.slice":
            return self.system_slice
        if path == f"{root}/{obs.CONTROL_CGROUP}":
            return self.slice_active
        return path in {f"{root}/{cg}" for cg in self.daemon_cgroups}

    def which(self, path: str) -> bool:
        return self.tools

    def read_bytes(self, path: str) -> bytes | None:
        return self.report

    def kernel(self) -> str:
        return "6.8.0-1017-azure"

    def is_linux(self) -> bool:
        return self.linux


def config(**kw: Any) -> Any:
    return obs.Config(
        child_argv=tuple(kw.get("child_argv", ("uv", "run", "pytest", "-m", "docker and host_observation"))),
        observed_report=kw.get("observed_report", "docker-evidence/observed-report.json"),
        child_timeout_s=kw.get("child_timeout_s", 720),
        busybox=kw.get("busybox", "busybox@sha256:" + "7" * 64),
        observer_sha256=kw.get("observer_sha256", OBSERVER_SHA256),
    )


def active_record(**kw: Any) -> tuple[dict[str, Any], int, FakeHost]:
    """An observation by the real observer flow on a fake host; ``kw`` configures the host."""
    host = FakeHost(**kw)
    record, code = obs.observe(host, config())
    return record, code, host

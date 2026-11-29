"""Unit tests of ``confirmation.solvability`` (ruling 3; design 9.2-9.3 and 15; decisions D1b, D4, D6, D7, D8).

Pure functions only: Harbor's wrappers, the fixed measurement environment (D4), the tree scan with
directory metadata and the process and listener fingerprint (D6), the network-namespace counters and
``network_parity`` (D1b), ``sandbox_limits`` with Boundary's own scan subtracted (D8), and the static
entry-script parsing (U4). Missing or unparsable input never gives PASSED.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from ontral_boundary.confirmation.solvability import (
    AGENT_LOG_TAIL_SCRIPT,
    ENGINE_MANAGED_FILES,
    LIMITS_PROBE_ARGV,
    MEASUREMENT_ENV,
    MEASUREMENT_SHELL,
    NET_COUNTERS_ARGV,
    NETWORK_PARITY_REASON,
    TREE_SCAN_SCRIPT,
    LimitsWindow,
    Shebang,
    agent_log_tail_argv,
    attributable_lines,
    harness_command,
    harness_probe,
    image_startup_issue,
    is_measurement_exec,
    log_dirs_argv,
    network_parity_control,
    parse_limits,
    parse_net_counters,
    parse_shebang,
    parse_tree,
    root_user,
    sandbox_limits_control,
    tree_scan_argv,
)
from ontral_boundary.contracts.enums import ControlResult
from ontral_boundary.contracts.ports import ImageStartup


# -- Harbor's wrappers (R4, R5, R6) -------------------------------------------------------------------
def test_harness_command_is_harbors_exact_string() -> None:
    assert harness_command("/solution/solve.sh", "/logs/agent/oracle.txt") == (
        "bash",
        "-c",
        "(/solution/solve.sh) > /logs/agent/oracle.txt 2>&1",
    )
    assert harness_command("/tests/test.sh", "/logs/verifier/test-stdout.txt")[2] == (
        "(/tests/test.sh) > /logs/verifier/test-stdout.txt 2>&1"
    )


@pytest.mark.parametrize(
    "bad",
    [
        "/solution/solve .sh",
        "/solution/solve.sh;id",
        "/solution/../x",
        "solution/solve.sh",
        "//solution/x",
        "/solution/./x",
        "/solution/x/",
        "/a$(id)",
        "",
    ],
)
def test_harness_command_refuses_anything_but_a_plain_path(bad: str) -> None:
    with pytest.raises(ValueError, match="plain absolute harness path"):
        harness_command(bad, "/logs/agent/oracle.txt")
    with pytest.raises(ValueError, match="plain absolute harness path"):
        harness_command("/solution/solve.sh", bad)


def test_harness_probe_runs_an_sh_probe_through_bash_startup() -> None:
    assert harness_probe(("sh", "-c", "x", "bnd", "zstd")) == ("bash", "-c", "x", "bnd", "zstd")
    for bad in (("bash", "-c", "x"), ("sh", "x"), ("sh", "-c")):
        with pytest.raises(ValueError, match="sh -c probe"):
            harness_probe(bad)


def test_log_dirs_are_plain_paths_under_logs() -> None:
    assert log_dirs_argv(("/logs/agent", "/logs/verifier", "/logs/artifacts")) == (
        "/bin/mkdir",
        "-p",
        "--",
        "/logs/agent",
        "/logs/verifier",
        "/logs/artifacts",
    )
    for bad in ((), ("/var/x",), ("/logs",), ("/logs/../etc",), ("//logs/agent",)):
        with pytest.raises(ValueError, match=r"log director|harness path"):
            log_dirs_argv(bad)


# -- D4: the fixed measurement environment ----------------------------------------------------------
def test_measurement_execs_use_the_fixed_shell_and_environment() -> None:
    assert dict(MEASUREMENT_ENV) == {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "BASH_ENV": "",
        "ENV": "",
    }
    assert MEASUREMENT_SHELL == ("/bin/bash", "--noprofile", "--norc", "-c")
    for argv in (
        tree_scan_argv(("/logs/verifier", "/tests")),
        LIMITS_PROBE_ARGV,
        NET_COUNTERS_ARGV,
        agent_log_tail_argv("/logs/agent/oracle.txt"),
    ):
        assert is_measurement_exec(argv, MEASUREMENT_ENV)
        assert not is_measurement_exec(argv, {"PATH": "/opt/tools/bin:/usr/bin", "BASH_ENV": "", "ENV": ""})
        assert not is_measurement_exec(argv, {**MEASUREMENT_ENV, "BASH_ENV": "/etc/tools-env"})
        assert not is_measurement_exec(argv, None)
    assert not is_measurement_exec(("sh", "-c", TREE_SCAN_SCRIPT), MEASUREMENT_ENV)


@pytest.mark.parametrize("tool", ["find", "sort", "sha256sum"])
def test_the_scan_names_every_tool_by_absolute_path(tool: str) -> None:
    """D4: a BASH_ENV or PATH that redefines find or sha256sum can never be what runs."""
    assert f"/usr/bin/{tool}" in TREE_SCAN_SCRIPT
    stripped = TREE_SCAN_SCRIPT.replace(f"/usr/bin/{tool}", "")
    assert f" {tool} " not in stripped
    assert f"| {tool}" not in stripped
    assert "/usr/bin/tail" in AGENT_LOG_TAIL_SCRIPT


# -- D6: the tree scan ----------------------------------------------------------------------------------
def test_the_tree_scan_shape() -> None:
    assert "-xdev" not in TREE_SCAN_SCRIPT  # image volumes are scanned
    assert TREE_SCAN_SCRIPT.startswith("set -o pipefail; ")  # a busybox find or an unreadable path fails
    assert "-type d -printf '%p\\td\\t%m:%U:%G\\n'" in TREE_SCAN_SCRIPT  # D6: directory metadata
    assert "%C@" in TREE_SCAN_SCRIPT  # ctime, so a back-dated touch shows
    assert "/proc/[0-9]*/stat" in TREE_SCAN_SCRIPT  # D6: process fingerprint
    assert '"/proc/$$/stat"' in TREE_SCAN_SCRIPT  # excluding Boundary's own exec
    assert "/proc/net/tcp /proc/net/tcp6" in TREE_SCAN_SCRIPT  # D6: listeners
    assert '"$st" = 0A' in TREE_SCAN_SCRIPT  # LISTEN rows
    assert "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in TREE_SCAN_SCRIPT


def test_the_engine_managed_mounts_are_fingerprinted_by_content_mode_and_owner_never_ctime() -> None:
    """The Docker engine's per-container bind mounts are scanned (never pruned), without their ctime."""
    assert ENGINE_MANAGED_FILES == ("/etc/hostname", "/etc/hosts", "/etc/resolv.conf")
    # Only the paths the scan proved (E) skip the ctime line; nothing names them statically in find.
    clause = "-o \\( -false \"${E[@]}\" \\) -printf '%p\\t%y\\t%m:%U:%G\\t%s\\t%D:%i\\n' -o -type d"
    assert clause in TREE_SCAN_SCRIPT  # after -prune, before every other path's ctime line
    assert TREE_SCAN_SCRIPT.index(clause) > TREE_SCAN_SCRIPT.index(") -prune ")
    assert "-path /etc/hosts" not in TREE_SCAN_SCRIPT
    loop = "for e in /etc/hostname /etc/hosts /etc/resolv.conf; do"
    assert loop in TREE_SCAN_SCRIPT
    # The content digest forks, so it follows the builtin-only process and listener fingerprint.
    assert TREE_SCAN_SCRIPT.index(loop) > TREE_SCAN_SCRIPT.index("/proc/net/tcp /proc/net/tcp6")
    assert "done < /proc/self/mountinfo" in TREE_SCAN_SCRIPT
    proof = 'if [ "$k" = 1 ] && [ "$b" = "${e##*/}" ] && [ -f "$e" ] && [ ! -h "$e" ]; then'
    assert proof in TREE_SCAN_SCRIPT  # one mount, same basename, a regular file, not a symlink
    assert 'h=$(/usr/bin/sha256sum < "$e") || exit 5' in TREE_SCAN_SCRIPT  # unreadable: no digest
    assert 'P+=("m\t$I" "c\t$e\t${h%% *}")' in TREE_SCAN_SCRIPT  # mount identity + content


# -- D6: the real scan over a fake root (POSIX: bash, GNU find, coreutils) ----------------------------------
_ROOTED = re.compile(r"(?<![\w/.])/(proc|sys|dev|boundary|tmp|etc)\b")


def _scan(root: Path) -> str | None:
    """TREE_SCAN_SCRIPT with ``/`` moved to ``root``, run as Boundary runs it (D4), with
    ``/logs/verifier`` grader-owned. The fake root's ``proc`` has only ``self/mountinfo``, so the process
    and listener fingerprint is empty."""
    script = _ROOTED.sub(lambda m: f"{root}/{m.group(1)}", TREE_SCAN_SCRIPT)
    script = script.replace("/usr/bin/find / ", f"/usr/bin/find {root} ")
    assert script.count(str(root)) == len(_ROOTED.findall(TREE_SCAN_SCRIPT)) + 1  # every path, and find's root
    argv = (*MEASUREMENT_SHELL, script, "bnd-tree", f"{root}/logs/verifier")
    done = subprocess.run(argv, env=dict(MEASUREMENT_ENV), capture_output=True, timeout=60, check=False)
    return parse_tree(done.stdout)


def _ctime_moves(path: Path, change: Callable[[], object]) -> None:
    """Apply ``change`` until the ctime visibly moves (coarse-timestamp filesystems)."""
    before = path.lstat().st_ctime_ns
    for _ in range(200):
        change()
        if path.lstat().st_ctime_ns != before:
            return
        time.sleep(0.01)
    pytest.fail(f"the ctime of {path} never moved")


def _mount(
    root: Path, name: str, *, mount_id: int | None = None, mount_root: str | None = None, source: str = "/dev/sdd"
) -> str:
    """One mountinfo row for the engine's bind mount at ``name`` (shaped as Docker writes them)."""
    mid = 700 + ENGINE_MANAGED_FILES.index(name) if mount_id is None else mount_id
    rt = mount_root or f"/var/lib/docker/containers/0123abcd/{name.rsplit('/', 1)[-1]}"
    return f"{mid} 600 254:1 {rt} {root}{name} rw,relatime shared:3 - ext4 {source} rw,discard\n"


def _mountinfo(root: Path, rows: list[str] | None = None) -> None:
    """Write the fake root's ``proc/self/mountinfo``: the overlay root, then ``rows`` (default: all three)."""
    rows = [_mount(root, n) for n in ENGINE_MANAGED_FILES] if rows is None else rows
    (root / "proc" / "self").mkdir(parents=True, exist_ok=True)
    head = "600 1 0:50 / / rw,relatime master:1 - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w\n"
    (root / "proc" / "self" / "mountinfo").write_text(head + "".join(rows), encoding="ascii")


@pytest.fixture
def fake_root(tmp_path: Path) -> Path:
    # The scan only ever runs inside a Linux container: it names GNU find (-printf) and coreutils'
    # /usr/bin/sha256sum by absolute path. A macOS host has BSD find and no /usr/bin/sha256sum.
    if os.name == "nt" or not Path("/usr/bin/sha256sum").exists():
        pytest.skip("POSIX only: the scan needs bash, GNU find and coreutils")
    version = subprocess.run(["/usr/bin/find", "--version"], capture_output=True, timeout=10, check=False)
    if version.returncode != 0 or b"GNU" not in version.stdout:
        pytest.skip("the scan needs GNU find (-printf); this host's /usr/bin/find is not GNU")
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "hostname").write_bytes(b"b0c0a1d2e3f4\n")
    (root / "etc" / "hosts").write_bytes(b"127.0.0.1\tlocalhost\n172.18.0.2\tb0c0a1d2e3f4\n")
    (root / "etc" / "resolv.conf").write_bytes(b"nameserver 127.0.0.11\noptions ndots:0\n")
    (root / "etc" / "passwd").write_bytes(b"root:x:0:0:root:/root:/bin/bash\n")
    (root / "logs" / "verifier").mkdir(parents=True)
    for name in ENGINE_MANAGED_FILES:
        os.chmod(root / name.lstrip("/"), 0o644)
    _mountinfo(root)
    return root


def _rewrite_same(path: Path) -> None:
    path.write_bytes(path.read_bytes())
    path.chmod(path.stat().st_mode & 0o7777)


@pytest.mark.parametrize("name", ENGINE_MANAGED_FILES)
def test_an_engine_ctime_only_update_of_a_proven_runtime_mount_leaves_the_scan_equal(
    fake_root: Path, name: str
) -> None:
    """The engine's bookkeeping (same bytes, mode, owner and mount, new ctime) is not a side effect."""
    before = _scan(fake_root)
    assert before is not None
    path = fake_root / name.lstrip("/")
    _ctime_moves(path, lambda: _rewrite_same(path))
    assert _scan(fake_root) == before


def test_a_ctime_only_change_of_any_other_file_still_differs(fake_root: Path) -> None:
    """Every other path keeps D6's ctime fingerprint (a back-dated rewrite still shows)."""
    before = _scan(fake_root)
    assert before is not None
    path = fake_root / "etc" / "passwd"
    _ctime_moves(path, lambda: path.write_bytes(path.read_bytes()))
    assert _scan(fake_root) not in (None, before)


def _not_a_mount(root: Path, name: str) -> None:
    _mountinfo(root, [_mount(root, n) for n in ENGINE_MANAGED_FILES if n != name])


def _two_mounts(root: Path, name: str) -> None:
    _mountinfo(root, [*(_mount(root, n) for n in ENGINE_MANAGED_FILES), _mount(root, name, mount_id=799)])


def _other_basename(root: Path, name: str) -> None:
    other = "hosts" if name != "/etc/hosts" else "hostname"
    rows = [_mount(root, n, mount_root=f"/srv/{other}" if n == name else None) for n in ENGINE_MANAGED_FILES]
    _mountinfo(root, rows)


def _no_mountinfo(root: Path, name: str) -> None:
    (root / "proc" / "self" / "mountinfo").unlink()


@pytest.mark.parametrize("name", ENGINE_MANAGED_FILES)
@pytest.mark.parametrize(
    "unproven",
    [
        pytest.param(_not_a_mount, id="not-a-mount"),
        pytest.param(_two_mounts, id="two-mount-entries"),
        pytest.param(_other_basename, id="mount-root-basename-differs"),
        pytest.param(_no_mountinfo, id="no-mountinfo"),
    ],
)
def test_a_path_the_scan_does_not_prove_a_runtime_mount_keeps_its_ctime(
    fake_root: Path, name: str, unproven: Callable[[Path, str], None]
) -> None:
    """A path name alone never authorises the exemption: not a mount, so a ctime-only change shows."""
    unproven(fake_root, name)
    before = _scan(fake_root)
    assert before is not None
    path = fake_root / name.lstrip("/")
    _ctime_moves(path, lambda: _rewrite_same(path))
    assert _scan(fake_root) not in (None, before)


def _same_size_content(root: Path, name: str) -> None:
    path = root / name.lstrip("/")
    data = path.read_bytes()
    path.write_bytes(data[:-2] + (b"X" if data[-2:-1] != b"X" else b"Y") + data[-1:])


def _owner(root: Path, name: str) -> None:
    try:
        shutil.chown(root / name.lstrip("/"), 1, 1)
    except PermissionError:
        pytest.skip("an owner change needs root (the WSL harness and the container scans run as root)")


def _replace_by_a_directory(root: Path, name: str) -> None:
    path = root / name.lstrip("/")
    path.unlink()
    path.mkdir()


def _replace_by_another_file(root: Path, name: str) -> None:
    path = root / name.lstrip("/")
    other = path.with_name(path.name + ".new")
    other.write_bytes(path.read_bytes())
    other.chmod(0o644)
    other.replace(path)


def _symlink(root: Path, name: str) -> None:
    """The same bytes behind a symlink in a grader-owned (pruned) directory."""
    path = root / name.lstrip("/")
    (root / "logs" / "verifier" / path.name).write_bytes(path.read_bytes())
    path.unlink()
    path.symlink_to(f"../logs/verifier/{path.name}")


def _remove_row(root: Path, name: str) -> None:
    _not_a_mount(root, name)


def _remount(root: Path, name: str) -> None:
    _mountinfo(root, [_mount(root, n, mount_id=777 if n == name else None) for n in ENGINE_MANAGED_FILES])


def _other_source(root: Path, name: str) -> None:
    _mountinfo(root, [_mount(root, n, source="/dev/sde" if n == name else "/dev/sdd") for n in ENGINE_MANAGED_FILES])


def _other_root(root: Path, name: str) -> None:
    base = name.rsplit("/", 1)[-1]
    rows = [_mount(root, n, mount_root=f"/srv/elsewhere/{base}" if n == name else None) for n in ENGINE_MANAGED_FILES]
    _mountinfo(root, rows)


@pytest.mark.parametrize("name", ENGINE_MANAGED_FILES)
@pytest.mark.parametrize(
    "change",
    [
        pytest.param(_same_size_content, id="content-same-size"),
        pytest.param(lambda r, n: (r / n.lstrip("/")).chmod(0o600), id="mode"),
        pytest.param(lambda r, n: (r / n.lstrip("/")).chmod(0o4644), id="mode-setuid"),
        pytest.param(_owner, id="owner"),
        pytest.param(lambda r, n: (r / n.lstrip("/")).unlink(), id="removed"),
        pytest.param(_replace_by_a_directory, id="replaced-by-a-directory"),
        pytest.param(_replace_by_another_file, id="replaced-by-another-file"),
        pytest.param(_symlink, id="symlink-substituted"),
        pytest.param(_remove_row, id="unmounted"),
        pytest.param(_remount, id="remounted"),
        pytest.param(_other_source, id="mount-source-changed"),
        pytest.param(_other_root, id="mount-root-changed"),
        pytest.param(_two_mounts, id="overmounted"),
    ],
)
def test_a_grader_that_changes_a_runtime_mount_still_fails_the_scan(
    fake_root: Path, name: str, change: Callable[[Path, str], object]
) -> None:
    """Content, mode (setuid too), owner, replacement, a symlink or an unexpected mount change shows."""
    before = _scan(fake_root)
    assert before is not None
    change(fake_root, name)
    assert _scan(fake_root) not in (None, before)


@pytest.mark.parametrize("name", ENGINE_MANAGED_FILES)
def test_a_symlink_matching_every_other_attribute_still_shows_by_its_type(fake_root: Path, name: str) -> None:
    """The type is fingerprinted and a symlink is never followed: a link whose lstat mode, owner and
    size and whose target's bytes all equal the regular file's still changes the digest."""
    path = fake_root / name.lstrip("/")
    target = f"../logs/verifier/{path.name}"
    same = (b"#" * (len(target) - 1)) + b"\n"  # the file's size is the link's (its target's length)
    path.write_bytes(same)
    path.chmod(0o777)  # a symlink's lstat mode
    before = _scan(fake_root)
    assert before is not None
    (fake_root / "logs" / "verifier" / path.name).write_bytes(same)  # pruned, grader-owned
    path.unlink()
    path.symlink_to(target)
    assert path.lstat().st_size == len(same)
    assert _scan(fake_root) not in (None, before)


def test_tree_scan_argv_refuses_the_root_and_non_paths() -> None:
    argv = tree_scan_argv(("/logs/verifier", "/tests"))
    assert argv[-3:] == ("bnd-tree", "/logs/verifier", "/tests")
    for bad in (("/",), ("tests",), ("/tests/../etc",), ("//tests",), ("/a b",)):
        with pytest.raises(ValueError, match=r"harness path|root"):
            tree_scan_argv(bad)


def test_parse_tree() -> None:
    digest = "ab" * 32
    assert parse_tree(f"bnd-tree:{digest}".encode()) == digest
    for bad in (
        None,
        b"",
        b"bnd-tree:" + b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        f"bnd-tree:{digest}\n".encode(),
        b"bnd-tree:" + b"AB" * 32,
        b"\xff",
    ):
        assert parse_tree(bad) is None


# -- D1b: network_parity ---------------------------------------------------------------------------------
SNMP = (
    "Ip: Forwarding DefaultTTL InReceives OutRequests OutNoRoutes\nIp: 2 64 10 10 {noroute}\n"
    "Icmp: InMsgs OutMsgs\nIcmp: 0 {icmp}\n"
    "Udp: InDatagrams OutDatagrams\nUdp: 0 {udp}\n"
    "UdpLite: InDatagrams OutDatagrams\nUdpLite: 0 {lite}\n"
)
SNMP6 = "Ip6OutNoRoutes {noroute6}\nIcmp6OutMsgs {icmp6}\nUdp6OutDatagrams {udp6}\nUdpLite6OutDatagrams 0\n"


def counters(**changes: int) -> bytes:
    values = {"noroute": 0, "icmp": 0, "udp": 0, "lite": 0, "noroute6": 0, "icmp6": 0, "udp6": 0, "eth0": 3, "lo": 7}
    values.update(changes)
    text = (
        "bnd-net:v1\n== /proc/net/snmp\n"
        + SNMP.format(**values)
        + "== /proc/net/snmp6\n"
        + SNMP6.format(**values)
        + f"== tx eth0 {values['eth0']}\n== tx lo {values['lo']}\n"
    )
    return text.encode()


def test_parse_net_counters_reads_every_counter_d1b_names() -> None:
    parsed = parse_net_counters(counters())
    assert parsed == {
        "Ip.OutNoRoutes": 0,
        "Icmp.OutMsgs": 0,
        "Udp.OutDatagrams": 0,
        "UdpLite.OutDatagrams": 0,
        "Ip6OutNoRoutes": 0,
        "Icmp6OutMsgs": 0,
        "Udp6OutDatagrams": 0,
        "UdpLite6OutDatagrams": 0,
        "tx.eth0": 3,
    }


def test_loopback_traffic_is_not_counted() -> None:
    assert network_parity_control([(counters(lo=7), counters(lo=900))]).result is ControlResult.PASSED


@pytest.mark.parametrize("counter", ["noroute", "icmp", "udp", "lite", "noroute6", "icmp6", "udp6", "eth0"])
def test_any_counter_delta_is_failed(counter: str) -> None:
    before = counters()
    after = counters(**{counter: (3 if counter == "eth0" else 0) + 1})
    outcome = network_parity_control([(counters(), counters()), (before, after)])
    assert outcome.result is ControlResult.FAILED
    assert outcome.reason == NETWORK_PARITY_REASON


@pytest.mark.parametrize(
    "bad",
    [
        None,
        b"",
        b"bnd-net:v0\n",
        counters().replace(b"== /proc/net/snmp6\n", b""),
        counters().replace(b"Udp6OutDatagrams 0", b"Udp6OutDatagrams x"),
        counters().replace(b"Icmp: 0 0", b"Icmp: 0"),
        counters().replace(b"== tx eth0 3\n== tx lo 7\n", b""),
        counters() + b"== tx eth0 4\n",
    ],
    ids=["none", "empty", "version", "no snmp6", "not a number", "short row", "no interfaces", "duplicate iface"],
)
def test_an_unreadable_or_unparsable_counter_is_failed_never_passed(bad: bytes | None) -> None:
    outcome = network_parity_control([(counters(), bad)])
    assert outcome.result is ControlResult.FAILED
    assert network_parity_control([(bad, counters())]).result is ControlResult.FAILED


def test_an_interface_that_appears_is_failed() -> None:
    after = counters() + b"== tx veth1 0\n"
    assert network_parity_control([(counters(), after)]).result is ControlResult.FAILED


def test_no_window_is_not_run() -> None:
    assert network_parity_control([]).result is ControlResult.NOT_RUN


# -- sandbox_limits with D8 -------------------------------------------------------------------------------
def limits(
    oom: int = 0, pids: int = 0, thr: int = 0, peak: int | str = 100 * 2**20, mx: int | str = 4096 * 2**20
) -> bytes:
    return f"bnd-limits:oom_kill={oom} pids_max={pids} nr_throttled={thr} peak={peak} max={mx}".encode()


def window(before: bytes, s0: bytes, s1: bytes, after: bytes) -> LimitsWindow:
    return LimitsWindow(before=before, scan_start=s0, scan_end=s1, after=after)


def test_parse_limits() -> None:
    parsed = parse_limits(limits(1, 2, 3, "-", "max"))
    assert parsed is not None
    assert (parsed.oom_kill, parsed.pids_max, parsed.nr_throttled, parsed.peak, parsed.max) == (1, 2, 3, None, None)
    for bad in (None, b"", b"bnd-limits:oom_kill=x", limits() + b"\n"):
        assert parse_limits(bad) is None


_MODERN_CGROUP = {  # cgroup v2 as kernel 6.x lays it out (Docker Desktop 6.6, hosted ubuntu-latest)
    "memory.events": "low 0\nhigh 0\nmax 0\noom 0\noom_kill 3\noom_group_kill 0\n",
    "pids.events": "max 2\n",
    "cpu.stat": "usage_usec 26139\nuser_usec 21782\nsystem_usec 4356\nnr_periods 0\nnr_throttled 5\n"
    "throttled_usec 0\nnr_bursts 0\nburst_usec 0\n",
    "memory.peak": "1048576\n",
    "memory.max": "268435456\n",
}


def _probe(cgroup: Path) -> bytes:
    """LIMITS_PROBE_SCRIPT, run as Boundary runs it (D4), with /sys/fs/cgroup moved to ``cgroup``."""
    if os.name == "nt" or not Path("/bin/bash").exists():
        pytest.skip("POSIX only: the probe runs under /bin/bash")
    assert LIMITS_PROBE_ARGV[-2].count("c=/sys/fs/cgroup;") == 1
    argv = (*LIMITS_PROBE_ARGV[:-2], LIMITS_PROBE_ARGV[-2].replace("c=/sys/fs/cgroup;", f"c={cgroup};"), "bnd-limits")
    done = subprocess.run(argv, env=dict(MEASUREMENT_ENV), capture_output=True, timeout=30, check=False)
    return done.stdout


def test_the_limits_probe_reads_keys_that_are_not_the_last_line(tmp_path: Path) -> None:
    """E1 (POSIX Docker): oom_kill and nr_throttled are not their files' last lines on kernel 6.x; the
    probe once ended its loops with ``[ ] && x`` (status 1 after a non-matching last line) and exited 4."""
    for name, text in _MODERN_CGROUP.items():
        (tmp_path / name).write_text(text, encoding="ascii")
    parsed = parse_limits(_probe(tmp_path))
    assert parsed is not None
    assert (parsed.oom_kill, parsed.pids_max, parsed.nr_throttled, parsed.peak, parsed.max) == (
        3,
        2,
        5,
        1048576,
        268435456,
    )


@pytest.mark.parametrize("missing", ["memory.events", "pids.events", "cpu.stat", "memory.max"])
def test_the_limits_probe_fails_when_a_required_file_is_unreadable(tmp_path: Path, missing: str) -> None:
    for name, text in _MODERN_CGROUP.items():
        if name != missing:
            (tmp_path / name).write_text(text, encoding="ascii")
    assert parse_limits(_probe(tmp_path)) is None


@pytest.mark.parametrize(
    ("name", "key"), [("memory.events", "oom_kill"), ("pids.events", "max"), ("cpu.stat", "nr_throttled")]
)
def test_the_limits_probe_fails_when_a_key_is_absent(tmp_path: Path, name: str, key: str) -> None:
    for file, text in _MODERN_CGROUP.items():
        lines = [line for line in text.splitlines(keepends=True) if file != name or line.split()[0] != key]
        (tmp_path / file).write_text("".join(lines), encoding="ascii")
    assert parse_limits(_probe(tmp_path)) is None


def test_quiet_limits_pass() -> None:
    w = window(limits(), limits(), limits(), limits())
    assert sandbox_limits_control([w, w], memory_declared=False).result is ControlResult.PASSED


@pytest.mark.parametrize(
    ("after", "needle"),
    [(limits(oom=1), "out-of-memory"), (limits(pids=1), "process-limit"), (limits(thr=2), "CPU throttling")],
)
def test_an_event_in_the_window_is_failed(after: bytes, needle: str) -> None:
    outcome = sandbox_limits_control([window(limits(), limits(), limits(), after)], memory_declared=True)
    assert outcome.result is ControlResult.FAILED
    assert needle in (outcome.reason or "")


def test_d8_the_tree_scans_own_throttling_is_subtracted() -> None:
    """The scan throttled 5 times; nothing else did: PASSED. One more outside the scan: FAILED."""
    scanned = window(limits(thr=0), limits(thr=0), limits(thr=5), limits(thr=5))
    assert sandbox_limits_control([scanned], memory_declared=True).result is ControlResult.PASSED
    extra = window(limits(thr=0), limits(thr=0), limits(thr=5), limits(thr=6))
    assert sandbox_limits_control([extra], memory_declared=True).result is ControlResult.FAILED


def test_d8_a_scan_that_raised_an_event_cannot_be_judged() -> None:
    w = window(limits(), limits(), limits(oom=1), limits(oom=1))
    assert sandbox_limits_control([w], memory_declared=True).result is ControlResult.NOT_RUN


def test_d8_a_peak_the_scan_set_is_not_attributed_to_the_task() -> None:
    high = 1024 * 2**20
    scan_set = window(limits(peak=10), limits(peak=10), limits(peak=high), limits(peak=high))
    assert sandbox_limits_control([scan_set], memory_declared=False).result is ControlResult.NOT_RUN
    task_set = window(limits(peak=10), limits(peak=10), limits(peak=10), limits(peak=high))
    outcome = sandbox_limits_control([task_set], memory_declared=False)
    assert outcome.result is ControlResult.FAILED
    assert "one eighth" in (outcome.reason or "")


def test_memory_headroom_only_matters_when_memory_is_undeclared() -> None:
    w = window(limits(), limits(), limits(), limits(peak=1024 * 2**20))
    assert sandbox_limits_control([w], memory_declared=True).result is ControlResult.PASSED
    unknown = window(limits(), limits(), limits(), limits(peak="-"))
    assert sandbox_limits_control([unknown], memory_declared=False).result is ControlResult.NOT_RUN
    assert sandbox_limits_control([unknown], memory_declared=True).result is ControlResult.PASSED


def test_failed_wins_over_not_run_and_unreadable_is_not_run() -> None:
    unreadable = LimitsWindow(before=None, scan_start=limits(), scan_end=limits(), after=limits())
    failed = window(limits(), limits(), limits(), limits(oom=1))
    assert sandbox_limits_control([unreadable], memory_declared=True).result is ControlResult.NOT_RUN
    assert sandbox_limits_control([unreadable, failed], memory_declared=True).result is ControlResult.FAILED
    assert sandbox_limits_control([], memory_declared=True).result is ControlResult.NOT_RUN


# -- U4 and users ------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("line", "shell"),
    [("#!/bin/bash", "bash"), ("#!/bin/sh -e", "sh"), ("#!/usr/bin/env bash", "bash"), ("#!/usr/bin/python3", None)],
)
def test_parse_shebang(line: str, shell: str | None) -> None:
    parsed = parse_shebang(line)
    assert parsed is not None
    assert parsed.shell == shell


@pytest.mark.parametrize(
    "line", ["#!/bin/bash\r", "#! bash", "#!/usr/bin/env -S bash", "#!/usr/bin/env", "#!bin/sh", "#!/b/../sh", "x"]
)
def test_parse_shebang_refuses(line: str) -> None:
    assert parse_shebang(line) is None


def test_attributable_lines() -> None:
    bash = Shebang("/bin/bash", None, "bash")
    script = "#!/bin/bash\nset -eu\nzstd -q a\nzstd -q a | tee b\nzstd.x a\nzstdx a\nzstd a \\\necho\n"
    assert attributable_lines(script, "zstd", bash) == frozenset({3})
    assert attributable_lines("#!/bin/bash\nzstd a\necho done\n", "zstd", bash) == frozenset()
    assert attributable_lines("#!/bin/bash\n# c\nzstd a\n\n", "zstd", bash) == frozenset({3})  # the last command
    assert attributable_lines("#!/bin/bash\nset -e\nset +e\nzstd a\necho\n", "zstd", bash) == frozenset()
    dash_e = Shebang("/bin/sh", "-e", "sh")
    assert attributable_lines("#!/bin/sh -e\nzstd a\necho\n", "zstd", dash_e) == frozenset({2})
    assert attributable_lines("#!/bin/bash\nset -o errexit\nzstd a\necho\n", "zstd", bash) == frozenset({3})
    assert attributable_lines("#!/bin/bash\nset -e\na.b x\necho\n", "a.b", bash) == frozenset({3})
    assert attributable_lines("#!/bin/bash\nset -e\naxb x\necho\n", "a.b", bash) == frozenset()  # re.escape
    assert attributable_lines("#!/usr/bin/python3\nzstd\n", "zstd", Shebang("/usr/bin/python3", None, None)) == (
        frozenset()
    )


def test_root_user() -> None:
    assert all(root_user(u) is True for u in ("root", "0", "root:root", "0:0"))
    assert root_user("app") is False
    assert root_user("1000:1000") is False
    assert root_user(None) is None


def test_image_startup_d7() -> None:
    assert image_startup_issue(ImageStartup(entrypoint=(), healthcheck=False)) is None
    assert "ENTRYPOINT" in (image_startup_issue(ImageStartup(entrypoint=("/init",), healthcheck=False)) or "")
    assert "HEALTHCHECK" in (image_startup_issue(ImageStartup(entrypoint=(), healthcheck=True)) or "")
    for unknown in (
        None,
        ImageStartup(entrypoint=None, healthcheck=False),
        ImageStartup(entrypoint=(), healthcheck=None),
    ):
        assert image_startup_issue(unknown) is not None

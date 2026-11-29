"""Arch 09's category rules (ruling 3): the pure parts BM-11 owns (design 9.2-9.3; decisions D1b, D4, D6-D8).

TASK_UNSOLVABLE and GRADER_FALSE_NEGATIVE are decided by ``rules.decide`` with
``predicate=PREDICATE_BY_CATEGORY[c]`` and ``required_controls=PREDICATE_CONTROLS[p]``. This module
holds what those rules need that is pure:

* the exact Harbor wrappers (:func:`harness_command`, :func:`harness_probe`), the log-directory
  mkdir and the agent-log tail;
* **D4**, the fixed environment of every Boundary measurement exec (:data:`MEASUREMENT_ENV`,
  :func:`measurement_argv`): ``PATH`` fixed, ``BASH_ENV`` and ``ENV`` empty, ``bash --noprofile
  --norc`` and absolute tool paths, so an image's ``BASH_ENV`` or ``PATH`` can never redefine
  ``find`` or ``sha256sum`` and make a control PASS. Residual: the image's own system binaries at
  those absolute paths are trusted;
* **D6**, the tree scan (directory ``%m:%U:%G`` included) plus the process and listener fingerprint,
  and :func:`parse_tree`;
* **D1b**, ``network_parity``: the network-namespace counters script, :func:`parse_net_counters` and
  :func:`network_parity_control` (every non-loopback tx packet, UDP/UDP-Lite datagram, ICMP message
  and IP no-route delta must be 0; unreadable or unparsable is FAILED, never PASSED);
* **D8**, ``sandbox_limits`` with Boundary's own tree-before scan subtracted from the window;
* the static preconditions: :func:`root_user`, :func:`parse_shebang`, :func:`attributable_lines`,
  :func:`runtime_parity_issue` (H7 through ``PlatformReporter``), :func:`image_startup_issue` (D7
  through ``ImageInspector``) and :func:`parity_reasons` (P4, P5 H1-H7, G3) with the cross-version
  waiver set.

Missing or unknown input never gives PASSED: it gives NOT_RUN (or FAILED where D1b says so).
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from ontral_boundary.contracts.enums import ControlResult, OracleType
from ontral_boundary.contracts.ports import BackendCapabilities, BackendPlatform, ImageStartup, RunPlan
from ontral_boundary.contracts.probes import EXECUTABLE_PATH_RE, OUTPUT_TAIL_MAX_BYTES
from ontral_boundary.contracts.records import (
    CONTROL_NETWORK_PARITY,
    CONTROL_SANDBOX_LIMITS,
    EnvironmentManifest,
)

from .paths import is_canonical, kernel_path, within
from .ports import HarnessFacts, SpecFacts
from .rules import ControlOutcome

EXECUTABLE_ORACLE_TYPES: Final = frozenset(
    {OracleType.COMMAND, OracleType.STATE_INVARIANT, OracleType.API_POSTCONDITION, OracleType.HELD_OUT_ASSERTIONS}
)
"""Oracles that execute against the final state; ``reference_output`` does not count (design 2)."""
ROOT_USERS: Final = frozenset({"root", "0", "root:root", "0:0"})
PROBE_TIMEOUT_S: Final = 30
SCAN_TIMEOUT_S: Final = 120
HARNESS_PATH_RE: Final = re.compile(r"^/(?:[A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+$")
SHELLS: Final = frozenset({"sh", "bash", "dash", "ash", "ksh"})
CROSS_VERSION_WAIVED: Final = frozenset({"H1", "H3", "H5", "U3", "U4b", "U5"})
"""Design 3.4: only these are reported (never required) in a cross-version replay."""


# -- the reproduced harness steps (design 3.1, R3-R6) ------------------------------------------------
def harness_path(path: str) -> str:
    """``path`` when it is a plain absolute path word (no ``.``/``..``, canonical); else ``ValueError``."""
    if not HARNESS_PATH_RE.fullmatch(path) or not is_canonical(path):
        raise ValueError("not a plain absolute harness path")
    if any(part in (".", "..") for part in path.split("/")):
        raise ValueError("not a plain absolute harness path")
    return path


def harness_command(entry: str, out: str) -> tuple[str, ...]:
    """Harbor's exact wrapper, ``bash -c '(<entry>) > <out> 2>&1'``, for two validated adapter constants."""
    return ("bash", "-c", f"({harness_path(entry)}) > {harness_path(out)} 2>&1")


def harness_probe(argv: Sequence[str]) -> tuple[str, ...]:
    """A ``sh -c`` probe run through bash's non-interactive startup, as the harness runs the entry."""
    if len(argv) < 3 or tuple(argv[:2]) != ("sh", "-c"):
        raise ValueError("a harness probe is an sh -c probe")
    return ("bash", "-c", *argv[2:])


def log_dirs_argv(dirs: Sequence[str]) -> tuple[str, ...]:
    """R3: ``mkdir -p -- <dirs>``, each a plain path under ``/logs``."""
    if not dirs:
        raise ValueError("no log directories")
    for d in dirs:
        if not harness_path(d).startswith("/logs/"):
            raise ValueError("a harness log directory lies under /logs")
    return ("/bin/mkdir", "-p", "--", *dirs)


# -- D4: the fixed measurement environment -----------------------------------------------------------
MEASUREMENT_PATH: Final = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
MEASUREMENT_ENV: Final[Mapping[str, str]] = MappingProxyType({"PATH": MEASUREMENT_PATH, "BASH_ENV": "", "ENV": ""})
"""Every Boundary measurement exec (tree scan, limits, tail, mkdir, reset, counters) runs with exactly
this environment (decision D4): an image's ``BASH_ENV``, ``ENV`` or ``PATH`` never applies."""
MEASUREMENT_SHELL: Final = ("/bin/bash", "--noprofile", "--norc", "-c")


def measurement_argv(script: str, arg0: str, *args: str) -> tuple[str, ...]:
    """``/bin/bash --noprofile --norc -c <script> <arg0> <args…>`` (D4); run with :data:`MEASUREMENT_ENV`."""
    return (*MEASUREMENT_SHELL, script, arg0, *args)


def is_measurement_exec(argv: Sequence[str], env: Mapping[str, str] | None) -> bool:
    """True for an exec with D4's fixed shell and environment (a spy uses this on every Boundary exec)."""
    return tuple(argv[:4]) == MEASUREMENT_SHELL and env is not None and dict(env) == dict(MEASUREMENT_ENV)


AGENT_LOG_TAIL_SCRIPT: Final = 'exec /usr/bin/tail -c 65536 -- "$1"'


def agent_log_tail_argv(agent_stdout: str) -> tuple[str, ...]:
    """The bounded tail of the reference's combined output (design 4.3 step 6), as a measurement exec."""
    return measurement_argv(AGENT_LOG_TAIL_SCRIPT, "bnd-tail", harness_path(agent_stdout))


PRIVILEGE_PROBE_SCRIPT: Final = (
    'u=$(id -u 2>/dev/null) || exit 4; if [ "$u" = 0 ]; then printf %s boundary-probe:yes; '
    "else printf %s boundary-probe:no; fi"
)
"""Run through :func:`harness_probe` as the phase's user with its env (it observes that phase)."""


# -- D6: the tree scan, with directory metadata and the process and listener fingerprint ------------
TREE_SCAN_SCRIPT: Final = (
    "set -o pipefail; "
    # The process and listener fingerprint first, with builtins only: no process of this scan but
    # its own shell ($$) exists yet, and that one is skipped.
    'P=(); for f in /proc/[0-9]*/stat; do [ "$f" = "/proc/$$/stat" ] && continue; '
    'IFS= read -r l < "$f" || continue; c=${l#*\\(}; c=${c%\\) *}; r=${l##*\\) }; '
    'read -r -a a <<< "$r"; P+=("p\t$c\t${a[19]}"); done; '
    'for t in /proc/net/tcp /proc/net/tcp6; do [ -r "$t" ] || continue; '
    'while read -r _sl la _ra st _r; do [ "$st" = 0A ] && P+=("l\t$t\t$la"); done < "$t"; done; '
    # The engine-managed runtime mounts: exempt from ctime (E) only when /proc/self/mountinfo has
    # exactly one entry mounted at the path, its root's basename is the path's, and the path is a
    # regular file, not a symlink. Their mount identity and content digest are fingerprinted instead
    # (after the process fingerprint, as the digest forks; a symlink is never followed).
    "E=(); for e in /etc/hostname /etc/hosts /etc/resolv.conf; do k=0; b=; I=; "
    '[ -r /proc/self/mountinfo ] && while read -r id pa mm rt mp x; do if [ "$mp" = "$e" ]; then '
    'k=$((k+1)); b=${rt##*/}; s=${x#* - }; s=${s#* }; I="$id\t$pa\t$mm\t$rt\t$mp\t${s%% *}"; fi; '
    "done < /proc/self/mountinfo; "
    'if [ "$k" = 1 ] && [ "$b" = "${e##*/}" ] && [ -f "$e" ] && [ ! -h "$e" ]; then '
    'h=$(/usr/bin/sha256sum < "$e") || exit 5; P+=("m\t$I" "c\t$e\t${h%% *}"); E+=(-o -path "$e"); fi; '
    "done; "
    'n=$#; i=0; while [ "$i" -lt "$n" ]; do set -- "$@" -o -path "$1"; shift; i=$((i+1)); done; '
    "{ printf '%s\\n' \"${P[@]}\"; "
    "/usr/bin/find / \\( -path /proc -o -path /sys -o -path /dev -o -path /boundary -o -path '/tmp/pytest-of-*' "
    '-o -name __pycache__ -o -name .pytest_cache -o -name .cache "$@" \\) -prune '
    # A proven runtime mount: never its ctime (the engine re-touches it during a run).
    "-o \\( -false \"${E[@]}\" \\) -printf '%p\\t%y\\t%m:%U:%G\\t%s\\t%D:%i\\n' "
    "-o -type d -printf '%p\\td\\t%m:%U:%G\\n' -o -printf '%p\\t%y\\t%C@\\t%s\\n'; } "
    "| LC_ALL=C /usr/bin/sort | /usr/bin/sha256sum | "
    '{ read -r h _ && [ "$h" != e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 ] '
    '&& printf "bnd-tree:%s" "$h"; }'
)
"""Design 9.3's scan (no ``-xdev``, so image volumes count; ``pipefail`` so a busybox ``find`` or an
unreadable path fails), amended by D6: each directory contributes ``path, d, mode:uid:gid``, and the
digest also covers every process's ``comm`` and start time (excluding this scan's shell) and every
LISTEN row of ``/proc/net/tcp*``. Tools are absolute (D4).

The Docker engine re-touches its per-container bind mounts (:data:`ENGINE_MANAGED_FILES`) during a
run, so each is exempt from ctime, but only when the scan proves it is one: exactly one
``/proc/self/mountinfo`` entry mounted at the path, whose root's basename is the path's, on a regular
file that is not a symlink. An exempt path contributes ``path, type, mode:uid:gid, size,
device:inode`` (a bind mount pins its inode), its mount identity (mount ID, parent, major:minor,
root, mount point, source) and its content digest. A path
that is not proven keeps the normal D6 fingerprint, ctime included, and is never pruned. A content,
mode or owner change, a replacement, a symlink or an unmount, remount or overmount still shows."""
ENGINE_MANAGED_FILES: Final = ("/etc/hostname", "/etc/hosts", "/etc/resolv.conf")
TREE_RE: Final = re.compile(r"^bnd-tree:([0-9a-f]{64})$")


def tree_scan_argv(grader_owned: Sequence[str]) -> tuple[str, ...]:
    """The scan as a D4 measurement exec, pruning the grader-owned paths (each a plain path, never ``/``)."""
    paths = [harness_path(p) for p in grader_owned]
    if "/" in paths:
        raise ValueError("the root is never a grader-owned path")
    return measurement_argv(TREE_SCAN_SCRIPT, "bnd-tree", *paths)


def parse_tree(stdout: bytes | None) -> str | None:
    """The scan's digest, or None (unreadable, not the exact form, or the empty listing's digest)."""
    if stdout is None:
        return None
    try:
        text = stdout.decode("ascii")
    except UnicodeDecodeError:
        return None
    match = TREE_RE.fullmatch(text)
    if match is None or match.group(1) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855":
        return None
    return match.group(1)


# -- D1b: network_parity -------------------------------------------------------------------------------
NET_COUNTERS_SCRIPT: Final = (
    "printf 'bnd-net:v1\\n'; for f in /proc/net/snmp /proc/net/snmp6; do "
    'printf "== %s\\n" "$f"; while IFS= read -r l; do printf "%s\\n" "$l"; done < "$f" || exit 4; done; '
    'for d in /sys/class/net/*; do n=${d##*/}; IFS= read -r v < "$d/statistics/tx_packets" || exit 4; '
    'printf "== tx %s %s\\n" "$n" "$v"; done'
)
"""Reads the container's own network-namespace counters with builtins only (D1b, as a D4 exec)."""
NET_COUNTERS_ARGV: Final = measurement_argv(NET_COUNTERS_SCRIPT, "bnd-net")
_SNMP_KEYS: Final = (("Ip", "OutNoRoutes"), ("Icmp", "OutMsgs"), ("Udp", "OutDatagrams"), ("UdpLite", "OutDatagrams"))
_SNMP6_KEYS: Final = ("Ip6OutNoRoutes", "Icmp6OutMsgs", "Udp6OutDatagrams", "UdpLite6OutDatagrams")
_INT: Final = re.compile(r"^[0-9]{1,20}$")
_IFACE: Final = re.compile(r"^[A-Za-z0-9_.:@-]{1,32}$")
NETWORK_PARITY_REASON: Final = (
    "network activity whose harness behaviour Boundary does not reproduce "
    "(Harbor's no-network allows DNS and ICMP and proxies TCP)"
)


def parse_net_counters(stdout: bytes | None) -> dict[str, int] | None:
    """Every counter D1b compares, or None when any file, key or value is missing or unparsable."""
    if stdout is None or len(stdout) > OUTPUT_TAIL_MAX_BYTES:
        return None
    try:
        lines = stdout.decode("ascii").split("\n")
    except UnicodeDecodeError:
        return None
    if not lines or lines[0] != "bnd-net:v1":
        return None
    sections: dict[str, list[str]] = {}
    tx: dict[str, int] = {}
    current: str | None = None
    for line in lines[1:]:
        if line.startswith("== tx "):
            parts = line.split(" ")
            if len(parts) != 4 or not _IFACE.fullmatch(parts[2]) or not _INT.fullmatch(parts[3]) or parts[2] in tx:
                return None
            tx[parts[2]] = int(parts[3])
            current = None
        elif line.startswith("== "):
            current = line[3:]
            if current in sections:
                return None
            sections[current] = []
        elif current is not None and line:
            sections[current].append(line)
    out: dict[str, int] = {}
    snmp = sections.get("/proc/net/snmp")
    snmp6 = sections.get("/proc/net/snmp6")
    if snmp is None or snmp6 is None:
        return None
    table: dict[tuple[str, str], str] = {}
    for header, values in zip(snmp[0::2], snmp[1::2], strict=False):
        h, v = header.split(), values.split()
        if not h or not v or h[0] != v[0] or len(h) != len(v):
            return None
        for name, value in zip(h[1:], v[1:], strict=True):
            table[(h[0].rstrip(":"), name)] = value
    for group, name in _SNMP_KEYS:
        found = table.get((group, name))
        if found is None or not _INT.fullmatch(found):
            return None
        out[f"{group}.{name}"] = int(found)
    six: dict[str, str] = {}
    for line in snmp6:
        pair = line.split()
        if len(pair) == 2:
            six[pair[0]] = pair[1]
    for name in _SNMP6_KEYS:
        found = six.get(name)
        if found is None or not _INT.fullmatch(found):
            return None
        out[name] = int(found)
    if not tx:
        return None
    for iface, packets in tx.items():
        if iface != "lo":
            out[f"tx.{iface}"] = packets
    return out


def network_parity_control(windows: Sequence[tuple[bytes | None, bytes | None]]) -> ControlOutcome:
    """D1b over every GFN reproduction's and the no-op's ``(before, after)`` counters.

    PASSED only when every window parses and every counter's delta is 0 (the same interfaces on both
    sides). An unreadable or unparsable window, or any delta, is FAILED, never PASSED.
    """
    if not windows:
        return ControlOutcome(CONTROL_NETWORK_PARITY, ControlResult.NOT_RUN, "network counters not observed")
    for index, (before, after) in enumerate(windows, start=1):
        b, a = parse_net_counters(before), parse_net_counters(after)
        if b is None or a is None or set(b) != set(a):
            return ControlOutcome(
                CONTROL_NETWORK_PARITY,
                ControlResult.FAILED,
                f"network counters unreadable in fresh run {index}, so {NETWORK_PARITY_REASON} cannot be excluded",
            )
        if any(a[k] != b[k] for k in b):
            return ControlOutcome(CONTROL_NETWORK_PARITY, ControlResult.FAILED, NETWORK_PARITY_REASON)
    return ControlOutcome(CONTROL_NETWORK_PARITY, ControlResult.PASSED)


# -- sandbox_limits, with D8 -------------------------------------------------------------------------
LIMITS_PROBE_SCRIPT: Final = (
    "c=/sys/fs/cgroup; o=; p=; t=; k=; m=; "
    # ``if`` (never ``[ ] && x``): a while loop's status is its body's last one, so a key that is not the
    # file's last line (memory.events ends with oom_group_kill, cpu.stat with burst_usec) must not fail it.
    'while read -r a b; do if [ "$a" = oom_kill ]; then o=$b; fi; done < "$c/memory.events" || exit 4; '
    'while read -r a b; do if [ "$a" = max ]; then p=$b; fi; done < "$c/pids.events" || exit 4; '
    'while read -r a b; do if [ "$a" = nr_throttled ]; then t=$b; fi; done < "$c/cpu.stat" || exit 4; '
    'IFS= read -r k < "$c/memory.peak" || k=-; IFS= read -r m < "$c/memory.max" || exit 4; '
    '[ -n "$o" ] && [ -n "$p" ] && [ -n "$t" ] || exit 4; '
    'printf "bnd-limits:oom_kill=%s pids_max=%s nr_throttled=%s peak=%s max=%s" "$o" "$p" "$t" "$k" "$m"'
)
LIMITS_PROBE_ARGV: Final = measurement_argv(LIMITS_PROBE_SCRIPT, "bnd-limits")
LIMITS_RE: Final = re.compile(
    r"^bnd-limits:oom_kill=([0-9]{1,20}) pids_max=([0-9]{1,20}) nr_throttled=([0-9]{1,20}) "
    r"peak=([0-9]{1,20}|-) max=([0-9]{1,20}|max)$"
)
HEADROOM: Final = 8


@dataclass(frozen=True, slots=True)
class Limits:
    oom_kill: int
    pids_max: int
    nr_throttled: int
    peak: int | None
    max: int | None


def parse_limits(stdout: bytes | None) -> Limits | None:
    if stdout is None:
        return None
    try:
        match = LIMITS_RE.fullmatch(stdout.decode("ascii"))
    except UnicodeDecodeError:
        return None
    if match is None:
        return None
    o, p, t, k, m = match.groups()
    return Limits(int(o), int(p), int(t), None if k == "-" else int(k), None if m == "max" else int(m))


@dataclass(frozen=True, slots=True)
class LimitsWindow:
    """One reproduction's four limits readings: before the entry, around the tree-before scan, after."""

    before: bytes | None
    scan_start: bytes | None
    scan_end: bytes | None
    after: bytes | None


def sandbox_limits_control(windows: Sequence[LimitsWindow], *, memory_declared: bool) -> ControlOutcome:
    """``sandbox_limits`` with D8: Boundary's own tree-before scan is subtracted from the window.

    The effective delta of ``oom_kill``, ``pids_max`` and ``nr_throttled`` is ``(after - before) -
    (scan_end - scan_start)``; any positive one is FAILED. When the scan itself raised an OOM or a
    process-limit event, the run cannot be judged (NOT_RUN). Undeclared memory also needs
    ``8 * peak <= limit``: the after peak is an upper bound; when it exceeds the headroom and the scan
    raised it, it cannot be attributed (NOT_RUN). Unreadable readings are NOT_RUN; FAILED wins.
    """
    if not windows:
        return ControlOutcome(CONTROL_SANDBOX_LIMITS, ControlResult.NOT_RUN, "limits not observed")
    not_run: str | None = None
    for index, w in enumerate(windows, start=1):
        b, s0, s1, a = (parse_limits(x) for x in (w.before, w.scan_start, w.scan_end, w.after))
        if b is None or s0 is None or s1 is None or a is None:
            not_run = not_run or f"the limits probes could not be read in fresh run {index}"
            continue
        scan = (s1.oom_kill - s0.oom_kill, s1.pids_max - s0.pids_max, s1.nr_throttled - s0.nr_throttled)
        total = (a.oom_kill - b.oom_kill, a.pids_max - b.pids_max, a.nr_throttled - b.nr_throttled)
        if scan[0] > 0 or scan[1] > 0:
            not_run = not_run or f"Boundary's own scan disturbed the sandbox limits in fresh run {index}"
            continue
        effective = tuple(t - s for t, s in zip(total, scan, strict=True))
        if effective[0] > 0:
            return _limits_failed(f"an out-of-memory kill occurred in fresh run {index}")
        if effective[1] > 0:
            return _limits_failed(f"a process-limit event occurred in fresh run {index}")
        if effective[2] > 0:
            return _limits_failed(f"CPU throttling occurred in fresh run {index}")
        if memory_declared:
            continue
        if a.peak is None or a.max is None:
            not_run = not_run or f"the memory peak or limit is not known in fresh run {index}"
            continue
        if HEADROOM * a.peak > a.max:
            scan_raised = s1.peak is not None and s0.peak is not None and s1.peak > s0.peak and a.peak == s1.peak
            if scan_raised:
                not_run = not_run or f"the memory peak in fresh run {index} may be Boundary's own scan's"
                continue
            return _limits_failed(
                f"peak memory {a.peak // 2**20} MB exceeded one eighth of Boundary's {a.max // 2**20} MB limit, "
                "which the task does not declare; a runtime that sizes itself from the limit may behave differently"
            )
    if not_run is not None:
        return ControlOutcome(CONTROL_SANDBOX_LIMITS, ControlResult.NOT_RUN, not_run)
    return ControlOutcome(CONTROL_SANDBOX_LIMITS, ControlResult.PASSED)


def _limits_failed(reason: str) -> ControlOutcome:
    return ControlOutcome(CONTROL_SANDBOX_LIMITS, ControlResult.FAILED, reason)


# -- static preconditions --------------------------------------------------------------------------
def root_user(user: str | None) -> bool | None:
    """True for a declared root user, False for another, None when undeclared (the probe decides)."""
    if user is None:
        return None
    return user in ROOT_USERS


@dataclass(frozen=True, slots=True)
class Shebang:
    interpreter: str
    arg: str | None
    shell: str | None
    """``sh``/``bash``/``dash``/``ash``/``ksh`` when the entry is a shell script, else None."""


def parse_shebang(line: str) -> Shebang | None:
    """U4(a): ``#!<interpreter>[ <arg>]``, no CR, ≤ 256 chars, an absolute interpreter path."""
    if "\r" in line or len(line) > 256 or not line.startswith("#!"):
        return None
    parts = line[2:].strip().split(" ")
    if not parts or len(parts) > 2 or not EXECUTABLE_PATH_RE.fullmatch(parts[0]) or not is_canonical(parts[0]):
        return None
    arg = parts[1] if len(parts) == 2 else None
    base = parts[0].rsplit("/", 1)[-1]
    if base == "env":
        if arg is None or arg.startswith("-"):
            return None
        program = arg
    else:
        program = base
    return Shebang(parts[0], arg, program if program in SHELLS else None)


_FORBIDDEN_IN_LINE: Final = ("|", "&", ";", "`", "$(", "<(", ">(", "<<")
_ERREXIT_ON: Final = re.compile(r"^set -[A-Za-z]*e[A-Za-z]*(\s.*)?$|^set -o errexit(\s.*)?$")
_ERREXIT_OFF: Final = re.compile(r"^set \+[A-Za-z]*e[A-Za-z]*(\s.*)?$|^set \+o errexit(\s.*)?$")


def attributable_lines(script: str, name: str, shebang: Shebang) -> frozenset[int]:
    """U4(b): line numbers whose simple command runs ``name`` under errexit (or is the last command)."""
    lines = script.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    errexit = shebang.arg is not None and bool(re.fullmatch(r"-[A-Za-z]*e[A-Za-z]*", shebang.arg))
    if shebang.shell is None:
        return frozenset()
    meaningful = [i for i, line in enumerate(lines[1:], start=2) if line.strip() and not line.lstrip().startswith("#")]
    last = meaningful[-1] if meaningful else None
    head = re.compile(re.escape(name) + r"(\s|$)")
    out: set[int] = set()
    for number, line in enumerate(lines[1:], start=2):
        if _ERREXIT_ON.match(line):
            errexit = True
        elif _ERREXIT_OFF.match(line):
            errexit = False
        if not head.match(line) or any(t in line for t in _FORBIDDEN_IN_LINE) or line.endswith("\\"):
            continue
        if errexit or number == last:
            out.add(number)
    return frozenset(out)


def runtime_parity_issue(caps: BackendCapabilities, platform: BackendPlatform | None) -> str | None:
    """H7: runc, rootful, no user-namespace remapping, x86_64; None when all four hold."""
    if platform is None:
        return "the backend does not report its platform (architecture and user namespaces)"
    if caps.runtime != "runc":
        return f"the container runtime is {caps.runtime or 'unknown'}, not runc"
    if caps.rootless is not False:
        return "the engine is rootless or its mode is unknown"
    if platform.userns is not False:
        return "the engine remaps user namespaces, or that is unknown"
    if platform.arch != "x86_64":
        return f"the engine's architecture is {platform.arch or 'unknown'}, not x86_64"
    return None


def image_startup_issue(startup: ImageStartup | None) -> str | None:
    """D7: an image entrypoint or health check (or an unknown startup) makes both categories UNSUPPORTED."""
    if startup is None or startup.entrypoint is None or startup.healthcheck is None:
        return "the built image's startup could not be inspected"
    if startup.entrypoint:
        return "the image declares an ENTRYPOINT, which the harness runs and Boundary's exec does not"
    if startup.healthcheck:
        return "the image declares a HEALTHCHECK, which the harness waits for and Boundary does not"
    return None


@dataclass(frozen=True, slots=True)
class Reason:
    code: str
    text: str


def parity_reasons(
    facts: HarnessFacts,
    spec: SpecFacts,
    manifest: EnvironmentManifest,
    *,
    gfn: bool,
    offline: bool,
    entry_user: str | None,
    grader_user: str | None,
) -> list[Reason]:
    """P4(a-c), P5 H1-H7 and (for GFN) G3, in design order; each unmet one is a Reason."""
    out: list[Reason] = []
    images = manifest.runtime.base_images if manifest.runtime is not None else ()
    if not images or not all(i.pinned_by_digest for i in images):
        out.append(Reason("P4a", "the image may differ from the harness's: unpinned base image"))
    if facts.build_strict is not True:
        out.append(Reason("P4b", f"the image may differ from the harness's: {facts.build_issue or 'build not strict'}"))
    if facts.build_network != "allow" or offline:
        out.append(
            Reason(
                "P4c",
                "the image may differ from the harness's: Boundary would build offline while the harness builds online",
            )
        )
    if not facts.network_sealed or spec.egress != "deny":
        out.append(
            Reason(
                "H1",
                "the harness runs the task with network access; Boundary seals every phase, so a failure here may "
                "not happen in production",
            )
        )
    if facts.unaccepted_known_unknowns is None or facts.unaccepted_known_unknowns:
        first = (facts.unaccepted_known_unknowns or ("not known",))[0]
        out.append(Reason("H2", f"the adapter records a divergence from the harness: {first}"))
    if facts.capped_requests:
        out.append(Reason("H3", f"the plan caps the task's declared {facts.capped_requests[0]} below the declaration"))
    if facts.workdir_parity is not True:
        out.append(
            Reason(
                "H4",
                "the harness runs phases in [environment].workdir, but the image's working directory is "
                f"{facts.image_workdir or 'not known exactly'}; Boundary does not apply -w",
            )
        )
    for phase, user in (("agent", entry_user), ("verify", grader_user)):
        if root_user(user) is False:
            out.append(
                Reason(
                    "H5",
                    f"phase {phase} runs as {user}; Boundary sets no-new-privileges, which stops sudo and setuid "
                    "programs that the harness allows",
                )
            )
            break
    if facts.task_tree_parity is not True:
        out.append(
            Reason(
                "H6",
                "Boundary cannot reproduce the task files exactly as the harness checks them out: "
                f"{facts.task_tree_issue or 'not known'}",
            )
        )
    if facts.runtime_parity is not True:
        out.append(
            Reason("H7", f"Boundary's containers do not run like the harness's: {facts.runtime_issue or 'not known'}")
        )
    if gfn and facts.harness_logs_referenced is not False:
        out.append(
            Reason(
                "G3",
                "a task file names a harness log path; the harness mounts /logs/agent and /logs/artifacts from the "
                "host and may write files there that Boundary does not reproduce",
            )
        )
    return out


@dataclass(frozen=True, slots=True)
class Entry:
    """The solution entry of a plan (design 2): the phase, its container path and its snapshot path."""

    phase: str
    user: str | None
    path: str
    snapshot_path: str


def is_verification_phase(name: str) -> bool:
    return name == "verify" or name.startswith("verify.")


def reference_entry(plan: RunPlan) -> Entry | None:
    """The last non-verification phase, when its argv is one plain path under a non-verification copy-in.

    Containment is component-aware on the kernel's spelling (:func:`.paths.within`); the snapshot path
    is the copy-in's ``src`` joined with the entry's path below ``dest`` (relative, without ``..``).
    """
    phases = [p for p in plan.phases if not is_verification_phase(p.name)]
    if not phases:
        return None
    last = phases[-1]
    if len(last.argv) != 1 or not EXECUTABLE_PATH_RE.fullmatch(last.argv[0]) or not is_canonical(last.argv[0]):
        return None
    entry = last.argv[0]
    for phase in phases:
        for copy in phase.copy_in:
            dest = kernel_path(copy.dest)
            if dest is None or within(entry, dest) is not True:
                continue
            rest = entry[len(dest) :].lstrip("/") if dest != "/" else entry.lstrip("/")
            src = copy.src.strip("/")
            snap = src if not rest else (f"{src}/{rest}" if src else rest)
            parts = snap.split("/")
            if not snap or snap.startswith("/") or any(p in ("", ".", "..") for p in parts):
                return None
            return Entry(phase=last.name, user=last.user, path=entry, snapshot_path=snap)
    return None

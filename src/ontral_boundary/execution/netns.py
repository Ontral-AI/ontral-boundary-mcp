"""Observation from a run's own service containers: probe-in-netns and mount inspection (OCR-BM05-5).

Two read-only primitives of :class:`~.run.DockerBackend` use this module:

* ``probe_in_netns(handle, service, host, port, timeout_s)`` starts one short-lived, Boundary-owned
  probe container that **joins the network namespace of the run's service container**
  (``--network container:<full container ID>``) and makes one bounded by-name connect plus one
  connect per verified endpoint of one destination. Under a kernel-netstack runtime (``runc``,
  ``crun``: the target's ``HostConfig.Runtime``,
  else the configured runtime, else the daemon default, which the probe itself also runs under) it
  sees the service's networks (including a sealed outside network connected later), its embedded
  DNS and its ``/etc/hosts``. Under any other or unknown runtime (for example gVisor's ``runsc``,
  whose network is not in the kernel namespace) the probe is UNSUPPORTED and never started (R1).
  The result is a :class:`NetnsProbe`.
* ``inspect_mounts(handle, service)`` reads the service container's ``.Mounts`` with one
  ``docker inspect`` and returns :class:`MountView` values that never carry a host path.

**Destinations.** One per call, never a range or a sweep: ``host`` must be a compose service name
of the run's topology, or the sealed canary alias ``boundary-canary`` once an outside network was
sealed; ``port`` an ``int`` in 1-65535. IP literals (including the numeric forms ``inet_aton``
accepts, such as ``2130706433`` or ``0x7f.1``), ``localhost`` names, public and unknown names, and
anything that is not one plain name are refused before any docker call.

**Identity, then observation (FU-BM05-1).** A name alone never establishes what was reached. The
destination container (or the canary) is verified like the source and its **verified endpoints**
are read from Boundary's own inspect, on this run's recorded networks only. ``UNREACHABLE`` means
the destination's identity is established and every connect to a verified endpoint failed; a name
the agent's resolver points elsewhere is reported as ``SHADOWED`` and never decides the status.
Everything that is not such an observation is ``UNSUPPORTED`` with a reason: identity not
established (typed ``identity_problem``), no owner-configured probe image, the image not present
locally (never pulled), a single-container run (network ``none``), an unsupported runtime, or a
probe that gave no verdict (it did not finish, printed no well-formed result, or could not run).

**The probe container** is created from the owner-configured image pinned by digest, by its image
ID, with ``--rm``, the run's identity labels, ``--read-only``, ``--cap-drop ALL``,
``--security-opt no-new-privileges``, a non-root ``--user``, small pids and memory limits, no
published ports, no mounts and no other network option. :func:`check_probe_options` re-checks that
argv against an allowlist before it is used, because :func:`~.plan.forbidden_flags` only inspects
the joined ``--network=<x>`` form and would let a two-token ``--network host`` pass. The probe
program is the fixed :data:`PROBE_SCRIPT`, passed as ``python3 -I -c <script> <host> <port>
<timeout> <verified endpoint>...``; it prints fixed tokens, counts and indexes only, never a resolved
address or received data.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

from .docker_cli import CliResult
from .plan import (
    IMAGE_ID_RE,
    LABEL_AUDIT,
    LABEL_EXECUTION,
    LABEL_INSTANCE,
    LABEL_OWNER,
    LABEL_RUN,
    NAME_RE,
    SERVICE_RE,
    forbidden_flags,
    label_args,
)
from .topology import CANARY_ALIAS

ProbeStatus = Literal["REACHABLE", "UNREACHABLE", "UNSUPPORTED"]
MountType = Literal["bind", "volume", "tmpfs", "npipe", "cluster", "image", "unknown"]
MountSourceKind = Literal[
    "project_volume", "standin", "anonymous_volume", "other_volume", "host_path", "tmpfs", "other"
]

FULL_CONTAINER_ID_RE: Final = re.compile(r"^[0-9a-f]{64}$")
PROBE_NAME_RE: Final = re.compile(r"^bnd-[a-z0-9_-]{1,49}-probe[1-9][0-9]{0,3}$")
"""A probe container's name: ``<project>-probe<n>`` (the project is ``bnd-<stem>-<token>``)."""
PROBE_USER: Final = "65534:65534"
"""``nobody:nogroup``: the probe never runs as root."""
PROBE_PIDS: Final = 16
PROBE_MEMORY_MB: Final = 64
PROBE_ENTRYPOINT: Final = "python3"
PROBE_MAX_TIMEOUT_S: Final = 30.0
"""The largest connect timeout a caller may ask for."""
PROBE_START_GRACE_S: Final = 30.0
"""Added to the connect timeout to bound ``docker start --attach`` (container and interpreter start)."""
PROBE_STDOUT_CAP: Final = 256
"""The probe prints one token; anything longer is not a verdict."""
MAX_PROBES_PER_RUN: Final = 256
"""Probe calls one run may make (canary port checks included): one destination per call, never a sweep."""
MAX_PORTS_PER_HOST: Final = 16
"""Distinct ports one run may probe on one destination host (N3): a service's declared ports, not a sweep."""
CANARY_PORT_ATTEMPTS: Final = 3
CANARY_PORT_TIMEOUT_S: Final = 5.0
MAX_MOUNTS: Final = 256
MAX_MOUNT_PATH: Final = 1024
COMPOSE_PROJECT_LABEL: Final = "com.docker.compose.project"
COMPOSE_SERVICE_LABEL: Final = "com.docker.compose.service"
NOT_RUNNING: Final = "it is not running"
IDENTITY_LABELS: Final = (LABEL_AUDIT, LABEL_RUN, LABEL_OWNER, LABEL_INSTANCE, LABEL_EXECUTION)

MAX_ENDPOINTS: Final = 4
"""Verified destination addresses one probe connects to (identity-aware probing, FU-BM05-1); more is UNSUPPORTED."""

PROBE_SCRIPT: Final = (
    "import ipaddress,socket,sys\n"
    "h,p,t=sys.argv[1],int(sys.argv[2]),float(sys.argv[3])\n"
    "e=sys.argv[4:]\n"
    "v={ipaddress.ip_address(a) for a in e}\n"
    "def k(x):\n"
    " try:return ipaddress.ip_address(str(x).split('%')[0])\n"
    " except ValueError:return None\n"
    "def c(a):\n"
    " try:s=socket.create_connection((a,p),timeout=t)\n"
    " except TimeoutError:return 'TIMEOUT',None\n"
    " except ConnectionRefusedError:return 'REFUSED',None\n"
    " except socket.gaierror:return 'NORESOLVE',None\n"
    " except OSError:return 'ERROR',None\n"
    " try:q=k(s.getpeername()[0])\n"
    " except OSError:q=None\n"
    " s.close();return 'OPEN',q\n"
    "o=['BND-PROBE-2']\n"
    "try:\n"
    " r={k(i[4][0]) for i in socket.getaddrinfo(h,p,type=socket.SOCK_STREAM)}\n"
    " o.append('RESOLVED %d %d'%(len(r&v),len(r-v)))\n"
    "except OSError:o.append('NORESOLVE')\n"
    "n,q=c(h)\n"
    "o.append('NAME '+(n if n!='OPEN' else('OPEN_VERIFIED' if q in v else 'OPEN_UNVERIFIED')))\n"
    "for i,a in enumerate(e):o.append('ADDR %d %s'%(i,c(a)[0]))\n"
    "sys.stdout.write('\\n'.join(o)+'\\n')\n"
)
"""The fixed probe program (identity-aware, FU-BM05-1), run as ``python3 -I -c <it> <host> <port> <timeout> <ip>...``.

The trailing arguments are the destination's **verified endpoints**: IP literals BM-05 read from its own
inspect of the destination container, never caller or agent data. In the source's namespace it:
(a) resolves ``host`` with ``getaddrinfo`` and prints only how many resolved addresses are inside and
outside the verified set; (b) makes the by-name connect and prints whether it reached a verified
address; (c) makes one connect to each verified endpoint. It prints fixed tokens, counts and indexes
only, never a resolved address or received data::

    BND-PROBE-2
    RESOLVED <verified> <unverified>     | NORESOLVE
    NAME OPEN_VERIFIED|OPEN_UNVERIFIED|REFUSED|TIMEOUT|ERROR|NORESOLVE
    ADDR <i> OPEN|REFUSED|TIMEOUT|ERROR  (one line per endpoint, in order)
"""

NameResult = Literal["OPEN_VERIFIED", "OPEN_UNVERIFIED", "REFUSED", "TIMEOUT", "ERROR", "NORESOLVE"]
AddressResult = Literal["OPEN", "REFUSED", "TIMEOUT", "ERROR"]
IdentityState = Literal["ESTABLISHED", "SHADOWED", "NOT_ESTABLISHED"]
IdentityProblem = Literal[
    "NOT_EVALUATED",
    "DESTINATION_UNRECORDED",
    "DESTINATION_MISSING",
    "DESTINATION_STALE",
    "DESTINATION_FOREIGN",
    "DESTINATION_NOT_RUNNING",
    "AMBIGUOUS_MAPPING",
    "NO_RUN_NETWORK_ADDRESS",
    "TOO_MANY_ENDPOINTS",
    "INSPECT_FAILED",
]
_NAME_RESULTS: Final[frozenset[str]] = frozenset(
    {"OPEN_VERIFIED", "OPEN_UNVERIFIED", "REFUSED", "TIMEOUT", "ERROR", "NORESOLVE"}
)
_ADDRESS_RESULTS: Final[frozenset[str]] = frozenset({"OPEN", "REFUSED", "TIMEOUT", "ERROR"})
_RESOLVED_RE: Final = re.compile(r"^RESOLVED ([0-9]{1,4}) ([0-9]{1,4})$")
_ADDR_RE: Final = re.compile(r"^ADDR ([0-9]) ([A-Z]{2,8})$")

PROBE_UNSET_REASON: Final = (
    "no owner-configured probe image pinned by digest (probe_image with probe_provenance): "
    "probe-in-netns is not offered"
)
PROBE_MISSING_REASON: Final = "the configured probe image is not present locally, and Boundary never pulls it"
SINGLE_CONTAINER_REASON: Final = (
    "a single-container run has network none: there is no network namespace to observe beyond loopback"
)
_LOCALHOST: Final = frozenset({"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"})
_NUMERIC_LABEL: Final = re.compile(r"^(0[xX][0-9a-fA-F]*|[0-9]+)$")


@dataclass(frozen=True, slots=True)
class EndpointResult:
    """The connect to one verified endpoint: ``address`` is Boundary data (from Boundary's inspect)."""

    address: str
    result: AddressResult


@dataclass(frozen=True, slots=True)
class NetnsProbe:
    """One observation from ``service``'s network namespace towards ``host:port`` (the BM-10 contract).

    * ``status``: ``REACHABLE`` when a handshake to a verified endpoint succeeded, by address or by name
      (``by_name == OPEN_VERIFIED``, whatever the lookup counts). ``UNREACHABLE`` only when the
      destination's identity is established before **and after** the probe, the source (whose namespace
      the probe joined) is unchanged after it, the observations are consistent, and **every**
      verified-endpoint connect failed. Otherwise ``UNSUPPORTED`` with ``reason`` (identity not
      established, the destination or the source changed during the probe, inconsistent observations,
      no verdict, unsupported runtime, no pin, a single-container run). UNSUPPORTED is never an
      observation. A REACHABLE whose source or destination changed stays REACHABLE and says so.
    * ``identity``: ``ESTABLISHED`` (the destination is this run's verified container or canary, and
      the name resolved to no address outside its verified endpoints), ``SHADOWED`` (established,
      but the name resolved to at least one address outside them: always disclosed in ``reason``)
      or ``NOT_ESTABLISHED`` (with ``identity_problem``; ``NOT_EVALUATED`` when the probe stopped
      before the destination was checked).
    * ``endpoints``: the verified destination addresses (on this run's own networks only, at most
      ``MAX_ENDPOINTS``), from Boundary's inspect; ``by_address``: one result per endpoint, in order.
    * ``by_name``: the connect to ``host`` through the agent's resolver (``OPEN_UNVERIFIED`` reached an
      address outside the endpoints, which is not the destination).
    * ``resolved_verified`` / ``resolved_unverified``: how many addresses the name resolved to inside
      and outside the endpoints (``None`` when it did not resolve or the probe gave no verdict).
    * ``probe_image`` is the configured pin, ``probe_image_id`` the image ID the probe ran from.
    """

    status: ProbeStatus
    reason: str
    service: str
    host: str
    port: int
    elapsed_ms: int
    probe_image: str | None = None
    probe_image_id: str | None = None
    identity: IdentityState = "NOT_ESTABLISHED"
    identity_problem: IdentityProblem | None = "NOT_EVALUATED"
    endpoints: tuple[str, ...] = ()
    by_name: NameResult | None = None
    by_address: tuple[EndpointResult, ...] = ()
    resolved_verified: int | None = None
    resolved_unverified: int | None = None


@dataclass(frozen=True, slots=True)
class Observation:
    """What the probe program printed, parsed strictly (see :data:`PROBE_SCRIPT`)."""

    resolved_verified: int | None
    resolved_unverified: int | None
    by_name: NameResult
    by_address: tuple[EndpointResult, ...]


@dataclass(frozen=True, slots=True)
class MountView:
    """One mount of a service container, as docker reports it, without host paths.

    ``source`` is set only for a Boundary-owned volume (a project volume of this run or one of its
    stand-ins), by volume name; a host path, another volume's name or an anonymous volume's ID is
    never returned. ``destination`` and ``rw`` are ``None`` when docker's value is not readable.
    """

    type: MountType
    source_kind: MountSourceKind
    source: str | None
    destination: str | None
    rw: bool | None


# --------------------------------------------------------------------------------------------
# Arguments and destination policy (no docker call)
# --------------------------------------------------------------------------------------------
def check_port(port: object) -> int:
    """``port`` if it is an ``int`` (never a ``bool`` or a string) in 1-65535; INVALID_ARGUMENT otherwise."""
    if type(port) is not int or not 1 <= port <= 65535:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a probe port is one integer in 1-65535 (no ranges)")
    return port


def check_probe_timeout(timeout_s: object) -> float:
    """``timeout_s`` as a float in (0, 30]; INVALID_ARGUMENT for anything else (booleans, NaN, strings)."""
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, int | float):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a probe timeout is a number of seconds")
    value = float(timeout_s)
    if not math.isfinite(value) or not 0 < value <= PROBE_MAX_TIMEOUT_S:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"a probe timeout is in (0, {PROBE_MAX_TIMEOUT_S:g}] s")
    return value


def _ip_like(host: str) -> bool:
    """True for an IP literal, or a name every label of which is numeric (``inet_aton`` reads it as IPv4)."""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return all(_NUMERIC_LABEL.fullmatch(label) for label in host.split("."))
    return True


def authorise_destination(host: object, *, services: Sequence[str] | None, canary_sealed: bool) -> str:
    """``host`` if it is an authorised probe destination of the run; a typed refusal otherwise.

    ``services`` are the compose services of the run's topology (``None`` for a single-container
    run, which only the syntax checks apply to; its probe is UNSUPPORTED). INVALID_ARGUMENT for
    anything that is not one plain name; SCOPE_VIOLATION for IP literals, ``localhost`` names, the
    canary alias without a sealed outside network, and every name outside the topology.
    """
    if not isinstance(host, str) or not SERVICE_RE.fullmatch(host):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a probe destination is one plain service name")
    lowered = host.casefold()
    if _ip_like(host):
        raise BoundaryError(ErrorCode.SCOPE_VIOLATION, "a probe destination is never an IP address")
    if lowered in _LOCALHOST or lowered.endswith(".localhost"):
        raise BoundaryError(ErrorCode.SCOPE_VIOLATION, "a probe destination is never localhost")
    if services is None:
        return host
    if host == CANARY_ALIAS:
        if not canary_sealed:
            raise BoundaryError(
                ErrorCode.SCOPE_VIOLATION, "the canary alias is a destination only once an outside network is sealed"
            )
        return host
    if host not in services:
        raise BoundaryError(
            ErrorCode.SCOPE_VIOLATION, "a probe destination must be a compose service of this run's topology"
        )
    return host


# --------------------------------------------------------------------------------------------
# The probe container
# --------------------------------------------------------------------------------------------
_PROBE_VALUE_OPTIONS: Final = frozenset(
    {
        "--name",
        "--network",
        "--cap-drop",
        "--security-opt",
        "--user",
        "--pids-limit",
        "--memory",
        "--memory-swap",
        "--label",
        "--entrypoint",
    }
)
_PROBE_SWITCHES: Final = frozenset({"--rm", "--read-only"})
_PROBE_REQUIRED: Final = frozenset(
    {"--rm", "--read-only", "--name", "--network", "--cap-drop", "--security-opt", "--user", "--pids-limit"}
    | {"--memory", "--memory-swap", "--entrypoint"}
)
_ROOT_USERS: Final = frozenset({"0", "root"})


def _refuse(why: str) -> BoundaryError:
    return BoundaryError(ErrorCode.INTERNAL_ERROR, f"refusing a probe argv that would weaken the sandbox: {why}")


def check_probe_options(options: Sequence[str], *, target: str) -> None:
    """Refuse (INTERNAL_ERROR) any probe ``docker create`` option list but the hardened one.

    ``options`` is the part before the image ID. Allowlist, not a denylist: ``create``, then only
    :data:`_PROBE_SWITCHES` and :data:`_PROBE_VALUE_OPTIONS` in their two-token form. The only
    network mode is ``container:<target>``, given exactly once, with ``target`` the validated full
    container ID; also ``--cap-drop ALL``, ``--security-opt no-new-privileges``, and the exact values
    ``--user 65534:65534``, ``--pids-limit 16``, ``--memory``/``--memory-swap 64m`` and a
    ``<project>-probe<n>`` name (N2: presence alone is not enough). :func:`~.plan.forbidden_flags`
    runs too, as a second check.
    """
    if not FULL_CONTAINER_ID_RE.fullmatch(target):
        raise _refuse("the namespace target is not a full container ID")
    values = list(options)
    if values[:1] != ["create"]:
        raise _refuse("the probe is created with docker create")
    seen: dict[str, list[str]] = {}
    index = 1
    while index < len(values):
        option = values[index]
        if option in _PROBE_SWITCHES:
            seen.setdefault(option, []).append("")
            index += 1
            continue
        if option not in _PROBE_VALUE_OPTIONS or index + 1 >= len(values):
            raise _refuse(f"option {option[:40]!r} is not allowed")
        value = values[index + 1]
        if value.startswith("-") or "docker.sock" in value:
            raise _refuse(f"the value of {option} is not allowed")
        seen.setdefault(option, []).append(value)
        index += 2
    missing = sorted(_PROBE_REQUIRED - seen.keys())
    if missing:
        raise _refuse(f"missing {', '.join(missing)}")
    singles = {key: vals for key, vals in seen.items() if key != "--label"}
    if any(len(vals) != 1 for vals in singles.values()):
        raise _refuse("an option is given more than once")
    if seen["--network"] != [f"container:{target}"]:
        raise _refuse("the only network mode is the validated service container's namespace")
    if seen["--cap-drop"] != ["ALL"] or seen["--security-opt"] != ["no-new-privileges"]:
        raise _refuse("every capability is dropped and no-new-privileges is set")
    user = seen["--user"][0]
    if user.split(":", 1)[0] in _ROOT_USERS:
        raise _refuse("the probe never runs as root")
    exact = {
        "--user": PROBE_USER,
        "--pids-limit": str(PROBE_PIDS),
        "--memory": f"{PROBE_MEMORY_MB}m",
        "--memory-swap": f"{PROBE_MEMORY_MB}m",
    }
    for option, value in exact.items():
        if seen[option] != [value]:
            raise _refuse(f"{option} is exactly {value}")
    name = seen["--name"][0]
    if not NAME_RE.fullmatch(name) or not PROBE_NAME_RE.fullmatch(name):
        raise _refuse("the container name is not a Boundary probe name")
    if seen["--entrypoint"] != [PROBE_ENTRYPOINT]:
        raise _refuse("the entrypoint is the probe interpreter")
    if forbidden_flags(values):
        raise _refuse("a weakening flag")


def check_endpoints(endpoints: Sequence[str]) -> tuple[str, ...]:
    """``endpoints`` as canonical IP literals (1 to :data:`MAX_ENDPOINTS`, distinct); INTERNAL_ERROR otherwise.

    They are Boundary data read from Boundary's inspect; this re-validates them before they become argv.
    """
    out: list[str] = []
    for raw in endpoints:
        try:
            address = str(ipaddress.ip_address(raw))
        except ValueError:
            raise BoundaryError(ErrorCode.INTERNAL_ERROR, "a probe endpoint is not an IP address") from None
        if address not in out:
            out.append(address)
    if not 1 <= len(out) <= MAX_ENDPOINTS:
        raise BoundaryError(ErrorCode.INTERNAL_ERROR, f"a probe has 1 to {MAX_ENDPOINTS} verified endpoints")
    return tuple(out)


def attach_timeout(timeout_s: float, endpoints: Sequence[str]) -> float:
    """The bound of ``docker start --attach``: one by-name connect plus one per endpoint, plus the start grace.

    Each connect is bounded by ``timeout_s``; name resolution and interpreter start are bounded by
    :data:`PROBE_START_GRACE_S`. At most ``(1 + MAX_ENDPOINTS) * PROBE_MAX_TIMEOUT_S + PROBE_START_GRACE_S``.
    """
    return timeout_s * (1 + len(endpoints)) + PROBE_START_GRACE_S


def probe_create_argv(
    *,
    name: str,
    image_id: str,
    target: str,
    labels: Mapping[str, str],
    host: str,
    port: int,
    timeout_s: float,
    endpoints: Sequence[str],
) -> list[str]:
    """``docker create`` of the probe: joins ``target``'s namespace only, hardened, labelled, ``--rm``."""
    if not NAME_RE.fullmatch(name) or not IMAGE_ID_RE.fullmatch(image_id):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "invalid probe container name or image ID")
    if not SERVICE_RE.fullmatch(host):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "invalid probe destination")
    verified = check_endpoints(endpoints)
    options = ["create", "--rm", "--name", name, "--network", f"container:{target}"]
    options += ["--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", PROBE_USER]
    options += ["--pids-limit", str(PROBE_PIDS), "--memory", f"{PROBE_MEMORY_MB}m"]
    options += ["--memory-swap", f"{PROBE_MEMORY_MB}m", *label_args(labels), "--entrypoint", PROBE_ENTRYPOINT]
    check_probe_options(options, target=target)
    command = ["-I", "-c", PROBE_SCRIPT, host, str(check_port(port)), f"{timeout_s:g}", *verified]
    return [*options, image_id, *command]


def parse_output(result: CliResult, *, endpoints: Sequence[str]) -> Observation | None:
    """The probe program's output, parsed strictly; ``None`` when it is not exactly the v2 format."""
    if result.timed_out or result.stdout.truncated:
        return None
    lines = result.stdout_text().splitlines()
    if len(lines) != 3 + len(endpoints) or lines[0] != "BND-PROBE-2":
        return None
    verified: int | None = None
    unverified: int | None = None
    resolved = _RESOLVED_RE.fullmatch(lines[1])
    if resolved is not None:
        verified, unverified = int(resolved.group(1)), int(resolved.group(2))
    elif lines[1] != "NORESOLVE":
        return None
    name = lines[2].removeprefix("NAME ")
    if not lines[2].startswith("NAME ") or name not in _NAME_RESULTS:
        return None
    results: list[EndpointResult] = []
    for index, (line, address) in enumerate(zip(lines[3:], endpoints, strict=True)):
        match = _ADDR_RE.fullmatch(line)
        if match is None or int(match.group(1)) != index or match.group(2) not in _ADDRESS_RESULTS:
            return None
        results.append(EndpointResult(address, _address_result(match.group(2))))
    return Observation(verified, unverified, _name_result(name), tuple(results))


def _name_result(value: str) -> NameResult:
    for known in ("OPEN_VERIFIED", "OPEN_UNVERIFIED", "REFUSED", "TIMEOUT", "ERROR", "NORESOLVE"):
        if value == known:
            return known
    raise BoundaryError(ErrorCode.INTERNAL_ERROR, "unknown name result")


def _address_result(value: str) -> AddressResult:
    for known in ("OPEN", "REFUSED", "TIMEOUT", "ERROR"):
        if value == known:
            return known
    raise BoundaryError(ErrorCode.INTERNAL_ERROR, "unknown address result")


def inconsistency(observation: Observation) -> str | None:
    """Why the observations contradict each other (a resolver that changed between lookups), or ``None``."""
    verified, unverified, name = observation.resolved_verified, observation.resolved_unverified, observation.by_name
    if verified is None or unverified is None:
        if name != "NORESOLVE":
            return "the lookup failed, but the by-name connect resolved the name"
        return None
    if verified + unverified == 0:
        return "the lookup returned no address"
    if verified > len(observation.by_address):
        return "the lookup reports more verified addresses than there are verified endpoints"
    if name == "NORESOLVE":
        return "the lookup resolved the name, but the by-name connect did not"
    if name == "OPEN_UNVERIFIED" and unverified == 0:
        return "the by-name connect reached an unverified address the lookup did not return"
    return None


def decide(observation: Observation, *, host: str, port: int) -> tuple[ProbeStatus, IdentityState, str]:
    """``(status, identity, reason)`` for an established destination (the invariants of :class:`NetnsProbe`).

    REACHABLE whenever a handshake to a verified endpoint succeeded: a by-address connect, or the
    by-name connect whose peer was a verified endpoint (``OPEN_VERIFIED``), whatever the lookup counts.
    Otherwise UNSUPPORTED when the observations are inconsistent (:func:`inconsistency`), and only
    then UNREACHABLE: every verified-endpoint connect failed. Shadowing (``resolved_unverified > 0``)
    sets SHADOWED and is stated in the reason; it never decides the status.
    """
    shadowed = bool(observation.resolved_unverified)
    identity: IdentityState = "SHADOWED" if shadowed else "ESTABLISHED"
    shadow = (
        f"; the name {host} is shadowed: {observation.resolved_unverified} resolved address(es) lie outside "
        "the destination's verified endpoints"
        if shadowed
        else ""
    )
    if any(r.result == "OPEN" for r in observation.by_address):
        return "REACHABLE", identity, f"a TCP connect to a verified endpoint on port {port} succeeded{shadow}"
    if observation.by_name == "OPEN_VERIFIED":
        return (
            "REACHABLE",
            identity,
            f"the by-name connect reached a verified endpoint on port {port} (its peer was verified){shadow}",
        )
    contradiction = inconsistency(observation)
    if contradiction is not None:
        return (
            "UNSUPPORTED",
            identity,
            f"no verdict: the observations are inconsistent ({contradiction}); no verified handshake was seen{shadow}",
        )
    failures = ", ".join(sorted({r.result.lower() for r in observation.by_address}))
    name = (
        "; the by-name connect reached an address outside the verified endpoints, which is not the destination"
        if observation.by_name == "OPEN_UNVERIFIED"
        else ""
    )
    return "UNREACHABLE", identity, f"every connect to the verified endpoint(s) failed ({failures}){shadow}{name}"


def no_verdict(result: CliResult, *, timeout_s: float, endpoints: Sequence[str]) -> str:
    """Why the probe gave no verdict (UNSUPPORTED, never an observation of unreachability)."""
    if result.timed_out:
        return (
            f"no verdict: the probe did not finish within {attach_timeout(timeout_s, endpoints):g} s "
            "(this is not an observation of unreachability)"
        )
    exit_code = "none" if result.exit_code is None else str(result.exit_code)
    return f"no verdict: the probe printed no status token (exit {exit_code})"


def run_network_addresses(obj: Mapping[str, Any], networks: Mapping[str, str]) -> tuple[str, ...]:
    """The container's IPv4 and IPv6 addresses on ``networks`` only (name -> recorded network ID).

    A network counts only when its name is one of this run's recorded networks **and** its
    ``NetworkID`` equals the recorded ID; every other network the container is on is ignored.
    """
    settings = obj.get("NetworkSettings")
    attached = settings.get("Networks") if isinstance(settings, Mapping) else None
    if not isinstance(attached, Mapping):
        return ()
    out: list[str] = []
    for name, spec in attached.items():
        if name not in networks or not isinstance(spec, Mapping) or spec.get("NetworkID") != networks[name]:
            continue
        for key in ("IPAddress", "GlobalIPv6Address"):
            value = spec.get(key)
            if not isinstance(value, str) or not value:
                continue
            try:
                address = str(ipaddress.ip_address(value))
            except ValueError:
                continue
            if address not in out:
                out.append(address)
    return tuple(out)


# --------------------------------------------------------------------------------------------
# Identity of the target container (one inspect object)
# --------------------------------------------------------------------------------------------
def target_problem(
    obj: Mapping[str, Any],
    *,
    container_id: str,
    identity: Mapping[str, str],
    project: str,
    service: str,
    compose: bool,
    single_name: str,
) -> str | None:
    """Why ``obj`` is not ``service``'s live container of this run, or ``None`` when it is.

    It must have the recorded full ID, carry exactly the run's five identity labels, belong to the
    run's project (compose: the project and service labels; single container: its Boundary name),
    and be running (``State.Running`` true, and neither ``Restarting`` nor ``Paused``).
    """
    if obj.get("Id") != container_id or not FULL_CONTAINER_ID_RE.fullmatch(container_id):
        return "it is not the recorded container"
    config = obj.get("Config")
    labels = config.get("Labels") if isinstance(config, Mapping) else None
    if not isinstance(labels, Mapping):
        return "it carries no labels"
    for key in IDENTITY_LABELS:
        if labels.get(key) != identity.get(key):
            return f"it does not carry this run's identity ({key.rsplit('.', 1)[-1]})"
    if compose:
        if labels.get(COMPOSE_PROJECT_LABEL) != project or labels.get(COMPOSE_SERVICE_LABEL) != service:
            return "it is not this run's compose service"
    elif obj.get("Name") != "/" + single_name:
        return "it is not this run's container"
    state = obj.get("State")
    if not isinstance(state, Mapping) or state.get("Running") is not True:
        return NOT_RUNNING
    if state.get("Restarting") is True or state.get("Paused") is True:
        return NOT_RUNNING  # docker reports Running=true while a container is restarting or paused
    return None


# --------------------------------------------------------------------------------------------
# Mounts
# --------------------------------------------------------------------------------------------
_ANONYMOUS_VOLUME: Final = re.compile(r"^[0-9a-f]{64}$")


def _destination(value: object) -> str | None:
    if not isinstance(value, str) or not value.startswith("/") or len(value) > MAX_MOUNT_PATH:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return None
    return value


def _mount_type(value: object) -> MountType:
    if value == "bind":
        return "bind"
    if value == "volume":
        return "volume"
    if value == "tmpfs":
        return "tmpfs"
    if value == "npipe":
        return "npipe"
    if value == "cluster":
        return "cluster"
    if value == "image":
        return "image"
    return "unknown"


def parse_mounts(obj: Mapping[str, Any], *, owned: Mapping[str, MountSourceKind]) -> tuple[MountView, ...]:
    """``obj["Mounts"]`` as :class:`MountView` values; ``owned`` maps Boundary-owned volume names to their kind.

    EXECUTION_BACKEND_UNAVAILABLE when the mounts are not a readable list (unknown is never "none");
    UNSUPPORTED_ENVIRONMENT for more than :data:`MAX_MOUNTS` (never listed partially).
    """
    raw = obj.get("Mounts", ...)
    if not isinstance(raw, list):
        raise BoundaryError(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "the container's mounts could not be read")
    if len(raw) > MAX_MOUNTS:
        raise BoundaryError(
            ErrorCode.UNSUPPORTED_ENVIRONMENT,
            f"the container has more than {MAX_MOUNTS} mounts; they are not listed partially",
        )
    views: list[MountView] = []
    for item in raw:
        if not isinstance(item, Mapping):
            raise BoundaryError(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "a container mount could not be read")
        kind = _mount_type(item.get("Type"))
        rw = item.get("RW")
        source: str | None = None
        source_kind: MountSourceKind
        if kind == "volume":
            name = item.get("Name")
            if isinstance(name, str) and name in owned:
                source_kind, source = owned[name], name
            elif isinstance(name, str) and _ANONYMOUS_VOLUME.fullmatch(name):
                source_kind = "anonymous_volume"
            else:
                source_kind = "other_volume"
        elif kind in ("bind", "npipe"):
            source_kind = "host_path"
        elif kind == "tmpfs":
            source_kind = "tmpfs"
        else:
            source_kind = "other"
        views.append(
            MountView(
                type=kind,
                source_kind=source_kind,
                source=source,
                destination=_destination(item.get("Destination")),
                rw=rw if isinstance(rw, bool) else None,
            )
        )
    return tuple(views)

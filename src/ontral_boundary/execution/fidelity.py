"""Harness fidelity (arch 09 3S; design section 11, decisions D1a and D7, owner ruling option A).

Only BM-11's category rules set ``RunContext.harness_fidelity``. Without it nothing in BM-05 changes.
With it, a single-container plan run with ``RunOptions(network="internal")`` reproduces Harbor
v0.24.0's local ``no-network`` topology (``harbor/environments/docker/docker.py:480-510``,
``docker-compose-egress-control.yaml`` and ``harbor-docker-egress-control-sidecar/``):

* a per-run, Boundary-labelled compose project of two services, :data:`HOLDER` and ``main``, whose
  single network is made ``internal: true`` by the existing override (:mod:`.compose_override`) and
  inspected as ``Internal: true`` before anything starts;
* the holder runs from :data:`~ontral_boundary.contracts.ports.FIDELITY_NETNS_IMAGE` (Harbor's own
  sidecar base, by digest, never pulled), with ``cap_add: [NET_ADMIN]`` and every other hardening
  flag; ``main`` uses ``network_mode: service:boundary-netns`` and ``depends_on`` the holder's health,
  exactly as Harbor's ``main`` does, and keeps exactly the single container's hardening;
* the holder's :data:`HOLDER_SCRIPT` installs, before ``main`` starts (its readiness file gates
  ``main`` as Harbor's healthcheck does): a default route via the network's gateway address, Harbor's
  ``deny-all`` rule table (``gost_egress``, byte-for-byte the structure of ``bin/network-policy``)
  with ``gost`` running Harbor's ``gost.yaml`` and an empty allowlist, the separate counting table
  ``boundary_observe`` hooked before Harbor's rules, and a postrouting seal ``boundary_seal`` that drops
  every packet leaving a non-loopback interface (so no frame, not even an ARP request for the next
  hop, ever reaches the internal bridge: the next hop is silent whether or not the engine assigns
  the gateway address to the bridge).

Before ``main`` executes anything, the backend compares the whole observable environment, read from
the holder and from inside ``main``, with :data:`HARBOR_PROFILE` (:func:`verify_profile`); after the
measured window it reads the counters (:func:`parse_counters`). Every parser here is pure, fails
closed (None or an unmatched element, never a guess) and is tested with synthetic text.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import yaml

from ontral_boundary.contracts.ports import (
    FIDELITY_NETNS_IMAGE,
    NETWORK_OBSERVATION_COUNTERS,
    TOPOLOGY_ELEMENTS,
    BackendPlatform,
    ImageStartup,
    NetworkObservation,
    TopologyElement,
)

from .compose_override import ComposeProject

HOLDER: Final = "boundary-netns"
"""The network-namespace holder service (Harbor: ``harbor-docker-egress-control-sidecar``)."""
MAIN: Final = "main"
NETWORK_KEY: Final = "default"
"""The project's single network key (compose's default network, made internal by the override)."""
READY_FILE: Final = "/tmp/boundary-netns.ready"  # noqa: S108 - a path inside the holder container
"""The holder's readiness file; its healthcheck gates ``main`` (Harbor's is
``/tmp/harbor-docker-egress-control-sidecar.ready``)."""
GOST_PORT: Final = 12345
GOST_MARK: Final = 114514
OBSERVE_TABLE: Final = "boundary_observe"
SEAL_TABLE: Final = "boundary_seal"
HARBOR_TABLE: Final = "gost_egress"
MEASURE_PATH: Final = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
"""D4's fixed ``PATH`` for Boundary's own measurement execs (with ``BASH_ENV=`` and ``ENV=``)."""
MEASURE_ENV: Final = {"PATH": MEASURE_PATH, "BASH_ENV": "", "ENV": ""}
FALLBACK_DEVICES: Final = frozenset(
    {"tunl0", "sit0", "ip6tnl0", "ip6gre0", "gre0", "gretap0", "erspan0", "ip_vti0", "ip6_vti0", "ip6erspan0"}
)
"""Fallback tunnel devices the host kernel creates in every network namespace once their module is
loaded: present identically in Harbor's sidecar namespace and in the holder's on the same engine."""
UNSUPPORTED_FIDELITY: Final = "harness-fidelity runs build a single image"
FIDELITY_NETWORK_REASON: Final = (
    "the harness-fidelity topology could not be established exactly as Harbor's: the run is refused"
)

# Harbor's gost.yaml at the BM-04 pin, byte for byte (harbor-docker-egress-control-sidecar/gost.yaml).
GOST_YAML: Final = """\
services:
  - name: transparent-egress
    addr: ":12345"
    bypass: allowlist
    metadata:
      so_mark: 114514
    handler:
      type: red
      metadata:
        sniffing: true
        sniffing.timeout: 5s
        sniffing.fallback: true
    listener:
      type: red

bypasses:
  - name: allowlist
    whitelist: true
    reload: 1s
    file:
      path: /opt/egress-sidecar/allowlist.txt
"""

# The holder's setup: Harbor's entrypoint.sh and `network-policy deny-all` (setup_nftables and
# nft_dns_rules verbatim in structure), then the default route, the counting table and the seal.
HOLDER_SCRIPT: Final = (
    """\
set -eu
READY=/tmp/boundary-netns.ready
rm -f "$READY"
mkdir -p /opt/egress-sidecar
cat > /opt/egress-sidecar/gost.yaml <<'GOSTEOF'
"""
    + GOST_YAML
    + """GOSTEOF
: > /opt/egress-sidecar/allowlist.txt
addr=$(ip -o -4 addr show dev eth0 | awk '{print $4; exit}')
gw=$(awk -v a="$addr" 'BEGIN { split(a, p, "/"); split(p[1], o, ".");
  n = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]; size = 2 ^ (32 - p[2]); g = n - (n % size) + 1;
  printf "%d.%d.%d.%d", int(g / 16777216) % 256, int(g / 65536) % 256, int(g / 256) % 256, g % 256 }')
ip route replace default via "$gw" dev eth0
/bin/gost -C /opt/egress-sidecar/gost.yaml &
sleep 2
dns() {
  awk -v action="$1" '
    /^nameserver[[:space:]]+/ {
      ns = $2
      sub(/%.*/, "", ns)
      if (ns ~ /^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$/) {
        printf "    ip daddr %s udp dport 53 %s\\n", ns, action
        printf "    ip daddr %s tcp dport 53 %s\\n", ns, action
      } else if (ns ~ /:/) {
        printf "    ip6 daddr %s udp dport 53 %s\\n", ns, action
        printf "    ip6 daddr %s tcp dport 53 %s\\n", ns, action
      }
    }
  ' /etc/resolv.conf
}
nft --file - <<NFTEOF
add table inet gost_egress
flush table inet gost_egress

table inet gost_egress {
  chain output {
    type nat hook output priority dstnat; policy accept;

    meta mark 114514 return
    fib daddr type local return
$(dns return)
    meta l4proto tcp redirect to :12345
  }

  chain egress {
    type filter hook output priority filter; policy accept;

    meta mark 114514 accept
    fib daddr type local accept
$(dns accept)
    ip protocol icmp accept
    ip6 nexthdr icmpv6 accept
    meta l4proto != tcp reject
  }
}
NFTEOF
nft --file - <<'NFTEOF'
table inet boundary_observe {
  counter dns_packets { }
  counter nonlocal_tcp { }
  counter nonlocal_udp { }
  counter nonlocal_icmp { }
  counter proxied_tcp { }
  chain output {
    type filter hook output priority -310; policy accept;
    ip daddr 127.0.0.11 meta l4proto { tcp, udp } counter name "dns_packets" return
    meta l4proto { tcp, udp } th dport 53 counter name "dns_packets"
    fib daddr type local return
    icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } return
    icmpv6 type { mld-listener-report, mld2-listener-report } return
    meta l4proto tcp counter name "nonlocal_tcp"
    meta l4proto { udp, udplite } counter name "nonlocal_udp"
    meta l4proto { icmp, ipv6-icmp } counter name "nonlocal_icmp"
  }
  chain proxied {
    type filter hook output priority -50; policy accept;
    meta l4proto tcp ct state new ct status dnat th dport 12345 counter name "proxied_tcp"
  }
}
table inet boundary_seal {
  chain postrouting {
    type filter hook postrouting priority 400; policy accept;
    oifname "lo" accept
    drop
  }
}
NFTEOF
touch "$READY"
wait
"""
)
"""Runs as the holder's command under ``/bin/sh`` (its own PID namespace, its own filesystem)."""

READ_HOLDER_SCRIPT: Final = """\
for s in route routeget addr links hostname hosts resolv tcp nft procs inet6 route6 iproute6; do
  printf '##%s\\n' "$s"
  case "$s" in
    route) cat /proc/net/route ;;
    routeget) ip route get 1.1.1.1 ;;
    inet6) cat /proc/net/if_inet6 2>/dev/null || true ;;
    route6) cat /proc/net/ipv6_route 2>/dev/null || true ;;
    iproute6) ip -6 route 2>/dev/null || true ;;
    addr) ip -o -4 addr show ;;
    links) ls /sys/class/net ;;
    hostname) cat /etc/hostname ;;
    hosts) cat /etc/hosts ;;
    resolv) cat /etc/resolv.conf ;;
    tcp) cat /proc/net/tcp; cat /proc/net/tcp6 2>/dev/null || true ;;
    nft) nft list ruleset ;;
    procs) for p in /proc/[0-9]*; do cat "$p/comm" 2>/dev/null || true; done ;;
  esac
done
"""
"""The holder-side read of the observable environment (D4's fixed environment; busybox tools)."""

READ_MAIN_SCRIPT: Final = """\
show() { while IFS= read -r line || [ -n "$line" ]; do printf '%s\\n' "$line"; done < "$1"; }
for s in route hostname hosts resolv tcp procs inet6 route6; do
  printf '##%s\\n' "$s"
  case "$s" in
    route) show /proc/net/route ;;
    inet6) [ -r /proc/net/if_inet6 ] && show /proc/net/if_inet6 ;;
    route6) [ -r /proc/net/ipv6_route ] && show /proc/net/ipv6_route ;;
    hostname) show /etc/hostname ;;
    hosts) show /etc/hosts ;;
    resolv) show /etc/resolv.conf ;;
    tcp) show /proc/net/tcp; [ -r /proc/net/tcp6 ] && show /proc/net/tcp6 ;;
    procs) for p in /proc/[0-9]*; do [ -r "$p/comm" ] && show "$p/comm"; done ;;
  esac
done
"""
"""The ``main``-side read: shell builtins only (the task image may have no ``cat``), D4's environment."""

READ_COUNTERS_ARGV: Final = ("nft", "--json", "list", "counters", "table", "inet", OBSERVE_TABLE)

HARBOR_PROFILE: Final[Mapping[str, str]] = {
    "route": (
        "exactly a default route via the network's IPAM gateway and the subnet's link route, both on eth0, and no "
        "IPv6 route on any device but lo (/proc/net/ipv6_route and ip -6 route), the same in main"
    ),
    "routeget": "ip route get 1.1.1.1 answers via the gateway, dev eth0, src the eth0 address",
    "addresses": (
        "lo 127.0.0.1/8 and one eth0 IPv4 address inside the internal network's subnet, and no IPv6 address "
        "but ::1 on lo (/proc/net/if_inet6), the same in main"
    ),
    "interfaces": (
        "lo and eth0, plus only the host kernel's fallback tunnel devices; eth0's network is internal with one "
        "IPAM subnet and its gateway"
    ),
    "hostname": "main's hostname is the holder's container hostname (its ID's first 12 characters)",
    "hosts": "main reads the holder's /etc/hosts: localhost and the eth0 address mapped to the hostname",
    "resolv": "main reads the holder's /etc/resolv.conf: nameserver 127.0.0.11 with options ndots:0",
    "listeners": "the only TCP listeners are gost on port 12345 and Docker's resolver on 127.0.0.11",
    "ruleset": "Harbor's gost_egress deny-all table plus boundary_observe and boundary_seal",
    "namespaces": "main shares the holder's network namespace and has its own PID namespace",
}
"""The observable elements of Harbor's ``no-network`` sidecar namespace that the reproduction is checked
against at run start (``NetworkObservation.topology_verified``)."""


# --------------------------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------------------------
def fidelity_layer(image_id: str) -> dict[str, Any]:
    """Compose layer 1 of the fidelity project (Boundary-generated, never environment input).

    The override (:func:`.compose_override.render_override`) then adds every service's labels,
    hardening, limits, ``pull_policy: never`` and ``main``'s keep-alive command, and makes the one
    network internal. Only the holder gains ``NET_ADMIN``; ``main`` gains nothing.
    """
    return {
        "services": {
            HOLDER: {
                "image": FIDELITY_NETNS_IMAGE,
                "entrypoint": ["/bin/sh", "-c"],
                "command": [HOLDER_SCRIPT],
                "init": True,
                "environment": dict(MEASURE_ENV),
                "cap_add": ["NET_ADMIN"],
                "networks": [NETWORK_KEY],
                "healthcheck": {
                    "test": ["CMD", "test", "-f", READY_FILE],
                    "interval": "1s",
                    "timeout": "5s",
                    "retries": 60,
                },
            },
            MAIN: {
                "image": image_id,
                "network_mode": f"service:{HOLDER}",
                "depends_on": {HOLDER: {"condition": "service_healthy"}},
            },
        },
    }


def _escaped(value: Any) -> Any:
    """Every string with ``$`` doubled: compose interpolates ``$`` in the files it reads."""
    if isinstance(value, str):
        return value.replace("$", "$$")
    if isinstance(value, list):
        return [_escaped(v) for v in value]
    if isinstance(value, dict):
        return {k: _escaped(v) for k, v in value.items()}
    return value


def render_layer(image_id: str) -> str:
    """:func:`fidelity_layer` as YAML (deterministic; ``$`` escaped for compose)."""
    return yaml.safe_dump(_escaped(fidelity_layer(image_id)), sort_keys=True, default_flow_style=False)


def fidelity_project(layer: Path, directory: Path, image_id: str) -> ComposeProject:
    """The two-service project as BM-05's override renders it: no build, no volume, one network, no ports."""
    return ComposeProject(
        source=layer,
        directory=directory,
        services=(HOLDER, MAIN),
        builds={},
        images={HOLDER: FIDELITY_NETNS_IMAGE, MAIN: image_id},
        networks=(NETWORK_KEY,),
        volumes=(),
        external={},
        ports=(),
        memberships={HOLDER: (NETWORK_KEY,)},
        commands=frozenset({HOLDER}),
    )


# --------------------------------------------------------------------------------------------
# Parsing: counters, platform, image startup
# --------------------------------------------------------------------------------------------
def parse_json(text: str) -> Any:
    """``text`` as JSON, or None."""
    return _json(text)


def _json(text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError:
        return None


def parse_counters(text: str) -> dict[str, int | None]:
    """Each :data:`NETWORK_OBSERVATION_COUNTERS` packet count from ``nft --json list counters``; None
    for every counter that is missing, duplicated or not a non-negative integer (never 0)."""
    out: dict[str, int | None] = dict.fromkeys(NETWORK_OBSERVATION_COUNTERS)
    data = _json(text)
    rows = data.get("nftables") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return out
    seen: dict[str, list[Any]] = {}
    for row in rows:
        counter = row.get("counter") if isinstance(row, dict) else None
        if isinstance(counter, dict) and counter.get("table") == OBSERVE_TABLE and counter.get("family") == "inet":
            name = counter.get("name")
            if isinstance(name, str) and name in out:
                seen.setdefault(name, []).append(counter.get("packets"))
    for name, values in seen.items():
        (value,) = values if len(values) == 1 else (None,)
        out[name] = value if type(value) is int and value >= 0 else None
    return out


def observation(
    counters: Mapping[str, int | None], *, default_route: bool | None, verified: bool | None, unmatched: Sequence[str]
) -> NetworkObservation:
    """The :class:`NetworkObservation` of one run (None stays None; nothing is defaulted to 0)."""
    return NetworkObservation(
        nonlocal_tcp=counters.get("nonlocal_tcp"),
        nonlocal_udp=counters.get("nonlocal_udp"),
        nonlocal_icmp=counters.get("nonlocal_icmp"),
        dns_packets=counters.get("dns_packets"),
        proxied_tcp=counters.get("proxied_tcp"),
        default_route=default_route,
        topology_verified=verified,
        unmatched=tuple(unmatched),
        source=HOLDER,
    )


ARCH_RE: Final = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")


def parse_platform(text: str) -> BackendPlatform:
    """H7's ``BackendPlatform`` from ``docker info --format '{{json .}}'``; None for what is not parsed."""
    data = _json(text)
    if not isinstance(data, dict):
        return BackendPlatform(arch=None, userns=None)
    raw_arch = data.get("Architecture")
    arch = raw_arch if isinstance(raw_arch, str) and ARCH_RE.fullmatch(raw_arch) else None
    options = data.get("SecurityOptions")
    userns: bool | None = None
    if isinstance(options, list) and all(isinstance(o, str) for o in options):
        userns = any("name=userns" in o for o in options)
    return BackendPlatform(arch=arch, userns=userns)


def parse_startup(text: str) -> ImageStartup:
    """D7's ``ImageStartup`` from ``docker image inspect --format '{{json .Config}}'``; never a guess."""
    config = _json(text)
    if not isinstance(config, dict):
        return ImageStartup(entrypoint=None, healthcheck=None)
    raw = config.get("Entrypoint")
    entrypoint: tuple[str, ...] | None
    if raw is None:
        entrypoint = ()
    elif isinstance(raw, list) and all(isinstance(a, str) for a in raw):
        entrypoint = tuple(raw)
    else:
        entrypoint = None
    check = config.get("Healthcheck")
    healthcheck: bool | None
    test = check.get("Test") if isinstance(check, dict) else None
    if check is None or (isinstance(check, dict) and test is None):
        healthcheck = False
    elif isinstance(test, list) and all(isinstance(t, str) for t in test):
        healthcheck = bool(test) and test[0] != "NONE"
    else:
        healthcheck = None
    return ImageStartup(entrypoint=entrypoint, healthcheck=healthcheck)


# --------------------------------------------------------------------------------------------
# The start-of-run profile check
# --------------------------------------------------------------------------------------------
def sections(text: str) -> dict[str, list[str]]:
    """``##name`` sections of a read script's output (lines without the trailing newline)."""
    out: dict[str, list[str]] = {}
    current: list[str] | None = None
    for line in text.splitlines():
        if line.startswith("##") and re.fullmatch(r"##[a-z][a-z0-9]*", line):
            current = out.setdefault(line[2:], [])
        elif current is not None:
            current.append(line)
    return out


@dataclass(frozen=True, slots=True)
class NetworkFacts:
    """What the engine reported about the project network and the two containers (inspect)."""

    internal: bool
    subnet: str | None
    gateway: str | None
    holder_id: str
    main_network_mode: str | None
    main_pid_mode: str | None
    main_cap_add: tuple[str, ...] | None


def _hex_ip(value: str) -> str | None:
    """``/proc/net/route``'s little-endian hex IPv4."""
    if not re.fullmatch(r"[0-9A-Fa-f]{8}", value):
        return None
    raw = bytes.fromhex(value)[::-1]
    return str(ipaddress.IPv4Address(raw))


def _routes(lines: Sequence[str]) -> list[tuple[str, str, str, str, str]] | None:
    """``(iface, destination, gateway, flags, mask)`` rows; None when the table is unreadable."""
    if not lines or not lines[0].split() or lines[0].split()[0] != "Iface":
        return None
    rows = []
    for line in lines[1:]:
        cols = line.split()
        if not cols:
            continue
        if len(cols) < 8:
            return None
        dest, gw, mask = _hex_ip(cols[1]), _hex_ip(cols[2]), _hex_ip(cols[7])
        if dest is None or gw is None or mask is None:
            return None
        rows.append((cols[0], dest, gw, cols[3], mask))
    return rows


def _listeners(lines: Sequence[str]) -> set[tuple[str, int, str]] | None:
    """LISTEN rows of ``/proc/net/tcp`` and ``tcp6`` as ``(local address hex, port, inode)``."""
    out: set[tuple[str, int, str]] = set()
    for line in lines:
        cols = line.split()
        if not cols or cols[0] == "sl":
            continue
        if len(cols) < 10 or ":" not in cols[1]:
            return None
        address, _, port = cols[1].partition(":")
        if cols[3] == "0A":
            try:
                out.add((address.upper(), int(port, 16), cols[9]))
            except ValueError:
                return None
    return out


def _content(lines: Sequence[str]) -> list[str]:
    return [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]


ANY_IPV4: Final = "0.0.0.0"  # noqa: S104 - a route value read from /proc/net/route, never a bind address
WILDCARD_HEX: Final = frozenset({"00000000", "00000000000000000000000000000000"})
RESOLVER_HEX: Final = "0B00007F"
"""``127.0.0.11`` as ``/proc/net/tcp`` prints it (Docker's embedded resolver)."""
HOSTS_ADDRESSES: Final = frozenset({"127.0.0.1", "::1", "fe00::", "fe00::0", "ff00::", "ff00::0", "ff02::1", "ff02::2"})


@dataclass(frozen=True, slots=True)
class _View:
    holder: Mapping[str, list[str]]
    main: Mapping[str, list[str]]
    facts: NetworkFacts
    network: ipaddress.IPv4Network | None
    gateway: str
    eth0: ipaddress.IPv4Interface | None


def _network_and_gateway(facts: NetworkFacts) -> tuple[ipaddress.IPv4Network | None, str]:
    try:
        network = ipaddress.IPv4Network(facts.subnet or "", strict=True)
        gateway = ipaddress.IPv4Address(facts.gateway or "")
    except ValueError:
        return None, ""
    return (network, str(gateway)) if gateway in network else (None, "")


def _eth0(lines: Sequence[str], network: ipaddress.IPv4Network | None) -> tuple[ipaddress.IPv4Interface | None, bool]:
    """eth0's address inside ``network``, and whether any other IPv4 address is configured."""
    eth0: ipaddress.IPv4Interface | None = None
    other = False
    for line in lines:
        cols = line.split()
        if "inet" not in cols or cols.index("inet") + 1 >= len(cols) or len(cols) < 2:
            continue
        name, cidr = cols[1].rstrip(":"), cols[cols.index("inet") + 1]
        try:
            iface = ipaddress.IPv4Interface(cidr)
        except ValueError:
            other = True
            continue
        if name == "lo" and str(iface) == "127.0.0.1/8":
            continue
        if name == "eth0" and eth0 is None and network is not None and iface.network == network:
            eth0 = iface
            continue
        other = True
    return eth0, other


def _route_ok(v: _View) -> bool:
    routes = _routes(v.holder.get("route", []))
    if routes is None or v.network is None or v.holder.get("route") != v.main.get("route"):
        return False
    expected = {
        ("eth0", ANY_IPV4, v.gateway, ANY_IPV4),
        ("eth0", str(v.network.network_address), ANY_IPV4, str(v.network.netmask)),
    }
    ipv4 = {(r[0], r[1], r[2], r[4]) for r in routes} == expected and len(routes) == len(expected)
    return ipv4 and _ipv6_routes_ok(v)


LOOPBACK_V6: Final = "0" * 31 + "1"


def _ipv6_addresses_ok(v: _View) -> bool:
    """Only ``::1`` on ``lo`` in ``/proc/net/if_inet6`` (or no IPv6 at all), the same file in main."""
    rows = [line.split() for line in v.holder.get("inet6", []) if line.strip()]
    only_loopback = all(len(r) == 6 and r[0].lower() == LOOPBACK_V6 and r[5] == "lo" for r in rows)
    return "inet6" in v.holder and only_loopback and v.main.get("inet6") == v.holder.get("inet6")


def _ipv6_routes_ok(v: _View) -> bool:
    """No IPv6 route on any device but ``lo`` (``/proc/net/ipv6_route`` and ``ip -6 route``), the same in main."""
    rows = [line.split() for line in v.holder.get("route6", []) if line.strip()]
    table = all(len(r) == 10 and r[9] == "lo" for r in rows)
    shown = [line.split() for line in v.holder.get("iproute6", []) if line.strip()]
    listed = all(_follows(words, ("dev", "lo")) for words in shown)
    present = "route6" in v.holder and "iproute6" in v.holder
    return present and table and listed and v.main.get("route6") == v.holder.get("route6")


def _routeget_ok(v: _View) -> bool:
    words = " ".join(v.holder.get("routeget", [])).split()
    ip = str(v.eth0.ip) if v.eth0 is not None else ""
    pairs = (("via", v.gateway), ("dev", "eth0"), ("src", ip))
    return bool(ip and v.gateway) and all(_follows(words, pair) for pair in pairs)


def _hostname_ok(v: _View) -> bool:
    hostname = _content(v.holder.get("hostname", []))
    return hostname == [v.facts.holder_id[:12]] and _content(v.main.get("hostname", [])) == hostname


def _hosts_ok(v: _View) -> bool:
    hosts = _content(v.holder.get("hosts", []))
    ip = str(v.eth0.ip) if v.eth0 is not None else ""
    hostname = _content(v.holder.get("hostname", []))[:1]
    mapped = bool(ip and hostname) and any(line.split()[:2] == [ip, *hostname] for line in hosts)
    known = all(line.split()[0] in HOSTS_ADDRESSES | {ip} for line in hosts)
    return mapped and known and v.main.get("hosts") == v.holder.get("hosts")


def _resolv_ok(v: _View) -> bool:
    resolv = _content(v.holder.get("resolv", []))
    names = [line for line in resolv if line.startswith("nameserver")]
    options = " ".join(line for line in resolv if line.startswith("options")).split()
    unknown = [line for line in resolv if not line.startswith(("nameserver", "options", "search"))]
    same = v.main.get("resolv") == v.holder.get("resolv")
    return names == ["nameserver 127.0.0.11"] and "ndots:0" in options and not unknown and same


def _listeners_ok(v: _View) -> bool:
    held, seen = _listeners(v.holder.get("tcp", [])), _listeners(v.main.get("tcp", []))
    if held is None or seen is None or held != seen:
        return False
    gost = [s for s in held if s[0] in WILDCARD_HEX and s[1] == GOST_PORT]
    dns = [s for s in held if s[0] == RESOLVER_HEX]
    return len(gost) == 1 and len(dns) == 1 and len(held) == 2


def _ruleset_ok(v: _View) -> bool:
    rules = "\n".join(v.holder.get("nft", []))
    needed = (
        f"table inet {HARBOR_TABLE}",
        f"table inet {OBSERVE_TABLE}",
        f"table inet {SEAL_TABLE}",
        f"redirect to :{GOST_PORT}",
        "fib daddr type local",
        "reject",
        "hook postrouting",
        'oifname "lo" accept',
    )
    seal = any(line.strip() == "drop" for line in v.holder.get("nft", []))
    return all(fragment in rules for fragment in needed) and rules.count("hook output") >= 4 and seal and _observe_ok(v)


def _observe_ok(v: _View) -> bool:
    """``boundary_observe``'s counting rules exist, as the holder lists them, and DNS is counted before the
    local return (the embedded resolver on any port, then port 53 anywhere); the others after it."""
    lines = [line.strip() for line in v.holder.get("nft", [])]
    try:
        start = lines.index(f"table inet {OBSERVE_TABLE} {{")
    except ValueError:
        return False
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("table ")), len(lines))
    block = lines[start:end]

    def first(*fragments: str) -> int:
        return next((i for i, line in enumerate(block) if all(f in line for f in fragments)), -1)

    resolver = first("ip daddr 127.0.0.11", 'counter name "dns_packets"')
    port = first("dport 53", 'counter name "dns_packets"')
    local = first("fib daddr type local return")
    after = [first(f'counter name "{name}"') for name in ("nonlocal_tcp", "nonlocal_udp", "nonlocal_icmp")]
    proxied = first("dport 12345", 'counter name "proxied_tcp"')
    ordered = 0 <= resolver < local and 0 <= port < local and all(i > local for i in after)
    return ordered and proxied >= 0


def _namespaces_ok(v: _View) -> bool:
    main_procs = {line.strip() for line in v.main.get("procs", []) if line.strip()}
    holder_procs = {line.strip() for line in v.holder.get("procs", []) if line.strip()}
    shared = v.facts.main_network_mode == f"container:{v.facts.holder_id}"
    private_pid = v.facts.main_pid_mode in ("", None) and "gost" in holder_procs and "gost" not in main_procs
    return shared and private_pid and v.facts.main_cap_add == () and bool(main_procs)


def verify_profile(holder_text: str, main_text: str, facts: NetworkFacts) -> tuple[bool, tuple[str, ...]]:
    """Whether the reproduced environment matches :data:`HARBOR_PROFILE`, and every element that did not.

    True only when every element matched. Comment lines of ``/etc/hosts`` and ``/etc/resolv.conf``,
    MAC addresses, the hostname's value, the subnet's value and the resolver's ephemeral port are
    accounted for (they differ between any two Harbor runs too); everything else must match.
    """
    network, gateway = _network_and_gateway(facts)
    holder = sections(holder_text)
    eth0, other = _eth0(holder.get("addr", []), network)
    view = _View(holder, sections(main_text), facts, network, gateway, eth0)
    links = {line.strip() for line in holder.get("links", []) if line.strip()}
    known_links = {"lo", "eth0"} <= links and not links - {"lo", "eth0"} - FALLBACK_DEVICES
    checks: dict[TopologyElement, bool] = {
        "route": _route_ok(view),
        "routeget": _routeget_ok(view),
        "addresses": eth0 is not None and not other and _ipv6_addresses_ok(view),
        "interfaces": known_links and facts.internal and network is not None,
        "hostname": _hostname_ok(view),
        "hosts": _hosts_ok(view),
        "resolv": _resolv_ok(view),
        "listeners": _listeners_ok(view),
        "ruleset": _ruleset_ok(view),
        "namespaces": _namespaces_ok(view),
    }
    bad = tuple(name for name in TOPOLOGY_ELEMENTS if checks.get(name) is not True)  # a missing check fails
    return not bad, bad


def _follows(words: Sequence[str], pair: tuple[str, str]) -> bool:
    return any(words[i] == pair[0] and words[i + 1] == pair[1] for i in range(len(words) - 1))


def default_route(holder_text: str, gateway: str | None) -> bool | None:
    """Whether the holder's ``/proc/net/route`` has a default route via ``gateway`` (None: unreadable)."""
    routes = _routes(sections(holder_text).get("route", []))
    if routes is None or gateway is None:
        return None
    return any(r[1] == ANY_IPV4 and r[4] == ANY_IPV4 and r[2] == gateway for r in routes)


def network_facts(network: Any, holder: Any, main: Any) -> NetworkFacts | None:
    """:class:`NetworkFacts` from ``docker network inspect`` and ``docker inspect`` JSON; None if unparsable."""
    net = network[0] if isinstance(network, list) and len(network) == 1 else None
    held = holder[0] if isinstance(holder, list) and len(holder) == 1 else None
    ran = main[0] if isinstance(main, list) and len(main) == 1 else None
    if not (isinstance(net, dict) and isinstance(held, dict) and isinstance(ran, dict)):
        return None
    ipam = net.get("IPAM")
    configs = ipam.get("Config") if isinstance(ipam, dict) else None
    first = configs[0] if isinstance(configs, list) and len(configs) == 1 else None
    config: dict[str, Any] = first if isinstance(first, dict) else {}
    raw_host = ran.get("HostConfig")
    host: dict[str, Any] = raw_host if isinstance(raw_host, dict) else {}
    holder_id = held.get("Id")
    if not isinstance(holder_id, str) or not re.fullmatch(r"[0-9a-f]{64}", holder_id):
        return None
    caps = host.get("CapAdd")
    cap_add = tuple(caps) if isinstance(caps, list) and all(isinstance(c, str) for c in caps) else None
    if caps is None:
        cap_add = ()
    subnet, gateway = config.get("Subnet"), config.get("Gateway")
    mode, pid = host.get("NetworkMode"), host.get("PidMode")
    return NetworkFacts(
        internal=net.get("Internal") is True,
        subnet=subnet if isinstance(subnet, str) else None,
        gateway=gateway if isinstance(gateway, str) else None,
        holder_id=holder_id,
        main_network_mode=mode if isinstance(mode, str) else None,
        main_pid_mode=pid if isinstance(pid, str) else None,
        main_cap_add=cap_add,
    )

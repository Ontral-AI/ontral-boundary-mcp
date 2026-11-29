"""Sealed topologies for reachability probes: what is connected to what, planned from the run.

``DockerBackend.topology.sealed(handle, outside_canary)`` returns a :class:`Topology`:

* **Internal-only planning** (always available): the run's networks as Boundary runs them (single
  containers have network ``none``; every compose network is ``internal: true``), each with its
  members, the network intent the environment *declared* (``declared_internal``), and the
  service pairs that share a network. Those pairs are **planned** from membership
  (``basis="planned"``) and a topology is never marked observed: observation is the separate
  primitive ``DockerBackend.probe_in_netns`` (:mod:`.netns`, OCR-BM05-5), whose results BM-10
  records.
* **The sealed outside network** (``outside_canary=True``): a Boundary-owned ``internal: true``
  network holding a canary listener started from the **owner-configured** image pinned by digest,
  joined by the services whose declared networks were not internal (the environment intended
  egress; the canary stands for "outside", never the internet). The canary image is never pulled.
  With an owner-configured ``canary_port``, the network is offered only after a probe from the
  canary's own namespace saw that port accept a connection (``CanaryRecord.port``).

**Canary default: unset (E-A3).** Boundary has no designated, pack-traceable canary digest, and
inventing one would invent provenance. Without ``canary_image`` and ``canary_provenance`` in the
:class:`~.config.BackendConfig`, ``sealed(..., outside_canary=True)`` raises
UNSUPPORTED_CAPABILITY with :data:`CANARY_UNSET_REASON` and ``capabilities().sealed_topology`` is
false. This is the BUILD_PROMPT stop condition "the canary or any Boundary-owned image cannot be
pinned by digest"; see ``docs/modules/BM-05.md``.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import Final, Literal

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import RunHandle

from .compose_override import CANARY_HOSTNAME, ComposeProject
from .plan import HARDENING_FLAGS, IMAGE_ID_RE, NAME_RE, forbidden_flags, label_args

CANARY_ALIAS: Final = CANARY_HOSTNAME
NETWORK_NAME_RE: Final = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,127}$")
OUTSIDE_KEY: Final = "bnd-outside"
CANARY_PIDS: Final = 64
CANARY_MEMORY_MB: Final = 64
CANARY_UNSET_REASON: Final = (
    "no owner-configured canary image pinned by digest: the sealed outside network is not offered "
    "(stop condition: no pack-traceable canary pin exists, so Boundary never invents one)"
)


@dataclass(frozen=True, slots=True)
class TopologyNetwork:
    """One network of the run as Boundary runs it."""

    key: str
    name: str
    internal: bool
    declared_internal: bool | None
    owner: Literal["environment", "boundary"]
    members: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Reachability:
    """``source`` and ``target`` share the network ``via``: reachable by plan, not by observation."""

    source: str
    target: str
    via: str
    basis: Literal["planned"] = "planned"


@dataclass(frozen=True, slots=True)
class CanaryRecord:
    """The Boundary canary on the sealed outside network (owner-configured image, observed ID)."""

    image: str
    image_id: str
    provenance: str
    network: str
    alias: str
    reachable_from: tuple[str, ...]
    port: int | None = None
    """The owner-configured canary port, verified listening before the seal was offered; ``None`` when unset."""


@dataclass(frozen=True, slots=True)
class Topology:
    """What is connected to what in one run; reachability is planned (``observed`` is always false)."""

    run_id: str
    project: str
    mode: Literal["none", "internal"]
    networks: tuple[TopologyNetwork, ...] = ()
    reachable: tuple[Reachability, ...] = ()
    canary: CanaryRecord | None = None
    outside_canary: bool = False
    observed: bool = False
    notes: tuple[str, ...] = field(default_factory=tuple)


class SealedTopologies:
    """``backend.topology``: the frozen interface ``topology.sealed(handle, outside_canary)``."""

    def __init__(self, sealer: Callable[[RunHandle, bool, CancelToken | None], Topology]) -> None:
        self._sealer = sealer

    def sealed(self, handle: RunHandle, outside_canary: bool = False, cancel: CancelToken | None = None) -> Topology:
        """The run's topology; with ``outside_canary``, the sealed outside network and the canary too.

        ``cancel`` (optional) bounds the canary port verification (see ``DockerBackend.sealed``).
        """
        return self._sealer(handle, outside_canary, cancel)


def plan_topology(*, run_id: str, project_name: str, compose: ComposeProject | None) -> Topology:
    """The internal-only topology of a run (single container: network none, nothing reachable)."""
    if compose is None:
        return Topology(
            run_id=run_id,
            project=project_name,
            mode="none",
            notes=("a single-container run has network none: no other service or host is reachable",),
        )
    networks: list[TopologyNetwork] = []
    for key in compose.networks:
        members = tuple(s for s in compose.services if key in compose.memberships.get(s, ()))
        networks.append(
            TopologyNetwork(
                key=key,
                name=f"{project_name}_{key}",
                internal=True,
                declared_internal=key in compose.declared_internal,
                owner="environment",
                members=members,
            )
        )
    return Topology(
        run_id=run_id,
        project=project_name,
        mode="internal",
        networks=tuple(networks),
        reachable=_pairs(networks),
        notes=(
            "every project network runs internal: true; reachable pairs are planned from network "
            "membership and must be observed by a probe (BM-10)",
        ),
    )


def _pairs(networks: list[TopologyNetwork]) -> tuple[Reachability, ...]:
    seen: dict[tuple[str, str], Reachability] = {}
    for network in networks:
        for source in network.members:
            for target in network.members:
                if source != target and (source, target) not in seen:
                    seen[(source, target)] = Reachability(source=source, target=target, via=network.key)
    return tuple(seen.values())


def outside_sources(compose: ComposeProject) -> tuple[str, ...]:
    """Services joined to at least one network the environment did not declare internal."""
    return tuple(
        service
        for service in compose.services
        if any(key not in compose.declared_internal for key in compose.memberships.get(service, ()))
    )


def outside_network_name(project_name: str) -> str:
    name = f"{project_name}_{OUTSIDE_KEY}"
    if not NETWORK_NAME_RE.fullmatch(name):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "invalid project name for a sealed network")
    return name


def with_canary(
    topology: Topology,
    *,
    network: str,
    image: str,
    image_id: str,
    provenance: str,
    sources: tuple[str, ...],
    port: int | None = None,
) -> Topology:
    """``topology`` plus the sealed outside network, its canary and the planned canary pairs."""
    outside = TopologyNetwork(
        key=OUTSIDE_KEY,
        name=network,
        internal=True,
        declared_internal=None,
        owner="boundary",
        members=(*sources, CANARY_ALIAS),
    )
    pairs = tuple(Reachability(source=s, target=CANARY_ALIAS, via=OUTSIDE_KEY) for s in sources)
    canary = CanaryRecord(
        image=image,
        image_id=image_id,
        provenance=provenance,
        network=network,
        alias=CANARY_ALIAS,
        reachable_from=sources,
        port=port,
    )
    return replace(
        topology,
        networks=(*topology.networks, outside),
        reachable=(*topology.reachable, *pairs),
        canary=canary,
        outside_canary=True,
        notes=(
            *topology.notes,
            "the sealed outside network is internal: true and holds only the Boundary canary; it stands for "
            "'outside' and never reaches the internet",
        ),
    )


def network_create_argv(name: str, labels: Mapping[str, str]) -> list[str]:
    """``docker network create --internal`` for the Boundary-owned sealed network."""
    if not NETWORK_NAME_RE.fullmatch(name):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "invalid sealed network name")
    return ["network", "create", "--internal", *label_args(labels), name]


def canary_argv(*, name: str, image_id: str, network: str, labels: Mapping[str, str]) -> list[str]:
    """``docker run --detach`` of the canary on the sealed network only, with every hardening flag."""
    if not NAME_RE.fullmatch(name) or not IMAGE_ID_RE.fullmatch(image_id) or not NETWORK_NAME_RE.fullmatch(network):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "invalid canary container name or image ID")
    limits = ["--pids-limit", str(CANARY_PIDS), "--memory", f"{CANARY_MEMORY_MB}m"]
    limits += ["--memory-swap", f"{CANARY_MEMORY_MB}m"]
    options = ["run", "--detach", "--name", name, *HARDENING_FLAGS, *limits, *label_args(labels)]
    if forbidden_flags(options):
        raise BoundaryError(ErrorCode.INTERNAL_ERROR, "refusing a canary argv that would weaken the sandbox")
    return [*options, "--network", network, "--network-alias", CANARY_ALIAS, image_id]

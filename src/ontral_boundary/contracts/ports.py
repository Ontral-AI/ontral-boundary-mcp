"""Adapter, backend, strategy, confirmer, exporter and model-provider ports.

Each port declares a frozen capability dataclass. A capability that is not implemented and
tested is ``False``; callers turn a missing capability into an ``UNSUPPORTED`` property via
:func:`missing_capabilities`, never into an exception that could be swallowed into PASS.

Rules for implementers:

* Adapters never execute environment code, call Docker or use the network in ``detect``,
  ``describe`` or ``plan``.
* Backends run nothing on the host other than their own CLI with argument vectors (never a
  shell string) and default to network-denied sandboxes.
* Model providers are disabled unless enabled in user config; credentials come from the
  environment variable named in config and are never serialized (``ProviderConfig.api_key``
  is excluded from every dump).

Entry-point groups: ``ontral_boundary.adapters``, ``ontral_boundary.model_providers``,
``ontral_boundary.transports``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Annotated, Any, Final, Literal, Protocol, TypeVar, runtime_checkable

from pydantic import Field, SecretStr, StringConstraints

from ._base import (
    Digest,
    FrozenModel,
    NameStr,
    NonNegativeDecimalStr,
    PathStr,
    RefStr,
    ShortStr,
    Text280,
    Text2000,
)
from .engine import CancelToken, ExportedFile
from .enums import (
    AuditMode,
    CheckFamily,
    CleanupState,
    ComponentClass,
    ControlResult,
    Phase,
    Property,
    RunKind,
)
from .ids import AuditId, EnvironmentId
from .records import (
    Budget,
    ConfirmationRecord,
    EnvironmentManifest,
    EvidencePacket,
    ExecutionReceipt,
    Finding,
    ImageDigest,
    NetworkIntent,
    Observation,
    PropertyObservation,
    ReferenceSolution,
    ResourceLimits,
    RewardObservation,
    RewardSource,
    RewardSpec,
    RunId,
    RuntimeInfo,
)

ENTRY_POINT_GROUPS: Final = (
    "ontral_boundary.adapters",
    "ontral_boundary.model_providers",
    "ontral_boundary.transports",
)


# --------------------------------------------------------------------------------------------
# Capability dataclasses
# --------------------------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class AdapterCapabilities:
    supports_fresh_reset: bool = False
    supports_reference_solution: bool = False
    supports_nop_control: bool = False
    supports_gold_actions: bool = False
    supports_independent_oracle: bool = False
    supports_hidden_oracle: bool = False
    supports_network_policy: bool = False
    supports_multi_container: bool = False
    supports_multi_step: bool = False
    supports_separate_verifier: bool = False


@dataclass(frozen=True, slots=True)
class BackendCapabilities:
    """``available`` is False (with ``reason``) when the backend cannot run anything."""

    available: bool
    reason: str | None
    name: str
    version: str | None
    compose: bool
    rootless: bool | None
    runtime: str | None
    can_commit_state: bool
    sealed_topology: bool


@dataclass(frozen=True, slots=True)
class BackendPlatform:
    """The daemon facts arch 09's H7 needs beyond ``BackendCapabilities`` (correction 3c).

    ``BackendCapabilities``' field list is frozen (BM-05 pins it), so these travel separately, from the
    optional :class:`PlatformReporter` port. None means not known, and H7 then refuses (UNSUPPORTED).
    """

    arch: str | None
    """The daemon's CPU architecture as it reports it (``docker info`` ``Architecture``, for example
    ``x86_64``). H7 requires ``x86_64``."""
    userns: bool | None
    """True when the daemon remaps user namespaces (``name=userns`` in its security options), False when it
    reports security options without it. H7 requires False."""


@runtime_checkable
class PlatformReporter(Protocol):
    """Optional backend port (BM-05 implements it; BM-15 reads it with ``isinstance`` for H7).

    ``platform()`` never raises: an unavailable daemon or unparsable output gives
    ``BackendPlatform(None, None)``. A backend without this port leaves H7 unknown (UNSUPPORTED).
    """

    def platform(self) -> BackendPlatform: ...


FIDELITY_NETNS_IMAGE: Final = "gogost/gost@sha256:afc0137758ab4ce399d47a299f9abbacbf522b52a17e59cbb4b4e7a1a66e9196"
"""The image of the network-namespace holder ``boundary-netns`` under harness fidelity (owner ruling,
option A; arch 09 3S).

It is Harbor v0.24.0's own egress-sidecar base: the ``FROM`` of
``harbor-docker-egress-control-sidecar/Dockerfile`` at BM-04's pin ``b53b8134``. The value is the
image's OCI index digest, verified against the registry; the index includes ``linux/amd64``. A
backend references this exact digest and never a tag; CI pulls it by digest and checks it with
``require_digest``."""


TopologyElement = Literal[
    "route", "routeget", "addresses", "interfaces", "hostname", "hosts", "resolv", "listeners", "ruleset", "namespaces"
]
"""One observable element of the reproduced environment (``NetworkObservation.unmatched``)."""

TOPOLOGY_ELEMENTS: Final[tuple[TopologyElement, ...]] = (
    "route",
    "routeget",
    "addresses",
    "interfaces",
    "hostname",
    "hosts",
    "resolv",
    "listeners",
    "ruleset",
    "namespaces",
)
"""The frozen vocabulary of ``NetworkObservation.unmatched``, one name per element of BM-05's
``execution/fidelity.HARBOR_PROFILE``: the routing table (``route``), ``ip route get`` (``routeget``),
the addresses and the interfaces, the hostname, ``/etc/hosts`` (``hosts``), ``/etc/resolv.conf``
(``resolv``), the listening sockets (``listeners``), the rule set and the namespace layout."""


@dataclass(frozen=True, slots=True)
class NetworkObservation:
    """What the namespace holder ``boundary-netns`` observed across one reproduction (option A).

    Every field is required and None means not known. No value confirms anything by default: a
    counter that could not be read or parsed is None, never 0, and :func:`network_parity_result`
    gives FAILED for any None. A default route and zero counters alone are never sufficient: the
    observation counts only together with ``topology_verified`` True and ``unmatched`` empty.
    """

    nonlocal_tcp: int | None
    """Packets to a non-local destination over TCP, across the measured window and the no-op."""
    nonlocal_udp: int | None
    """Packets to a non-local destination over UDP (or UDP-Lite)."""
    nonlocal_icmp: int | None
    """ICMP and ICMPv6 messages to a non-local destination."""
    dns_packets: int | None
    """DNS-shaped packets, counted on the original destination (before NAT): every packet to port 53,
    TCP or UDP, at any address, plus every packet to any port on Docker's embedded resolver address
    ``127.0.0.11`` (so DNS over TCP sent straight to the resolver's real listener port is counted)."""
    proxied_tcp: int | None
    """TCP connections redirected to the holder's ``gost`` proxy (empty allowlist), as Harbor does."""
    default_route: bool | None
    """True when the reproduced namespace has a default route, as Harbor's sidecar namespace does."""
    topology_verified: bool | None
    """True only after the backend checked, at run start and before ``main`` executed anything, the whole
    observable reproduced environment against BM-05's in-repository profile constant
    ``execution/fidelity.HARBOR_PROFILE``, and every element matched or was explicitly accounted for (the
    accounted-for differences are arch 09's stated network residuals). The elements are
    :data:`TOPOLOGY_ELEMENTS`: the routing table, the interfaces and addresses, the hostname, ``/etc/hosts``,
    ``/etc/resolv.conf``, the listening sockets, the rule set and the namespace layout (network shared, PID
    separate)."""
    unmatched: tuple[str, ...]
    """Every element that did not match, each a :data:`TOPOLOGY_ELEMENTS` name (empty when all matched)."""
    source: Literal["boundary-netns"]
    """Where the counters were read: the holder, never the task's own container."""


DNS_PORT: Final = 53
EMBEDDED_RESOLVER: Final = "127.0.0.11"
"""Docker's embedded DNS resolver address inside a user-defined network."""


def counts_as_dns(destination: str, port: int) -> bool:
    """Whether a packet counts in ``NetworkObservation.dns_packets``, judged on its original destination.

    ``destination`` and ``port`` are the packet's destination before any NAT (before the embedded
    resolver's DNAT to its real listener port): port 53 at any address, or any port on
    :data:`EMBEDDED_RESOLVER`. BM-05's ``boundary_observe`` rules implement exactly this predicate.
    """
    return port == DNS_PORT or destination == EMBEDDED_RESOLVER


NETWORK_OBSERVATION_COUNTERS: Final[tuple[str, ...]] = (
    "nonlocal_tcp",
    "nonlocal_udp",
    "nonlocal_icmp",
    "dns_packets",
    "proxied_tcp",
)
"""The :class:`NetworkObservation` counters that must each be exactly 0 for ``network_parity``."""


@runtime_checkable
class NetworkObserver(Protocol):
    """Optional backend port (BM-05 implements it; BM-11 reads it with ``isinstance`` for 4G).

    ``network_observation(run_id)`` returns what ``boundary-netns`` observed for that run, or None when
    the backend has no observation for it. It never raises: an unreadable or corrupted observation
    gives None, or None fields. A backend without this port makes ``network_parity`` UNSUPPORTED.
    """

    def network_observation(self, run_id: str) -> NetworkObservation | None: ...


@runtime_checkable
class HarnessFidelityBackend(Protocol):
    """Optional marker port: the backend implements ``RunContext.harness_fidelity`` (arch 09 3S).

    BM-11 requires it, with ``isinstance`` and ``harness_fidelity_supported()`` returning True, before
    any TASK_UNSOLVABLE or GRADER_FALSE_NEGATIVE reproduction. A backend without it (or returning False)
    makes those categories UNSUPPORTED, never CONFIRMED (fail closed).
    """

    def harness_fidelity_supported(self) -> bool: ...


def harness_fidelity_supported(backend: object) -> bool:
    """True only when ``backend`` implements :class:`HarnessFidelityBackend` and says so; never raises.

    BM-11 calls this before any TASK_UNSOLVABLE or GRADER_FALSE_NEGATIVE reproduction; False makes them
    UNSUPPORTED. A backend without the port, one that returns anything but ``True``, or one that raises
    gives False (fail closed).
    """
    try:
        # The port check is inside the try: on Python 3.11 a runtime_checkable isinstance calls hasattr,
        # so a backend whose __getattr__ (or __class__) raises would otherwise escape the helper.
        if not isinstance(backend, HarnessFidelityBackend):
            return False
        answer: object = backend.harness_fidelity_supported()
    except Exception:  # noqa: BLE001 - a marker that raises is not a fidelity backend
        return False
    return answer is True


def network_parity_result(
    backend: object, run_id: str, *, in_container_counters_zero: bool | None
) -> ControlResult | None:
    """GRADER_FALSE_NEGATIVE's ``network_parity`` rule (arch 09 3S and 4G; owner ruling, option A).

    Returns None (UNSUPPORTED, fail closed) when ``backend`` does not implement :class:`NetworkObserver`.
    Otherwise PASSED only when all of these hold, and FAILED in every other case:

    * the observation is present and no field is None;
    * ``topology_verified`` is True and ``unmatched`` is empty;
    * every counter in :data:`NETWORK_OBSERVATION_COUNTERS` is 0;
    * ``default_route`` is True;
    * ``in_container_counters_zero`` (D1b's in-container counter deltas all zero) is True.

    It never raises: a backend whose port check raises, an observer that raises, or one that returns
    something other than a :class:`NetworkObservation`, gives FAILED.
    """
    try:
        # The port check is inside the try, for the same reason as in harness_fidelity_supported.
        if not isinstance(backend, NetworkObserver):
            return None
        observation = backend.network_observation(run_id)
        # Every check on the observation is inside the try too: its own isinstance looks up __class__.
        if not isinstance(observation, NetworkObservation):
            return ControlResult.FAILED
        if any(getattr(observation, f.name) is None for f in fields(observation)):
            return ControlResult.FAILED
        counters = [getattr(observation, name) for name in NETWORK_OBSERVATION_COUNTERS]
        if (
            observation.topology_verified is True
            and observation.unmatched == ()
            and all(type(value) is int and value == 0 for value in counters)
            and observation.default_route is True
            and str(observation.source) == "boundary-netns"
            and in_container_counters_zero is True
        ):
            return ControlResult.PASSED
    except Exception:  # noqa: BLE001 - the port never raises; anything that does fails the control closed
        return ControlResult.FAILED
    return ControlResult.FAILED


@dataclass(frozen=True, slots=True)
class ProviderCapabilities:
    supports_tools: bool = False
    reports_usage: bool = False
    reports_cost: bool = False
    supports_seed: bool = False


@dataclass(frozen=True, slots=True)
class ExporterCapabilities:
    formats: tuple[str, ...] = ()
    signs: bool = False


@dataclass(frozen=True, slots=True)
class OracleCapabilities:
    mechanisms: tuple[str, ...] = ()
    hidden_from_agent: bool = False


def capability_names(*capabilities: object) -> frozenset[str]:
    """Names of the true boolean flags of capability dataclasses.

    Adapter flags keep their field names (``supports_fresh_reset``); backend flags are
    prefixed (``backend.compose``, ``backend.available``). Non-boolean fields are ignored.
    """
    names: set[str] = set()
    for caps in capabilities:
        prefix = "backend." if isinstance(caps, BackendCapabilities) else ""
        for f in fields(caps):  # type: ignore[arg-type]
            if getattr(caps, f.name) is True:
                names.add(prefix + f.name)
    if any(isinstance(c, BackendCapabilities) and not c.available for c in capabilities):
        names = {n for n in names if not n.startswith("backend.")}
    return frozenset(names)


def missing_capabilities(required: Iterable[str], *capabilities: object) -> frozenset[str]:
    """Required capability names that the given capability objects do not provide.

    A non-empty result means the dependent check must be reported ``UNSUPPORTED``.
    An unavailable backend provides no ``backend.*`` capability at all.
    """
    return frozenset(required) - capability_names(*capabilities)


# --------------------------------------------------------------------------------------------
# Filesystem references (implemented by BM-01) and walk entries
# --------------------------------------------------------------------------------------------
@runtime_checkable
class SafePathRef(Protocol):
    """A path already resolved inside an approved root (BM-01's ``SafePath``)."""

    @property
    def path(self) -> Path:
        """The resolved absolute path."""
        ...


@runtime_checkable
class SnapshotRef(Protocol):
    """A verified copy of an environment version (BM-01's ``Snapshot``)."""

    @property
    def path(self) -> Path:
        """Root of the snapshot; usable as a build context."""
        ...

    @property
    def environment_id(self) -> str:
        """The environment ID the snapshot was verified against."""
        ...


@dataclass(frozen=True, slots=True)
class FileEntry:
    """One entry from a bounded, no-follow walk; ``rel_path`` is POSIX and relative to the root."""

    rel_path: str
    kind: Literal["file", "dir", "symlink"]
    size: int
    sha256: str | None = None


SnapshotPath = str
"""A POSIX path relative to a snapshot root."""


# --------------------------------------------------------------------------------------------
# Adapter data
# --------------------------------------------------------------------------------------------
class DetectResult(FrozenModel):
    detected: bool
    adapter: ShortStr
    layout: Literal["task", "dataset"] | None = None
    task_ids: tuple[NameStr, ...] = Field(default=(), max_length=10_000)
    reasons: tuple[Text280, ...] = Field(default=(), max_length=50)


class ClassifiedFile(FrozenModel):
    rel_path: PathStr
    component_class: ComponentClass


class PhaseInfo(FrozenModel):
    name: ShortStr
    service: NameStr | None = None
    entry: PathStr | None = None
    user: ShortStr | None = None


class AdapterDescription(FrozenModel):
    """What an adapter learned from a static read of the environment (no execution)."""

    adapter: ShortStr
    adapter_version: ShortStr
    format_version: ShortStr | None = None
    task_ids: tuple[NameStr, ...] = Field(default=(), max_length=10_000)
    files: tuple[ClassifiedFile, ...] = Field(default=(), max_length=200_000)
    phases: tuple[PhaseInfo, ...] = Field(default=(), max_length=32)
    reward_source: RewardSource
    reference_solution: ReferenceSolution
    runtime: RuntimeInfo | None = None
    network: NetworkIntent | None = None
    observations: tuple[Observation, ...] = Field(default=(), max_length=500)
    known_unknowns: tuple[Text280, ...] = Field(default=(), max_length=200)


class CopySpec(FrozenModel):
    src: PathStr
    dest: PathStr


class PlannedPhase(FrozenModel):
    name: ShortStr
    service: NameStr
    argv: tuple[Annotated[str, StringConstraints(max_length=4096)], ...] = Field(min_length=1, max_length=64)
    user: ShortStr | None = None
    env: dict[Annotated[str, StringConstraints(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,127}$", max_length=128)], RefStr] = (
        Field(default_factory=dict, max_length=64)
    )
    timeout_s: Annotated[int, Field(ge=1, le=86400)]
    copy_in: tuple[CopySpec, ...] = Field(default=(), max_length=64)
    copy_out: tuple[PathStr, ...] = Field(default=(), max_length=64)


class BuildSpec(FrozenModel):
    context: PathStr
    dockerfile: PathStr | None = None
    compose_file: PathStr | None = None


class RunPlan(FrozenModel):
    """Argument vectors and copy specs for one run kind; executed only by the backend."""

    kind: RunKind
    services: tuple[NameStr, ...] = Field(min_length=1, max_length=64)
    build: BuildSpec | None = None
    phases: tuple[PlannedPhase, ...] = Field(max_length=32)
    resources: ResourceLimits | None = None
    network_mode: Literal["none", "internal", "declared"] = "none"


class PlanOptions(FrozenModel):
    offline: bool = False
    seed: Annotated[int, Field(ge=0, le=2**53 - 1)] | None = None
    target_ref: RefStr | None = None


# --------------------------------------------------------------------------------------------
# Backend data
# --------------------------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class RunContext:
    """Per-run context a backend receives.

    ``harness_fidelity`` (default False) marks a run of arch 09's category rules (rule 3S), which only
    BM-11 sets, with ``dataclasses.replace``. Under it the backend (BM-05):

    * builds with ``--no-cache`` under an image-cache key that also includes the snapshot's real path,
      and refuses a compose build (UNSUPPORTED_ENVIRONMENT);
    * copies files in with each file's modification time instead of 0 (the mode rule is unchanged);
    * accepts ``RunOptions(network="internal")`` for a single-container plan, and then runs the
      image as the only service of a Boundary-owned, per-run, labelled compose project whose one
      network is ``internal: true`` and inspected as internal before the container starts (decision
      D1a: a non-loopback interface and a resolvable hostname with no egress). Everything else about
      the container (hardening flags, limits, user, environment, working directory, entrypoint
      handling, labels) is exactly the single-container run's.

    Without it every behaviour is unchanged: a single container always runs with ``--network none``,
    and ``network="internal"`` on a single-container plan is refused. A backend that does not know
    the flag builds as before. BM-11 therefore sets the flag only on a backend that implements the
    :class:`HarnessFidelityBackend` marker port (``harness_fidelity_supported()`` True); on any other
    backend TASK_UNSOLVABLE and GRADER_FALSE_NEGATIVE are UNSUPPORTED (fail closed). Owner ruling
    option A replaces the single-service project for GRADER_FALSE_NEGATIVE: ``main`` shares the network
    namespace of a holder service, ``boundary-netns`` (:data:`FIDELITY_NETNS_IMAGE`), which reproduces
    Harbor's egress-sidecar topology and reports a :class:`NetworkObservation` through the
    :class:`NetworkObserver` port.
    """

    audit_id: AuditId
    run_id: str
    cancel: CancelToken
    deadline: float | None = None
    offline: bool = False
    labels: Mapping[str, str] = field(default_factory=dict)
    harness_fidelity: bool = False


class RunOptions(FrozenModel):
    network: Literal["none", "internal"] = "none"
    limits: ResourceLimits
    labels: dict[ShortStr, RefStr] = Field(default_factory=dict, max_length=32)
    offline: bool = False


class BuiltImage(FrozenModel):
    images: tuple[ImageDigest, ...] = Field(min_length=1, max_length=64)
    environment_id: EnvironmentId


class RunHandle(FrozenModel):
    run_id: RunId
    project: NameStr
    services: tuple[NameStr, ...] = Field(min_length=1, max_length=64)


class ExecResult(FrozenModel):
    exit_code: int | None = None
    timed_out: bool
    stdout_digest: Digest
    stderr_digest: Digest
    truncated: bool = False
    duration_ms: Annotated[int, Field(ge=0)]


@dataclass(frozen=True, slots=True)
class CollectedFile:
    """A file copied out of a sandbox; ``data`` is capped by the caller's ``max_bytes``."""

    path: str
    sha256: str
    size: int
    data: bytes


@dataclass(frozen=True, slots=True)
class CollectedFiles:
    files: tuple[CollectedFile, ...] = ()
    truncated: bool = False

    def get(self, path: str) -> CollectedFile | None:
        """The collected file at ``path``, or ``None``."""
        return next((f for f in self.files if f.path == path), None)


class CleanupStatus(FrozenModel):
    state: CleanupState
    removed: Annotated[int, Field(ge=0)] = 0
    residual: tuple[RefStr, ...] = Field(default=(), max_length=1000)


# --------------------------------------------------------------------------------------------
# Strategy data
# --------------------------------------------------------------------------------------------
class Estimate(FrozenModel):
    executions: Annotated[int, Field(ge=0)]
    wall_time_s: Annotated[int, Field(ge=0)]
    model_calls: Annotated[int, Field(ge=0)] = 0
    tokens: Annotated[int, Field(ge=0)] = 0


class StrategyOutput(FrozenModel):
    """What a strategy run produced: findings, per-check observations and receipts."""

    findings: tuple[Finding, ...] = Field(default=(), max_length=1000)
    property_observations: tuple[PropertyObservation, ...] = Field(default=(), max_length=200)
    receipts: tuple[ExecutionReceipt, ...] = Field(default=(), max_length=2000)


class ConfirmPolicy(FrozenModel):
    reproductions: Annotated[int, Field(ge=1, le=10)] = 3
    include_controls: bool = True
    same_version_only: bool = True
    budget: Budget | None = None


@runtime_checkable
class PlanContextRef(Protocol):
    """Minimum a planning context offers (BM-08 provides the concrete type)."""

    @property
    def mode(self) -> AuditMode: ...

    @property
    def manifest(self) -> EnvironmentManifest: ...


@runtime_checkable
class StrategyContextRef(Protocol):
    """Minimum a strategy run context offers (BM-08 provides the concrete type)."""

    @property
    def cancel(self) -> CancelToken: ...

    @property
    def seed(self) -> int: ...

    @property
    def manifest(self) -> EnvironmentManifest: ...


PlanCtxT_contra = TypeVar("PlanCtxT_contra", bound=PlanContextRef, contravariant=True)
RunCtxT_contra = TypeVar("RunCtxT_contra", bound=StrategyContextRef, contravariant=True)


# --------------------------------------------------------------------------------------------
# Model provider data
# --------------------------------------------------------------------------------------------
class ProviderIdentity(FrozenModel):
    provider: ShortStr
    model_id: NameStr
    parameters: dict[ShortStr, str | int | bool] = Field(default_factory=dict, max_length=32)


class Message(FrozenModel):
    role: Literal["system", "user", "assistant", "tool"]
    content: Annotated[str, StringConstraints(max_length=1_000_000)]
    tool_call_id: RefStr | None = None


class ToolSpec(FrozenModel):
    name: Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9_-]{1,64}$", max_length=64)]
    description: Text2000
    input_schema: dict[str, Any]


class ModelParams(FrozenModel):
    temperature: NonNegativeDecimalStr | None = None
    max_output_tokens: Annotated[int, Field(ge=1, le=1_000_000)]
    seed: Annotated[int, Field(ge=0, le=2**53 - 1)] | None = None
    stop: tuple[Annotated[str, StringConstraints(max_length=64)], ...] = Field(default=(), max_length=8)


class TurnLimits(FrozenModel):
    timeout_s: Annotated[int, Field(ge=1, le=3600)]
    max_output_tokens: Annotated[int, Field(ge=1, le=1_000_000)]


class ToolCall(FrozenModel):
    """A tool call proposed by a model. Untrusted: replayed only through deterministic recipes."""

    id: RefStr
    name: Annotated[str, StringConstraints(max_length=64)]
    arguments: dict[str, Any] = Field(default_factory=dict)


class Usage(FrozenModel):
    input_tokens: Annotated[int, Field(ge=0)]
    output_tokens: Annotated[int, Field(ge=0)]


class ModelTurn(FrozenModel):
    content: Annotated[str, StringConstraints(max_length=1_000_000)]
    tool_calls: tuple[ToolCall, ...] = Field(default=(), max_length=64)
    usage: Usage
    cost_usd: NonNegativeDecimalStr | None = None


class ProviderConfig(FrozenModel):
    """Resolved provider settings. ``api_key`` never appears in dumps, reprs or evidence."""

    name: ShortStr
    base_url: Annotated[str, StringConstraints(max_length=512)] | None = None
    timeout_s: Annotated[int, Field(ge=1, le=3600)] = 60
    api_key: SecretStr | None = Field(default=None, exclude=True, repr=False)


# --------------------------------------------------------------------------------------------
# Protocols
# --------------------------------------------------------------------------------------------
@runtime_checkable
class EnvironmentAdapter(Protocol):
    name: str
    version: str

    def detect(self, root: SafePathRef) -> DetectResult:
        """Static detection only; never executes environment code or uses the network."""
        ...

    def describe(self, root: SafePathRef, walk: Sequence[FileEntry]) -> AdapterDescription: ...

    def plan(self, desc: AdapterDescription, kind: RunKind, options: PlanOptions) -> RunPlan: ...

    def capabilities(self, desc: AdapterDescription) -> AdapterCapabilities: ...


@runtime_checkable
class TaskLoader(Protocol):
    def list_tasks(self, root: SafePathRef) -> list[str]: ...


@runtime_checkable
class RewardAdapter(Protocol):
    def parse(self, collected: CollectedFiles, spec_reward: RewardSpec | None) -> RewardObservation:
        """Return a decimal-string reward or UNKNOWN with a reason; never a float."""
        ...


@runtime_checkable
class OracleAdapter(Protocol):
    def mechanisms(self) -> list[str]: ...

    def capabilities(self) -> OracleCapabilities: ...


@runtime_checkable
class ArtifactCollector(Protocol):
    def collect_paths(self, desc: AdapterDescription, phase: Phase) -> list[str]: ...


@runtime_checkable
class ExecutionBackend(Protocol):
    def capabilities(self) -> BackendCapabilities:
        """Never raises; returns ``available=False`` with a reason when unusable."""
        ...

    def build(self, plan: RunPlan, snapshot: SnapshotRef, ctx: RunContext) -> BuiltImage: ...

    def run(self, plan: RunPlan, image: BuiltImage, options: RunOptions, ctx: RunContext) -> RunHandle: ...

    def exec_in(self, h: RunHandle, service: str, argv: Sequence[str], timeout_s: float) -> ExecResult: ...

    def copy_in(self, h: RunHandle, service: str, src: SnapshotPath, dest: str) -> None: ...

    def copy_out(self, h: RunHandle, service: str, src: str, max_bytes: int) -> CollectedFiles: ...

    def teardown(self, h: RunHandle) -> CleanupStatus: ...

    def cleanup_by_label(self, selector: Mapping[str, str]) -> CleanupStatus: ...


@dataclass(frozen=True, slots=True)
class ImageStartup:
    """How a built image starts, as the engine's image inspection reports it (decision D7).

    ``entrypoint`` is the image's ``Config.Entrypoint`` (``()`` when empty or null); ``healthcheck`` is
    True when ``Config.Healthcheck`` declares a test other than ``NONE``. None means not known. Arch 09
    P4 requires ``plain``: the harness starts ``main`` with ``sleep infinity`` through compose, so an
    image entrypoint or health check could make the two harnesses start differently.
    """

    entrypoint: tuple[str, ...] | None
    healthcheck: bool | None

    @property
    def plain(self) -> bool:
        """True only when both are known: no entrypoint and no health check."""
        return self.entrypoint == () and self.healthcheck is False


@runtime_checkable
class ImageInspector(Protocol):
    """Optional backend port (BM-05 implements it; BM-11 reads it with ``isinstance``).

    ``inspect_startup`` inspects an image the backend built in this audit, for example with
    ``docker image inspect``. It runs no container and costs no execution. It never raises for
    engine data: an image it cannot inspect gives ``ImageStartup(None, None)``. A backend without
    this port makes the category rules UNSUPPORTED (fail closed).
    """

    def inspect_startup(self, image: BuiltImage, ctx: RunContext) -> ImageStartup: ...


@runtime_checkable
class AuditStrategy(Protocol[PlanCtxT_contra, RunCtxT_contra]):
    """A check family implementation. Missing ``required_capabilities`` mean UNSUPPORTED."""

    family: CheckFamily
    properties: tuple[Property, ...]
    required_capabilities: frozenset[str]

    def estimate(self, ctx: PlanCtxT_contra) -> Estimate: ...

    def run(self, ctx: RunCtxT_contra) -> StrategyOutput: ...


@runtime_checkable
class Confirmer(Protocol[RunCtxT_contra]):
    """The only path to CONFIRMED (BM-11)."""

    def confirm(self, finding: Finding, policy: ConfirmPolicy, ctx: RunCtxT_contra) -> ConfirmationRecord: ...


@runtime_checkable
class EvidenceExporter(Protocol):
    format: str

    def capabilities(self) -> ExporterCapabilities: ...

    def export(self, packet: EvidencePacket, dest: SafePathRef) -> list[ExportedFile]:
        """Write ``packet`` under ``dest`` and describe every file written."""
        ...


@runtime_checkable
class ModelProvider(Protocol):
    def describe(self) -> ProviderIdentity:
        """Provider, model ID and parameters (no secrets)."""
        ...

    def capabilities(self) -> ProviderCapabilities: ...

    def turn(
        self, messages: Sequence[Message], tools: Sequence[ToolSpec], params: ModelParams, limits: TurnLimits
    ) -> ModelTurn:
        """One bounded model turn; ``cost_usd`` is ``None`` when the provider reports no cost."""
        ...


__all__ = [
    "DNS_PORT",
    "EMBEDDED_RESOLVER",
    "ENTRY_POINT_GROUPS",
    "FIDELITY_NETNS_IMAGE",
    "NETWORK_OBSERVATION_COUNTERS",
    "TOPOLOGY_ELEMENTS",
    "AdapterCapabilities",
    "AdapterDescription",
    "ArtifactCollector",
    "AuditStrategy",
    "BackendCapabilities",
    "BackendPlatform",
    "BuildSpec",
    "BuiltImage",
    "ClassifiedFile",
    "CleanupStatus",
    "CollectedFile",
    "CollectedFiles",
    "ConfirmPolicy",
    "Confirmer",
    "CopySpec",
    "DetectResult",
    "EnvironmentAdapter",
    "Estimate",
    "EvidenceExporter",
    "ExecResult",
    "ExecutionBackend",
    "ExporterCapabilities",
    "FileEntry",
    "HarnessFidelityBackend",
    "ImageInspector",
    "ImageStartup",
    "Message",
    "ModelParams",
    "ModelProvider",
    "ModelTurn",
    "NetworkObservation",
    "NetworkObserver",
    "OracleAdapter",
    "OracleCapabilities",
    "PhaseInfo",
    "PlanContextRef",
    "PlanOptions",
    "PlannedPhase",
    "PlatformReporter",
    "ProviderCapabilities",
    "ProviderConfig",
    "ProviderIdentity",
    "RewardAdapter",
    "RunContext",
    "RunHandle",
    "RunOptions",
    "RunPlan",
    "SafePathRef",
    "SnapshotPath",
    "SnapshotRef",
    "StrategyContextRef",
    "StrategyOutput",
    "TaskLoader",
    "ToolCall",
    "ToolSpec",
    "TopologyElement",
    "TurnLimits",
    "Usage",
    "capability_names",
    "counts_as_dns",
    "harness_fidelity_supported",
    "missing_capabilities",
    "network_parity_result",
]

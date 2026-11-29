"""What each build passes to a Dockerfile, for effective base-image resolution (OCR-BM12-9).

A Dockerfile ``FROM ${BASE}`` with ``ARG BASE=<image>`` builds whatever Compose passes as
``build.args.BASE``; the Dockerfile default applies only when nothing overrides it. Inspection
therefore resolves a base image only from inputs it can prove from the task's own text, and
never from the host environment.

The producer is BM-04 (approved contract E-A1, final per E-A6): ``Topology.builds`` of
``HarborDescription.harbor.topology`` holds exactly one ``ServiceBuild`` per topology service that
builds, with its status, context and Dockerfile (each with a kind), its target, its arguments
(``BuildArg``), ``args_complete`` and the ``not_fully_available`` reasons. Image-only services have
none. Exact argument values exist in memory only; a description reloaded from a dump has them as
``None``.

This module maps those records to :class:`BuildInputs` and :class:`BuildPlan`, and fails closed as
E-A1 item 7 says, corrected by E-A9. Each of these leaves the affected bases unresolved, never
pinned, with a known unknown (and ``OBS-UNPINNED-BASE``):

- an ``unknown`` topology, a building service without a ``ServiceBuild``, ``status="unknown"``,
  a context or Dockerfile kind other than ``default`` / ``literal``, or a non-empty
  ``not_fully_available`` (E-A9: ``extends``, ``include``, an override file, named build contexts or
  a project ``.env`` can change which Dockerfile, context or base is used): every FROM;
- ``args_complete`` false, a needed exact value of ``None``, or an argument kind other than
  ``literal``: every ARG-dependent FROM;
- a BM-04 restricted or defect key on a build's context or Dockerfile (R's S42): every FROM.

A missing record never means "no overrides": a building service without a ``ServiceBuild`` is
not established. That includes a description dumped before BM-04 described builds, which reloads
with ``builds=()``.

The records are BM-04's public ``ServiceBuild`` and ``BuildArg`` (``ontral_boundary.adapters.harbor``).
Topology services are read through a small structural protocol, because ``ComposeService`` is not
exported. Reasons are display-safe (credential-masked, then clipped); exact values are never put
in a reason.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Final, Protocol

from ontral_boundary.adapters.harbor import BuildArg, HarborDescription, ServiceBuild
from ontral_boundary.adapters.harbor import baseline as hb
from ontral_boundary.contracts.ports import AdapterDescription

from ._mask import shown

PREDEFINED_ARGS: Final = frozenset(
    {
        "BUILDPLATFORM",
        "BUILDOS",
        "BUILDARCH",
        "BUILDVARIANT",
        "TARGETPLATFORM",
        "TARGETOS",
        "TARGETARCH",
        "TARGETVARIANT",
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "FTP_PROXY",
        "ftp_proxy",
        "NO_PROXY",
        "no_proxy",
        "ALL_PROXY",
        "all_proxy",
    }
)
"""Arguments the builder sets itself, for its host or target platform, or from the client's proxy
configuration. A FROM that uses one is never resolved statically."""

CERTAIN_PATH_KINDS: Final = frozenset({"default", "literal"})
"""``context_kind`` / ``dockerfile_kind`` values that name a task path inspection can rely on."""
MAX_REASONS: Final = 8

UNESTABLISHED_SUFFIX: Final = (
    "its base image and build arguments are unresolved, so it is not known to be pinned and a rebuild may use a "
    "different image"
)
UNATTRIBUTED: Final = (
    "a build's Dockerfile is not established and no established build uses this one (build arguments unknown)"
)
_BUILD_KEY_RE: Final = re.compile(
    r"services[.](?P<service>.+?)[.]build(?:[.](?:context|dockerfile|dockerfile_inline|additional_contexts(?:[.].*)?))?"
)
"""A BM-04 restricted-feature or defect key that makes a build's context or Dockerfile unusable."""
COMPOSE_UNKNOWN: Final = (
    "the compose file could not be analysed: the base images and build arguments of the builds it defines are "
    "unresolved, so none is known to be pinned and a rebuild may use different images"
)


# ------------------------------------------------------------------------------ producer shape
class ServiceRecord(Protocol):
    """The existing BM-04 ``ComposeService`` fields this module reads (unchanged by E-A1)."""

    @property
    def name(self) -> str: ...

    @property
    def build_context(self) -> str | None: ...

    @property
    def dockerfile(self) -> str | None: ...


# ------------------------------------------------------------------------------ consumer shape
@dataclass(frozen=True, slots=True)
class ArgValue:
    """One build argument a build passes: its exact value, or the display-safe reason it is unusable.

    ``value`` is exact and may be credential-shaped; it is only ever shown masked.
    """

    name: str
    value: str | None
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class BuildInputs:
    """What one build passes to a Dockerfile, as far as inspection can prove it.

    ``build_known`` is false when no established build is known to use the Dockerfile, or when the
    build's configuration is not fully available (E-A9): every FROM is then unresolved.
    ``args_known`` is false when the arguments the build passes are not established: every
    ARG-dependent FROM is then unresolved. ``reason`` says why (display-safe).
    """

    service: str | None
    build_known: bool
    args_known: bool
    reason: str | None = None
    args: Mapping[str, ArgValue] = field(default_factory=lambda: MappingProxyType({}))

    @classmethod
    def no_build_information(cls, service: str | None = None) -> BuildInputs:
        """Nothing describes the build arguments: an ARG default is never assumed to apply."""
        who = f"service {service}" if service else "the build"
        return cls(
            service=service,
            build_known=True,
            args_known=False,
            reason=f"the build arguments {who} passes are not described by the adapter",
        )

    @classmethod
    def unknown(cls, reason: str) -> BuildInputs:
        """No established build uses the Dockerfile: every FROM is unresolved."""
        return cls(service=None, build_known=False, args_known=False, reason=reason)

    @classmethod
    def no_overrides(cls, service: str | None = None) -> BuildInputs:
        """A build that provably passes no build arguments (the Dockerfile defaults apply)."""
        return cls(service=service, build_known=True, args_known=True)


@dataclass(frozen=True, slots=True)
class ServiceInputs:
    """One building service: the Dockerfile it builds and its inputs, or why that is not established."""

    service: str
    dockerfile: str | None
    inputs: BuildInputs | None
    problem: str | None = None


@dataclass(frozen=True, slots=True)
class BuildPlan:
    """Inputs per task-relative Dockerfile, plus the builds inspection could not establish.

    ``unattributed`` applies to a Dockerfile no established build uses. ``unestablished`` holds one
    display-safe statement per unestablished build; each says its base image and build arguments
    are unresolved. A build whose configuration is not fully available (E-A9) is listed there and
    also keeps its Dockerfile, with inputs that leave every FROM of it unresolved.
    """

    by_dockerfile: Mapping[str, tuple[BuildInputs, ...]] = field(default_factory=lambda: MappingProxyType({}))
    unattributed: BuildInputs = field(default_factory=BuildInputs.no_build_information)
    unestablished: tuple[str, ...] = ()

    def inputs_for(self, dockerfile: str) -> tuple[BuildInputs, ...]:
        """The inputs of every established build of ``dockerfile`` (never empty)."""
        return self.by_dockerfile.get(dockerfile) or (self.unattributed,)


# ------------------------------------------------------------------------------ mapping
_ARG_KIND_REASONS: Final = {
    "interpolated": "Compose fills it in from the host environment, which inspection never reads",
    "from_environment": "Compose takes it from the host environment at build time, which inspection never reads",
    "unsupported": "it uses a form static inspection does not resolve",
}


def _arg_value(arg: BuildArg, service: str) -> ArgValue:
    where = f"services.{service}.build.args.{shown(arg.name, 64)}"
    if arg.kind == "literal":
        if arg.value is None:
            return ArgValue(
                arg.name, None, f"{where}: its exact value is not available (a reloaded description keeps none)"
            )
        return ArgValue(arg.name, arg.value)
    why = _ARG_KIND_REASONS.get(arg.kind, f"its kind {shown(arg.kind, 32)!r} is not recognised")
    return ArgValue(arg.name, None, f"{where}: {why}")


def _unestablished(name: str, problem: str) -> ServiceInputs:
    return ServiceInputs(name, None, None, f"service {name}: {problem}")


def service_inputs(service: ServiceRecord, build: ServiceBuild | None) -> ServiceInputs | None:
    """The Dockerfile ``service`` builds and its :class:`BuildInputs`; ``None`` when it builds nothing.

    ``build`` is the service's E-A1 ``ServiceBuild``; a service that builds without one is not
    established (a missing record never means "no overrides").
    """
    name = shown(service.name, 64)
    if build is None:
        if service.build_context is None:
            return None
        return _unestablished(name, "it builds, but the adapter gives no build record for it")
    if build.status != "described":
        return _unestablished(name, "its build section could not be analysed")
    problems: list[str] = []
    if build.context_kind not in CERTAIN_PATH_KINDS:
        problems.append(f"its build context is {shown(build.context_kind, 32)}")
    if build.dockerfile_kind not in CERTAIN_PATH_KINDS:
        problems.append(f"its Dockerfile is {shown(build.dockerfile_kind, 32)}")
    elif build.dockerfile is None:
        problems.append("its Dockerfile path is not available")
    elif build.dockerfile != service.dockerfile:
        problems.append("its Dockerfile is described inconsistently")
    if problems:
        return _unestablished(name, ", ".join(problems))
    if build.not_fully_available:  # E-A9: the Dockerfile, context or base itself may differ, so every FROM
        reasons = "; ".join(shown(r, 120) for r in build.not_fully_available[:MAX_REASONS])
        unavailable = (
            f"service {name}: configuration that can change its build is not fully available to static "
            f"inspection ({reasons})"
        )
        inputs = BuildInputs(service=name, build_known=False, args_known=False, reason=unavailable)
        statement = (  # the reasons come last, so a clipped known unknown keeps the statement itself
            f"service {name}: configuration that can change its build is not fully available to static "
            f"inspection; {UNESTABLISHED_SUFFIX} ({reasons})"
        )
        return ServiceInputs(name, build.dockerfile, inputs, statement)
    reason: str | None = None
    if not build.args_complete:  # E-A9 keeps this one to ARG-dependent FROMs
        reason = f"service {name}: its build arguments could not all be recorded exactly"
    values = {arg.name: _arg_value(arg, name) for arg in build.args}  # Compose merge order: the last one wins
    return ServiceInputs(
        name,
        build.dockerfile,
        BuildInputs(
            service=name, build_known=True, args_known=reason is None, reason=reason, args=MappingProxyType(values)
        ),
    )


def _flagged(
    services: Sequence[ServiceRecord], builds: Sequence[ServiceBuild], restricted: Sequence[str]
) -> dict[str, str]:
    """Service name -> the adapter's restricted or defect key that makes its context or Dockerfile unusable.

    A key whose service part names no topology service (a masked or clipped name) flags every
    service that builds: which one it concerns is not known.
    """
    names = {s.name for s in services}
    building = {s.name for s in services if s.build_context is not None} | {b.service for b in builds}
    flagged: dict[str, str] = {}
    for key in restricted:
        match = _BUILD_KEY_RE.fullmatch(key)
        if match is None:
            continue
        targets = {match.group("service")} & names or building
        for name in targets:
            flagged.setdefault(name, key)
    return flagged


def plan_from_topology(
    status: str,
    services: Sequence[ServiceRecord],
    builds: Sequence[ServiceBuild],
    restricted: Sequence[str] = (),
) -> BuildPlan:
    """A :class:`BuildPlan` from a topology's status, services and ``builds`` (E-A1).

    ``restricted`` are the adapter's restricted-feature and defect keys (compose dotted paths). A
    ``services.<name>.build`` key for the context or the Dockerfile (a host path, a path outside
    the task, interpolation, a malformed build section) means the build does not use the path
    BM-04 falls back to for ``main`` (``environment/``), so that build is not established.
    """
    if status == "unknown":
        return BuildPlan(unattributed=BuildInputs.unknown(COMPOSE_UNKNOWN), unestablished=(COMPOSE_UNKNOWN,))
    by_dockerfile: dict[str, list[BuildInputs]] = {}
    unestablished: list[str] = []
    flagged = _flagged(services, builds, restricted)
    counts = Counter(b.service for b in builds)
    repeated = {name for name, count in counts.items() if count > 1}
    records = {b.service: b for b in builds if b.service not in repeated}
    names = {s.name for s in services}
    for record_name in counts:
        if record_name in repeated:
            problem = "it has more than one build record"
        elif record_name not in names:
            problem = "its build record names no topology service"
        else:
            continue
        unestablished.append(f"service {shown(record_name, 64)}: {problem}; {UNESTABLISHED_SUFFIX}")

    def not_established(service: ServiceRecord, statement: str | None) -> None:
        if statement is not None:
            unestablished.append(statement)
        if service.dockerfile is not None:  # the Dockerfile BM-04 names for it gets an unresolved base too
            reason = f"the build of service {shown(service.name, 64)} is not established (build arguments unknown)"
            by_dockerfile.setdefault(service.dockerfile, []).append(BuildInputs.unknown(reason))

    for service in services:
        if service.name in repeated:
            not_established(service, None)  # already reported above; nothing about this build is relied on
            continue
        if service.name in flagged:
            problem = (
                f"the adapter restricts {shown(flagged[service.name], 80)}, so the context or Dockerfile it builds "
                "is not a path inside the task"
            )
            not_established(service, f"service {shown(service.name, 64)}: {problem}; {UNESTABLISHED_SUFFIX}")
            continue
        found = service_inputs(service, records.get(service.name))
        if found is None:
            continue
        if found.dockerfile is None or found.inputs is None:
            not_established(service, f"{found.problem}; {UNESTABLISHED_SUFFIX}")
            continue
        by_dockerfile.setdefault(found.dockerfile, []).append(found.inputs)
        if not found.inputs.build_known and found.problem is not None:
            unestablished.append(found.problem)  # E-A9: its Dockerfile's FROMs are all unresolved as well
    unattributed = BuildInputs.no_build_information()
    if unestablished:
        unattributed = BuildInputs.unknown(UNATTRIBUTED)
    return BuildPlan(
        by_dockerfile=MappingProxyType({k: tuple(v) for k, v in by_dockerfile.items()}),
        unattributed=unattributed,
        unestablished=tuple(unestablished),
    )


def plan_builds(description: AdapterDescription) -> BuildPlan:
    """The :class:`BuildPlan` of a description: Harbor's topology, or no build information at all.

    A Dockerfile of another adapter, or of a Harbor task without a described topology, gets
    :meth:`BuildInputs.no_build_information`: ``docker build --build-arg`` can override any ARG.
    """
    if not isinstance(description, HarborDescription):
        return BuildPlan()
    details = description.harbor
    if details.topology is None:
        return BuildPlan()
    prefix = f"{hb.COMPOSE_FILE}:"
    restricted = [feature.key for feature in details.restricted]
    restricted += [d.location[len(prefix) :] for d in details.defects if d.location.startswith(prefix)]
    topology = details.topology
    return plan_from_topology(topology.status, topology.services, topology.builds, restricted)


__all__ = [
    "CERTAIN_PATH_KINDS",
    "COMPOSE_UNKNOWN",
    "PREDEFINED_ARGS",
    "UNATTRIBUTED",
    "UNESTABLISHED_SUFFIX",
    "ArgValue",
    "BuildInputs",
    "BuildPlan",
    "ServiceInputs",
    "ServiceRecord",
    "plan_builds",
    "plan_from_topology",
    "service_inputs",
]

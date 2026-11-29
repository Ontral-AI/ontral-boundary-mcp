"""Bounded parsing of ``environment/docker-compose.yaml`` and the restricted-feature checker.

Parsing happens in two passes over text that BM-01's bounded reader has already capped at
1 MiB:

1. :func:`scan_yaml` walks PyYAML's *event* stream. Nothing is constructed yet. It counts
   events, nesting depth, aliases and the size every alias would expand to. It raises
   INPUT_TOO_LARGE as soon as the expanded node count passes :data:`MAX_EXPANDED_NODES`, so a
   billion-laughs document is refused before any expansion. It also refuses several documents
   and duplicate mapping keys (Docker Compose rejects both).
2. :func:`load_compose` then builds the document with ``yaml.SafeLoader`` (no Python tags, no
   code).

:func:`analyse_compose` treats the document as the baseline does: as an *overlay* over
Harbor's base compose file, which defines the reserved ``main`` service built from
``environment/Dockerfile``. It returns the merged topology and every restricted feature. A
restricted feature is one that would give host access or leave Boundary's sealed topology:
``privileged``, host namespaces, ``cap_add``, devices, ``security_opt`` relaxations, bind mounts
outside the task directory, ``docker.sock``, external networks, and so on. A restricted feature
never stops static inspection; it makes every plan raise SCOPE_VIOLATION naming the key.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any, Final, Literal

import yaml

from ontral_boundary.contracts.enums import EvidenceLevel, FindingCategory
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import ComposeNetwork, ComposeVolume, Observation

from ..base import log_event, masked, masked_clip, masked_display
from . import baseline as hb
from .build import DRIVE, REMOTE, NumberText, service_build
from .description import ComposeService, Defect, RestrictedFeature, ServiceBuild

MAX_EVENTS: Final = 200_000
MAX_EXPANDED_NODES: Final = 100_000
MAX_DEPTH: Final = 64
MAX_ALIASES: Final = 1_000
MAX_SERVICES: Final = 64
_LOADER: Final = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
UNCONSTRUCTABLE: Final = (ValueError, OverflowError, RecursionError)
MAX_SEXAGESIMAL_GROUPS: Final = 16
"""Most colon groups a scalar PyYAML reads as a YAML 1.1 sexagesimal int or float may have (BM-04-E2).

PyYAML builds ``1:59:...`` by repeated big-integer arithmetic, quadratic in the number of groups: one
1 MiB scalar cost 60.2 s of CPU in ``describe()`` (R, ``b36133c9``). Realistic values have at most 8
groups (``22:22``, ``1:30``, ``12:00:00``, ``d:h:m:s``, a 6-group MAC, an 8-group IPv6 shape), so 16
leaves room and caps every such value below 60**16 (under 2**95). :func:`scan_yaml` refuses more,
before construction, with INPUT_TOO_LARGE."""
_NUMBER_TAGS: Final = frozenset({"tag:yaml.org,2002:int", "tag:yaml.org,2002:float"})
"""Errors PyYAML construction or later analysis can raise for hostile scalars (not ``yaml.YAMLError``):
the int-digit limit (ValueError), impossible timestamps (ValueError) and, defensively, overflow and
recursion. Every one becomes the existing fail-closed route (INVALID_ARGUMENT, topology unknown)."""
_DRIVE: Final = DRIVE  # one definition, shared with build.py
_URL: Final = REMOTE
_INTERP: Final = re.compile(r"\$(?!\$)")
_SERVICE_NAME: Final = hb.COMPOSE_SERVICE_PATTERN
TOP_LEVEL_KEYS: Final = frozenset(
    {"version", "name", "services", "networks", "volumes", "secrets", "configs", "include"}
)
_HOST_NAMESPACE_KEYS: Final = ("pid", "ipc", "uts", "userns_mode", "cgroup")
_SAFE_SECURITY_OPT: Final = frozenset({"no-new-privileges", "no-new-privileges:true", "no-new-privileges=true"})
_NOT_PUBLISHED: Final = "Boundary never publishes ports to the host"
_HIDDEN_TOPS: Final = frozenset({hb.TESTS_DIR, hb.SOLUTION_DIR, hb.BOUNDARY_DIR, ".boundary"})
_BUILD_RULE: Final = "OBS-COMPOSE-BUILD-CONTEXT-EXPOSES-HIDDEN"
_FILE_RULE: Final = "OBS-COMPOSE-FILE-EXPOSES-HIDDEN"


# ---------------------------------------------------------------------------------------------
# Pass 1: bounded event scan
# ---------------------------------------------------------------------------------------------
@dataclass(slots=True)
class _Frame:
    mapping: bool
    anchor: str | None
    size: int = 1
    children: int = 0
    keys: set[str] = field(default_factory=set)


def _too_large(detail: str) -> BoundaryError:
    return BoundaryError(ErrorCode.INPUT_TOO_LARGE, masked(f"{hb.COMPOSE_FILE}: {detail}"))


def _invalid(detail: str) -> BoundaryError:
    return BoundaryError(ErrorCode.INVALID_ARGUMENT, masked(f"{hb.COMPOSE_FILE}: {detail}"))


def scan_yaml(text: str) -> int:
    """Check ``text`` for resource exhaustion before anything is constructed.

    Returns the expanded node count. Raises INPUT_TOO_LARGE when the document would expand
    past :data:`MAX_EXPANDED_NODES` nodes (aliases counted at their full expanded size), has
    more than :data:`MAX_EVENTS` events, nests deeper than :data:`MAX_DEPTH`, uses more than
    :data:`MAX_ALIASES` aliases, or has a scalar the loader would construct as a YAML 1.1
    sexagesimal int or float with more than :data:`MAX_SEXAGESIMAL_GROUPS` colon groups. Raises
    INVALID_ARGUMENT for malformed YAML, more than one document, an undefined alias or a duplicate
    mapping key. Messages never echo content.
    """
    anchors: dict[str, int] = {}
    stack: list[_Frame] = []
    total = events = aliases = documents = 0
    try:
        for event in yaml.parse(text, Loader=_LOADER):
            events += 1
            if events > MAX_EVENTS:
                raise _too_large(f"more than {MAX_EVENTS} YAML events")
            if isinstance(event, yaml.DocumentStartEvent):
                documents += 1
                if documents > 1:
                    raise _invalid("more than one YAML document (Docker Compose reads exactly one)")
            elif isinstance(event, yaml.ScalarEvent):
                _check_sexagesimal(event)
                total = _add(stack, anchors, event.anchor, 1, total, key=event.value)
            elif isinstance(event, yaml.AliasEvent):
                aliases += 1
                if aliases > MAX_ALIASES:
                    raise _too_large(f"more than {MAX_ALIASES} YAML aliases")
                if event.anchor not in anchors:
                    raise _invalid("alias to an undefined anchor")
                total = _add(stack, anchors, None, anchors[event.anchor], total, key=None)
            elif isinstance(event, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
                if len(stack) >= MAX_DEPTH:
                    raise _too_large(f"YAML nesting deeper than {MAX_DEPTH} levels")
                total += 1
                if total > MAX_EXPANDED_NODES:
                    raise _too_large(f"YAML would expand to more than {MAX_EXPANDED_NODES} nodes (alias bomb)")
                stack.append(_Frame(mapping=isinstance(event, yaml.MappingStartEvent), anchor=event.anchor))
            elif isinstance(event, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
                frame = stack.pop()
                if frame.anchor is not None:
                    anchors[frame.anchor] = frame.size
                if stack:
                    _child(stack[-1], frame.size, key=None)
    except yaml.YAMLError as exc:
        raise _invalid("not valid YAML") from exc
    except RecursionError as exc:
        raise _too_large("YAML nested too deeply") from exc
    return total


def _check_sexagesimal(event: yaml.ScalarEvent) -> None:
    """Refuse a scalar the loader would build as a sexagesimal number with too many groups (BM-04-E2).

    It is a number when it is explicitly tagged ``!!int``/``!!float`` (any style), or when it is
    resolved implicitly (no tag or the non-specific ``!``, with the plain-implicit flag) and the
    loader's **own** implicit resolvers read it as int or float. PyYAML's resolvers are not changed:
    ``22:22`` is still 1342, and quoted, ``!!str`` and non-numeric colon strings stay strings.
    """
    value = event.value
    if value.count(":") < MAX_SEXAGESIMAL_GROUPS:
        return
    number = event.tag in _NUMBER_TAGS or (
        event.tag in (None, "!") and bool(event.implicit[0]) and _resolves_to_number(value)
    )
    if number:
        raise _too_large(
            f"a YAML 1.1 sexagesimal number with more than {MAX_SEXAGESIMAL_GROUPS} colon groups "
            "(its construction cost grows quadratically)"
        )


def _resolves_to_number(value: str) -> bool:
    """True when the loader's implicit resolvers, in their own order, tag ``value`` int or float."""
    resolvers = _LOADER.yaml_implicit_resolvers
    for tag, regexp in [*resolvers.get(value[:1], []), *resolvers.get(None, [])]:
        if regexp.match(value):
            return tag in _NUMBER_TAGS
    return False


def _add(
    stack: list[_Frame], anchors: dict[str, int], anchor: str | None, size: int, total: int, *, key: str | None
) -> int:
    total += size
    if total > MAX_EXPANDED_NODES:
        raise _too_large(f"YAML would expand to more than {MAX_EXPANDED_NODES} nodes (alias bomb)")
    if anchor is not None:
        anchors[anchor] = size
    if stack:
        _child(stack[-1], size, key=key)
    return total


def _child(frame: _Frame, size: int, *, key: str | None) -> None:
    frame.size += size
    if frame.mapping and frame.children % 2 == 0 and key is not None:
        if key in frame.keys:
            raise _invalid("duplicate mapping key (Docker Compose rejects it)")
        frame.keys.add(key)
    frame.children += 1


def load_compose(text: str) -> Any:
    """Scan ``text`` with :func:`scan_yaml`, then construct it with ``yaml.SafeLoader``.

    Raises like :func:`scan_yaml`; a tag SafeLoader cannot construct (including Compose's
    ``!reset`` and ``!override``) is INVALID_ARGUMENT. So is a scalar PyYAML cannot construct
    (Phase E: an integer over Python's 4300-digit limit or an impossible timestamp such as
    ``2024-13-45`` raised a bare ValueError before); the message never echoes the scalar.
    """
    scan_yaml(text)
    try:
        return yaml.load(text, Loader=_LOADER)  # noqa: S506 - _LOADER is SafeLoader or CSafeLoader
    except yaml.YAMLError as exc:
        raise _invalid("YAML uses a tag that is not analysed (for example !reset or !override)") from exc
    except UNCONSTRUCTABLE as exc:
        raise _invalid(
            f"a YAML value cannot be constructed ({type(exc).__name__}: for example an integer over the "
            "4300-digit limit or an impossible date)"
        ) from exc


class _NumberText(str):
    """The YAML source text of an int or float scalar (how it was written, not what PyYAML made of it)."""

    __slots__ = ()


class _NumberTextLoader(yaml.SafeLoader):
    """SafeLoader that keeps the source text of int and float scalars; used for build arguments only."""


def _construct_number_text(loader: yaml.SafeLoader, node: yaml.Node) -> Any:
    if not isinstance(node, yaml.ScalarNode):  # pragma: no cover - int and float tags are scalars
        return None
    return _NumberText(loader.construct_scalar(node))


_NumberTextLoader.add_constructor("tag:yaml.org,2002:int", _construct_number_text)
_NumberTextLoader.add_constructor("tag:yaml.org,2002:float", _construct_number_text)


class _Numbers:
    """Lazy access to how numeric build-argument values are written in the compose text.

    PyYAML reads ``010``, ``0x10``, ``1_000`` and ``1:30`` as integers and ``3.10`` as ``3.1``;
    Compose's YAML library reads several of them differently. Only a plain decimal integer is
    therefore a literal (``build.service_build``), and that needs the source text. The text is
    loaded a second time (after the same :func:`scan_yaml` bounds) only when an argument is numeric.
    """

    def __init__(self, source: str | None) -> None:
        self._source = source
        self._doc: Any = None
        self._loaded = False

    def for_service(self, service: str) -> NumberText:
        def lookup(arg: str) -> str | None:
            args = _dig(self._load(), "services", service, "build", "args")
            value = args.get(arg) if isinstance(args, dict) else None
            return str(value) if isinstance(value, _NumberText) else None

        return lookup

    def _load(self) -> Any:
        if not self._loaded:
            self._loaded = True
            if self._source is not None:
                try:
                    scan_yaml(self._source)
                    self._doc = yaml.load(self._source, Loader=_NumberTextLoader)  # noqa: S506 - a SafeLoader subclass
                except (BoundaryError, yaml.YAMLError, *UNCONSTRUCTABLE):
                    self._doc = None
        return self._doc


class _Builds:
    """Collects the ``ServiceBuild`` records of :func:`analyse_compose` (brief amendment E-A1)."""

    def __init__(self, doc: dict[Any, Any], source: str | None, reasons: Iterable[str]) -> None:
        self.shared = list(reasons)
        if "include" in doc:
            self.shared.append("include: included compose files are not analysed, and they can add or change builds")
        self.numbers = _Numbers(source)

    def add(self, out: ComposeAnalysis, name: str, cfg: dict[str, Any]) -> None:
        build = service_build(name, cfg, reasons=self.shared, number_text=self.numbers.for_service(name))
        if build is not None:
            out.builds.append(build)


def _dig(doc: Any, *keys: str) -> Any:
    for key in keys:
        if not isinstance(doc, dict):
            return None
        doc = doc.get(key)
    return doc


# ---------------------------------------------------------------------------------------------
# Pass 2: topology and restricted features
# ---------------------------------------------------------------------------------------------
@dataclass(slots=True)
class ComposeAnalysis:
    """The merged topology (``main`` first) and what the overlay asks for."""

    services: list[ComposeService] = field(default_factory=list)
    networks: list[ComposeNetwork] = field(default_factory=list)
    volumes: list[ComposeVolume] = field(default_factory=list)
    restricted: list[RestrictedFeature] = field(default_factory=list)
    builds: list[ServiceBuild] = field(default_factory=list)
    defects: list[Defect] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    observations: list[Observation] = field(default_factory=list)
    gpu: bool = False
    bind_mounts: list[str] = field(default_factory=list)
    container_names: list[str] = field(default_factory=list)
    main_built_from: str | None = None
    hidden_exposures: list[str] = field(default_factory=list)


class _Checker:
    def __init__(self, out: ComposeAnalysis) -> None:
        self.out = out
        self._interp_noted = False

    def restrict(self, key: str, reason: str) -> None:
        self.out.restricted.append(RestrictedFeature(key=masked_clip(key), reason=masked_clip(reason)))
        log_event("adapter.restricted_feature", file=hb.COMPOSE_FILE, key=masked_clip(key))

    def defect(self, key: str, problem: str) -> None:
        self.out.defects.append(
            Defect(location=masked_clip(f"{hb.COMPOSE_FILE}:{key}", 1024), problem=masked_clip(problem))
        )

    def note(self, text: str) -> None:
        self.out.notes.append(masked_clip(text))

    def interpolation(self, key: str, value: object, *, security: bool) -> bool:
        """True (and recorded) when ``value`` uses ``${...}`` interpolation."""
        if not isinstance(value, str) or _INTERP.search(value.replace("$$", "")) is None:
            return False
        if security:
            self.restrict(
                key,
                "uses variable interpolation, which Boundary never resolves from the host, so the "
                "value cannot be checked",
            )
        elif not self._interp_noted:
            self._interp_noted = True
            self.note(f"{hb.COMPOSE_FILE}: uses ${{...}} interpolation; Boundary never resolves host variables")
        return True


def analyse_compose(
    doc: Any, *, has_dockerfile: bool, source: str | None = None, reasons: Iterable[str] = ()
) -> ComposeAnalysis:
    """Analyse a loaded overlay document (see the module docstring).

    ``has_dockerfile`` says whether ``environment/Dockerfile`` exists: Harbor's base compose
    builds ``main`` from it. Never raises for document content; problems become defects.

    ``builds`` gets one ``ServiceBuild`` per topology service that builds (brief amendment E-A1).
    ``source`` is the compose text ``doc`` was loaded from; without it numeric build-argument
    values are unsupported. ``reasons`` are task-level ``not_fully_available`` reasons (a project
    ``.env``) added to every build. Neither changes anything else in the analysis.
    """
    out = ComposeAnalysis()
    c = _Checker(out)
    if not isinstance(doc, dict):
        c.defect("(root)", "the compose file is empty or not a mapping")
        return out
    builds = _Builds(doc, source, reasons)
    for key in doc:
        if not isinstance(key, str) or (key not in TOP_LEVEL_KEYS and not key.startswith("x-")):
            c.defect(masked_display(str(key), 60), "not a Docker Compose top-level key")
    if "include" in doc:
        c.defect("include", "compose include is not analysed by Boundary v0.1")
    if doc.get("name") is not None:
        c.note(f"{hb.COMPOSE_FILE}:name: the project name is replaced by Boundary's per-run project name")
    for section in ("secrets", "configs"):
        _top_level_files(c, doc.get(section), section)
    if "models" in doc:
        c.restrict("models", "compose models use the host's model runner")
    _networks(c, doc.get("networks"))
    _volumes(c, doc.get("volumes"))
    services = doc.get("services")
    if services is None:
        services = {}
    if not isinstance(services, dict):
        c.defect("services", "expected a mapping of services")
        services = {}
    if len(services) + (0 if hb.MAIN_SERVICE in services else 1) > MAX_SERVICES:
        c.defect("services", f"more than {MAX_SERVICES} services")
        return out
    names = [n for n in services if isinstance(n, str)]
    for bad in (n for n in services if not isinstance(n, str)):
        c.defect(f"services.{masked_display(str(bad), 60)}", "service names must be strings")
    main_cfg = services.get(hb.MAIN_SERVICE)
    ordered = [hb.MAIN_SERVICE, *sorted(n for n in names if n != hb.MAIN_SERVICE)]
    for name in ordered:
        if name != hb.MAIN_SERVICE and (len(name) > 128 or _SERVICE_NAME.fullmatch(name) is None):
            c.defect(f"services.{masked_display(name, 60)}", "not a valid Docker Compose service name")
            continue
        cfg = services.get(name) if name in services else None
        if cfg is not None and not isinstance(cfg, dict):
            c.defect(f"services.{masked_display(name, 60)}", "expected a mapping")
            continue
        out.services.append(_service(c, name, cfg or {}, in_overlay=name in services, has_dockerfile=has_dockerfile))
        builds.add(out, name, cfg or {})
    if main_cfg is not None and isinstance(main_cfg, dict):
        for key in ("build", "image", "command", "entrypoint", "network_mode"):
            if key in main_cfg:
                c.note(f"{hb.COMPOSE_FILE}:services.main.{key}: the task overlay overrides the base definition of main")
    main_overlay = main_cfg if isinstance(main_cfg, dict) else {}
    main_service = out.services[0] if out.services and out.services[0].name == hb.MAIN_SERVICE else None
    if "build" in main_overlay:
        out.main_built_from = main_service.dockerfile if main_service else None
    elif has_dockerfile:
        # The base definition keeps main.build (pull_policy: build); an overlay image only names the result.
        out.main_built_from = hb.DOCKERFILE
    else:
        c.defect(
            "services.main",
            "no environment/Dockerfile and the overlay gives main no build of its own; the baseline's base "
            "definition builds main from environment/ (pull_policy: build) even when the overlay sets main.image, "
            "so there is nothing to build",
        )
    return out


def _service(c: _Checker, name: str, cfg: dict[str, Any], *, in_overlay: bool, has_dockerfile: bool) -> ComposeService:
    key = f"services.{masked_display(name, 60)}"
    _restricted_service_keys(c, key, cfg)
    build_context, dockerfile = _build(c, key, cfg.get("build"))
    if name == hb.MAIN_SERVICE and build_context is None:
        # Harbor's base compose always defines main.build (context environment/); the overlay merges over it.
        build_context, dockerfile = hb.ENVIRONMENT_DIR, (hb.DOCKERFILE if has_dockerfile else None)
    volumes = _service_volumes(c, key, cfg.get("volumes"))
    container_name = cfg.get("container_name")
    if container_name is not None:
        c.out.container_names.append(masked_clip(str(container_name), 128))
        c.note(f"{hb.COMPOSE_FILE}:{key}.container_name: a fixed container name is reused across runs")
    ports = _as_list(cfg.get("ports"))
    if ports:
        c.note(f"{hb.COMPOSE_FILE}:{key}.ports: {_NOT_PUBLISHED}; declared ports are listed in the topology only")
    for hook in ("profiles", "scale"):
        if hook in cfg:
            c.note(f"{hb.COMPOSE_FILE}:{key}.{hook}: not reproduced by Boundary v0.1")
    image = cfg.get("image")
    network_mode = cfg.get("network_mode")
    origin: Literal["harbor_base", "task_overlay", "harbor_base+task_overlay"] = "task_overlay"
    if name == hb.MAIN_SERVICE:
        origin = "harbor_base+task_overlay" if in_overlay else "harbor_base"
    return ComposeService(
        name=name,
        origin=origin,
        image=masked_clip(str(image), 256) if image is not None else None,
        build_context=build_context,
        dockerfile=dockerfile,
        ports=tuple(masked_clip(masked_display(str(p), 120)) for p in ports[:64]),
        networks=tuple(masked_clip(str(n), 128) for n in _names(cfg.get("networks"))[:64]),
        volumes=tuple(masked_clip(masked_display(v, 200)) for v in volumes[:64]),
        depends_on=tuple(masked_clip(str(n), 128) for n in _names(cfg.get("depends_on"))[:64]),
        network_mode=masked_clip(str(network_mode), 64) if network_mode is not None else None,
        container_name=masked_clip(str(container_name), 128) if container_name is not None else None,
    )


def _restricted_service_keys(c: _Checker, key: str, cfg: dict[str, Any]) -> None:
    privileged = cfg.get("privileged")
    if "privileged" in cfg and privileged is not False:
        c.restrict(f"{key}.privileged", "privileged mode grants host access")
    mode = cfg.get("network_mode")
    if mode is not None and not c.interpolation(f"{key}.network_mode", mode, security=True):
        text = str(mode)
        if text == "host":
            c.restrict(f"{key}.network_mode", "network_mode: host shares the host network")
        elif text.startswith("container:"):
            c.restrict(f"{key}.network_mode", "joins a container outside Boundary's topology")
        elif text not in ("none", "bridge", "default") and not text.startswith("service:"):
            c.restrict(f"{key}.network_mode", "attaches to a network outside Boundary's sealed topology")
    for ns in _HOST_NAMESPACE_KEYS:
        value = cfg.get(ns)
        if value is None or c.interpolation(f"{key}.{ns}", value, security=True):
            continue
        text = str(value)
        if text == "host" or text.startswith("container:"):
            c.restrict(f"{key}.{ns}", f"{ns}: {masked_display(text, 40)} shares a host or outside namespace")
    for listed, reason in (
        ("cap_add", "cap_add grants extra kernel capabilities"),
        ("devices", "devices expose host devices"),
        ("device_cgroup_rules", "device cgroup rules expose host devices"),
        ("external_links", "external_links reach containers outside Boundary's topology"),
    ):
        if _as_list(cfg.get(listed)):
            c.restrict(f"{key}.{listed}", reason)
    for opt in _as_list(cfg.get("security_opt")):
        if str(opt).strip().lower() not in _SAFE_SECURITY_OPT:
            c.restrict(f"{key}.security_opt", "security_opt relaxes container confinement")
            break
    if cfg.get("cgroup_parent") is not None:
        c.restrict(f"{key}.cgroup_parent", "places the container in a host cgroup")
    for value in _as_list(cfg.get("volumes_from")):
        if str(value).startswith("container:"):
            c.restrict(f"{key}.volumes_from", "mounts volumes of a container outside Boundary's topology")
    for value in _host_values(cfg.get("extra_hosts")):
        if "host-gateway" in value:
            c.restrict(f"{key}.extra_hosts", "host-gateway reaches the host")
    if cfg.get("use_api_socket"):
        c.restrict(f"{key}.use_api_socket", "exposes the Docker API socket (docker.sock)")
    if "provider" in cfg:
        c.restrict(f"{key}.provider", "provider services run a host-side plugin")
    if "models" in cfg:
        c.restrict(f"{key}.models", "compose models use the host's model runner")
    if "extends" in cfg:
        c.defect(f"{key}.extends", "extends is not merged by Boundary v0.1")
    _resource_and_runtime_keys(c, key, cfg)


def _resource_and_runtime_keys(c: _Checker, key: str, cfg: dict[str, Any]) -> None:
    """``env_file`` paths, GPU and device reservations, runtime and interpolation notes."""
    for entry in _env_files(cfg.get("env_file")):
        env_rel = _path_inside_task(c, f"{key}.env_file", entry, what="env_file", note_inside=True)
        if env_rel is not None:
            _expose(c, f"{key}.env_file", env_rel, what="env_file", rule=_FILE_RULE)
    if "gpus" in cfg or _gpu_reservation(cfg.get("deploy")):
        c.out.gpu = True
    elif _device_reservation(cfg.get("deploy")):
        c.restrict(f"{key}.deploy.resources.reservations.devices", "device reservations expose host devices")
    runtime = cfg.get("runtime")
    if runtime is not None:
        if "nvidia" in str(runtime).lower():
            c.out.gpu = True
        else:
            c.note(f"{hb.COMPOSE_FILE}:{key}.runtime: the container runtime comes from Boundary's user config")
    for scalar in ("command", "entrypoint", "environment", "image"):
        value = cfg.get(scalar)
        values = value.values() if isinstance(value, dict) else _as_list(value)
        for item in values:
            if c.interpolation(f"{key}.{scalar}", item, security=False):
                break


def _build(c: _Checker, key: str, build: Any) -> tuple[str | None, str | None]:
    if build is None:
        return None, None
    if isinstance(build, str):
        build = {"context": build}
    if not isinstance(build, dict):
        c.defect(f"{key}.build", "expected a context path or a mapping")
        return None, None
    context = build.get("context", ".")
    context_rel: str | None = None
    if isinstance(context, str) and _URL.match(context):
        c.note(f"{hb.COMPOSE_FILE}:{key}.build.context: remote build context is outside the snapshot and its identity")
    else:
        context_rel = _path_inside_task(c, f"{key}.build.context", context, what="build context")
        if context_rel is not None:
            _expose(c, f"{key}.build.context", context_rel, what="build context", rule=_BUILD_RULE)
    dockerfile_rel: str | None = None
    dockerfile = build.get("dockerfile")
    if dockerfile is not None and context_rel is not None:
        dockerfile_rel = _path_inside_task(
            c, f"{key}.build.dockerfile", dockerfile, what="Dockerfile", base=context_rel
        )
    elif dockerfile is None and context_rel is not None:
        dockerfile_rel = posixpath.join(context_rel, "Dockerfile") if context_rel != "." else "Dockerfile"
    if "dockerfile_inline" in build:
        c.note(f"{hb.COMPOSE_FILE}:{key}.build.dockerfile_inline: an inline Dockerfile is part of the compose file")
    for name, value in _mapping_items(build.get("additional_contexts")):
        text = str(value)
        if _URL.match(text) or text.startswith(("service:", "docker-image://", "oci-layout://")):
            continue
        extra_key = f"{key}.build.additional_contexts.{masked_display(name, 40)}"
        extra_rel = _path_inside_task(c, extra_key, text, what="build context")
        if extra_rel is not None:
            _expose(c, extra_key, extra_rel, what="additional build context", rule=_BUILD_RULE)
    if build.get("ssh"):
        c.restrict(f"{key}.build.ssh", "build.ssh forwards host SSH credentials into the build")
    if str(build.get("network", "")).strip() == "host":
        c.restrict(f"{key}.build.network", "builds with the host network")
    if build.get("privileged"):
        c.restrict(f"{key}.build.privileged", "privileged builds grant host access")
    if build.get("entitlements"):
        c.restrict(f"{key}.build.entitlements", "build entitlements relax build confinement")
    for value in _host_values(build.get("extra_hosts")):
        if "host-gateway" in value:
            c.restrict(f"{key}.build.extra_hosts", "host-gateway reaches the host")
    return context_rel, dockerfile_rel


def _service_volumes(c: _Checker, key: str, volumes: Any) -> list[str]:
    shown: list[str] = []
    for index, volume in enumerate(_as_list(volumes)):
        vkey = f"{key}.volumes[{index}]"
        if isinstance(volume, str):
            shown.append(volume)
            parts = _split_short_volume(volume)
            if len(parts) < 2:
                continue
            source = parts[0]
            if _is_host_path(source):
                _bind(c, vkey, source)
            elif c.interpolation(vkey, source, security=True):
                continue
        elif isinstance(volume, dict):
            kind = str(volume.get("type", "volume"))
            long_source = volume.get("source")
            shown.append(f"{kind}:{long_source}:{volume.get('target')}")
            if kind == "bind":
                _bind(c, vkey, str(long_source) if long_source is not None else "")
            elif kind == "npipe":
                c.restrict(vkey, "mounts a host named pipe")
            elif kind == "volume" and isinstance(long_source, str) and _is_host_path(long_source):
                _bind(c, vkey, long_source)
        else:
            c.defect(vkey, "expected a volume string or mapping")
    return shown


def _bind(c: _Checker, key: str, source: str) -> None:
    if "docker.sock" in source.lower() or "docker_engine" in source.lower():
        c.restrict(key, "mounts the Docker socket (docker.sock)")
        return
    rel = _path_inside_task(c, key, source, what="bind mount")
    if rel is None:
        return
    c.out.bind_mounts.append(rel)
    c.note(
        f"{hb.COMPOSE_FILE}:{key}: bind mount of {masked_display(rel, 60)} is not applied by Boundary "
        "(no host bind mounts)"
    )
    _expose(c, key, rel, what="bind mount", rule="OBS-COMPOSE-BIND-EXPOSES-HIDDEN")


def exposes_hidden(rel: str) -> bool:
    """True when the task-relative path ``rel`` is the task root (which contains ``tests/`` and
    ``solution/``) or lies in ``tests/``, ``solution/``, ``boundary/`` or ``.boundary/``."""
    if rel in (".", ""):
        return True
    return rel.split("/", 1)[0] in _HIDDEN_TOPS


def _expose(c: _Checker, key: str, rel: str, *, what: str, rule: str) -> None:
    """Record that ``key`` makes grader, solution or Boundary files reachable outside verification."""
    if not exposes_hidden(rel):
        return
    c.out.hidden_exposures.append(masked_clip(f"{key} ({what} {masked_display(rel, 60)})"))
    c.out.observations.append(
        Observation(
            rule=rule,
            level=EvidenceLevel.OBSERVATION,
            hint_category=FindingCategory.HIDDEN_STATE_EXPOSURE,
            location=masked_clip(f"{hb.COMPOSE_FILE}:{key}", 1024),
            detail=f"the overlay's {what} {masked_display(rel, 60)} contains or is tests/, solution/ or "
            "Boundary files, "
            "so they can reach a service outside the verification phase",
        )
    )


def _path_inside_task(
    c: _Checker, key: str, value: Any, *, what: str, base: str = hb.ENVIRONMENT_DIR, note_inside: bool = False
) -> str | None:
    """Resolve a compose path against ``base`` (paths resolve from ``environment/``).

    Returns the task-relative POSIX path, or ``None`` after recording a restricted feature when
    the path is absolute, home-relative, interpolated or escapes the task directory.
    """
    if not isinstance(value, str) or not value:
        c.defect(key, f"{what} must be a non-empty path string")
        return None
    if c.interpolation(key, value, security=True):
        return None
    text = value.replace("\\", "/")
    if text.startswith(("/", "~")) or _DRIVE.match(value) or value.startswith("\\\\"):
        c.restrict(key, f"{what} uses a host path outside the task directory")
        return None
    rel = posixpath.normpath(posixpath.join(base, text))
    if rel == ".." or rel.startswith("../"):
        c.restrict(key, f"{what} ({masked_display(value, 60)}) resolves outside the task directory")
        return None
    if note_inside:
        c.note(f"{hb.COMPOSE_FILE}:{key}: {what} {masked_display(rel, 60)} is not read by Boundary")
    return rel


def _networks(c: _Checker, networks: Any) -> None:
    for name, raw in _mapping_items(networks):
        key = f"networks.{masked_display(name, 60)}"
        cfg = raw if isinstance(raw, dict) else {}
        external = bool(cfg.get("external"))
        driver = str(cfg.get("driver", ""))
        if external:
            c.restrict(key, "an external network lies outside Boundary's sealed topology")
        if driver in ("host", "macvlan", "ipvlan"):
            c.restrict(f"{key}.driver", f"network driver {driver} attaches to the host network")
        if len(name) <= 128:
            c.out.networks.append(ComposeNetwork(name=name, internal=bool(cfg.get("internal")), external=external))


def _volumes(c: _Checker, volumes: Any) -> None:
    for name, raw in _mapping_items(volumes):
        key = f"volumes.{masked_display(name, 60)}"
        cfg = raw if isinstance(raw, dict) else {}
        external = bool(cfg.get("external"))
        external_name: str | None = None
        if external:
            ext = cfg.get("external")
            external_name = str(cfg.get("name") or (ext.get("name") if isinstance(ext, dict) else None) or name)
            c.note(f"{hb.COMPOSE_FILE}:{key}: external volume; Boundary replaces it with a Boundary-owned stand-in")
        driver = cfg.get("driver")
        opts = cfg.get("driver_opts")
        if driver is not None and str(driver) != "local":
            c.restrict(f"{key}.driver", "a volume driver plugin mounts storage outside Boundary's control")
        elif isinstance(opts, dict) and (
            "bind" in str(opts.get("o", ""))
            or str(opts.get("type", "")).lower() in ("none", "bind", "nfs", "cifs")
            or "device" in opts
        ):
            c.restrict(f"{key}.driver_opts", "the volume mounts a host path or network share")
        if len(name) <= 128:
            c.out.volumes.append(
                ComposeVolume(
                    name=name,
                    external=external,
                    external_name=masked_clip(external_name, 128) if external_name else None,
                )
            )


def _top_level_files(c: _Checker, section: Any, label: str) -> None:
    for name, cfg in _mapping_items(section):
        key = f"{label}.{masked_display(name, 60)}"
        if not isinstance(cfg, dict):
            continue
        if "file" in cfg:
            file_rel = _path_inside_task(c, f"{key}.file", cfg.get("file"), what=f"{label[:-1]} file", note_inside=True)
            if file_rel is not None:
                _expose(c, f"{key}.file", file_rel, what=f"{label[:-1]} file", rule=_FILE_RULE)
        if "environment" in cfg:
            c.restrict(f"{key}.environment", f"the {label[:-1]} value comes from the host environment")
        if cfg.get("external"):
            c.restrict(f"{key}.external", f"an external {label[:-1]} lies outside Boundary's topology")


def _split_short_volume(spec: str) -> list[str]:
    if _DRIVE.match(spec):
        rest = spec[2:].split(":")
        return [spec[:2] + rest[0], *rest[1:]]
    return spec.split(":")


def _is_host_path(source: str) -> bool:
    return (
        source.startswith((".", "/", "~", "\\")) or "/" in source or "\\" in source or _DRIVE.match(source) is not None
    )


def _gpu_reservation(deploy: Any) -> bool:
    return any(_is_gpu(d) for d in _reservation_devices(deploy))


def _device_reservation(deploy: Any) -> bool:
    return bool(_reservation_devices(deploy))


def _reservation_devices(deploy: Any) -> list[Any]:
    if not isinstance(deploy, dict):
        return []
    resources = deploy.get("resources")
    reservations = resources.get("reservations") if isinstance(resources, dict) else None
    devices = reservations.get("devices") if isinstance(reservations, dict) else None
    return _as_list(devices)


def _is_gpu(device: Any) -> bool:
    if not isinstance(device, dict):
        return False
    capabilities = [str(x).lower() for x in _as_list(device.get("capabilities"))]
    return "gpu" in capabilities or "nvidia" in str(device.get("driver", "")).lower()


def _env_files(value: Any) -> Iterator[str]:
    for entry in _as_list(value):
        if isinstance(entry, dict):
            path = entry.get("path")
            if isinstance(path, str):
                yield path
        elif isinstance(entry, str):
            yield entry


def _host_values(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [f"{k}:{v}" for k, v in value.items()]
    return [str(v) for v in _as_list(value)]


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _names(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [str(k) for k in value]
    return [str(v) for v in _as_list(value)]


def _mapping_items(value: Any) -> list[tuple[str, Any]]:
    if not isinstance(value, dict):
        return []
    return [(str(k), v) for k, v in value.items()]


__all__ = [
    "MAX_ALIASES",
    "MAX_DEPTH",
    "MAX_EVENTS",
    "MAX_EXPANDED_NODES",
    "MAX_SERVICES",
    "MAX_SEXAGESIMAL_GROUPS",
    "UNCONSTRUCTABLE",
    "ComposeAnalysis",
    "analyse_compose",
    "exposes_hidden",
    "load_compose",
    "scan_yaml",
]

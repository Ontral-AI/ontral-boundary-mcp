"""A deterministic, stateful, in-process fake Docker engine for BM-05 ownership tests (E-R2).

:class:`FakeEngine` answers the docker CLI vocabulary BM-05 uses, against an object table it keeps
itself: containers, networks, volumes and images, each with an engine-generated ID, a name and
labels. It models the engine behaviour the ownership invariant depends on:

* names are unique per kind (``run --name`` and ``network create`` on a taken name fail);
* ``volume create`` on an existing name **succeeds and changes nothing** (docker's idempotent
  create, which is what makes label-based adoption dangerous);
* label filters (``--filter label=k=v`` / ``label=k``) and ``{{.Labels}}`` (comma-joined text) and
  JSON ``inspect`` output, so both the old text parsing and exact-pair checks can be exercised;
* ``compose down`` removes everything carrying the project label, whoever created it.

**Images and tags (E-R3, N1).** These are the fake's *assumptions* about docker, not facts; each is a
must-prove item in ``docs/modules/BM-05.md`` (28 to 31):

* an image is found by its ID or by one of its tags (``RepoTags``), never by any other name;
* ``compose build`` is content-addressed: the same build spec with the same labels gives the same
  image ID, so two services or two runs can put several tags on one image; building a tag that names
  another image moves it (the old image keeps its other references);
* ``image rm <tag>`` removes that one reference; the image goes too only when it was the last
  reference and no container uses it; the last tag of an image a container uses is refused unless
  forced;
* ``image rm <ID>`` refuses (unless forced) an image that several tags reference or a stopped
  container uses, and always refuses one a running container uses; with at most one tag it removes
  the image and that tag; ``--force`` removes a multi-reference image with every tag;
* ``inspect --type image`` shows ``Id``, ``RepoTags``, ``RepoDigests`` and ``Config.Labels``.

**Probe containers (OCR-BM05-5).** ``create`` makes a stopped container (``--rm`` remembered,
``--network container:<id>`` refused unless that container exists and runs); ``start --attach``
"runs" the fixed probe program by reading its destination from the command and printing
``BND-PROBE-REACHABLE`` when ``(host, port)`` is in :attr:`EngineState.listeners`, otherwise
``BND-PROBE-REFUSED``; an ``--rm`` container is then removed. Container ``inspect`` shows ``Mounts``
(empty unless a test sets :attr:`Obj.mounts`). A view whose :attr:`FakeEngine.down` is set answers
every engine command as an unreachable daemon (a "dead process" that can no longer clean up).

Two :class:`FakeEngine` views can share one :class:`EngineState`, so two independent backends
(two "processes") see the same engine. It is synthetic: it proves control flow and command
construction only, never real isolation. Nothing is executed.
"""

from __future__ import annotations

import hashlib
import io
import itertools
import json
import posixpath
import tarfile
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from bm05_fakes import UNREACHABLE_STDERR, RecordedCli, healthy_cli, result
from bm05_tars import GOOD_REWARD

from ontral_boundary.execution.docker_cli import CliResult

KINDS = ("container", "network", "volume", "image")
_VALUE_FLAGS = frozenset(
    {
        "--name",
        "--label",
        "--filter",
        "--format",
        "--type",
        "--network",
        "--network-alias",
        "--runtime",
        "--pids-limit",
        "--memory",
        "--memory-swap",
        "--cpus",
        "--security-opt",
        "--cap-drop",
        "--iidfile",
        "--file",
        "-e",
        "--user",
        "--project-name",
        "--project-directory",
        "--env-file",
        "--timeout",
        "-f",
        "--entrypoint",
    }
)


class _OverrideLoader(yaml.SafeLoader):
    """Reads Boundary's override, whose ``ports: !reset []`` means an empty list."""


_OverrideLoader.add_constructor("!reset", lambda _loader, _node: [])


@dataclass
class Obj:
    kind: str
    id: str
    name: str
    labels: dict[str, str]
    created: str
    image: str = ""
    running: bool = True
    internal: bool = False
    tags: list[str] = field(default_factory=list)
    digests: list[str] = field(default_factory=list)
    network: str = ""
    command: tuple[str, ...] = ()
    auto_remove: bool = False
    mounts: Any = field(default_factory=list)
    """``inspect``'s ``Mounts`` (a list; a test may set any other shape to model unreadable output)."""
    runtime: str = "runc"
    """``inspect``'s ``HostConfig.Runtime``."""
    networks: dict[str, dict[str, str]] = field(default_factory=dict)
    """``inspect``'s ``NetworkSettings.Networks``: network name -> ``NetworkID``, ``IPAddress`` (...)."""
    restarting: bool = False
    paused: bool = False
    started_at: str = "2026-11-26T00:00:00.000000000Z"
    """``State.StartedAt`` (a restart changes it)."""
    restart_count: int = 0
    sandbox: str = ""
    """``NetworkSettings.SandboxID`` (empty: derived from the ID; a test sets it to model a new namespace)."""


@dataclass
class EngineState:
    """The engine's object table, shared by every :class:`FakeEngine` view (every "process")."""

    objects: dict[str, dict[str, Obj]] = field(default_factory=lambda: {k: {} for k in KINDS})
    counter: itertools.count[int] = field(default_factory=itertools.count)
    missing_images: set[str] = field(default_factory=set)
    log: list[tuple[str, tuple[str, ...]]] = field(default_factory=list)
    history: list[Obj] = field(default_factory=list)
    """Every object ever created, in order (removed ones included)."""
    listeners: set[tuple[str, int]] = field(default_factory=set)
    """``(service name or IP, port)`` pairs that accept a probe's connect: by service, every address of its
    container accepts; ``127.0.0.1`` stands for a container's own loopback (synthetic)."""
    default_runtime: str = "runc"
    """The runtime a container gets without ``--runtime`` (shown as ``HostConfig.Runtime``)."""
    resolve: dict[str, list[str]] = field(default_factory=dict)
    """Overrides of a probed name's resolution in the source namespace (a run-time ``/etc/hosts`` or
    resolver change by the agent); otherwise a name resolves to its container's shared-network addresses."""
    addresses: itertools.count[int] = field(default_factory=lambda: itertools.count(2))

    def attach(self, container: Obj, network: Obj) -> None:
        """Give ``container`` an address on ``network`` (as the engine's IPAM would)."""
        n = next(self.addresses)
        container.networks[network.name] = {"NetworkID": network.id, "IPAddress": f"10.89.{n // 250}.{n % 250 + 2}"}

    def owner(self, address: str) -> Obj | None:
        for obj in self.objects["container"].values():
            if any(spec.get("IPAddress") == address for spec in obj.networks.values()):
                return obj
        return None

    def new_id(self, kind: str, name: str) -> str:
        return hashlib.sha256(f"{kind}:{name}:{next(self.counter)}".encode()).hexdigest()

    def add(self, kind: str, name: str, labels: dict[str, str], **extra: Any) -> Obj:
        stamp = next(self.counter)
        ident = name if kind == "volume" else self.new_id(kind, name)
        if kind == "image":
            ident = "sha256:" + ident
        obj = Obj(kind, ident, name, dict(labels), f"2026-11-14T00:00:{stamp:06d}Z", **extra)
        self.objects[kind][ident] = obj
        self.history.append(obj)
        return obj

    def find(self, kind: str, ref: str) -> Obj | None:
        table = self.objects[kind]
        if ref in table:
            return table[ref]
        bare = ref.removeprefix("sha256:")
        for obj in table.values():
            named = obj.name == ref and kind != "image"  # an image is found by its ID or a tag only
            if named or obj.id.removeprefix("sha256:") == bare or ref in obj.tags:
                return obj
        return None

    def users(self, image: Obj) -> list[Obj]:
        """The containers that use ``image`` (running or stopped)."""
        return [c for c in self.objects["container"].values() if c.image == image.id]

    def tag(self, image: Obj, ref: str) -> None:
        """Point ``ref`` at ``image``; a tag names one image, so it leaves any other image."""
        for other in self.objects["image"].values():
            if other is not image and ref in other.tags:
                other.tags.remove(ref)
        if ref not in image.tags:
            image.tags.append(ref)

    def untag(self, ref: str) -> None:
        for obj in self.objects["image"].values():
            if ref in obj.tags:
                obj.tags.remove(ref)

    def named(self, kind: str, name: str) -> list[Obj]:
        return [o for o in self.objects[kind].values() if o.name == name]

    def remove(self, kind: str, obj: Obj) -> None:
        self.objects[kind].pop(obj.id, None)

    def everything(self) -> list[Obj]:
        return [o for kind in KINDS for o in self.objects[kind].values()]


def _merge_layer(into: dict[str, Any], layer: dict[str, Any]) -> None:
    """``layer`` merged over ``into`` (a later compose file over an earlier one)."""
    for top in ("networks", "volumes"):
        if layer.get(top):
            into.setdefault(top, {}).update(layer[top])
    services = into.setdefault("services", {})
    for name, spec in (layer.get("services") or {}).items():
        entry = dict(services.get(name) or {})
        for key, value in (spec or {}).items():
            if key == "build":
                given = {"context": value} if isinstance(value, str) else dict(value or {})
                entry["build"] = {**dict(entry.get("build") or {}), **given}
            else:
                entry[key] = value
        services[name] = entry


def _parse(args: Sequence[str]) -> tuple[dict[str, list[str]], list[str]]:
    flags: dict[str, list[str]] = {}
    positional: list[str] = []
    values = list(args)
    index = 0
    while index < len(values):
        arg = values[index]
        if arg in _VALUE_FLAGS and index + 1 < len(values):
            flags.setdefault(arg, []).append(values[index + 1])
            index += 2
            continue
        if arg.startswith("-") and not positional:
            flags.setdefault(arg, []).append("")
            index += 1
            continue
        positional.append(arg)
        index += 1
    return flags, positional


def _labels(pairs: Iterable[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for pair in pairs:
        key, _, value = pair.partition("=")
        out[key] = value
    return out


def _matches(obj: Obj, filters: Iterable[str]) -> bool:
    for item in filters:
        kind, _, spec = item.partition("=")
        if kind != "label":
            continue
        key, sep, value = spec.partition("=")
        if key not in obj.labels or (sep and obj.labels[key] != value):
            return False
    return True


def _joined(labels: dict[str, str]) -> str:
    return ",".join(f"{k}={v}" for k, v in labels.items())


def _format(obj: Obj, template: str) -> str:
    replacements = {
        "{{.ID}}": obj.id,
        "{{.Id}}": obj.id,
        "{{.Names}}": obj.name,
        "{{.Name}}": obj.name,
        "{{.Labels}}": _joined(obj.labels),
        "{{json .Labels}}": json.dumps(obj.labels if obj.kind == "volume" else _joined(obj.labels)),
        "{{json .Config.Labels}}": json.dumps(obj.labels),
        "{{.Image}}": obj.image,
        "{{.State.Running}}": "true" if obj.running else "false",
    }
    text = template
    for key, value in replacements.items():
        text = text.replace(key, value)
    return text


def _inspect_json(obj: Obj) -> dict[str, Any]:
    if obj.kind == "container":
        return {
            "Id": obj.id,
            "Name": "/" + obj.name,
            "Image": obj.image,
            "State": {
                "Running": obj.running,
                "Restarting": obj.restarting,
                "Paused": obj.paused,
                "StartedAt": obj.started_at,
            },
            "RestartCount": obj.restart_count,
            "Config": {"Labels": dict(obj.labels)},
            "HostConfig": {"Runtime": obj.runtime},
            "NetworkSettings": {
                "Networks": {k: dict(v) for k, v in obj.networks.items()},
                "SandboxID": obj.sandbox or f"sandbox-{obj.id[:16]}",
                "SandboxKey": f"/var/run/docker/netns/{(obj.sandbox or obj.id)[:12]}",
            },
            "Mounts": list(obj.mounts) if isinstance(obj.mounts, list) else obj.mounts,  # a test may set any shape
        }
    if obj.kind == "network":
        return {"Id": obj.id, "Name": obj.name, "Labels": dict(obj.labels), "Internal": obj.internal}
    if obj.kind == "volume":
        return {"Name": obj.name, "Labels": dict(obj.labels), "CreatedAt": obj.created, "Driver": "local"}
    return {
        "Id": obj.id,
        "RepoTags": list(obj.tags),
        "RepoDigests": list(obj.digests),
        "Config": {"Labels": dict(obj.labels)},
    }


def _tar(path: str) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        data = GOOD_REWARD
        info = tarfile.TarInfo(posixpath.basename(path.rstrip("/")) or "root")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class FakeEngine(RecordedCli):
    """One "process's" docker CLI over a shared :class:`EngineState`; overrides win by longest prefix."""

    def __init__(self, state: EngineState | None = None) -> None:
        super().__init__()
        self.state = state if state is not None else EngineState()
        self.responses.update(healthy_cli().responses)
        self.down = False

    # RecordedCli answers registered overrides (longest prefix); everything else reaches the engine.
    def _fallback(self, values: tuple[str, ...]) -> CliResult:
        self.state.log.append((hex(id(self)), values))
        if self.down:
            return result(stderr=UNREACHABLE_STDERR, exit_code=1, argv=values)
        return self._answer(values)

    # -- helpers for tests -----------------------------------------------------------------------
    def objects(self, kind: str) -> list[Obj]:
        return list(self.state.objects[kind].values())

    def ids(self, kind: str) -> set[str]:
        return set(self.state.objects[kind])

    def created(self, kind: str, suffix: str = "") -> list[Obj]:
        """Every object of ``kind`` ever created whose name ends with ``suffix`` (removed ones too)."""
        return [o for o in self.state.history if o.kind == kind and o.name.endswith(suffix)]

    def container_id(self, suffix: str = "-main") -> str:
        """The ID of the one container ever created whose name ends with ``suffix``."""
        (obj,) = self.created("container", suffix)
        return obj.id

    def plant(self, kind: str, name: str, labels: dict[str, str], **extra: Any) -> Obj:
        """Create an object directly in the engine (a foreign process's resource, or an attacker's)."""
        return self.state.add(kind, name, labels, **extra)

    # -- the engine --------------------------------------------------------------------------------
    def _answer(self, args: tuple[str, ...]) -> CliResult:
        head = args[0] if args else ""
        handlers = {
            "run": self._run,
            "create": self._create,
            "start": self._start,
            "ps": lambda a: self._list("container", a),
            "rm": lambda a: self._rm("container", a),
            "inspect": self._inspect,
            "exec": self._exec,
            "kill": self._kill,
            "cp": self._cp,
            "build": self._build,
            "pull": self._pull,
            "network": self._network,
            "volume": self._volume,
            "image": self._image,
            "compose": self._compose,
        }
        handler = handlers.get(head)
        if handler is None:
            return result(stderr=f"fake engine: unknown command {head!r}", exit_code=125, argv=args)
        return handler(args[1:])

    def _run(self, args: tuple[str, ...]) -> CliResult:
        flags, positional = _parse(args)
        name = (flags.get("--name") or [""])[0]
        if name and self.state.named("container", name):
            return result(stderr=f'Conflict. The container name "/{name}" is already in use', exit_code=125)
        image = positional[0] if positional else ""
        runtime = (flags.get("--runtime") or [self.state.default_runtime])[0]
        obj = self.state.add(
            "container", name or "anon", _labels(flags.get("--label", [])), image=image, runtime=runtime
        )
        network = (flags.get("--network") or [""])[0]
        joined = self.state.find("network", network) if network and network != "none" else None
        if network and network != "none" and joined is None:
            self.state.remove("container", obj)
            return result(stderr=f"network {network} not found", exit_code=125)
        if joined is not None:
            self.state.attach(obj, joined)
        return result(obj.id + "\n")

    def _create(self, args: tuple[str, ...]) -> CliResult:
        flags, positional = _parse(args)
        name = (flags.get("--name") or [""])[0]
        if name and self.state.named("container", name):
            return result(stderr=f'Conflict. The container name "/{name}" is already in use', exit_code=125)
        network = (flags.get("--network") or [""])[0]
        if network.startswith("container:"):
            target = self.state.find("container", network.removeprefix("container:"))
            if target is None:
                return result(stderr="Error response from daemon: No such container", exit_code=125)
        image = positional[0] if positional else ""
        obj = self.state.add(
            "container",
            name or "anon",
            _labels(flags.get("--label", [])),
            image=image,
            running=False,
            network=network,
            command=tuple(positional[1:]),
            auto_remove="--rm" in flags,
            runtime=(flags.get("--runtime") or [self.state.default_runtime])[0],
        )
        return result(obj.id + "\n")

    def _start(self, args: tuple[str, ...]) -> CliResult:
        flags, refs = _parse(args)
        obj = self.state.find("container", refs[-1]) if refs else None
        if obj is None:
            return result(stderr="Error response from daemon: No such container", exit_code=1)
        if obj.network.startswith("container:"):
            target = self.state.find("container", obj.network.removeprefix("container:"))
            if target is None or not target.running:
                return result(stderr="Error response from daemon: cannot join a stopped container", exit_code=1)
        output = ""
        if "--attach" in flags and len(obj.command) >= 6:
            source = self.state.find("container", obj.network.removeprefix("container:"))
            output = self._probe_program(source, obj.command[3], int(obj.command[4]), obj.command[6:])
        if obj.auto_remove:
            self.state.remove("container", obj)
        return result(output)

    def _names(self, source: Obj | None, host: str) -> list[str]:
        """How ``host`` resolves in ``source``'s namespace: an override, else its container's shared addresses."""
        if host in self.state.resolve:
            return list(self.state.resolve[host])
        if host == "127.0.0.1":
            return ["127.0.0.1"]
        if source is None:
            return []
        project = source.labels.get("com.docker.compose.project")
        shared = set(source.networks)
        out: list[str] = []
        for obj in self.objects("container"):
            canary = host == "boundary-canary" and obj.name.endswith("-canary")
            service = obj.labels.get("com.docker.compose.service") == host
            same = obj.labels.get("com.docker.compose.project") == project or canary
            if (canary or service) and same:
                out += [v["IPAddress"] for k, v in obj.networks.items() if k in shared]
        return out

    def _accepts(self, address: str, port: int) -> bool:
        if (address, port) in self.state.listeners:
            return True
        owner = self.state.owner(address)
        if owner is None:
            return False
        name = "boundary-canary" if owner.name.endswith("-canary") else owner.labels.get("com.docker.compose.service")
        return (str(name), port) in self.state.listeners

    def _probe_program(self, source: Obj | None, host: str, port: int, endpoints: Sequence[str]) -> str:
        """What the fixed probe program prints (synthetic: resolution and listeners are the fake's model)."""
        verified = set(endpoints)
        names = self._names(source, host)
        lines = ["BND-PROBE-2"]
        if names:
            inside = len(set(names) & verified)
            lines.append(f"RESOLVED {inside} {len(set(names) - verified)}")
            opened = next((a for a in names if self._accepts(a, port)), None)
            if opened is None:
                lines.append("NAME REFUSED")
            else:
                lines.append("NAME OPEN_VERIFIED" if opened in verified else "NAME OPEN_UNVERIFIED")
        else:
            lines += ["NORESOLVE", "NAME NORESOLVE"]
        for index, address in enumerate(endpoints):
            lines.append(f"ADDR {index} {'OPEN' if self._accepts(address, port) else 'REFUSED'}")
        return "\n".join(lines) + "\n"

    def _list(self, kind: str, args: tuple[str, ...]) -> CliResult:
        flags, _ = _parse(args)
        rows = [o for o in self.state.objects[kind].values() if _matches(o, flags.get("--filter", []))]
        template = (flags.get("--format") or [""])[0]
        if "--quiet" in flags or "-q" in flags or not template:
            return result("".join(o.id + "\n" for o in rows))
        return result("".join(_format(o, template) + "\n" for o in rows))

    def _rm(self, kind: str, args: tuple[str, ...]) -> CliResult:
        _, refs = _parse(args)
        errors = []
        for ref in refs:
            obj = self.state.find(kind, ref)
            if obj is None:
                errors.append(f"Error: No such {kind}: {ref}")
                continue
            self.state.remove(kind, obj)
        return result("\n".join(refs), "\n".join(errors), exit_code=1 if errors else 0)

    def _inspect(self, args: tuple[str, ...]) -> CliResult:
        flags, refs = _parse(args)
        kinds = [flags["--type"][0]] if "--type" in flags else list(KINDS)
        template = (flags.get("--format") or [""])[0]
        found: list[Obj] = []
        errors: list[str] = []
        for ref in refs:
            obj = next((o for k in kinds if (o := self.state.find(k, ref)) is not None), None)
            if obj is None:
                errors.append(f"Error: No such object: {ref}")
            else:
                found.append(obj)
        if template:
            out = "".join(_format(o, template) + "\n" for o in found)
        else:
            out = json.dumps([_inspect_json(o) for o in found])
        return result(out, "\n".join(errors), exit_code=1 if errors else 0)

    def _exec(self, args: tuple[str, ...]) -> CliResult:
        _, positional = _parse(args)
        obj = self.state.find("container", positional[0]) if positional else None
        if obj is None:
            return result(stderr="Error response from daemon: No such container", exit_code=1)
        if not obj.running:
            return result(stderr="Error response from daemon: container is not running", exit_code=1)
        return result("{}")

    def _kill(self, args: tuple[str, ...]) -> CliResult:
        _, refs = _parse(args)
        for ref in refs:
            obj = self.state.find("container", ref)
            if obj is not None:
                obj.running = False
        return result()

    def _cp(self, args: tuple[str, ...]) -> CliResult:
        source = args[0] if args else ""
        if source == "-":
            return result()
        container, _, path = source.partition(":")
        if self.state.find("container", container) is None:
            return result(stderr="Error: No such container", exit_code=1)
        return result(_tar(path))

    def _build(self, args: tuple[str, ...]) -> CliResult:
        flags, positional = _parse(args)
        context = positional[-1] if positional else ""
        labels = _labels(flags.get("--label", []))
        # content-addressed like a build cache: the same context and labels give the same image ID
        same = next((o for o in self.objects("image") if o.name == context and o.labels == labels), None)
        obj = same if same is not None else self.state.add("image", context, labels)
        iidfile = (flags.get("--iidfile") or [""])[0]
        if iidfile:
            Path(iidfile).write_text(obj.id, encoding="ascii")
        return result(stderr="fake build")

    def _pull(self, args: tuple[str, ...]) -> CliResult:
        _, refs = _parse(args)
        for ref in refs:
            self.state.missing_images.discard(ref)
        return result()

    def _image(self, args: tuple[str, ...]) -> CliResult:
        sub, rest = (args[0], args[1:]) if args else ("", ())
        if sub == "inspect":
            flags, refs = _parse(rest)
            ref = refs[-1] if refs else ""
            if ref in self.state.missing_images:
                return result(stderr=f"Error: No such image: {ref}", exit_code=1)
            obj = self.state.find("image", ref)
            ident = obj.id if obj is not None else "sha256:" + hashlib.sha256(f"base:{ref}".encode()).hexdigest()
            if "--format" in flags:
                return result(ident + "\n")
            return result(json.dumps([_inspect_json(obj)] if obj else [{"Id": ident, "RepoTags": [ref]}]))
        if sub in ("ls", "list"):
            return self._list("image", rest)
        if sub == "rm":
            return self._image_rm(rest)
        return result(stderr="fake engine: unknown image command", exit_code=125)

    def _image_rm(self, args: tuple[str, ...]) -> CliResult:
        """``image rm`` with reference semantics (see the module docstring; assumptions, must-prove 28 and 30)."""
        flags, refs = _parse(args)
        force = "--force" in flags or "-f" in flags
        out: list[str] = []
        errors: list[str] = []
        for ref in refs:
            tagged = next((o for o in self.objects("image") if ref in o.tags), None)
            if tagged is not None:
                users = self.state.users(tagged)
                if len(tagged.tags) == 1 and users and not force:
                    errors.append(
                        f'Error response from daemon: conflict: unable to remove repository reference "{ref}" '
                        f"(must force) - container {users[0].id[:12]} is using its referenced image {tagged.id[7:19]}"
                    )
                    continue
                tagged.tags.remove(ref)
                out.append(f"Untagged: {ref}")
                if not tagged.tags and not tagged.digests and not users:
                    self.state.remove("image", tagged)
                    out.append(f"Deleted: {tagged.id}")
                continue
            obj = self.state.objects["image"].get(ref) if ref.startswith("sha256:") else None
            if obj is None:
                errors.append(f"Error response from daemon: No such image: {ref}")
                continue
            users = self.state.users(obj)
            if any(u.running for u in users):
                errors.append(
                    f"Error response from daemon: conflict: unable to delete {obj.id[7:19]} (cannot be forced)"
                    f" - image is being used by running container {users[0].id[:12]}"
                )
                continue
            if users and not force:
                errors.append(
                    f"Error response from daemon: conflict: unable to delete {obj.id[7:19]} (must be forced)"
                    f" - image is being used by stopped container {users[0].id[:12]}"
                )
                continue
            if len(obj.tags) > 1 and not force:
                errors.append(
                    f"Error response from daemon: conflict: unable to delete {obj.id[7:19]} (must be forced)"
                    " - image is referenced in multiple repositories"
                )
                continue
            out += [f"Untagged: {t}" for t in obj.tags]
            self.state.remove("image", obj)
            out.append(f"Deleted: {obj.id}")
        return result("\n".join(out), "\n".join(errors), exit_code=1 if errors else 0)

    def _network(self, args: tuple[str, ...]) -> CliResult:
        sub, rest = (args[0], args[1:]) if args else ("", ())
        if sub == "create":
            flags, positional = _parse(rest)
            name = positional[-1] if positional else ""
            if self.state.named("network", name):
                return result(
                    stderr=f"Error response from daemon: network with name {name} already exists", exit_code=1
                )
            obj = self.state.add("network", name, _labels(flags.get("--label", [])), internal="--internal" in flags)
            return result(obj.id + "\n")
        if sub == "connect":
            _, positional = _parse(rest)
            network = self.state.find("network", positional[0]) if len(positional) == 2 else None
            member = self.state.find("container", positional[1]) if len(positional) == 2 else None
            if network is None or member is None:
                return result(stderr="Error: No such object", exit_code=1)
            self.state.attach(member, network)
            return result()
        if sub == "ls":
            return self._list("network", rest)
        if sub == "rm":
            return self._rm("network", rest)
        if sub == "inspect":
            return self._inspect(("--type", "network", *rest))
        return result(stderr="fake engine: unknown network command", exit_code=125)

    def _volume(self, args: tuple[str, ...]) -> CliResult:
        sub, rest = (args[0], args[1:]) if args else ("", ())
        if sub == "create":
            flags, positional = _parse(rest)
            name = positional[-1] if positional else ""
            if self.state.named("volume", name):
                return result(name + "\n")  # docker's idempotent create: the existing volume, unchanged
            self.state.add("volume", name, _labels(flags.get("--label", [])))
            return result(name + "\n")
        if sub == "inspect":
            return self._inspect(("--type", "volume", *rest))
        if sub == "ls":
            return self._list("volume", rest)
        if sub == "rm":
            return self._rm("volume", rest)
        return result(stderr="fake engine: unknown volume command", exit_code=125)

    # -- compose ----------------------------------------------------------------------------------
    def _compose(self, args: tuple[str, ...]) -> CliResult:
        flags, positional = _parse(args)
        if not positional:
            return result(stderr="fake compose: no subcommand", exit_code=125)
        project = (flags.get("--project-name") or [""])[0]
        files = [Path(f) for f in flags.get("--file", [])]
        sub, rest = positional[0], positional[1:]
        if sub == "build":
            return self._compose_build(project, files)
        if sub == "up":
            return self._compose_up(project, files)
        if sub == "ps":
            service = rest[-1] if rest else ""
            rows = [
                o
                for o in self.objects("container")
                if o.labels.get("com.docker.compose.project") == project
                and o.labels.get("com.docker.compose.service") == service
            ]
            return result("".join(o.id + "\n" for o in rows))
        if sub == "down":
            return self._compose_down(project, volumes="--volumes" in rest)
        return result(stderr=f"fake compose: unknown {sub}", exit_code=125)

    @staticmethod
    def _documents(files: list[Path]) -> tuple[dict[str, Any], dict[str, Any]]:
        """Every file before the last merged in order (compose layer 1, then the task's file); the last is
        Boundary's override. Merging is a model of compose's, kept to what BM-05 checks: services by name
        (a short ``build: <context>`` canonicalised first), top-level networks and volumes by key."""
        layers = files[:-1] if len(files) > 1 else files
        source: dict[str, Any] = {}
        for path in layers:
            _merge_layer(source, yaml.safe_load(path.read_text(encoding="utf-8")) or {})
        override: dict[str, Any] = {}
        if len(files) > 1:
            text = files[-1].read_text(encoding="utf-8")
            override = yaml.load(text, Loader=_OverrideLoader) or {}  # noqa: S506 - a SafeLoader subclass
        return source, override

    def _compose_build(self, project: str, files: list[Path]) -> CliResult:
        """Content-addressed: the same build spec and labels give one image ID, tagged once per service."""
        source, override = self._documents(files)
        for name, spec in (override.get("services") or {}).items():
            build = (source.get("services") or {}).get(name, {}).get("build")
            if build is not None:
                tag = spec.get("image", f"{project}-{name}")
                labels = dict((spec.get("build") or {}).get("labels") or {})
                key = "compose-build:" + json.dumps(build, sort_keys=True)  # never a tag, so never found as one
                same = next((o for o in self.objects("image") if o.name == key and o.labels == labels), None)
                self.state.tag(same if same is not None else self.state.add("image", key, labels), tag)
        return result()

    def _compose_up(self, project: str, files: list[Path]) -> CliResult:
        source, override = self._documents(files)
        compose_label = {"com.docker.compose.project": project}
        for key, spec in (override.get("networks") or {}).items():
            name = spec.get("name", f"{project}_{key}")
            if not self.state.named("network", name):
                labels = {**dict(spec.get("labels") or {}), **compose_label}
                self.state.add("network", name, labels, internal=bool(spec.get("internal")))
        for key, spec in (override.get("volumes") or {}).items():
            name = spec.get("name", f"{project}_{key}")
            if spec.get("external"):
                if not self.state.named("volume", name):
                    return result(stderr=f"external volume {name!r} not found", exit_code=1)
                continue
            if not self.state.named("volume", name):
                self.state.add("volume", name, {**dict(spec.get("labels") or {}), **compose_label})
        for name in source.get("services") or {}:
            container = f"{project}-{name}-1"
            if self.state.named("container", container):
                continue  # compose recreates or reuses its own project's container: it never refuses
            spec = (override.get("services") or {}).get(name, {})
            labels = {**dict(spec.get("labels") or {}), **compose_label, "com.docker.compose.service": name}
            built = self.state.find("image", spec.get("image", ""))
            image = built.id if built is not None else "sha256:" + "e" * 64  # inspect shows IDs, never tags
            runtime = str(spec.get("runtime") or self.state.default_runtime)
            obj = self.state.add("container", container, labels, image=image, runtime=runtime)
            joined = (source.get("services") or {}).get(name, {}).get("networks") or ["default"]
            for key in joined:
                spec_net = (override.get("networks") or {}).get(key) or {}
                network = self.state.find("network", spec_net.get("name", f"{project}_{key}"))
                if network is not None:
                    self.state.attach(obj, network)
        return result()

    def _compose_down(self, project: str, *, volumes: bool) -> CliResult:
        kinds = ["container", "network", *(["volume"] if volumes else [])]
        for kind in kinds:
            for obj in [o for o in self.objects(kind) if o.labels.get("com.docker.compose.project") == project]:
                self.state.remove(kind, obj)
        return result()


def shared_engines(count: int = 2) -> list[FakeEngine]:
    """``count`` CLI views (one per simulated process) over one engine."""
    state = EngineState()
    return [FakeEngine(state) for _ in range(count)]

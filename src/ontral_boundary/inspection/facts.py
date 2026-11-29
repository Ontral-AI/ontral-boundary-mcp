"""Static facts that the manifest and the observation rules need beyond the adapter description.

:func:`gather` performs every read BM-06 makes of environment files, and each one goes through
BM-01 (``SafePath.join`` plus ``read_bytes`` / ``read_text`` / ``read_toml``):

- the Dockerfiles the description names (bounded tokenizer, :mod:`.dockerfile`), each resolved for
  the builds that use it (:func:`.build_inputs.plan_builds`, OCR-BM12-9);
- ``isolation.hidden_paths`` from an unvalidated ``boundary.spec.toml`` (best effort: inspection
  never validates or approves a spec);
- the grader entry scripts, for absolute paths they reference (``grader.reads_paths``, best effort);
- the primary instruction file, for a short excerpt labelled untrusted (credentials masked first);
- when a grader-read path is placed into the agent's container by a COPY/ADD or a bind mount from
  the tree, the compose file and up to 64 runtime-image files, to find whether anything besides
  the grader references that file (:class:`GraderCopy`).

:func:`from_description` derives the same facts without reading anything (no Dockerfile, spec
or grader facts), so :func:`.observations.evaluate` stays a pure function.

Service topology and reward provenance are only described by BM-04's ``HarborDescription``
(its public type); for any other adapter the facts say so and the dependent rules are reported
as not evaluated.
"""

from __future__ import annotations

import fnmatch
import posixpath
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final, Protocol

from ontral_boundary.adapters.base import display
from ontral_boundary.adapters.harbor import HarborDescription
from ontral_boundary.adapters.harbor import baseline as hb
from ontral_boundary.contracts.enums import ComponentClass
from ontral_boundary.contracts.errors import BoundaryError
from ontral_boundary.contracts.ports import AdapterDescription
from ontral_boundary.contracts.records import GraderInfo, TaskInfo, UntrustedText
from ontral_boundary.workspace.readers import read_text, read_toml
from ontral_boundary.workspace.safepath import SafePath

from ._mask import masked, shown
from .build_inputs import BuildPlan, plan_builds
from .dockerfile import ABS_PATH_RE, BOM, CopyRef, DockerfileFacts, digest_pinned, read_dockerfile

SPEC_FILE: Final = "boundary.spec.toml"
HIDDEN_CLASSES: Final = frozenset(
    {ComponentClass.GRADER, ComponentClass.TESTS, ComponentClass.REFERENCE_SOLUTION, ComponentClass.ORACLE}
)
"""Classes that must not reach the agent: grader, tests, reference solution and oracles."""
EXCERPT_CHARS: Final = 600
INSTRUCTION_MAX_BYTES: Final = 1024 * 1024
GRADER_MAX_BYTES: Final = 256 * 1024
MAX_GRADER_FILES: Final = 16
MAX_READS_PATHS: Final = 200
MAX_DOCKERFILES: Final = 16
MAX_SPEC_HIDDEN: Final = 200
MAX_HIDDEN_FILES: Final = 5000
MAX_REFERENCE_FILES: Final = 64
REFERENCE_MAX_BYTES: Final = 256 * 1024
_GRADER_SUFFIXES: Final = ("", ".sh", ".bash", ".py", ".bat", ".cmd", ".ps1")
_GLOB: Final = frozenset("*?[")


class Classified(Protocol):
    """Anything with a task-relative path and a component class (BM-00 IdentityFile or ClassifiedFile)."""

    @property
    def rel_path(self) -> str: ...

    @property
    def component_class(self) -> ComponentClass: ...


@dataclass(frozen=True, slots=True)
class Service:
    """One service of the described topology (names are untrusted compose text)."""

    name: str
    task_declared: bool
    networks: tuple[str, ...]
    network_mode: str | None
    image: str | None
    built: bool
    volumes: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Topology:
    """Service attachments and reward provenance, as far as the adapter describes them."""

    compose_file: str | None
    services: tuple[Service, ...]
    networks: Mapping[str, bool]
    bind_mounts: tuple[str, ...]
    reward_dir_in_agent: bool | None


@dataclass(frozen=True, slots=True)
class GraderCopy:
    """A tree file placed into the agent's container that only the grader references.

    ``image_path`` is the container path the grader names, ``source`` the task-relative file (or
    directory) that a COPY/ADD or a bind mount puts there, ``location`` the Dockerfile line or
    compose key, and ``via`` is ``COPY``, ``ADD`` or ``bind mount``.
    """

    image_path: str
    source: str
    location: str
    via: str


@dataclass(frozen=True, slots=True)
class StaticFacts:
    """Inputs of the observation rules and of the manifest's runtime, paths and task sections."""

    adapter: str
    spec_found: bool = False
    spec_hidden: tuple[str, ...] = ()
    hidden_files: tuple[str, ...] = ()
    hidden_roots: tuple[str, ...] = ()
    dockerfiles: tuple[DockerfileFacts, ...] = ()
    contexts: Mapping[str, str] = field(default_factory=dict)
    main_dockerfile: str | None = None
    topology: Topology | None = None
    writable: tuple[tuple[str, str], ...] = ()
    solution_entry: str | None = None
    prebuilt_image: str | None = None
    allowed_hosts: tuple[str, ...] = ()
    task: TaskInfo | None = None
    instruction_chars: int | None = None
    grader: GraderInfo | None = None
    grader_copies: tuple[GraderCopy, ...] = ()
    unestablished_builds: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()


# ------------------------------------------------------------------------------------ helpers
def pinned(ref: str) -> bool:
    """True only when ``ref`` is a valid image reference ending in ``@sha256:<64 hex>``; a reference
    Compose interpolates (``$``) is never provably pinned."""
    return digest_pinned(ref)


def covers(prefix: str, path: str) -> bool:
    """True when ``path`` equals ``prefix`` or lies below it (``/``-separated, either side)."""
    base = prefix.rstrip("/")
    return not base or path == base or path.startswith(base + "/")


def _normal_rel(value: str) -> str | None:
    """A relative POSIX path from repository text, or ``None`` when it is absolute or escapes."""
    text = value.strip()
    if not text or "\\" in text or text.startswith("/") or "\x00" in text:
        return None
    is_dir = text.endswith("/")
    core = posixpath.normpath(text)
    if core in (".", "") or core.startswith("..") or "/../" in f"/{core}/":
        return None
    return core + "/" if is_dir else core


def _hidden_match(rel: str, spec_hidden: Sequence[str]) -> bool:
    return any(covers(item, rel) if item.endswith("/") else rel == item for item in spec_hidden)


def _hidden_roots(files: Sequence[Classified], spec_hidden: Sequence[str]) -> tuple[str, ...]:
    roots: set[str] = set(spec_hidden)
    for item in files:
        if item.component_class in HIDDEN_CLASSES:
            head, sep, _ = item.rel_path.partition("/")
            roots.add(head + "/" if sep else head)
    return tuple(sorted(roots, key=lambda r: r.encode("utf-8", "surrogateescape"))[:500])


_LONG_KINDS: Final = frozenset({"bind", "volume", "tmpfs", "npipe", "cluster", "image"})


@dataclass(frozen=True, slots=True)
class Mount:
    """One compose service volume as BM-04 renders it.

    BM-04 keeps a short-syntax entry as written (``src:target[:mode]`` or ``target``) and turns a
    long-syntax mapping into ``"<type>:<source>:<target>"``, dropping ``read_only``; for those
    ``writable`` is ``None`` (not described) and ``long_form`` is true.
    """

    kind: str
    source: str | None
    target: str
    writable: bool | None
    long_form: bool


def parse_volume(spec: str) -> Mount | None:
    """The mount a BM-04 volume string describes, or ``None`` when it names no container path."""
    parts = spec.split(":")
    if len(parts) == 3 and parts[0] in _LONG_KINDS and parts[2].startswith("/"):
        source = None if parts[1] in ("", "None") else parts[1]
        return Mount(parts[0], source, parts[2], None, True)
    if len(parts) == 1:
        return Mount("volume", None, parts[0], True, False) if parts[0].startswith("/") else None
    source, target = parts[0], parts[1]
    if not target.startswith("/"):
        return None
    mode = parts[2] if len(parts) > 2 else "rw"
    kind = "bind" if source.startswith((".", "/", "~")) else "volume"
    return Mount(kind, source, target, "ro" not in mode.split(","), False)


def topology_of(description: AdapterDescription) -> Topology | None:
    """Service attachments from BM-04's public ``HarborDescription``; ``None`` for other adapters."""
    if not isinstance(description, HarborDescription) or description.harbor.topology is None:
        return None
    topo = description.harbor.topology
    if topo.status == "unknown":
        return None
    provenance = description.harbor.reward_provenance
    return Topology(
        compose_file=topo.compose_file,
        services=tuple(
            Service(
                name=s.name,
                task_declared="task_overlay" in s.origin,
                networks=s.networks,
                network_mode=s.network_mode,
                image=s.image,
                built=s.build_context is not None,
                volumes=s.volumes,
            )
            for s in topo.services
        ),
        networks={n.name: n.internal for n in topo.networks},
        bind_mounts=topo.bind_mounts,
        reward_dir_in_agent=provenance.mounted_in_agent_container if provenance else None,
    )


def _contexts(description: AdapterDescription) -> tuple[dict[str, str], str | None]:
    """Dockerfile -> build context (task-relative, ``""`` for the root) and the main Dockerfile."""
    contexts: dict[str, str] = {}
    main: str | None = None
    if isinstance(description, HarborDescription) and description.harbor.topology is not None:
        for service in description.harbor.topology.services:
            if service.dockerfile and service.build_context is not None:
                context = "" if service.build_context in (".", "") else service.build_context.rstrip("/")
                contexts.setdefault(service.dockerfile, context)
                if service.name == hb.MAIN_SERVICE:
                    main = service.dockerfile
    dockerfile = description.runtime.dockerfile if description.runtime else None
    if dockerfile and dockerfile not in contexts:
        parent = posixpath.dirname(dockerfile)
        contexts[dockerfile] = "" if parent in (".", "") else parent
    return contexts, main or dockerfile


def _writable(
    topology: Topology | None, dockerfiles: Sequence[DockerfileFacts], main: str | None
) -> list[tuple[str, str]]:
    writable: list[tuple[str, str]] = []
    if topology is not None:
        if topology.reward_dir_in_agent:
            writable.append(
                (
                    hb.CONTAINER_VERIFIER_LOGS,
                    "shared verifier mode mounts it into the agent container for the whole trial",
                )
            )
        for service in topology.services:
            if service.name != hb.MAIN_SERVICE:
                continue
            mounts = ((spec, parse_volume(spec)) for spec in service.volumes)
            writable.extend(
                (mount.target, f"compose volume {shown(spec, 80)} of the agent service")
                for spec, mount in mounts
                if mount is not None and mount.writable is not False
            )
    for facts in dockerfiles:
        if main is not None and facts.path != main:
            continue
        writable.extend((volume, f"VOLUME in {facts.path}") for volume in facts.volumes if volume.startswith("/"))
    seen: set[str] = set()
    unique: list[tuple[str, str]] = []
    for path, why in writable:
        if path not in seen:
            seen.add(path)
            unique.append((path, why))
    return unique[:200]


def _harbor_extras(description: AdapterDescription) -> tuple[str | None, str | None, tuple[str, ...]]:
    """``(solution entry, prebuilt image, allowlisted hosts)`` from a Harbor description."""
    if not isinstance(description, HarborDescription):
        return None, None, ()
    details = description.harbor
    solve = hb.WINDOWS_SOLVE_ENTRY if details.os == "windows" else hb.LINUX_SOLVE_ENTRY
    hosts = details.network.allowed_hosts if details.network else ()
    return details.solution_entry or solve, details.docker_image, tuple(hosts)


def from_description(description: AdapterDescription, files: Sequence[Classified]) -> StaticFacts:
    """The facts derivable from the description alone (no file is read)."""
    contexts, main = _contexts(description)
    topology = topology_of(description)
    solution, prebuilt, hosts = _harbor_extras(description)
    return StaticFacts(
        adapter=description.adapter,
        unestablished_builds=plan_builds(description).unestablished,
        hidden_files=_hidden_files(files, ()),
        hidden_roots=_hidden_roots(files, ()),
        contexts=contexts,
        main_dockerfile=main,
        topology=topology,
        writable=tuple(_writable(topology, (), main)),
        solution_entry=solution,
        prebuilt_image=prebuilt,
        allowed_hosts=hosts,
    )


def _hidden_files(files: Sequence[Classified], spec_hidden: Sequence[str]) -> tuple[str, ...]:
    hidden = [
        f.rel_path for f in files if f.component_class in HIDDEN_CLASSES or _hidden_match(f.rel_path, spec_hidden)
    ]
    return tuple(hidden)


# ------------------------------------------------------------------------------------ reads
def _spec_hidden(root: SafePath, notes: list[str]) -> tuple[str, ...]:
    try:
        data = read_toml(root.join(SPEC_FILE))
    except BoundaryError as exc:
        notes.append(f"{SPEC_FILE}: not read for inspection ({exc.code.value}); spec hidden paths unknown")
        return ()
    isolation = data.get("isolation")
    raw = isolation.get("hidden_paths") if isinstance(isolation, dict) else None
    if raw is None:
        return ()
    if not isinstance(raw, list):
        notes.append(f"{SPEC_FILE}: isolation.hidden_paths is not a list; spec hidden paths unknown")
        return ()
    kept: list[str] = []
    for item in raw[:MAX_SPEC_HIDDEN]:
        rel = _normal_rel(item) if isinstance(item, str) and len(item) <= 1024 else None
        if rel is None:
            notes.append(f"{SPEC_FILE}: an isolation.hidden_paths entry is not a relative task path; ignored")
        elif rel not in kept:
            kept.append(rel)
    if len(raw) > MAX_SPEC_HIDDEN:
        notes.append(f"{SPEC_FILE}: more than {MAX_SPEC_HIDDEN} hidden paths; the rest were not used")
    return tuple(kept)


def _instruction(
    root: SafePath, files: Sequence[Classified], digest: str | None, notes: list[str]
) -> tuple[TaskInfo | None, int | None, str]:
    """The task section (component digest, untrusted excerpt), the instruction's length and text."""
    names = sorted(
        (f.rel_path for f in files if f.component_class is ComponentClass.INSTRUCTION),
        key=lambda n: (n != "instruction.md", n.encode("utf-8", "surrogateescape")),
    )
    if not names and digest is None:
        return None, None, ""
    excerpt: UntrustedText | None = None
    chars: int | None = None
    text = ""
    if names:
        try:
            text = read_text(root.join(names[0]), INSTRUCTION_MAX_BYTES).text
        except BoundaryError as exc:
            notes.append(f"{shown(names[0], 120)}: not read for an excerpt ({exc.code.value})")
        else:
            chars = len(text)
            excerpt = UntrustedText(untrusted=True, text=untrusted_excerpt(text))
    return TaskInfo(instruction_digest=digest, instruction_excerpt=excerpt), chars, text


def untrusted_excerpt(text: str, limit: int = EXCERPT_CHARS) -> str:
    """At most ``limit`` characters of ``text``: credentials masked, whitespace collapsed, control
    and bidi characters escaped.

    The whole text is masked before it is cut, so a secret that straddles the cut cannot leave a
    partial token behind; the collapsed head is masked again for secrets split by whitespace.
    """
    body = masked(text[1:] if text.startswith(BOM) else text)
    head = masked(" ".join(body[: limit * 4].split()))
    return display(head, limit)


def _grader(
    root: SafePath, description: AdapterDescription, files: Sequence[Classified], notes: list[str]
) -> GraderInfo | None:
    entry = next(
        (p.entry for p in description.phases if p.entry and (p.name == "verify" or p.name.endswith(".verify"))), None
    )
    candidates = [
        f.rel_path
        for f in files
        if f.component_class in (ComponentClass.GRADER, ComponentClass.TESTS)
        and posixpath.splitext(f.rel_path)[1].lower() in _GRADER_SUFFIXES
    ]
    if entry is None and not candidates:
        return None
    ordered = sorted(set(candidates), key=lambda n: (n != entry, n.encode("utf-8", "surrogateescape")))
    if len(ordered) > MAX_GRADER_FILES:
        notes.append(f"grader: more than {MAX_GRADER_FILES} grader scripts; paths read by the rest are not listed")
    reward_dir = description.reward_source.path
    reads: set[str] = set()
    for name in ordered[:MAX_GRADER_FILES]:
        try:
            text = read_text(root.join(name), GRADER_MAX_BYTES).text
        except BoundaryError as exc:
            notes.append(f"{shown(name, 120)}: not read for grader paths ({exc.code.value})")
            continue
        text = text[1:] if text.startswith(BOM) else text
        body = text.split("\n", 1)[1] if text.startswith("#!") and "\n" in text else text
        for match in ABS_PATH_RE.finditer(body):
            path = match.group(1)
            if len(path) <= 1024 and not covers(reward_dir, path):
                reads.add(path)
    listed = sorted(reads)
    if len(listed) > MAX_READS_PATHS:
        notes.append(f"grader: more than {MAX_READS_PATHS} referenced paths; the rest are not listed")
    return GraderInfo(entry=entry, reads_paths=tuple(listed[:MAX_READS_PATHS]))


# ------------------------------------------------------------------------------------ grader-only files
def _dirs_of(present: Iterable[str]) -> set[str]:
    dirs: set[str] = set()
    for rel in present:
        parent = posixpath.dirname(rel)
        while parent and parent not in dirs:
            dirs.add(parent)
            parent = posixpath.dirname(parent)
    return dirs


def _tree(context: str, rel: str) -> str:
    return posixpath.normpath(posixpath.join(context, rel) if context else rel)


def _below(path: str, base: str) -> str | None:
    """``path`` relative to directory ``base`` (``""`` for ``base`` itself), or ``None``."""
    root = base.rstrip("/")
    if not root:
        return path.lstrip("/").rstrip("/")
    if path.rstrip("/") == root:
        return ""
    if path.startswith(root + "/"):
        return path[len(root) + 1 :].rstrip("/")
    return None


def copy_sources_for(copy: CopyRef, context: str, path: str) -> list[str]:
    """Task-relative paths a COPY/ADD from build context ``context`` would place at ``path``."""
    rel = _below(path, copy.dest)
    if rel is None:
        return []
    out: list[str] = []
    for source in copy.sources:
        text = source[2:] if source.startswith("./") else source.lstrip("/")
        norm = "." if text in ("", ".", "./") else posixpath.normpath(text)
        if norm.startswith(".."):
            continue
        if norm == ".":
            if rel:
                out.append(_tree(context, rel))
        elif _GLOB & set(norm):
            parent, pattern = posixpath.split(norm)
            if rel and not _GLOB & set(parent) and fnmatch.fnmatchcase(rel.split("/", 1)[0], pattern):
                out.append(_tree(context, posixpath.join(parent, rel) if parent else rel))
        elif rel:
            out.append(_tree(context, posixpath.join(norm, rel)))
            if rel == posixpath.basename(norm):
                out.append(_tree(context, norm))
        else:
            out.append(_tree(context, norm))
    return out


def mount_sources_for(topology: Topology, path: str) -> list[tuple[str, str]]:
    """``(task-relative source, compose key)`` of bind mounts from the tree that cover ``path``."""
    compose = topology.compose_file or "."
    base = posixpath.dirname(compose)
    out: list[tuple[str, str]] = []
    for service in topology.services:
        if service.name != hb.MAIN_SERVICE:
            continue
        for index, spec in enumerate(service.volumes):
            mount = parse_volume(spec)
            if mount is None or mount.source is None or not mount.source.startswith("."):
                continue  # named volumes, tmpfs and host paths hold no tree files
            if mount.kind not in ("bind", "volume"):
                continue
            source = posixpath.normpath(posixpath.join(base, mount.source))
            rel = _below(path, mount.target)
            if source.startswith("..") or rel is None:
                continue
            out.append((posixpath.join(source, rel) if rel else source, f"{compose}:services.main.volumes[{index}]"))
    return out


def _mount_targets(topology: Topology | None) -> set[str]:
    targets: set[str] = set()
    for service in topology.services if topology else ():
        for spec in service.volumes:
            mount = parse_volume(spec)
            if mount is not None:
                targets.add(mount.target.rstrip("/"))
    return targets


def _long_form_notes(topology: Topology | None) -> list[str]:
    """Known unknowns for long-form volumes of the agent service, whose ``read_only`` is not reported."""
    notes: list[str] = []
    for service in topology.services if topology else ():
        if service.name != hb.MAIN_SERVICE:
            continue
        for index, spec in enumerate(service.volumes):
            mount = parse_volume(spec)
            if mount is not None and mount.long_form:
                notes.append(
                    f"{shown(topology.compose_file or '.', 80) if topology else '.'}:services.main.volumes[{index}]: "
                    f"long-form {shown(mount.kind, 16)} mount at {shown(mount.target, 80)}; the adapter does not "
                    "report read_only, so it is treated as writable"
                )
    return notes


def _references(
    root: SafePath,
    files: Sequence[Classified],
    *,
    dockerfiles: Sequence[DockerfileFacts],
    topology: Topology | None,
    instruction: str,
    notes: list[str],
) -> tuple[set[str], list[tuple[str, str]]]:
    """Absolute paths, and ``(file, text)`` pairs, from the non-grader parts of the environment.

    Sources: the Dockerfiles' non-COPY instructions and heredocs, the instruction, the compose
    file (without its mount targets) and up to :data:`MAX_REFERENCE_FILES` runtime-image files
    other than the Dockerfiles, all read through BM-01. A candidate's own text is left out when
    that candidate is checked (:func:`_grader_copies`).
    """
    paths: set[str] = set()
    for dockerfile in dockerfiles:
        paths.update(p.rstrip("/") for p in dockerfile.referenced_paths)
    texts: list[tuple[str, str]] = [("", instruction)] if instruction else []
    if topology is not None and topology.compose_file:
        try:
            compose = read_text(root.join(topology.compose_file), REFERENCE_MAX_BYTES).text
        except BoundaryError:
            compose = ""
        found = {m.group(1).rstrip("/") for m in ABS_PATH_RE.finditer(compose)}
        paths.update(found - _mount_targets(topology))
    skip = {d.path for d in dockerfiles}
    runtime = sorted(
        (f.rel_path for f in files if f.component_class is ComponentClass.RUNTIME_IMAGE and f.rel_path not in skip),
        key=lambda n: n.encode("utf-8", "surrogateescape"),
    )
    unreadable = 0
    for name in runtime[:MAX_REFERENCE_FILES]:
        try:
            texts.append((name, read_text(root.join(name), REFERENCE_MAX_BYTES).text))
        except BoundaryError:
            unreadable += 1
    if len(runtime) > MAX_REFERENCE_FILES:
        notes.append(
            f"grader-only files: references were looked up in the first {MAX_REFERENCE_FILES} of "
            f"{len(runtime)} runtime-image files"
        )
    if unreadable:
        notes.append(f"grader-only files: {unreadable} runtime-image file(s) could not be read for references")
    return paths, texts


def _referenced(image_path: str, paths: set[str], texts: Sequence[str]) -> bool:
    """True when anything outside the grader names ``image_path`` (or a directory above it, or
    its file name)."""
    target = image_path.rstrip("/")
    if any(target == p or target.startswith(p + "/") for p in paths):
        return True
    name = posixpath.basename(target)
    token = re.compile(rf"(?<![A-Za-z0-9_.-]){re.escape(name)}(?![A-Za-z0-9_.-])")
    return any(token.search(text) for text in texts)


def _grader_copies(
    root: SafePath,
    files: Sequence[Classified],
    *,
    dockerfiles: Sequence[DockerfileFacts],
    contexts: Mapping[str, str],
    topology: Topology | None,
    grader: GraderInfo | None,
    instruction: str,
    notes: list[str],
) -> tuple[GraderCopy, ...]:
    """Files the grader reads that a COPY/ADD or a bind mount from the tree puts into the agent's
    container and that nothing else in the environment references."""
    if grader is None:
        return ()
    if not grader.reads_paths:
        notes.append(
            "grader scripts name no absolute paths that can be read statically (opaque grader), so whether "
            "the image or a mount holds files that only the grader reads is unknown"
        )
        return ()
    present = {f.rel_path for f in files}
    dirs = _dirs_of(present)
    candidates: list[GraderCopy] = []
    for path in grader.reads_paths:
        for dockerfile in dockerfiles:
            context = contexts.get(dockerfile.path, posixpath.dirname(dockerfile.path))
            for copy in dockerfile.copies:
                if copy.from_stage is not None or copy.heredoc or copy.unresolved or not copy.sources:
                    continue
                for source in copy_sources_for(copy, context, path):
                    if source in present or source in dirs:
                        loc = f"{dockerfile.path}:{copy.line}"
                        candidates.append(GraderCopy(path, source, loc, copy.instruction))
        for source, key in mount_sources_for(topology, path) if topology else ():
            if source in present or source in dirs:
                candidates.append(GraderCopy(path, source, key, "bind mount"))
    if not candidates:
        return ()
    paths, texts = _references(
        root, files, dockerfiles=dockerfiles, topology=topology, instruction=instruction, notes=notes
    )
    kept = [
        c
        for c in candidates
        if not _referenced(
            c.image_path, paths, [t for n, t in texts if n != c.source and not n.startswith(c.source + "/")]
        )
    ]
    seen: set[tuple[str, str, str]] = set()
    unique_copies: list[GraderCopy] = []
    for item in kept:
        ident = (item.image_path, item.source, item.location)
        if ident not in seen:
            seen.add(ident)
            unique_copies.append(item)
    return tuple(unique_copies)


def gather(
    root: SafePath,
    description: AdapterDescription,
    files: Sequence[Classified],
    *,
    instruction_digest: str | None,
) -> StaticFacts:
    """Read what the rules and the manifest need (see the module docstring); never raises for an
    unreadable environment file: each one becomes a note (a known unknown)."""
    base = from_description(description, files)
    plan: BuildPlan = plan_builds(description)
    notes: list[str] = list(plan.unestablished)
    present = {f.rel_path for f in files}
    spec_found = SPEC_FILE in present
    spec_hidden = _spec_hidden(root, notes) if spec_found else ()
    names = [n for n in base.contexts if n in present]
    dockerfiles = [read_dockerfile(root, name, plan.inputs_for(name)) for name in names[:MAX_DOCKERFILES]]
    if len(names) > MAX_DOCKERFILES:
        notes.append(f"more than {MAX_DOCKERFILES} Dockerfiles; the rest were not read")
    notes.extend(
        f"{shown(name, 120)}: named as a Dockerfile but not present; not read"
        for name in base.contexts
        if name not in present
    )
    hidden = _hidden_files(files, spec_hidden)
    if len(hidden) > MAX_HIDDEN_FILES:
        notes.append(f"more than {MAX_HIDDEN_FILES} hidden-candidate files; COPY coverage checked the first ones")
    for facts in dockerfiles:
        notes.extend(facts.notes)
    for context in sorted(set(base.contexts.values())):
        ignore = f"{context}/.dockerignore" if context else ".dockerignore"
        if ignore in present:
            notes.append(f"{shown(ignore, 120)} is not applied, so COPY coverage may be over-estimated")
    notes.extend(_long_form_notes(base.topology))
    task, chars, instruction = _instruction(root, files, instruction_digest, notes)
    grader = _grader(root, description, files, notes)
    grader_copies = _grader_copies(
        root,
        files,
        dockerfiles=dockerfiles,
        contexts=base.contexts,
        topology=base.topology,
        grader=grader,
        instruction=instruction,
        notes=notes,
    )
    return StaticFacts(
        adapter=base.adapter,
        spec_found=spec_found,
        spec_hidden=spec_hidden,
        hidden_files=hidden[:MAX_HIDDEN_FILES],
        hidden_roots=_hidden_roots(files, spec_hidden),
        dockerfiles=tuple(dockerfiles),
        contexts=base.contexts,
        main_dockerfile=base.main_dockerfile,
        topology=base.topology,
        writable=tuple(_writable(base.topology, dockerfiles, base.main_dockerfile)),
        solution_entry=base.solution_entry,
        prebuilt_image=base.prebuilt_image,
        allowed_hosts=base.allowed_hosts,
        task=task,
        instruction_chars=chars,
        grader=grader,
        grader_copies=grader_copies,
        unestablished_builds=plan.unestablished,
        notes=tuple(notes),
    )


def unique(items: Iterable[str]) -> list[str]:
    """``items`` without repeats, first occurrence kept."""
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


__all__ = [
    "EXCERPT_CHARS",
    "HIDDEN_CLASSES",
    "SPEC_FILE",
    "Classified",
    "GraderCopy",
    "Mount",
    "Service",
    "StaticFacts",
    "Topology",
    "copy_sources_for",
    "covers",
    "from_description",
    "gather",
    "mount_sources_for",
    "parse_volume",
    "pinned",
    "topology_of",
    "unique",
    "untrusted_excerpt",
]

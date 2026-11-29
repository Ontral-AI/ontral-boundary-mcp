"""Change sets: which files and component classes differ between two environment versions.

:func:`compute` compares two file-level manifests (``[path, class, sha256, size]`` rows, the rows
``environment_id`` is derived from) and :func:`compute_components` compares per-class digests
when a file-level manifest is unavailable (granularity ``component``).

A changed path is one of three kinds (:class:`PathChange.status`):

``classified``
    A trusted rule assigns it a role: task definition, instruction, grader, tests, reference
    solution, topology, oracle, spec, an image-definition file (``Dockerfile``, ``Containerfile``,
    ``.dockerignore``, the manifest's ``runtime.dockerfile``) or a build-context file a
    ``COPY``/``ADD`` source of that version's Dockerfile covers. Its classes count as changed.
``runtime_input``
    The adapter places it in a catch-all runtime-input class (``RUNTIME_IMAGE`` "everything else
    under environment/", ``DATA``), or in ``OTHER`` for an adapter BM-12 has no rules for, and no
    rule says whether or how it enters the runtime. It is listed in ``unclassified_changes`` and
    makes runtime evidence UNKNOWN; it does not count as a classified class change.
``unclassified``
    No rule classifies it and it is not a runtime input (``OTHER`` under an adapter whose layout
    BM-12 knows, for example a task's ``README.md``). It is listed in ``unclassified_changes``
    only.

A path is ``classified`` when either version holding it classifies it. Adapter classification is
trusted Boundary code: repository files cannot reclassify themselves. Every function here is pure
and runs in time linear in the number of files (plus a bounded COPY-pattern check).
"""

from __future__ import annotations

import fnmatch
import posixpath
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Final, Literal

from ontral_boundary.contracts.enums import ChangeKind, ComponentClass
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

MAX_FILES: Final = 1_000_000
"""Rows per side (the identity record's own bound)."""
MAX_COPY_PATTERNS: Final = 256
"""COPY/ADD sources considered per version; further sources cover nothing (conservative)."""

CATCH_ALL_CLASSES: Final = frozenset({ComponentClass.RUNTIME_IMAGE, ComponentClass.DATA})
"""Classes the Harbor adapter fills by catch-all rules ("everything else under environment/",
step data): their files are runtime inputs whose role no rule establishes."""
RUNTIME_CLASSES: Final = frozenset({ComponentClass.RUNTIME_IMAGE, ComponentClass.RUNTIME_TOPOLOGY})
"""Classes whose dependence makes an evidence item runtime evidence."""
KNOWN_LAYOUT_ADAPTERS: Final = frozenset({"harbor"})
"""Adapters whose layout BM-12 knows: their ``OTHER`` files never enter a container."""
IMAGE_DEFINITION_NAMES: Final = frozenset({"Dockerfile", "Containerfile", ".dockerignore"})
_GLOB_CHARS: Final = frozenset("*?[")

Status = Literal["classified", "runtime_input", "unclassified"]
Granularity = Literal["file", "component"]
_RANK: Final[Mapping[Status, int]] = {"classified": 0, "runtime_input": 1, "unclassified": 2}


@dataclass(frozen=True, slots=True)
class FileRow:
    """One file of a file-level manifest: exact NFC path, class, ``sha256:<hex>`` and size."""

    path: str
    component_class: ComponentClass
    sha256: str
    size: int


@dataclass(frozen=True, slots=True)
class RuntimeInputs:
    """Trusted adapter knowledge about runtime inputs, per version.

    ``base_specific`` / ``target_specific`` are exact paths that a rule classifies specifically in
    that version (the manifest's Dockerfile, COPY/ADD-covered build-context files).
    ``other_is_runtime_input`` is true for adapters whose layout BM-12 does not know, so their
    ``OTHER`` files may enter a container.
    """

    base_specific: frozenset[str] = frozenset()
    target_specific: frozenset[str] = frozenset()
    other_is_runtime_input: bool = False

    @classmethod
    def for_adapters(
        cls,
        base_adapter: str | None,
        target_adapter: str | None,
        *,
        base_specific: Iterable[str] = (),
        target_specific: Iterable[str] = (),
    ) -> RuntimeInputs:
        """Rules for two adapters: ``OTHER`` is a runtime input unless both layouts are known."""
        known = base_adapter in KNOWN_LAYOUT_ADAPTERS and target_adapter in KNOWN_LAYOUT_ADAPTERS
        return cls(frozenset(base_specific), frozenset(target_specific), other_is_runtime_input=not known)


@dataclass(frozen=True, slots=True)
class PathChange:
    """One changed path: its display class (target's when present), change kind, every class it
    had in either version, and whether a rule classifies it (see the module docstring)."""

    path: str
    component_class: ComponentClass
    change: ChangeKind
    classes: frozenset[ComponentClass]
    status: Status


@dataclass(frozen=True, slots=True)
class ChangeSet:
    """What differs between a base and a target version.

    ``changed_classes`` holds the classes with a *classified* change (file granularity) or a
    differing class digest (component granularity). ``base_index`` maps ``(class, sha256)`` to the
    base paths with that content, for file-level dependency digests.

    ``target_trusted`` is fail-closed (default ``False``): only a target whose digests come from a
    content read (a verifying directory inspection) or an integrity-verified packet (which stands
    for the audited version it records) may support REUSE. Otherwise every would-be REUSE is
    UNKNOWN with ``untrusted_reason``; INVALID and RERUN are unaffected.
    """

    granularity: Granularity
    changes: tuple[PathChange, ...]
    changed_classes: frozenset[ComponentClass]
    base_components: Mapping[ComponentClass, str]
    target_components: Mapping[ComponentClass, str]
    base_index: Mapping[tuple[ComponentClass, str], tuple[str, ...]] = field(
        default_factory=lambda: MappingProxyType({})
    )
    changed_paths: frozenset[str] = frozenset()
    target_trusted: bool = False
    untrusted_reason: str = "target digests not verified by a content read (stat cache only)"
    unclassified_runtime: tuple[str, ...] = ()
    """Changed runtime inputs that no rule classifies (they make runtime evidence UNKNOWN)."""
    unclassified_runtime_classes: frozenset[ComponentClass] = frozenset()
    """Classes those runtime inputs have in either version."""
    unclassified: tuple[str, ...] = ()
    """Every changed path no rule classifies (``unclassified_changes``), runtime inputs included."""

    def class_changed(self, component_class: ComponentClass) -> bool:
        """True when ``component_class`` has a classified change."""
        return component_class in self.changed_classes

    def files_changed(self, component_class: ComponentClass, digest: str) -> bool | None:
        """For a file-level dependency: did any base file of this class with this content change?

        ``None`` when no base file has that class and digest (the dependency cannot be resolved
        at file level, or the granularity is ``component``).
        """
        paths = self.base_index.get((component_class, digest))
        if paths is None:
            return None
        return any(p in self.changed_paths for p in paths)


def path_key(path: str) -> bytes:
    """The identity sort key: UTF-8 bytes of the NFC path."""
    return unicodedata.normalize("NFC", path).encode("utf-8", "surrogateescape")


def is_image_definition(path: str) -> bool:
    """True for Dockerfiles and their ignore file (``Dockerfile``, ``*.Dockerfile``, ``Dockerfile.*``)."""
    name = posixpath.basename(path)
    return (
        name in IMAGE_DEFINITION_NAMES
        or name.endswith((".Dockerfile", ".dockerfile"))
        or name.startswith("Dockerfile.")
    )


def _status(row: FileRow, specific: frozenset[str], other_runtime: bool) -> Status:
    cls = row.component_class
    if cls is ComponentClass.OTHER:
        return "runtime_input" if other_runtime else "unclassified"
    if cls in CATCH_ALL_CLASSES and not (is_image_definition(row.path) or row.path in specific):
        return "runtime_input"
    return "classified"


def _check_size(rows: Mapping[str, FileRow], side: str) -> None:
    if len(rows) > MAX_FILES:
        raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, f"the {side} manifest lists more than {MAX_FILES} files")


def compute(
    base_files: Mapping[str, FileRow],
    target_files: Mapping[str, FileRow],
    adapter_runtime_inputs: RuntimeInputs,
    *,
    base_components: Mapping[ComponentClass, str] | None = None,
    target_components: Mapping[ComponentClass, str] | None = None,
) -> ChangeSet:
    """File-level change set: ADDED, MODIFIED (digest, size or class differ) and REMOVED per path.

    Keys of the mappings are exact paths (as hashed). Changes are ordered by UTF-8 path bytes, so
    the result is deterministic. ``base_components`` / ``target_components`` are the per-class
    digests of the same versions (kept for class-level dependency resolution). Raises
    INPUT_TOO_LARGE above :data:`MAX_FILES` rows per side.
    """
    _check_size(base_files, "base")
    _check_size(target_files, "target")
    rules = adapter_runtime_inputs
    changes: list[PathChange] = []
    for path, before in base_files.items():
        after = target_files.get(path)
        if after is None:
            changes.append(_change(path, before, None, rules))
        elif (
            after.sha256 != before.sha256
            or after.size != before.size
            or after.component_class is not before.component_class
        ):
            changes.append(_change(path, before, after, rules))
    for path, after in target_files.items():
        if path not in base_files:
            changes.append(_change(path, None, after, rules))
    changes.sort(key=lambda c: path_key(c.path))
    changed_classes = frozenset(cls for c in changes if c.status == "classified" for cls in c.classes)
    index: dict[tuple[ComponentClass, str], list[str]] = {}
    for row in base_files.values():
        index.setdefault((row.component_class, row.sha256), []).append(row.path)
    return ChangeSet(
        granularity="file",
        changes=tuple(changes),
        changed_classes=changed_classes,
        base_components=MappingProxyType(dict(base_components or {})),
        target_components=MappingProxyType(dict(target_components or {})),
        base_index=MappingProxyType({key: tuple(paths) for key, paths in index.items()}),
        changed_paths=frozenset(c.path for c in changes),
        unclassified_runtime=tuple(c.path for c in changes if c.status == "runtime_input"),
        unclassified_runtime_classes=frozenset(
            cls for c in changes if c.status == "runtime_input" for cls in c.classes
        ),
        unclassified=tuple(c.path for c in changes if c.status != "classified"),
    )


def _change(path: str, before: FileRow | None, after: FileRow | None, rules: RuntimeInputs) -> PathChange:
    statuses: list[Status] = []
    classes: set[ComponentClass] = set()
    if before is not None:
        statuses.append(_status(before, rules.base_specific, rules.other_is_runtime_input))
        classes.add(before.component_class)
    if after is not None:
        statuses.append(_status(after, rules.target_specific, rules.other_is_runtime_input))
        classes.add(after.component_class)
    # Classified when any version holding the path classifies it.
    status = min(statuses, key=lambda s: _RANK[s])
    if after is not None:
        kind = ChangeKind.ADDED if before is None else ChangeKind.MODIFIED
        shown_class = after.component_class
    elif before is not None:
        kind = ChangeKind.REMOVED
        shown_class = before.component_class
    else:
        raise ValueError("a change needs a base or a target row")
    return PathChange(path, shown_class, kind, frozenset(classes), status)


def compute_components(
    base_components: Mapping[ComponentClass, str], target_components: Mapping[ComponentClass, str]
) -> ChangeSet:
    """Component-level change set from per-class digests only (no file manifest on one side).

    A class counts as changed when its digest differs or it exists on one side only. No path is
    known, so nothing can be shown independent of a change at file level: callers must not reuse
    anything from such a change set (DIFF-PACKET-002).
    """
    classes = set(base_components) | set(target_components)
    changed = frozenset(c for c in classes if base_components.get(c) != target_components.get(c))
    return ChangeSet(
        granularity="component",
        changes=(),
        changed_classes=changed,
        base_components=MappingProxyType(dict(base_components)),
        target_components=MappingProxyType(dict(target_components)),
    )


def copy_covered(paths: Iterable[str], context_dir: str, sources: Sequence[str]) -> frozenset[str]:
    """Paths (exact, relative to the environment root) that a COPY/ADD source list covers.

    ``context_dir`` is the build context relative to the environment root (the Dockerfile's
    directory). A source covers a path when it names it, names a directory above it, is ``.``
    (the whole context), or is a glob pattern that matches it. Sources with variables, remote
    URLs, ``..`` or more than :data:`MAX_COPY_PATTERNS` of them cover nothing: an uncovered file
    stays an unclassified runtime input, which is the conservative outcome.
    """
    prefix = f"{context_dir}/" if context_dir else ""
    exact: list[str] = []
    globs: list[str] = []
    whole = False
    for raw in list(sources)[:MAX_COPY_PATTERNS]:
        text = raw.strip().lstrip("/")
        if not text or "$" in text or "://" in text or "\\" in text:
            continue
        norm = posixpath.normpath(text)
        if norm == ".":
            whole = True
            continue
        if norm.startswith("..") or norm.startswith("/"):
            continue
        (globs if _GLOB_CHARS & set(norm) else exact).append(prefix + norm)
    covered: set[str] = set()
    for path in paths:
        if not path.startswith(prefix):
            continue
        named = any(path == e or path.startswith(e + "/") for e in exact)
        if whole or named or any(fnmatch.fnmatchcase(path, g) or fnmatch.fnmatchcase(path, g + "/*") for g in globs):
            covered.add(path)
    return frozenset(covered)


__all__ = [
    "CATCH_ALL_CLASSES",
    "IMAGE_DEFINITION_NAMES",
    "KNOWN_LAYOUT_ADAPTERS",
    "MAX_FILES",
    "RUNTIME_CLASSES",
    "ChangeSet",
    "FileRow",
    "Granularity",
    "PathChange",
    "RuntimeInputs",
    "Status",
    "compute",
    "compute_components",
    "copy_covered",
    "is_image_definition",
    "path_key",
]

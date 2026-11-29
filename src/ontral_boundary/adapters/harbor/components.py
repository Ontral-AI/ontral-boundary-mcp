"""Classification of Harbor task files into component classes, and per-class digests.

Mapping (``docs/ADAPTER_GUIDE.md`` has the full table):

=====================================================  ====================
``task.toml``                                          TASK_DEFINITION
``instruction.md``, ``trajectory.json`` (and per step) INSTRUCTION
``environment/docker-compose.yaml``                    RUNTIME_TOPOLOGY
everything else under ``environment/``                 RUNTIME_IMAGE
``tests/test.sh`` (``test.bat`` on Windows), per step  GRADER (the entry)
everything else under ``tests/``                       TESTS
``solution/`` (and per step)                           REFERENCE_SOLUTION
``steps/<name>/workdir/`` and other step files         DATA
``boundary.spec.toml``                                 SPEC
``boundary/``                                          ORACLE
anything else (README.md, .gitignore, ...)             OTHER
=====================================================  ====================

Only the walk is used: classification never opens a file.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence

from ontral_boundary.contracts.enums import ComponentClass
from ontral_boundary.contracts.ids import IdentityFile, derive_component_digests
from ontral_boundary.contracts.ports import ClassifiedFile, FileEntry
from ontral_boundary.contracts.records import ComponentDigest

from . import baseline as hb

_HEX = frozenset("0123456789abcdef")


def classify(rel_path: str, *, os_name: str = hb.DEFAULT_OS) -> ComponentClass:
    """The component class of a task-relative POSIX path (see the module table)."""
    parts = rel_path.split("/")
    head = parts[0]
    if len(parts) == 1:
        if head == hb.CONFIG_FILE:
            return ComponentClass.TASK_DEFINITION
        if head in (hb.INSTRUCTION_FILE, hb.TRAJECTORY_FILE):
            return ComponentClass.INSTRUCTION
        if head == hb.SPEC_FILE:
            return ComponentClass.SPEC
        return ComponentClass.OTHER
    if head == hb.ENVIRONMENT_DIR:
        return ComponentClass.RUNTIME_TOPOLOGY if rel_path == hb.COMPOSE_FILE else ComponentClass.RUNTIME_IMAGE
    if head == hb.TESTS_DIR:
        return ComponentClass.GRADER if rel_path == _test_entry(os_name) else ComponentClass.TESTS
    if head == hb.SOLUTION_DIR:
        return ComponentClass.REFERENCE_SOLUTION
    if head == hb.BOUNDARY_DIR:
        return ComponentClass.ORACLE
    if head == hb.STEPS_DIR and len(parts) >= 3:
        return _classify_step(parts[2:], os_name)
    return ComponentClass.OTHER


def _classify_step(rest: list[str], os_name: str) -> ComponentClass:
    if len(rest) == 1 and rest[0] in (hb.INSTRUCTION_FILE, hb.TRAJECTORY_FILE):
        return ComponentClass.INSTRUCTION
    if rest[0] == hb.TESTS_DIR:
        entry = _test_entry(os_name).split("/", 1)[1]
        return ComponentClass.GRADER if rest[1:] == [entry] else ComponentClass.TESTS
    if rest[0] == hb.SOLUTION_DIR:
        return ComponentClass.REFERENCE_SOLUTION
    return ComponentClass.DATA


def _test_entry(os_name: str) -> str:
    return hb.WINDOWS_TEST_ENTRY if os_name == "windows" else hb.LINUX_TEST_ENTRY


def classify_walk(
    walk: Sequence[FileEntry], *, os_name: str = hb.DEFAULT_OS, prefix_depth: int = 0
) -> tuple[ClassifiedFile, ...]:
    """Classify every file and link in ``walk`` (directories are skipped).

    ``prefix_depth=1`` is for datasets: the first path component (the task ID) is stripped
    before classifying, and files at the dataset root are OTHER.
    """
    out: list[ClassifiedFile] = []
    for entry in walk:
        if entry.kind == "dir":
            continue
        rel = entry.rel_path
        if prefix_depth:
            parts = rel.split("/", prefix_depth)
            component = classify(parts[-1], os_name=os_name) if len(parts) > prefix_depth else ComponentClass.OTHER
        else:
            component = classify(rel, os_name=os_name)
        out.append(ClassifiedFile(rel_path=rel, component_class=component))
    return tuple(out)


def normalize_digest(value: str | None) -> str | None:
    """``sha256:<64 hex>`` from either that form or bare hex; ``None`` for anything else."""
    if value is None:
        return None
    text = value.lower().removeprefix("sha256:")
    if len(text) == 64 and set(text) <= _HEX:
        return "sha256:" + text
    return None


def component_digests(
    files: Iterable[ClassifiedFile], walk: Sequence[FileEntry], read_digests: Mapping[str, tuple[str, int]]
) -> dict[ComponentClass, ComponentDigest]:
    """Per-class digests (BM-00 ``derive_component_digests``) for classes whose every file is hashed.

    Digests come from the walk's ``sha256`` or from files the adapter read itself
    (``read_digests``: rel path to ``(sha256, size)``). A class with any unhashed file gets no
    digest, never a partial one; BM-02 computes the full identity.
    """
    entries = {e.rel_path: e for e in walk}
    by_class: dict[ComponentClass, list[IdentityFile]] = {}
    incomplete: set[ComponentClass] = set()
    for item in files:
        entry = entries.get(item.rel_path)
        known = read_digests.get(item.rel_path)
        digest = known[0] if known else normalize_digest(entry.sha256 if entry else None)
        size = known[1] if known else (entry.size if entry else -1)
        if digest is None or size < 0:
            incomplete.add(item.component_class)
            continue
        try:
            row = IdentityFile(rel_path=item.rel_path, component_class=item.component_class, sha256=digest, size=size)
        except ValueError:
            incomplete.add(item.component_class)
            continue
        by_class.setdefault(item.component_class, []).append(row)
    complete = {cls: rows for cls, rows in by_class.items() if cls not in incomplete}
    digests: dict[ComponentClass, ComponentDigest] = {}
    for cls, digest in derive_component_digests([r for rows in complete.values() for r in rows]).items():
        digests[cls] = ComponentDigest(digest=digest, files=len(complete[cls]))
    return digests


__all__ = ["classify", "classify_walk", "component_digests", "normalize_digest"]

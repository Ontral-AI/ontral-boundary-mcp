"""Detection of Harbor task directories and datasets of tasks (static; nothing is executed).

A directory is a Harbor **task** when ``task.toml`` is a regular file at its root and either:

* ``instruction.md`` is a regular file at its root (single-step), or
* ``task.toml`` declares a non-empty ``[[steps]]`` array (multi-step). The baseline detects steps
  this way (``TaskPaths.has_configured_steps``), and multi-step tasks have no root
  ``instruction.md``.

Otherwise it is a **dataset** when at least one immediate subdirectory is a task. Subdirectories
come in name order; links (symlinks, junctions) are never followed and are not tasks.

Every read goes through BM-01: ``SafePath.join`` for containment, ``bounded_walk`` for the
listing and ``read_text`` (1 MiB cap) for ``task.toml``.
"""

from __future__ import annotations

import os
import stat
import tomllib
from dataclasses import dataclass
from typing import Final

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.workspace.readers import read_text
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.scope import WalkLimits
from ontral_boundary.workspace.walk import bounded_walk

from . import baseline as hb

LOOKED_FOR: Final = "looked for task.toml plus instruction.md or [[steps]]"
LOOKED_FOR_DATASET: Final = "or immediate subdirectories that are such Harbor tasks"
MAX_DATASET_ENTRIES: Final = 10_000
_LISTING_LIMITS: Final = WalkLimits(max_files=MAX_DATASET_ENTRIES + 1, max_total_bytes=2**62, max_depth=2)


@dataclass(frozen=True, slots=True)
class TaskProbe:
    """Result of probing one directory: is it a task, and which kind."""

    is_task: bool
    multi_step: bool = False
    reason: str = ""


def regular_file(root: SafePath, rel: str) -> SafePath | None:
    """``root/rel`` as a ``SafePath`` when it exists and is a regular file, else ``None``.

    Containment is checked by ``SafePath.join``. A path that escapes the approved roots raises
    SCOPE_VIOLATION, which is never treated as "absent".
    """
    try:
        path = root.join(rel)
    except BoundaryError as exc:
        if exc.code is ErrorCode.NOT_FOUND:
            return None
        raise
    try:
        info = os.stat(path.path)
    except OSError:
        return None
    return path if stat.S_ISREG(info.st_mode) else None


def declares_steps(config: SafePath) -> bool:
    """True when ``task.toml`` parses and has a non-empty top-level ``steps`` array.

    It mirrors ``TaskPaths.has_configured_steps``: unparsable TOML counts as "no steps".
    INPUT_TOO_LARGE (over 1 MiB) is raised, because detection cannot then be decided.
    """
    text = read_text(config).text
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError):
        return False
    return bool(data.get("steps"))


def probe_task(root: SafePath) -> TaskProbe:
    """Whether ``root`` itself is a Harbor task (see the module docstring)."""
    config = regular_file(root, hb.CONFIG_FILE)
    if config is None:
        return TaskProbe(False, reason="no task.toml")
    if regular_file(root, hb.INSTRUCTION_FILE) is not None:
        return TaskProbe(True, multi_step=False, reason="task.toml and instruction.md")
    if declares_steps(config):
        return TaskProbe(True, multi_step=True, reason="task.toml with a non-empty [[steps]] array")
    return TaskProbe(False, reason="task.toml has neither a root instruction.md nor a non-empty [[steps]] array")


def subdirectories(root: SafePath) -> tuple[list[str], list[str]]:
    """Immediate subdirectory names of ``root`` in name order, and the names of links skipped.

    The listing comes from ``bounded_walk`` and stops at the first entry below the top level.
    More than :data:`MAX_DATASET_ENTRIES` entries raises INPUT_TOO_LARGE.
    """
    dirs: list[str] = []
    links: list[str] = []
    walk = bounded_walk(root, _LISTING_LIMITS)
    try:
        for entry in walk:
            if "/" in entry.rel_path:
                break
            if entry.kind == "dir":
                dirs.append(entry.rel_path)
            elif entry.kind in ("symlink", "junction", "other"):
                links.append(entry.rel_path)
    finally:
        close = getattr(walk, "close", None)
        if callable(close):
            close()
    if len(dirs) + len(links) > MAX_DATASET_ENTRIES:
        raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, f"more than {MAX_DATASET_ENTRIES} dataset entries")
    return sorted(dirs), sorted(links)


def dataset_tasks(root: SafePath) -> tuple[list[str], list[str]]:
    """Task IDs (subdirectory names) of the tasks directly below ``root``, and skipped links."""
    names, links = subdirectories(root)
    tasks = [name for name in names if probe_task(root.join(name)).is_task]
    return tasks, links


__all__ = [
    "LOOKED_FOR",
    "LOOKED_FOR_DATASET",
    "MAX_DATASET_ENTRIES",
    "TaskProbe",
    "dataset_tasks",
    "declares_steps",
    "probe_task",
    "regular_file",
    "subdirectories",
]

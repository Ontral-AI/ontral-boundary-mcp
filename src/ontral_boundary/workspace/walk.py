"""Bounded, no-follow directory walk.

``bounded_walk`` lists a directory tree without following any link: symlinks, Windows
junctions and other reparse points are reported as entries and never traversed, whether they
point inside the approved roots or not. Links whose real target lies outside every approved
root are marked ``escape`` (and logged as ``walk.escape`` without the target). The walk stops
with INPUT_TOO_LARGE as soon as it would exceed ``max_files`` entries, ``max_total_bytes`` of
regular-file size or ``max_depth`` directory levels; sizes come from ``lstat`` only, so no file
is ever opened or read.
"""

from __future__ import annotations

import errno
import logging
import os
import stat
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Final, Literal

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import FileEntry as PortFileEntry

from ._events import display, emit
from ._paths import is_within, real
from .denylist import is_denylisted
from .safepath import SafePath
from .scope import WalkLimits

EntryKind = Literal["file", "dir", "symlink", "junction", "other"]
LinkStatus = Literal["in_scope", "escape", "dangling", "loop"]
_REPARSE: Final = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_TAG_SYMLINK: Final = 0xA000000C
_TAG_MOUNT_POINT: Final = 0xA0000003
_CANCEL_CHECK_EVERY: Final = 512
_LIMIT_HINT: Final = "raise [limits] {name} in the user config file to walk larger trees"


@dataclass(frozen=True, slots=True)
class FileEntry:
    """One walk entry. ``rel_path`` is POSIX, relative to the walked directory, and keeps the
    on-disk name unchanged (escape it with ``_events.display`` or JSON before showing it).

    ``denylisted`` is judged on the path relative to the approved root.
    ``symlink_target_rel`` is the link target relative to the walked directory when the target
    lies inside it (``.`` for the directory itself), else ``None``. ``link_status`` is ``None``
    for non-links. ``error`` is set for a directory that could not be listed (the listing below
    it is then incomplete).
    """

    rel_path: str
    kind: EntryKind
    size: int
    mode: int
    is_symlink: bool
    symlink_target_rel: str | None
    escape: bool
    denylisted: bool
    link_status: LinkStatus | None = None
    error: str | None = None

    def to_json(self) -> dict[str, object]:
        """JSON-ready mapping; ``json.dumps`` escapes any control characters in the name."""
        return {
            "rel_path": self.rel_path,
            "kind": self.kind,
            "size": self.size,
            "mode": self.mode,
            "is_symlink": self.is_symlink,
            "symlink_target_rel": self.symlink_target_rel,
            "escape": self.escape,
            "denylisted": self.denylisted,
            "link_status": self.link_status,
            "error": self.error,
        }

    def as_port_entry(self) -> PortFileEntry:
        """BM-00's ``ports.FileEntry``: junctions map to ``symlink``, other entries to ``file``."""
        kind: Literal["file", "dir", "symlink"]
        if self.kind in ("symlink", "junction"):
            kind = "symlink"
        elif self.kind == "dir":
            kind = "dir"
        else:
            kind = "file"
        return PortFileEntry(rel_path=self.rel_path, kind=kind, size=self.size)


def _too_large(walked: SafePath, name: str, value: int, what: str) -> BoundaryError:
    emit(logging.WARNING, "walk.limit", limit=name, value=value, requested=display(walked.requested))
    hint = _LIMIT_HINT.format(name=name)
    return BoundaryError(ErrorCode.INPUT_TOO_LARGE, f"walk stopped: more than {value} {what} ({name}={value}; {hint})")


def _link_kind(entry: os.DirEntry[str], info: os.stat_result) -> EntryKind | None:
    if entry.is_symlink():
        return "symlink"
    if getattr(info, "st_file_attributes", 0) & _REPARSE:
        tag = getattr(info, "st_reparse_tag", 0)
        if tag == _TAG_SYMLINK:
            return "symlink"
        return "junction" if tag == _TAG_MOUNT_POINT else "other"
    return None


def _is_loop(error: OSError) -> bool:
    return error.errno == errno.ELOOP or getattr(error, "winerror", None) == 1921


def _link_target(walked: SafePath, link: str) -> tuple[LinkStatus, str | None]:
    """Where a link points, judged on real paths; the target itself is never logged."""
    try:
        target = real(link)
    except (OSError, ValueError):
        return "dangling", None
    if not walked.scope.contains(target):
        return "escape", None
    try:
        real(link, strict=True)
    except OSError as error:
        return ("loop" if _is_loop(error) else "dangling"), None
    base = str(walked.path)
    if not is_within(target, base):
        return "in_scope", None
    relative = os.path.relpath(target, base).replace(os.sep, "/")
    return "in_scope", relative


def bounded_walk(
    path: SafePath, limits: WalkLimits | None = None, *, cancel: CancelToken | None = None
) -> Iterator[FileEntry]:
    """Yield every entry below the directory ``path`` without following links.

    Entries of one directory come in name order, directories depth-first. Raises
    INVALID_ARGUMENT when ``path`` is not a directory, INPUT_TOO_LARGE (with the limit's name
    and how to raise it, logged as ``walk.limit``) past ``max_files`` entries, ``max_total_bytes``
    of regular-file size or ``max_depth`` levels, and AUDIT_CANCELLED when ``cancel`` fires.
    A directory that cannot be listed is yielded with ``error`` set and not descended into.
    """
    bounds = limits or WalkLimits()
    try:
        top = os.lstat(path.path)
    except OSError as exc:
        raise BoundaryError(ErrorCode.NOT_FOUND, f"{display(path.requested)} cannot be listed") from exc
    if not stat.S_ISDIR(top.st_mode) or getattr(top, "st_file_attributes", 0) & _REPARSE:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{display(path.requested)} is not a directory")
    count = 0
    total = 0
    stack: list[tuple[str, str, int]] = [(str(path.path), "", 1)]
    while stack:
        directory, prefix, depth = stack.pop()
        if depth > bounds.max_depth:
            raise _too_large(path, "max_depth", bounds.max_depth, "directory levels")
        batch: list[os.DirEntry[str]] = []
        try:
            with os.scandir(directory) as iterator:
                for item in iterator:
                    count += 1
                    if count > bounds.max_files:
                        raise _too_large(path, "max_files", bounds.max_files, "entries")
                    if cancel is not None and count % _CANCEL_CHECK_EVERY == 0:
                        cancel.raise_if_cancelled()
                    batch.append(item)
        except OSError as exc:
            if not prefix:
                raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{display(path.requested)} cannot be listed") from exc
            yield FileEntry(
                prefix, "dir", 0, 0, False, None, False, _denylisted(path, prefix), None, type(exc).__name__
            )
            continue
        batch.sort(key=lambda item: item.name)
        subdirectories: list[tuple[str, str, int]] = []
        for item in batch:
            entry = _entry(path, item, prefix + item.name)
            if entry.kind == "file":
                total += entry.size
                if total > bounds.max_total_bytes:
                    raise _too_large(path, "max_total_bytes", bounds.max_total_bytes, "bytes of file content")
            elif entry.kind == "dir":
                subdirectories.append((item.path, entry.rel_path + "/", depth + 1))
            if entry.escape:
                emit(logging.WARNING, "walk.escape", rel_path=display(entry.rel_path), kind=entry.kind)
            yield entry
        stack.extend(reversed(subdirectories))


def _denylisted(walked: SafePath, rel_path: str) -> bool:
    """Denylist check on the path relative to the approved root, not to the walked directory,
    so a walk that starts inside ``.aws/`` or ``.ssh/`` still flags every entry."""
    base = walked.rel_path
    return is_denylisted(rel_path.rstrip("/") if base == "." else f"{base}/{rel_path}")


def _entry(walked: SafePath, item: os.DirEntry[str], rel_path: str) -> FileEntry:
    info = item.stat(follow_symlinks=False)
    denylisted = _denylisted(walked, rel_path)
    link = _link_kind(item, info)
    if link is not None:
        status, target = _link_target(walked, item.path)
        return FileEntry(
            rel_path, link, 0, info.st_mode, link == "symlink", target, status == "escape", denylisted, status
        )
    if stat.S_ISDIR(info.st_mode):
        return FileEntry(rel_path, "dir", 0, info.st_mode, False, None, False, denylisted)
    if stat.S_ISREG(info.st_mode):
        return FileEntry(rel_path, "file", info.st_size, info.st_mode, False, None, False, denylisted)
    return FileEntry(rel_path, "other", 0, info.st_mode, False, None, False, denylisted)

"""Verified snapshots: an immutable copy of an environment version for sandbox builds.

``Snapshot.create`` copies exactly the files a manifest lists from the environment root into
``<state>/tmp/<run_id>/`` and verifies every file's size and sha256 against the manifest while
copying, so the snapshot is made from verified bytes. Any difference (a file changed, vanished
or became a link) raises CONFLICT naming the file and removes the partial snapshot. Copies are
real copies (never hard links, because sandbox runs may mutate them) and are made read-only.

State machine: CREATING -> READY -> IN_USE -> CLEANED, or ORPHANED when ``cleanup`` cannot
remove everything (for example a file still open on Windows). The directory is named by its
run ID, so BM-02's recovery sweep can find and remove orphans; ``CleanupReport`` names the
residual paths.

Denylisted files are copied only because the manifest lists them as part of the environment's
own build context; their content is never returned or logged.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import os
import re
import secrets
import stat
import threading
import time
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Final

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import IdentityFile

from ._events import display, emit
from ._paths import is_within, real
from .readers import open_regular
from .safepath import SafePath
from .scope import WalkLimits

RUN_ID_PATTERN: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
CHANGED: Final = "environment changed since inspection; re-run boundary_inspect"
_CHUNK: Final = 1024 * 1024
_REMOVE_ATTEMPTS: Final = 3
_REMOVE_PAUSE_S: Final = 0.05
_REPARSE: Final = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_DIRECTORY_ATTRIBUTE: Final = getattr(stat, "FILE_ATTRIBUTE_DIRECTORY", 0x10)


class SnapshotState(StrEnum):
    CREATING = "CREATING"
    READY = "READY"
    IN_USE = "IN_USE"
    CLEANED = "CLEANED"
    ORPHANED = "ORPHANED"


@dataclass(frozen=True, slots=True)
class SnapshotManifest:
    """What to copy: the environment root and its identity files (BM-02 computes the digests)."""

    environment_id: str
    source: SafePath
    files: tuple[IdentityFile, ...]


@dataclass(frozen=True, slots=True)
class CleanupReport:
    """Outcome of :meth:`Snapshot.cleanup`; ``residual`` paths are relative to the snapshot."""

    run_id: str
    state: SnapshotState
    removed: bool
    path: str
    residual: tuple[str, ...] = ()


def _conflict(rel_path: str) -> BoundaryError:
    return BoundaryError(ErrorCode.CONFLICT, f"{display(rel_path)}: {CHANGED}")


def _is_link(info: os.stat_result) -> bool:
    """A symlink (POSIX or Windows), junction or any other reparse point: never descended into."""
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & _REPARSE)


def _is_windows_directory(info: os.stat_result) -> bool:
    return bool(getattr(info, "st_file_attributes", 0) & _DIRECTORY_ATTRIBUTE)


def _writable(path: str, is_dir: bool) -> None:
    """Make a real file or directory removable. Never called on a link: chmod would follow it."""
    with contextlib.suppress(OSError):
        os.chmod(path, stat.S_IRWXU if is_dir else stat.S_IREAD | stat.S_IWRITE)


def _entries(top: Path) -> list[tuple[str, os.stat_result]]:
    """Every entry below ``top`` (children before their parent), from ``lstat`` only.

    A link, junction or other reparse point is an entry of its own and is never descended into,
    so nothing outside ``top`` is ever listed, changed or removed.
    """
    ordered: list[tuple[str, os.stat_result]] = []
    stack: list[str] = [str(top)]
    while stack:
        directory = stack.pop()
        try:
            with os.scandir(directory) as iterator:
                children = [item.path for item in iterator]
        except OSError:
            continue
        for child in children:
            try:
                info = os.lstat(child)
            except OSError:
                continue
            ordered.append((child, info))
            if stat.S_ISDIR(info.st_mode) and not _is_link(info):
                stack.append(child)
    ordered.sort(key=lambda item: item[0].count(os.sep), reverse=True)
    return ordered


def _remove_entry(path: str, info: os.stat_result) -> bool:
    """Remove one entry; a link is removed itself (``rmdir`` for a directory link), never its target."""
    link = _is_link(info)
    as_directory = (stat.S_ISDIR(info.st_mode) and not link) or (link and _is_windows_directory(info))
    for attempt in range(_REMOVE_ATTEMPTS):
        try:
            if not link:
                _writable(path, as_directory)
            if as_directory:
                os.rmdir(path)
            else:
                os.remove(path)
        except FileNotFoundError:
            return True
        except OSError:
            if attempt + 1 < _REMOVE_ATTEMPTS:
                time.sleep(_REMOVE_PAUSE_S)
        else:
            return True
    return not os.path.lexists(path)


def _remove_tree(top: Path) -> list[str]:
    """Remove ``top`` bottom-up without entering any link; return what could not be removed.

    If ``top`` itself is a link, only the link is removed. Residual paths are relative to ``top``;
    a directory kept only by residual entries below it is not listed separately.
    """
    residual: list[str] = []
    try:
        top_info = os.lstat(top)
    except FileNotFoundError:
        return residual
    if _is_link(top_info) or not stat.S_ISDIR(top_info.st_mode):
        return [] if _remove_entry(str(top), top_info) else ["."]
    _writable(str(top), True)
    for path, info in _entries(top):
        if stat.S_ISDIR(info.st_mode) and not _is_link(info):
            _writable(path, True)  # entries can only be removed from a writable directory
    for path, info in _entries(top):
        if _remove_entry(path, info):
            continue
        relative = Path(path).relative_to(top).as_posix()
        if not any(item.startswith(relative + "/") for item in residual):
            residual.append(relative)
    if not _remove_entry(str(top), top_info) and not residual:
        residual.append(".")
    return residual


class Snapshot:
    """A verified copy of one environment version (implements ``SnapshotRef``).

    Create with :meth:`create`; call :meth:`cleanup` when done (it is idempotent).
    """

    def __init__(self, path: Path, environment_id: str, run_id: str, files: tuple[str, ...]) -> None:
        self._path = path
        self._environment_id = environment_id
        self._run_id = run_id
        self._files = files
        self._state = SnapshotState.CREATING
        self._lock = threading.Lock()

    @property
    def path(self) -> Path:
        return self._path

    @property
    def environment_id(self) -> str:
        return self._environment_id

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def files(self) -> tuple[str, ...]:
        """Relative POSIX paths of the copied files, in copy order."""
        return self._files

    @property
    def state(self) -> SnapshotState:
        return self._state

    @classmethod
    def create(
        cls,
        manifest: SnapshotManifest,
        dest_root: str | os.PathLike[str],
        *,
        run_id: str | None = None,
        limits: WalkLimits | None = None,
    ) -> Snapshot:
        """Copy and verify every manifest file into ``<dest_root>/<run_id>/``.

        ``dest_root`` must lie inside the scope's ``state_tmp``. Raises SCOPE_VIOLATION for any
        other destination, INVALID_ARGUMENT for a malformed run ID or duplicate paths, CONFLICT
        when the run directory exists or a file differs from the manifest (the partial snapshot
        is then removed), and INPUT_TOO_LARGE past ``max_files`` or ``max_total_bytes``.
        """
        bounds = limits or WalkLimits()
        scope = manifest.source.scope
        identifier = run_id if run_id is not None else "run_" + secrets.token_hex(10)
        if not RUN_ID_PATTERN.fullmatch(identifier):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "run_id must be 1-64 letters, digits, '_' or '-'")
        names = [entry.rel_path for entry in manifest.files]
        if len(set(names)) != len(names):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the manifest lists a path twice")
        if len(names) > bounds.max_files:
            raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, f"the manifest lists more than {bounds.max_files} files")
        if sum(entry.size for entry in manifest.files) > bounds.max_total_bytes:
            raise BoundaryError(
                ErrorCode.INPUT_TOO_LARGE, f"the manifest lists more than {bounds.max_total_bytes} bytes"
            )
        state_tmp = real(str(scope.state_tmp))
        destination = real(os.fspath(dest_root))
        if not is_within(destination, state_tmp):
            raise BoundaryError(
                ErrorCode.SCOPE_VIOLATION, "snapshots are created only below the state directory's tmp/"
            )
        os.makedirs(destination, exist_ok=True)
        top = Path(destination) / identifier
        try:
            top.mkdir()
        except FileExistsError as exc:
            raise BoundaryError(ErrorCode.CONFLICT, f"snapshot {display(identifier)} already exists") from exc
        snapshot = cls(top, manifest.environment_id, identifier, tuple(sorted(names)))
        try:
            for entry in sorted(manifest.files, key=lambda item: item.rel_path):
                _copy_verified(manifest.source, entry, top)
            _make_read_only(top)
        except BaseException:
            _remove_tree(top)
            raise
        snapshot._state = SnapshotState.READY
        emit(logging.INFO, "snapshot.ready", run_id=display(identifier), files=len(names))
        return snapshot

    def mark_in_use(self) -> None:
        """READY -> IN_USE; raises CONFLICT from any other state."""
        with self._lock:
            if self._state is not SnapshotState.READY:
                raise BoundaryError(ErrorCode.CONFLICT, f"snapshot {display(self._run_id)} is {self._state.value}")
            self._state = SnapshotState.IN_USE

    def cleanup(self) -> CleanupReport:
        """Remove the snapshot directory; ORPHANED with residual paths when that is impossible.

        Idempotent: a CLEANED snapshot reports CLEANED again; an ORPHANED one is retried.
        """
        with self._lock:
            if self._state is SnapshotState.CLEANED:
                return CleanupReport(self._run_id, SnapshotState.CLEANED, True, str(self._path))
            residual = tuple(_remove_tree(self._path))
            if residual:
                self._state = SnapshotState.ORPHANED
                emit(logging.WARNING, "snapshot.orphaned", run_id=display(self._run_id), residual=len(residual))
                return CleanupReport(self._run_id, self._state, False, str(self._path), residual)
            self._state = SnapshotState.CLEANED
            return CleanupReport(self._run_id, self._state, True, str(self._path))


def _make_parents(top: Path, parts: list[str], rel_path: str) -> None:
    """Create the parent directories of a copy one level at a time, refusing any existing link.

    ``mkdir(parents=True)`` would follow a link planted in the snapshot and create directories
    outside it; here every existing component must be a real directory.
    """
    current = top
    for part in parts:
        current = current / part
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            current.mkdir()
            continue
        if _is_link(info) or not stat.S_ISDIR(info.st_mode):
            raise BoundaryError(ErrorCode.SCOPE_VIOLATION, f"{display(rel_path)}: a snapshot directory is a link")


def _copy_verified(source: SafePath, entry: IdentityFile, top: Path) -> None:
    try:
        located = source.join(entry.rel_path)
    except BoundaryError as error:
        if error.code is ErrorCode.NOT_FOUND:
            raise _conflict(entry.rel_path) from None
        raise
    expected_rel = Path(entry.rel_path).as_posix()
    if Path(located.path).relative_to(source.path).as_posix() != expected_rel:
        raise _conflict(entry.rel_path)  # a component is now a link, or the name changed
    parts = entry.rel_path.split("/")
    _make_parents(top, parts[:-1], entry.rel_path)
    target = top.joinpath(*parts)
    descriptor, _info = open_regular(located)
    digest = hashlib.sha256()
    copied = 0
    try:
        output = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        try:
            while True:
                chunk = os.read(descriptor, _CHUNK)
                if not chunk:
                    break
                copied += len(chunk)
                if copied > entry.size:
                    raise _conflict(entry.rel_path)
                digest.update(chunk)
                os.write(output, chunk)
        finally:
            os.close(output)
    finally:
        os.close(descriptor)
    if copied != entry.size or "sha256:" + digest.hexdigest() != entry.sha256:
        raise _conflict(entry.rel_path)


def _make_read_only(top: Path) -> None:
    """Make the copied files (and, on POSIX, directories) read-only without entering any link."""
    for path, info in _entries(top):
        if _is_link(info):
            continue
        if stat.S_ISREG(info.st_mode):
            os.chmod(path, stat.S_IREAD)
        elif os.name != "nt" and stat.S_ISDIR(info.st_mode):
            os.chmod(path, stat.S_IRUSR | stat.S_IXUSR)

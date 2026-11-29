"""State directory layout (``.boundary/``): creation, link refusal and the ``.gitignore`` entry.

::

    <state_dir>/              user-only (0700 / protected DACL inherited by everything inside)
        .gitignore            "*" so the state directory is never committed by accident
        boundary.db           SQLite database (+ -wal / -shm files)
        objects/sha256/ab/    content-addressed objects (see .cas)
        objects/tmp/          temporary files of in-flight CAS writes
        logs/                 per-audit JSONL logs (<audit_id>.jsonl)
        tmp/                  snapshot area (BM-01 snapshots are created below it)

The state directory may live inside a repository, so anything in it may have been planted.
Every directory and file the store opens is checked with ``lstat`` first: a symlink or
reparse point (junction) anywhere in the layout is refused with STORE_INTEGRITY_ERROR rather
than followed out of the state directory.
"""

from __future__ import annotations

import contextlib
import logging
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

from ._display import masked
from ._log import emit
from ._platform import is_link, make_private_dir, private_problems

STATE_DIR_NAME: Final = ".boundary"
DB_FILE_NAME: Final = "boundary.db"
GITIGNORE_CONTENT: Final = "# Created by Ontral Boundary: local state, never commit it.\n*\n"
_DIRECTORIES: Final = ("objects", "objects/sha256", "objects/tmp", "logs", "tmp")
_DB_FILES: Final = (DB_FILE_NAME, DB_FILE_NAME + "-wal", DB_FILE_NAME + "-shm", DB_FILE_NAME + "-journal")


def _integrity(detail: str) -> BoundaryError:
    return BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, detail)


def resolve_state_dir(state_dir_flag: str | os.PathLike[str] | None, base: str | os.PathLike[str]) -> Path:
    """The state directory: ``--state-dir`` when given (``~`` expanded), else ``<base>/.boundary``.

    Only the user's flag or config chooses the location; repository files never do.
    """
    if state_dir_flag is not None:
        return Path(os.path.abspath(os.path.expanduser(os.fspath(state_dir_flag))))
    return Path(os.path.abspath(os.fspath(base))) / STATE_DIR_NAME


def _require_directory(path: Path, what: str) -> None:
    info = os.lstat(path)
    if is_link(info):
        raise _integrity(f"{what} is a symlink or junction; refusing to follow it")
    if not stat.S_ISDIR(info.st_mode):
        raise _integrity(f"{what} is not a directory")


def _require_not_link(path: Path, what: str) -> None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if is_link(info):
        raise _integrity(f"{what} is a symlink or junction; refusing to follow it")
    if not stat.S_ISREG(info.st_mode):
        raise _integrity(f"{what} is not a regular file")


@dataclass(frozen=True, slots=True)
class StateLayout:
    """Paths of one state directory. Build it with :meth:`create`."""

    root: Path

    @property
    def db_path(self) -> Path:
        return self.root / DB_FILE_NAME

    @property
    def objects_dir(self) -> Path:
        return self.root / "objects" / "sha256"

    @property
    def objects_tmp(self) -> Path:
        return self.root / "objects" / "tmp"

    @property
    def logs_dir(self) -> Path:
        return self.root / "logs"

    @property
    def tmp_dir(self) -> Path:
        """Snapshot area; BM-01 creates snapshots only below this directory."""
        return self.root / "tmp"

    @property
    def gitignore_path(self) -> Path:
        return self.root / ".gitignore"

    @classmethod
    def create(cls, state_dir: str | os.PathLike[str]) -> StateLayout:
        """Create the layout if absent and check every part of it is a real directory or file.

        A new state directory is user-only (0700 / protected DACL whose single entry for the
        current user is inherited by the files created inside). An existing one is used as is;
        broader permissions are logged as ``store.state_dir_permissions``. Raises
        STORE_INTEGRITY_ERROR when the state directory, a layout directory or a database file
        is a link or of the wrong type.
        """
        root = Path(os.path.abspath(os.fspath(state_dir)))
        os.makedirs(root.parent, exist_ok=True)
        created = False
        try:
            make_private_dir(root)
            created = True
        except FileExistsError:
            pass
        _require_directory(root, "the state directory")
        if not created:
            problems = private_problems(root)
            if problems:
                emit(logging.WARNING, "store.state_dir_permissions", problems=len(problems), first=problems[0])
        for name in _DIRECTORIES:
            path = root / name
            with contextlib.suppress(FileExistsError):
                os.mkdir(path, 0o700)
            _require_directory(path, f"state directory entry {name}/")
        for name in _DB_FILES:
            _require_not_link(root / name, f"state directory entry {name}")
        layout = cls(root)
        layout._write_gitignore()
        if created:
            emit(logging.INFO, "store.layout_created", state_dir=masked(str(root)))
        return layout

    def _write_gitignore(self) -> None:
        path = self.gitignore_path
        _require_not_link(path, "state directory entry .gitignore")
        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        except FileExistsError:
            return
        try:
            os.write(descriptor, GITIGNORE_CONTENT.encode("ascii"))
        finally:
            os.close(descriptor)

    def check_db_files(self) -> None:
        """Re-check that no database file has been replaced by a link (called before opening)."""
        for name in _DB_FILES:
            _require_not_link(self.root / name, f"state directory entry {name}")

"""BM-02's ``identity.TreeSource`` implemented on BM-01's safe filesystem.

BM-02 never opens environment files itself; it asks a ``TreeSource``. This one:

- resolves every path with BM-01 ``SafePath.join`` below the inspected root, so a file swapped
  for a link that leaves the approved roots is refused with SCOPE_VIOLATION;
- reads bytes only through BM-01 ``readers.digest_file`` (no-follow open, bounded, streamed);
- takes the stat-cache key with ``os.lstat`` (metadata only, no open) and a link's stored target
  with ``os.readlink`` on the link itself (never followed), as BM-02's integration note says.

It counts the digests it computes and the bytes it streams, so a caller can report how much of
an inspection the stat cache served. ``cancel`` aborts hashing between files.

BM-02 asks for ``stat``, ``digest`` and ``stat`` again for each file in turn, so the source keeps
the ``SafePath`` of the last path it resolved and reuses it for those calls. That saves two path
resolutions per file without weakening containment: BM-01's reader re-checks the path when it
opens the file (no-follow open, same-file and final-path checks), and ``os.lstat`` never follows
the final component.
"""

from __future__ import annotations

import os
import stat

from ontral_boundary.adapters.base import display
from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.store.identity import FileStat
from ontral_boundary.workspace.readers import digest_file
from ontral_boundary.workspace.safepath import SafePath

from ._mask import masked

_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class WorkspaceTreeSource:
    """Read access to one environment tree rooted at a BM-01 ``SafePath`` directory.

    Paths are the POSIX ``rel_path`` values of BM-01's walk of that directory. Every method
    raises ``BoundaryError`` only: SCOPE_VIOLATION for anything that resolves outside the
    approved roots, INVALID_ARGUMENT for an entry that is not the expected kind, NOT_FOUND for a
    vanished file, INPUT_TOO_LARGE past ``max_file_bytes`` and AUDIT_CANCELLED when ``cancel``
    fires.
    """

    def __init__(self, root: SafePath, *, max_file_bytes: int, cancel: CancelToken | None = None) -> None:
        if max_file_bytes < 1:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "max_file_bytes must be positive")
        self._root = root
        self._max = max_file_bytes
        self._cancel = cancel
        self.digests_computed = 0
        self.bytes_digested = 0
        self.digested: set[str] = set()
        self.reverified_files = 0
        self.reverified_bytes = 0
        self._last: tuple[str, SafePath] | None = None

    @property
    def namespace(self) -> str:
        """The resolved root directory: the stat-cache namespace of this tree."""
        return str(self._root.path)

    def _file(self, rel_path: str) -> SafePath:
        if self._last is not None and self._last[0] == rel_path:
            return self._last[1]
        safe = self._root.join(rel_path)
        self._last = (rel_path, safe)
        return safe

    def stat(self, rel_path: str) -> FileStat:
        """Size, mtime and file ID (``st_dev:st_ino``) of a regular file, without opening it."""
        safe = self._file(rel_path)
        try:
            info = os.lstat(safe.path)
        except FileNotFoundError:
            raise BoundaryError(
                ErrorCode.NOT_FOUND, f"{display(masked(rel_path))} vanished during inspection"
            ) from None
        except OSError:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{display(masked(rel_path))} cannot be examined") from None
        if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & _REPARSE:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{display(masked(rel_path))} is not a regular file")
        return FileStat(info.st_size, info.st_mtime_ns, f"{info.st_dev}:{info.st_ino}")

    def digest(self, rel_path: str) -> tuple[str, int]:
        """``("sha256:<hex>", size)`` streamed through BM-01's bounded no-follow reader."""
        if self._cancel is not None:
            self._cancel.raise_if_cancelled()
        digest, size = digest_file(self._file(rel_path), self._max)
        self.digests_computed += 1
        self.bytes_digested += size
        self.digested.add(rel_path)
        return digest, size

    def reverify(self, rel_path: str) -> tuple[str, int]:
        """Like :meth:`digest`, counted separately: a fresh hash of a file the stat cache served."""
        if self._cancel is not None:
            self._cancel.raise_if_cancelled()
        digest, size = digest_file(self._file(rel_path), self._max)
        self.reverified_files += 1
        self.reverified_bytes += size
        return digest, size

    def link_target(self, rel_path: str) -> str:
        """The stored target text of a symlink or junction; the link is never followed."""
        parent, _, name = rel_path.rpartition("/")
        if not name or name in (".", ".."):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{display(masked(rel_path))} is not a link entry")
        directory = self._root.join(parent) if parent else self._root
        link = directory.path / name
        try:
            info = os.lstat(link)
            if not (stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & _REPARSE):
                raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{display(masked(rel_path))} is not a link")
            return os.readlink(link)
        except OSError:
            raise BoundaryError(
                ErrorCode.INVALID_ARGUMENT, f"{display(masked(rel_path))}: link target cannot be read"
            ) from None


__all__ = ["WorkspaceTreeSource"]

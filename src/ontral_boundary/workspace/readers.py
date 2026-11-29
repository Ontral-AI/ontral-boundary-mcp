"""Bounded readers for untrusted files: text, TOML and JSON.

Every read opens a ``SafePath`` with no-follow semantics and re-checks what was opened:

* POSIX: the path is opened component by component from the approved root with
  ``openat``-style ``dir_fd`` calls and ``O_NOFOLLOW`` (``O_DIRECTORY`` for directories), so a
  file or directory swapped for a symlink after resolution makes the open fail. ``O_NONBLOCK``
  keeps a FIFO from blocking; anything but a regular file is refused.
* Windows (no ``openat``): the file must not be a reparse point when checked, the opened handle
  must be the same file (volume serial and file index) and its final path, read back from the
  handle, must be the resolved path. This narrows, but cannot close, the check-to-use window.

Denylisted paths are refused before anything is opened. Sizes are checked on the open file and
reads stop at ``max_bytes + 1`` bytes, so a file that grows is caught too.
"""

from __future__ import annotations

import errno
import hashlib
import json
import logging
import os
import stat
import sys
import tomllib
from dataclasses import dataclass
from typing import Any, Final

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

from ._events import display, emit
from ._paths import canonical
from .denylist import is_denylisted
from .safepath import SafePath
from .scope import WalkLimits

DEFAULT_MAX_BYTES: Final = WalkLimits().max_file_bytes_parsed
_CHUNK: Final = 64 * 1024
_REPARSE: Final = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_LINK_ERRNOS: Final = frozenset({errno.ELOOP, errno.EMLINK})
_BS: Final = chr(0x5C)


@dataclass(frozen=True, slots=True)
class TextRead:
    """Decoded text; ``replaced`` is True when invalid UTF-8 was replaced with U+FFFD."""

    text: str
    size: int
    replaced: bool


def _refuse(path: SafePath, reason: str) -> BoundaryError:
    emit(
        logging.WARNING,
        "scope.violation",
        requested=display(path.requested),
        root_count=len(path.scope.roots),
        reason=reason,
    )
    return BoundaryError(ErrorCode.SCOPE_VIOLATION, f"{display(path.requested)} ({reason})")


def _root_parts(path: SafePath) -> tuple[str, ...]:
    parts = path.path.relative_to(path.root).parts
    if not parts:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{display(path.requested)} is not a regular file")
    return parts


if sys.platform == "win32":
    import ctypes
    import msvcrt

    _EXTENDED: Final = _BS * 2 + "?" + _BS
    _EXTENDED_UNC: Final = _EXTENDED + "UNC" + _BS

    def _final_path(descriptor: int) -> str:
        """The path of the open file as Windows reports it for the handle."""
        kernel32 = ctypes.windll.kernel32
        kernel32.GetFinalPathNameByHandleW.restype = ctypes.c_uint32
        buffer = ctypes.create_unicode_buffer(32_768)
        handle = ctypes.c_void_p(msvcrt.get_osfhandle(descriptor))
        length = kernel32.GetFinalPathNameByHandleW(handle, buffer, len(buffer), 0)
        if length == 0 or length >= len(buffer):
            raise OSError("GetFinalPathNameByHandleW failed")
        final = buffer.value
        if final.startswith(_EXTENDED_UNC):
            return _BS * 2 + final[len(_EXTENDED_UNC) :]
        return final[len(_EXTENDED) :] if final.startswith(_EXTENDED) else final

    def _verify_handle(path: SafePath, descriptor: int, checked: os.stat_result) -> None:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (checked.st_dev, checked.st_ino):
            raise _refuse(path, "the file changed between check and open")
        if canonical(_final_path(descriptor)) != canonical(str(path.path)):
            raise _refuse(path, "the path changed between resolution and open")

    def _open_platform(path: SafePath) -> int:
        """Reparse-point check, open, then same-file and final-path checks on the handle."""
        _root_parts(path)
        checked = os.lstat(path.path)
        if checked.st_file_attributes & _REPARSE:
            raise _refuse(path, "a link or reparse point is never opened")
        descriptor = os.open(path.path, os.O_RDONLY | os.O_BINARY | os.O_NOINHERIT)
        try:
            _verify_handle(path, descriptor, checked)
        except BaseException:
            os.close(descriptor)
            raise
        return descriptor

else:

    def _is_link_at(name: str, dir_fd: int) -> bool:
        try:
            return stat.S_ISLNK(os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode)
        except OSError:
            return False

    def _open_platform(path: SafePath) -> int:
        """Open every component from the root with ``dir_fd`` and ``O_NOFOLLOW``."""
        parts = _root_parts(path)
        directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        current = os.open(path.root, directory_flags)
        try:
            for part in parts[:-1]:
                try:
                    following = os.open(part, directory_flags, dir_fd=current)
                except NotADirectoryError as exc:
                    # Linux checks O_DIRECTORY before O_NOFOLLOW, so a directory swapped for a
                    # symlink fails with ENOTDIR, not ELOOP. It is refused like a swapped file,
                    # before anything behind the link is opened.
                    if _is_link_at(part, current):
                        raise _refuse(path, "a symlink was found when opening") from exc
                    raise
                os.close(current)
                current = following
            return os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=current)
        finally:
            os.close(current)


def _open(path: SafePath) -> int:
    try:
        return _open_platform(path)
    except BoundaryError:
        raise
    except FileNotFoundError as exc:
        raise BoundaryError(ErrorCode.NOT_FOUND, f"{display(path.requested)} does not exist") from exc
    except OSError as exc:
        if exc.errno in _LINK_ERRNOS:
            raise _refuse(path, "a symlink was found when opening") from exc
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{display(path.requested)} cannot be opened") from exc


def open_regular(path: SafePath) -> tuple[int, os.stat_result]:
    """Open a regular file with the no-follow checks above; the caller closes the descriptor.

    This does not apply the denylist: only :mod:`.snapshot` uses it directly, to copy files the
    manifest lists as part of the environment. Everything else reads through :func:`read_bytes`.
    """
    descriptor = _open(path)
    try:
        info = os.fstat(descriptor)
    except BaseException:
        os.close(descriptor)
        raise
    if not stat.S_ISREG(info.st_mode):
        os.close(descriptor)
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{display(path.requested)} is not a regular file")
    return descriptor, info


def digest_file(path: SafePath, max_bytes: int) -> tuple[str, int]:
    """``("sha256:<hex>", size)`` of a regular file, streamed, for environment identity (BM-02).

    Denylisted files may be hashed (their identity is part of the environment) but their bytes
    never leave this function. Raises like :func:`open_regular`, and INPUT_TOO_LARGE when the
    file is (or grows) larger than ``max_bytes``.
    """
    descriptor, info = open_regular(path)
    hasher = hashlib.sha256()
    size = 0
    try:
        if info.st_size > max_bytes:
            raise _too_large(path, max_bytes)
        while True:
            chunk = os.read(descriptor, _CHUNK)
            if not chunk:
                break
            size += len(chunk)
            if size > max_bytes:
                raise _too_large(path, max_bytes)
            hasher.update(chunk)
    finally:
        os.close(descriptor)
    return "sha256:" + hasher.hexdigest(), size


def read_bytes(path: SafePath, max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
    """At most ``max_bytes`` bytes of a regular file inside the scope.

    Raises SCOPE_VIOLATION for a denylisted path or a link met while opening, NOT_FOUND for a
    missing file, INVALID_ARGUMENT for anything but a regular file, and INPUT_TOO_LARGE when the
    file is (or grows) larger than ``max_bytes``.
    """
    if max_bytes < 0:
        raise ValueError("max_bytes must not be negative")
    if is_denylisted(path.rel_path):
        raise _refuse(path, "credential files are never read")
    descriptor, info = open_regular(path)
    try:
        if info.st_size > max_bytes:
            raise _too_large(path, max_bytes)
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(_CHUNK, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(descriptor)
    data = b"".join(chunks)
    if len(data) > max_bytes:
        raise _too_large(path, max_bytes)
    return data


def _too_large(path: SafePath, max_bytes: int) -> BoundaryError:
    return BoundaryError(
        ErrorCode.INPUT_TOO_LARGE,
        f"{display(path.requested)} is larger than {max_bytes} bytes (raise [limits] max_file_bytes_parsed "
        "in the user config file to read larger files)",
    )


def read_text(path: SafePath, max_bytes: int = DEFAULT_MAX_BYTES) -> TextRead:
    """UTF-8 text of ``path`` (see :func:`read_bytes`); invalid bytes become U+FFFD, reported."""
    data = read_bytes(path, max_bytes)
    try:
        return TextRead(data.decode("utf-8"), len(data), replaced=False)
    except UnicodeDecodeError:
        return TextRead(data.decode("utf-8", errors="replace"), len(data), replaced=True)


def read_toml(path: SafePath, max_bytes: int = DEFAULT_MAX_BYTES) -> dict[str, Any]:
    """Parsed TOML; invalid or too deeply nested TOML is INVALID_ARGUMENT (no content echoed)."""
    text = read_text(path, max_bytes).text
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{display(path.requested)} is not valid TOML") from exc
    except RecursionError as exc:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{display(path.requested)} is nested too deeply") from exc


def read_json(path: SafePath, max_bytes: int = DEFAULT_MAX_BYTES) -> Any:
    """Parsed JSON; invalid, too deeply nested or oversized-integer JSON is INVALID_ARGUMENT."""
    text = read_text(path, max_bytes).text
    try:
        return json.loads(text)
    except RecursionError as exc:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{display(path.requested)} is nested too deeply") from exc
    except ValueError as exc:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{display(path.requested)} is not valid JSON") from exc

"""Content-addressed object store: ``objects/sha256/ab/<64 hex>`` with verification on read.

Writes stream into a temporary file in ``objects/tmp/`` (same filesystem), hashing as they go,
then ``fsync`` and ``os.replace`` it into place, so a crash or a full disk never leaves a
partial object under its digest. Reads verify size and digest through the same descriptor
they return; an object that does not match its name is never handed out: STORE_INTEGRITY_ERROR
names the digest. Links (symlinks, junctions) anywhere in the object paths are refused.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import logging
import os
import re
import secrets
import stat
from collections.abc import Iterator
from dataclasses import dataclass
from typing import BinaryIO, Final, Literal, Protocol

from ontral_boundary.contracts.canonical import DIGEST_PREFIX, digest_hex
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

from ._log import emit
from ._platform import is_link
from .layout import StateLayout

CHUNK: Final = 1024 * 1024
DEFAULT_MAX_OBJECT_BYTES: Final = 512 * 1024 * 1024
_HEX_RE: Final = re.compile(r"^[0-9a-f]{64}$")
_SHARD_RE: Final = re.compile(r"^[0-9a-f]{2}$")
_O_BINARY: Final = getattr(os, "O_BINARY", 0)
_O_NOFOLLOW: Final = getattr(os, "O_NOFOLLOW", 0)
ObjectStatus = Literal["OK", "MISSING", "CORRUPT"]


class _Readable(Protocol):
    def read(self, size: int = -1, /) -> bytes: ...


def _integrity(digest: str, why: str) -> BoundaryError:
    return BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, f"object {digest} {why}")


@dataclass(frozen=True, slots=True)
class StoredObject:
    """An object found on disk by :meth:`ContentStore.iter_objects` (not yet verified)."""

    digest: str
    size: int
    mtime_ns: int


class ContentStore:
    """The object store of one state directory."""

    def __init__(self, layout: StateLayout) -> None:
        self._layout = layout

    def path_for(self, digest: str) -> str:
        """Filesystem path of ``digest``; ``ValueError`` for a malformed digest."""
        hexdigest = digest_hex(digest)
        return os.path.join(self._layout.objects_dir, hexdigest[:2], hexdigest)

    def _checked_path(self, digest: str) -> str:
        """``path_for(digest)`` after refusing a linked shard directory (never followed)."""
        path = self.path_for(digest)
        try:
            shard = os.lstat(os.path.dirname(path))
        except FileNotFoundError:
            return path
        if is_link(shard) or not stat.S_ISDIR(shard.st_mode):
            raise _integrity(digest, "has a linked or non-directory shard; refusing to follow it")
        return path

    # -- writing ------------------------------------------------------------------------------
    def put(
        self, data: bytes | bytearray | memoryview | _Readable, *, max_bytes: int = DEFAULT_MAX_OBJECT_BYTES
    ) -> str:
        """Store ``data`` (bytes or a binary stream) and return its ``sha256:`` digest (see :meth:`put_object`)."""
        return self.put_object(data, max_bytes=max_bytes)[0]

    def put_object(
        self, data: bytes | bytearray | memoryview | _Readable, *, max_bytes: int = DEFAULT_MAX_OBJECT_BYTES
    ) -> tuple[str, int]:
        """Store ``data`` (bytes or a binary stream) and return ``(digest, size)``.

        Raises INPUT_TOO_LARGE past ``max_bytes`` and INTERNAL_ERROR (retryable, logged as
        ``store.write_failed``) when the disk is full or a write fails; in both cases the
        temporary file is removed and no object appears. Storing existing content is a no-op;
        an existing object that fails verification is replaced by the verified new bytes.
        """
        stream: _Readable = io.BytesIO(bytes(data)) if isinstance(data, bytes | bytearray | memoryview) else data
        temp = os.path.join(self._layout.objects_tmp, f"{secrets.token_hex(16)}.tmp")
        hasher = hashlib.sha256()
        size = 0
        try:
            descriptor = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY | _O_NOFOLLOW, 0o600)
        except OSError as exc:
            raise self._write_failed(exc) from None
        try:
            try:
                while True:
                    chunk = stream.read(CHUNK)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > max_bytes:
                        raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, f"object exceeds {max_bytes} bytes")
                    hasher.update(chunk)
                    view = memoryview(chunk)
                    while view:
                        view = view[os.write(descriptor, view) :]
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            digest = DIGEST_PREFIX + hasher.hexdigest()
            self._install(temp, digest, size)
        except OSError as exc:
            raise self._write_failed(exc) from None
        finally:
            if os.path.lexists(temp):
                os.unlink(temp)
        return digest, size

    @staticmethod
    def _write_failed(exc: OSError) -> BoundaryError:
        error = BoundaryError(ErrorCode.INTERNAL_ERROR, "object write failed")
        reason = "disk full" if exc.errno in (errno.ENOSPC, getattr(errno, "EDQUOT", -1)) else "write failed"
        emit(
            logging.ERROR,
            "store.write_failed",
            what="object",
            reason=reason,
            errno=exc.errno,
            correlation_id=error.correlation_id,
        )
        return error

    def _install(self, temp: str, digest: str, size: int) -> None:
        final = self.path_for(digest)
        shard = os.path.dirname(final)
        with contextlib.suppress(FileExistsError):
            os.mkdir(shard, 0o700)
        if is_link(os.lstat(shard)):
            raise _integrity(digest, "has a linked shard directory; refusing to follow it")
        if os.path.lexists(final):
            status = self.verify(digest, expected_size=size)
            if status == "OK":
                return
            emit(logging.WARNING, "store.cas_replaced_corrupt", digest=digest)
        try:
            os.replace(temp, final)
        except PermissionError:
            # Windows refuses to replace a file another process has open; that process
            # can only hold identical, verified content under this name.
            if self.verify(digest, expected_size=size) != "OK":
                raise

    # -- reading ------------------------------------------------------------------------------
    def _open_verified(self, digest: str, expected_size: int | None, max_bytes: int) -> tuple[int, int]:
        path = self._checked_path(digest)
        try:
            before = os.lstat(path)
        except FileNotFoundError:
            raise BoundaryError(ErrorCode.NOT_FOUND, f"object {digest} is not in the store") from None
        if is_link(before) or not stat.S_ISREG(before.st_mode):
            raise _integrity(digest, "is not a regular file")
        descriptor = os.open(path, os.O_RDONLY | _O_BINARY | _O_NOFOLLOW)
        try:
            size = _hash_descriptor(descriptor, before, digest, expected_size, max_bytes)
            os.lseek(descriptor, 0, os.SEEK_SET)
        except BaseException:
            os.close(descriptor)
            raise
        return descriptor, size

    def open(
        self, digest: str, *, expected_size: int | None = None, max_bytes: int = DEFAULT_MAX_OBJECT_BYTES
    ) -> BinaryIO:
        """Open a verified object for reading (the caller closes it).

        The whole object is hashed through the returned descriptor first. Raises NOT_FOUND
        when it is absent and STORE_INTEGRITY_ERROR naming ``digest`` when its bytes, size or
        file type do not match.
        """
        descriptor, _ = self._open_verified(digest, expected_size, max_bytes)
        return os.fdopen(descriptor, "rb")

    def read(
        self, digest: str, *, expected_size: int | None = None, max_bytes: int = DEFAULT_MAX_OBJECT_BYTES
    ) -> bytes:
        """The verified bytes of an object (raises like :meth:`open`)."""
        with self.open(digest, expected_size=expected_size, max_bytes=max_bytes) as handle:
            return handle.read()

    def verify(self, digest: str, *, expected_size: int | None = None) -> ObjectStatus:
        """``OK``, ``MISSING`` or ``CORRUPT`` (wrong bytes, wrong size, a link or too large)."""
        try:
            descriptor, _ = self._open_verified(digest, expected_size, DEFAULT_MAX_OBJECT_BYTES)
        except BoundaryError as exc:
            return "MISSING" if exc.code is ErrorCode.NOT_FOUND else "CORRUPT"
        except OSError:
            return "CORRUPT"
        os.close(descriptor)
        return "OK"

    def exists(self, digest: str) -> bool:
        return os.path.lexists(self._checked_path(digest))

    # -- maintenance --------------------------------------------------------------------------
    def iter_objects(self) -> Iterator[StoredObject]:
        """Every well-named object file (other names are skipped; links are never followed)."""
        with os.scandir(self._layout.objects_dir) as shards:
            for shard in sorted(shards, key=lambda e: e.name):
                if not _SHARD_RE.match(shard.name) or not shard.is_dir(follow_symlinks=False):
                    continue
                if is_link(shard.stat(follow_symlinks=False)):
                    continue
                with os.scandir(shard.path) as items:
                    for item in sorted(items, key=lambda e: e.name):
                        if not _HEX_RE.match(item.name) or item.name[:2] != shard.name:
                            continue
                        info = item.stat(follow_symlinks=False)
                        if is_link(info) or not stat.S_ISREG(info.st_mode):
                            continue
                        yield StoredObject(DIGEST_PREFIX + item.name, info.st_size, info.st_mtime_ns)

    def delete(self, digest: str) -> bool:
        """Remove an object (retention only); ``False`` when it was already gone."""
        path = self._checked_path(digest)
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return False
        if is_link(info) or not stat.S_ISREG(info.st_mode):
            raise _integrity(digest, "is not a regular file; refusing to delete through it")
        os.unlink(path)
        return True

    def stale_temporaries(self, older_than_ns: int) -> list[str]:
        """Names of temporary files in ``objects/tmp`` last modified before ``older_than_ns``."""
        stale: list[str] = []
        with os.scandir(self._layout.objects_tmp) as items:
            for item in items:
                info = item.stat(follow_symlinks=False)
                if stat.S_ISREG(info.st_mode) and not is_link(info) and info.st_mtime_ns < older_than_ns:
                    stale.append(item.name)
        return sorted(stale)

    def remove_temporary(self, name: str) -> None:
        path = os.path.join(self._layout.objects_tmp, os.path.basename(name))
        info = os.lstat(path)
        if stat.S_ISREG(info.st_mode) and not is_link(info):
            os.unlink(path)


def _hash_descriptor(
    descriptor: int, before: os.stat_result, digest: str, expected_size: int | None, max_bytes: int
) -> int:
    """Hash an open object and check it is the file ``before`` described, of the right size and digest."""
    info = os.fstat(descriptor)
    if (info.st_dev, info.st_ino) != (before.st_dev, before.st_ino):
        raise _integrity(digest, "changed while it was being opened")
    if info.st_size > max_bytes:
        raise _integrity(digest, f"is larger than the {max_bytes}-byte read limit")
    hasher = hashlib.sha256()
    size = 0
    while True:
        chunk = os.read(descriptor, CHUNK)
        if not chunk:
            break
        size += len(chunk)
        if size > max_bytes:
            raise _integrity(digest, f"is larger than the {max_bytes}-byte read limit")
        hasher.update(chunk)
    if expected_size is not None and size != expected_size:
        raise _integrity(digest, f"has {size} bytes, expected {expected_size}")
    if DIGEST_PREFIX + hasher.hexdigest() != digest:
        raise _integrity(digest, "does not match its digest (corrupted or edited)")
    return size

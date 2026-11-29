"""Evidence bundle layout on disk, exclusive writes and bounded, no-follow reads.

A bundle is a directory named after its packet::

    <parent>/<packet_id>/packet.json                      canonical packet bytes
    <parent>/<packet_id>/report.md                        Markdown report (optional)
    <parent>/<packet_id>/report.html                      static HTML report (optional)
    <parent>/<packet_id>/packet.sig.json                  detached signature (optional)
    <parent>/<packet_id>/artifacts/sha256/<hex>           every artifact the packet ships
    <parent>/<packet_id>/witnesses/<witness_id>/witness.json and artifacts/<hex>

:func:`write_bundle` stages every file of a new bundle in a fresh sibling directory and renames it
into place, so a reader never sees a half-written bundle. In an existing bundle nothing present is
ever rewritten: files it lacks (another report format) are created exclusively and every present
file must be byte-identical, otherwise ``CONFLICT``. A signature is added the same way through
:func:`add_signature` (exclusive create of ``packet.sig.json``).

:func:`read_regular` reads untrusted bundle files: regular, non-link files only, opened with
``O_NOFOLLOW`` where available, at most ``cap`` bytes.
"""

from __future__ import annotations

import hashlib
import io
import os
import posixpath
import secrets
import shutil
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from ontral_boundary.contracts.canonical import digest_hex
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

from .build import AssembledPacket
from .model import ARTIFACTS_DIR, PACKET_FILE, SIGNATURE_FILE, WITNESS_FILE, WITNESSES_DIR

_O_BINARY: Final = getattr(os, "O_BINARY", 0)
_O_NOFOLLOW: Final = getattr(os, "O_NOFOLLOW", 0)
_READ_CHUNK: Final = 1024 * 1024


class OversizeError(Exception):
    """A bundle file is larger than its cap."""


FILE_ATTRIBUTE_REPARSE_POINT: Final = 0x400
"""Windows attribute of symlinks, junctions and every other reparse point."""


def _lstat(path: Path | str) -> Any:
    """``os.lstat`` (a module-level seam so tests can present any entry as a reparse point)."""
    return os.lstat(path)


def is_link_info(info: Any) -> bool:
    """True for a symlink or any Windows reparse point (directory junctions included).

    ``S_ISLNK`` misses junctions; their ``st_file_attributes`` carry ``FILE_ATTRIBUTE_REPARSE_POINT``.
    """
    if stat.S_ISLNK(info.st_mode):
        return True
    return bool(getattr(info, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)


def _entry_is_link(entry: os.DirEntry[str]) -> bool:
    """True when a directory entry is a symlink, a junction or another reparse point."""
    if entry.is_symlink():
        return True
    is_junction = getattr(entry, "is_junction", None)
    if callable(is_junction) and is_junction():
        return True
    try:
        return is_link_info(_lstat(entry.path))
    except OSError:
        return True


def bundle_files(
    assembled: AssembledPacket, reports: Mapping[str, bytes], signature: bytes | None = None
) -> dict[str, bytes]:
    """Relative POSIX path -> bytes of every file of the bundle of ``assembled``."""
    files: dict[str, bytes] = {PACKET_FILE: assembled.packet_bytes}
    files.update(reports)
    if signature is not None:
        files[SIGNATURE_FILE] = signature
    for sha, data in assembled.artifacts.items():
        files[f"{ARTIFACTS_DIR}/{digest_hex(sha)}"] = data
    for witness_id, (json_bytes, artifacts) in assembled.witnesses.items():
        base = f"{WITNESSES_DIR}/{witness_id}"
        files[f"{base}/{WITNESS_FILE}"] = json_bytes
        for sha, data in artifacts.items():
            files[f"{base}/artifacts/{digest_hex(sha)}"] = data
    return files


def _target(root: Path, rel: str) -> Path:
    return root.joinpath(*rel.split("/"))


def _write_exclusive(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY | _O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def _no_links_below(root: Path, rel: str) -> bool:
    """True when no existing component of ``rel`` below ``root`` (parents included) is a link or junction."""
    current = root
    for part in rel.split("/"):
        current = current / part
        try:
            info = _lstat(current)
        except FileNotFoundError:
            return True
        except OSError:
            return False
        if is_link_info(info):
            return False
    return True


def _complete(final: Path, packet_id: str, files: Mapping[str, bytes]) -> None:
    """Add the files an existing bundle lacks; ``CONFLICT`` if any present file differs.

    A bundle's files are deterministic functions of its packet, so a rebuild that asks for another
    report format, or a signature, only adds files. Nothing present is ever rewritten.
    """
    conflict = BoundaryError(ErrorCode.CONFLICT, f"a different evidence bundle already exists for {packet_id}")
    if not os.path.isdir(final) or is_link_info(_lstat(final)):
        raise conflict
    for rel in sorted(files):
        if not _no_links_below(final, rel):
            raise conflict
        target = _target(final, rel)
        if os.path.lexists(target):
            try:
                same = read_regular(target, len(files[rel])) == files[rel]
            except (OSError, OversizeError):
                same = False
            if not same:
                raise conflict
            continue
        try:
            _write_exclusive(target, files[rel])
        except FileExistsError:
            if read_regular(target, len(files[rel])) != files[rel]:
                raise conflict from None
        except OSError as exc:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the evidence bundle could not be completed") from exc


def write_bundle(parent: Path, packet_id: str, files: Mapping[str, bytes]) -> Path:
    """Write ``files`` as the bundle ``<parent>/<packet_id>``; return the bundle directory.

    A new bundle is staged and renamed into place. For an existing bundle the write is
    idempotent: files it lacks are added, present files must be byte-identical (``CONFLICT``
    otherwise, also for a link or a non-directory under that name). ``INVALID_ARGUMENT`` if the
    parent cannot be written.
    """
    final = parent / packet_id
    if os.path.lexists(final):
        _complete(final, packet_id, files)
        return final
    staging = parent / f".{packet_id}.tmp-{secrets.token_hex(6)}"
    try:
        staging.mkdir(parents=True)
        for rel in sorted(files):
            _write_exclusive(_target(staging, rel), files[rel])
        os.rename(staging, final)
    except OSError as exc:
        shutil.rmtree(staging, ignore_errors=True)
        if os.path.lexists(final):  # a concurrent writer won the rename
            _complete(final, packet_id, files)
            return final
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the evidence bundle could not be written") from exc
    return final


def add_signature(bundle: Path, signature: bytes) -> Path:
    """Create ``packet.sig.json`` in an existing bundle (exclusive; identical bytes are idempotent)."""
    path = bundle / SIGNATURE_FILE
    try:
        _write_exclusive(path, signature)
    except FileExistsError:
        try:
            same = read_regular(path, len(signature)) == signature
        except (OSError, OversizeError):
            same = False
        if not same:
            raise BoundaryError(ErrorCode.CONFLICT, "the bundle already carries a different signature") from None
    except OSError as exc:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the signature file could not be written") from exc
    return path


def read_regular(path: Path, cap: int) -> bytes:
    """Bytes of a regular, non-link file of at most ``cap`` bytes.

    Raises ``FileNotFoundError`` when absent, ``OSError`` for links, directories and read
    failures, and :class:`OversizeError` above ``cap`` (checked before and while reading).
    """
    info = _lstat(path)
    if is_link_info(info) or not stat.S_ISREG(info.st_mode):
        raise OSError("not a regular file")
    if info.st_size > cap:
        raise OversizeError(path.name)
    fd = os.open(path, os.O_RDONLY | _O_BINARY | _O_NOFOLLOW)
    with os.fdopen(fd, "rb") as handle:
        opened = os.fstat(handle.fileno())
        if not stat.S_ISREG(opened.st_mode):
            raise OSError("the file changed while it was opened")
        if opened.st_ino and info.st_ino and (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            raise OSError("the file changed while it was opened")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = handle.read(_READ_CHUNK)
            if not chunk:
                break
            total += len(chunk)
            if total > cap:
                raise OversizeError(path.name)
            chunks.append(chunk)
    return b"".join(chunks)


HASH_CHUNK: Final = 1024 * 1024
"""Bytes read per step when streaming a digest; memory stays at one chunk whatever the file size."""
MAX_MEMBERS: Final = 20_000
MAX_MEMBER_DEPTH: Final = 8


class ChangedError(OSError):
    """A file changed (size, modification time or identity) while it was being read."""


def _read_chunk(handle: io.FileIO, view: memoryview) -> int:
    """One bounded read into ``view`` (a module-level seam so tests can observe the chunking)."""
    return handle.readinto(view) or 0


def stream_digest(path: Path, limit: int) -> tuple[str, int]:
    """``(sha256:<hex>, bytes)`` of a regular, non-link file, read in ``HASH_CHUNK`` pieces.

    Never holds more than one chunk in memory. Raises ``FileNotFoundError`` when absent,
    ``OSError`` for links, directories and specials, :class:`OversizeError` as soon as more than
    ``limit`` bytes are seen (or the size on disk exceeds it), and :class:`ChangedError` when the
    file's identity, size or modification time changes between opening and the end of the read.
    """
    info = _lstat(path)
    if is_link_info(info) or not stat.S_ISREG(info.st_mode):
        raise OSError("not a regular file")
    if info.st_size > limit:
        raise OversizeError(path.name)
    fd = os.open(path, os.O_RDONLY | _O_BINARY | _O_NOFOLLOW)
    with io.FileIO(fd, "rb", closefd=True) as handle:
        opened = os.fstat(handle.fileno())
        if not stat.S_ISREG(opened.st_mode):
            raise ChangedError("the file changed while it was opened")
        if opened.st_ino and info.st_ino and (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            raise ChangedError("the file changed while it was opened")
        hasher = hashlib.sha256()
        view = memoryview(bytearray(HASH_CHUNK))
        total = 0
        while True:
            count = _read_chunk(handle, view)
            if count <= 0:
                break
            total += count
            if total > limit:
                raise OversizeError(path.name)
            hasher.update(view[:count])
        after = os.fstat(handle.fileno())
    if (after.st_size, after.st_mtime_ns) != (opened.st_size, opened.st_mtime_ns) or total != after.st_size:
        raise ChangedError("the file changed while it was being verified")
    return "sha256:" + hasher.hexdigest(), total


def list_members(root: Path) -> tuple[list[str], list[str]]:
    """``(files, problems)`` below ``root``: relative POSIX paths of regular files, and every link,
    special file, unreadable directory or bound overrun (at most ``MAX_MEMBERS`` entries, depth
    ``MAX_MEMBER_DEPTH``). Links are reported, never followed.
    """
    files: list[str] = []
    problems: list[str] = []
    pending: list[tuple[Path, str, int]] = [(root, "", 0)]
    seen = 0
    while pending:
        directory, prefix, depth = pending.pop()
        try:
            entries = sorted(os.scandir(directory), key=lambda e: e.name)
        except OSError:
            problems.append(f"{prefix or '.'} (unreadable directory)")
            continue
        for entry in entries:
            seen += 1
            if seen > MAX_MEMBERS:
                problems.append(f"more than {MAX_MEMBERS} members")
                return files, problems
            rel = f"{prefix}{entry.name}"
            if _entry_is_link(entry):
                problems.append(f"{rel} (link)")
            elif entry.is_dir(follow_symlinks=False):
                if depth + 1 > MAX_MEMBER_DEPTH:
                    problems.append(f"{rel} (too deep)")
                else:
                    pending.append((Path(entry.path), f"{rel}/", depth + 1))
            elif entry.is_file(follow_symlinks=False):
                files.append(rel)
            else:
                problems.append(f"{rel} (not a regular file)")
    return sorted(files), problems


def relative_member(rel: str) -> str | None:
    """``rel`` if it is a safe relative POSIX bundle path, else ``None``.

    Refused: empty, absolute (``/x``, ``C:/x``), any backslash (not a separator on POSIX, so it
    is refused explicitly everywhere), ``.``/``..`` segments, NUL and non-normalized paths.
    """
    if not rel or "\\" in rel or "\x00" in rel or rel.startswith("/") or ":" in rel:
        return None
    if posixpath.normpath(rel) != rel or any(part in ("", ".", "..") for part in rel.split("/")):
        return None
    return rel


def member_problem(bundle: Path, rel: str) -> str | None:
    """Why member ``rel`` of ``bundle`` may not be read: ``unsafe path``, ``link in path``, or ``None``."""
    checked = relative_member(rel)
    if checked is None:
        return "unsafe path"
    if not _no_links_below(bundle, checked):
        return "link in path"
    return None


def member_path(bundle: Path, rel: str) -> Path | None:
    """The path of member ``rel`` inside ``bundle``; ``None`` for an unsafe ``rel`` or when any existing
    component of it (a parent directory included) is a link, junction or other reparse point."""
    checked = relative_member(rel)
    if checked is None or not _no_links_below(bundle, checked):
        return None
    return _target(bundle, checked)


__all__ = [
    "FILE_ATTRIBUTE_REPARSE_POINT",
    "HASH_CHUNK",
    "MAX_MEMBERS",
    "ChangedError",
    "OversizeError",
    "add_signature",
    "bundle_files",
    "is_link_info",
    "list_members",
    "member_path",
    "member_problem",
    "read_regular",
    "relative_member",
    "stream_digest",
    "write_bundle",
]

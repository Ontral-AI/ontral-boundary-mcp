"""Copy-in and copy-out without host bind mounts: tar streams built and validated by BM-05.

**Copy-out** (``docker cp <container>:<src> -``): the CLI writes a tar stream to stdout, captured
with a cap of ``max_bytes`` plus a fixed headroom (bounded memory). :func:`extract_tar_stream`
parses it with the standard library's ``tarfile`` in stream mode and validates **every member
before anything is written**:

* names: no absolute path, drive letter, backslash, NUL, ``..`` or empty component, bounded length;
* types: regular files and directories only. Links are never created: a symbolic or hard link
  whose target would leave the destination is rejected as hostile, any other link is skipped and
  listed; character and block devices, FIFOs and every other special type are rejected;
* sizes: a member whose declared size exceeds the remaining ``max_bytes`` budget is rejected
  before its data is read, so a header claiming 2 GiB costs nothing; the number of members and the
  total bytes are bounded;
* destination: files are created with ``O_EXCL`` below a fresh directory inside the run's
  Boundary temp area, after checking that the resolved target stays inside it. ``tarfile``'s own
  ``extract``/``extractall`` are never used.

A rejection, a truncated stream or an exhausted budget makes the collection **partial**: the
BM-00 ``CollectedFiles.truncated`` is set, and the run's receipt (schema revision 1.1) and
:class:`~.receipts.RunOutcome` both state ``collection_partial`` (OCR-BM05-2).

**Copy-in** (``docker cp - <container>:<dir>``): :func:`build_copy_in_tar` builds the stream from a
snapshot path (regular files and directories only, never following links, no escape from the
snapshot root, bounded size and count, normalized owner and mode bits).
"""

from __future__ import annotations

import hashlib
import io
import os
import posixpath
import re
import stat
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import CollectedFile, CollectedFiles
from ontral_boundary.contracts.redaction import mask_credentials

from .plan import container_path

COPY_HEADROOM_BYTES: Final = 1024 * 1024
"""Tar framing allowed on top of ``max_bytes`` when capturing a copy-out stream."""
MAX_COPY_OUT_BYTES: Final = 128 * 1024 * 1024
MAX_MEMBERS: Final = 10_000
MAX_NAME_CHARS: Final = 1024
MAX_COPY_IN_BYTES: Final = 64 * 1024 * 1024
MAX_COPY_IN_FILES: Final = 10_000
_READ_CHUNK: Final = 64 * 1024
_DRIVE_RE: Final = re.compile(r"^[A-Za-z]:")
_CONTROL_RE: Final = re.compile(r"[\x00-\x1f\x7f]")
_WINDOWS_BAD_CHARS: Final = frozenset('<>:"|?*')
_WINDOWS_DEVICES: Final = frozenset(
    {"con", "prn", "aux", "nul", "conin$", "conout$"} | {f"{p}{n}" for p in ("com", "lpt") for n in "0123456789"}
)
IS_WINDOWS: Final = os.name == "nt"


@dataclass(frozen=True, slots=True)
class Rejection:
    """A member that was not extracted, and why (the name is credential-masked)."""

    name: str
    reason: str


@dataclass(frozen=True, slots=True)
class Extraction:
    """The validated result of one copy-out stream."""

    files: CollectedFiles
    directory: Path
    rejected: tuple[Rejection, ...] = ()
    skipped: tuple[Rejection, ...] = ()
    stream_truncated: bool = False
    budget_exhausted: bool = False

    @property
    def partial(self) -> bool:
        return bool(self.rejected) or self.stream_truncated or self.budget_exhausted

    def log(self) -> list[str]:
        """A readable extraction log (names masked)."""
        lines = [f"collected {f.path} ({f.size} bytes)" for f in self.files.files]
        lines += [f"rejected {r.name}: {r.reason}" for r in self.rejected]
        lines += [f"skipped {r.name}: {r.reason}" for r in self.skipped]
        if self.stream_truncated:
            lines.append("the stream was truncated or malformed; the collection is partial")
        if self.budget_exhausted:
            lines.append("the size or member budget was exhausted; the collection is partial")
        return lines


def _shown(name: str) -> str:
    return mask_credentials(name).text[:300]


def member_problem(name: str) -> str | None:
    """Why ``name`` cannot be a member path inside the destination, or ``None``."""
    if not name or len(name) > MAX_NAME_CHARS:
        return "empty or overlong member name"
    if "\x00" in name or "\\" in name or _CONTROL_RE.search(name):
        return "NUL, control character or backslash in the member name"
    if name.startswith("/") or _DRIVE_RE.match(name):
        return "absolute member path"
    parts = name.split("/")
    if any(part == ".." for part in parts):
        return "member path traverses with '..'"
    if posixpath.normpath(name).startswith(".."):
        return "member path escapes the destination"
    if IS_WINDOWS:
        for part in parts:
            if _WINDOWS_BAD_CHARS & set(part) or (part.endswith((".", " ")) and part not in ("", ".")):
                return "a name Windows would reinterpret (stream, reserved character or trailing dot/space)"
            if part.split(".", 1)[0].casefold() in _WINDOWS_DEVICES:
                return "a Windows device name"
    return None


def _link_escapes(member: tarfile.TarInfo) -> bool:
    target = member.linkname
    if not target or target.startswith("/") or _DRIVE_RE.match(target) or "\\" in target:
        return True
    base = posixpath.dirname(member.name) if member.issym() else ""
    resolved = posixpath.normpath(posixpath.join(base, target))
    return resolved == ".." or resolved.startswith("../")


def _inside(root: Path, target: Path) -> bool:
    try:
        Path(os.path.realpath(target)).relative_to(os.path.realpath(root))
    except ValueError:
        return False
    return True


def _write_new(path: Path, chunks: list[bytes]) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        for chunk in chunks:
            os.write(descriptor, chunk)
    finally:
        os.close(descriptor)


class _Extractor:
    """One validated extraction: member checks, budgets and O_EXCL writes below ``dest_root``."""

    def __init__(self, dest_root: Path, base: str, max_bytes: int, max_members: int) -> None:
        self.dest_root = dest_root
        self.base = base
        self.budget = max_bytes
        self.max_members = max_members
        self.collected: list[CollectedFile] = []
        self.rejected: list[Rejection] = []
        self.skipped: list[Rejection] = []
        self.exhausted = False
        self.seen = 0

    def reject(self, name: str, reason: str) -> None:
        self.rejected.append(Rejection(_shown(name), reason))

    def take(self, archive: tarfile.TarFile, member: tarfile.TarInfo) -> bool:
        """Handle one member; False stops the extraction (member budget)."""
        self.seen += 1
        if self.seen > self.max_members:
            self.exhausted = True
            return False
        problem = member_problem(member.name)
        if problem is not None:
            self.reject(member.name, problem)
            return True
        name = posixpath.normpath(member.name)
        if member.issym() or member.islnk():
            kind = "symbolic link" if member.issym() else "hard link"
            if _link_escapes(member):
                self.reject(name, f"{kind} pointing outside the destination")
            else:
                self.skipped.append(Rejection(_shown(name), f"{kind} not created (links are never extracted)"))
        elif member.isdir():
            target = self.dest_root / name
            if _inside(self.dest_root, target.parent):
                target.mkdir(mode=0o700, parents=True, exist_ok=True)
            else:
                self.reject(name, "directory resolves outside the destination")
        elif not member.isreg():
            self.reject(name, "special file (device, FIFO or other) is never extracted")
        elif member.size > self.budget:
            self.reject(name, f"declared size {member.size} exceeds the remaining {self.budget}-byte cap")
            self.exhausted = True
        else:
            self._file(archive, member, name)
        return True

    def _file(self, archive: tarfile.TarFile, member: tarfile.TarInfo, name: str) -> None:
        target = self.dest_root / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not _inside(self.dest_root, target.parent) or target.exists():
            self.reject(name, "target exists or resolves outside the destination")
            return
        stream = archive.extractfile(member)
        if stream is None:  # pragma: no cover - isreg() members always have a stream
            self.reject(name, "no data")
            return
        chunks: list[bytes] = []
        remaining = member.size
        while remaining > 0:
            chunk = stream.read(min(_READ_CHUNK, remaining))
            if not chunk:
                raise tarfile.ReadError("unexpected end of member data")
            chunks.append(chunk)
            remaining -= len(chunk)
        content = b"".join(chunks)
        _write_new(target, chunks)
        self.budget -= len(content)
        self.collected.append(
            CollectedFile(
                path=posixpath.join(self.base, name),
                sha256="sha256:" + hashlib.sha256(content).hexdigest(),
                size=len(content),
                data=content,
            )
        )


def extract_tar_stream(
    data: bytes,
    *,
    dest_root: Path,
    max_bytes: int,
    container_dir: str,
    stream_truncated: bool = False,
    max_members: int = MAX_MEMBERS,
) -> Extraction:
    """Validate and extract a ``docker cp`` tar stream (see the module docstring).

    ``dest_root`` must not exist yet and its parent must already exist (the run's temp area);
    ``container_dir`` is the container directory the stream's member names are relative to
    (collected paths are reported as absolute container paths).
    """
    if max_bytes < 0 or max_bytes > MAX_COPY_OUT_BYTES:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the copy-out size cap is out of bounds")
    base = container_path(container_dir, "the copy-out directory")
    dest_root.mkdir(mode=0o700)
    extractor = _Extractor(dest_root, base, max_bytes, max_members)
    truncated = stream_truncated
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r|") as archive:
            for member in archive:
                if not extractor.take(archive, member):
                    break
    except (tarfile.TarError, EOFError, OSError):
        truncated = True
    partial = bool(extractor.rejected) or truncated or extractor.exhausted
    return Extraction(
        files=CollectedFiles(files=tuple(extractor.collected), truncated=partial),
        directory=dest_root,
        rejected=tuple(extractor.rejected),
        skipped=tuple(extractor.skipped),
        stream_truncated=truncated,
        budget_exhausted=extractor.exhausted,
    )


def copy_out_cap(max_bytes: int) -> int:
    """The stdout cap for a ``docker cp ... -`` call collecting at most ``max_bytes``."""
    if not 0 <= max_bytes <= MAX_COPY_OUT_BYTES:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the copy-out size cap is out of bounds")
    return max_bytes + COPY_HEADROOM_BYTES


# --------------------------------------------------------------------------------------------
# Copy-in
# --------------------------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class CopyIn:
    """A tar stream for ``docker cp - <container>:<directory>``."""

    archive: bytes
    directory: str
    files: int
    bytes: int


def _snapshot_entry(root: Path, rel: str) -> Path:
    if not rel or "\x00" in rel or "\\" in rel or rel.startswith("/") or _DRIVE_RE.match(rel):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a copy-in source must be a relative snapshot path")
    normalized = posixpath.normpath(rel)
    if normalized == ".." or normalized.startswith("../"):
        raise BoundaryError(ErrorCode.SCOPE_VIOLATION, "a copy-in source escapes the snapshot")
    path = root.joinpath(*normalized.split("/"))
    if not _inside(root, path):
        raise BoundaryError(ErrorCode.SCOPE_VIOLATION, "a copy-in source resolves outside the snapshot")
    return path


def _add(archive: tarfile.TarFile, path: Path, arcname: str, info: os.stat_result, keep_mtime: bool = False) -> int:
    member = tarfile.TarInfo(arcname)
    member.mtime = int(info.st_mtime) if keep_mtime else 0
    member.uid = member.gid = 0
    member.uname = member.gname = ""
    if stat.S_ISDIR(info.st_mode):
        member.type = tarfile.DIRTYPE
        member.mode = 0o755
        archive.addfile(member)
        return 0
    member.size = info.st_size
    member.mode = 0o755 if info.st_mode & 0o111 else 0o644
    with path.open("rb") as handle:
        archive.addfile(member, handle)
    return info.st_size


def build_copy_in_tar(snapshot_root: Path, src: str, dest: str, *, keep_mtime: bool = False) -> CopyIn:
    """The tar stream copying snapshot path ``src`` to container path ``dest``.

    Regular files and directories only; a link or special file anywhere is SCOPE_VIOLATION (it
    is never followed); more than 64 MiB or 10,000 files is INPUT_TOO_LARGE. Every member's mtime is
    0, or with ``keep_mtime`` (harness fidelity) the source's ``int(st_mtime)``, for files and
    directories alike; the mode rule is the same either way.
    """
    target = container_path(dest, "a copy-in destination")
    if target == "/":
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a copy-in destination cannot be the container root")
    source = _snapshot_entry(snapshot_root, src)
    directory, name = posixpath.split(target)
    buffer = io.BytesIO()
    total = files = 0
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        stack = [(source, name)]
        while stack:
            path, arcname = stack.pop()
            info = os.lstat(path)
            if stat.S_ISLNK(info.st_mode) or not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
                raise BoundaryError(ErrorCode.SCOPE_VIOLATION, "copy-in sources are regular files and directories only")
            if not _inside(snapshot_root, path):
                raise BoundaryError(ErrorCode.SCOPE_VIOLATION, "a copy-in entry resolves outside the snapshot")
            files += 1
            if files > MAX_COPY_IN_FILES:
                raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, "too many files to copy in")
            if stat.S_ISREG(info.st_mode) and total + info.st_size > MAX_COPY_IN_BYTES:
                raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, "the copy-in data is too large")
            total += _add(archive, path, arcname, info, keep_mtime)
            if stat.S_ISDIR(info.st_mode):
                stack.extend((child, f"{arcname}/{child.name}") for child in sorted(path.iterdir(), reverse=True))
    return CopyIn(buffer.getvalue(), directory or "/", files, total)

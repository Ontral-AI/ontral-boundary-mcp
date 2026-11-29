"""Environment identity: tree hashing with a stat cache, and full verification without it.

``hash_tree`` turns walk entries (BM-01's no-follow walk, as ``contracts.ports.FileEntry``)
into an :class:`EnvironmentIdentity`: per-file sha256, per-class component digests and the
``environment_id`` (both derived with BM-00's ``derive_environment_id`` and
``derive_component_digests``). File bytes are read only through an injected
:class:`TreeSource`, which BM-06 implements on BM-01's safe readers; this module never opens
environment files itself.

The stat cache (keyed by path, size, mtime_ns and inode/file-ID) lets an unchanged tree be
re-inspected without re-reading files. It is a speed-up only: a file edited with its size
and mtime restored hits the cache and reports its old digest. Evidence is therefore bound only
to identities checked by :func:`verify_tree` (or :func:`ensure_current`), which re-hashes
every file without the cache.

Exclusions: ``.git/``, ``.boundary/`` and ``__pycache__/`` (any path segment with exactly
that name) are always excluded; the user's configuration may add more. Files in the
repository can never add exclusions: a ``.boundaryignore`` is hashed like any other file and
a ``identity.repository_exclusion_ignored`` warning names it.
"""

from __future__ import annotations

import hashlib
import logging
import posixpath
import unicodedata
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final, Protocol

from ontral_boundary.contracts.canonical import canonical_json, digest_bytes, is_digest
from ontral_boundary.contracts.enums import ChangeKind, ComponentClass
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import IdentityFile, derive_component_digests, derive_environment_id
from ontral_boundary.contracts.ports import FileEntry

from ._log import emit
from .db import RecordTable, display_id, now_ms
from .models import IdentityRecord, StatRecord

BUILTIN_EXCLUDED_SEGMENTS: Final = frozenset({".git", ".boundary", "__pycache__"})
REPOSITORY_EXCLUSION_FILES: Final = frozenset({".boundaryignore"})
LINK_DIGEST_DOMAIN: Final = b"ontral-boundary-link-v1\x00"
MAX_EXCLUSIONS: Final = 256

Classifier = Callable[[str], ComponentClass]


@dataclass(frozen=True, slots=True)
class FileStat:
    """The stat-cache key of one file, read without following links."""

    size: int
    mtime_ns: int
    file_id: str


class TreeSource(Protocol):
    """Read access to one environment tree (implemented on BM-01's safe filesystem).

    ``namespace`` identifies the tree for the stat cache (for example its resolved root).
    Paths are the POSIX ``rel_path`` values of the walk entries. Every method must refuse to
    follow links out of the approved root and raise ``BoundaryError`` on failure.
    """

    @property
    def namespace(self) -> str: ...

    def stat(self, rel_path: str) -> FileStat:
        """Size, mtime and file ID of a regular file, without following links."""
        ...

    def digest(self, rel_path: str) -> tuple[str, int]:
        """``("sha256:<hex>", size)`` of the file's bytes, streamed and bounded."""
        ...

    def link_target(self, rel_path: str) -> str:
        """The stored target text of a symlink or junction (never followed)."""
        ...


@dataclass(frozen=True, slots=True)
class Change:
    """One difference between a recorded identity and the tree as it is now."""

    rel_path: str
    kind: ChangeKind
    recorded_sha256: str | None
    current_sha256: str | None


@dataclass(frozen=True, slots=True)
class EnvironmentIdentity:
    """Identity of one environment version (see the module docstring for how it is bound)."""

    environment_id: str
    adapter: str
    adapter_format_version: str
    files: tuple[IdentityFile, ...]
    component_digests: Mapping[ComponentClass, str]
    exclusions: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    cache_hits: int = 0
    cache_misses: int = 0
    verified: bool = False
    file_index: Mapping[str, IdentityFile] = field(default_factory=dict, compare=False, repr=False)

    def to_record(self) -> IdentityRecord:
        """The persisted identity manifest (``components`` table)."""
        rows = sorted(
            ((f.rel_path, f.component_class, f.sha256, f.size) for f in self.files), key=lambda r: r[0].encode()
        )
        return IdentityRecord(
            environment_id=self.environment_id,
            adapter=self.adapter,
            adapter_format_version=self.adapter_format_version,
            files=tuple(rows),
            component_digests=dict(self.component_digests),
            exclusions=self.exclusions,
        )


def _normalize_exclusions(exclusions: Sequence[str]) -> tuple[str, ...]:
    if len(exclusions) > MAX_EXCLUSIONS:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"at most {MAX_EXCLUSIONS} identity exclusions are supported")
    normalized: list[str] = []
    for item in exclusions:
        text = unicodedata.normalize("NFC", item).strip()
        is_dir = text.endswith("/")
        core = text.rstrip("/")
        if (
            not core
            or core.startswith("/")
            or "\\" in core
            or posixpath.normpath(core) != core
            or ".." in core.split("/")
        ):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "identity exclusions are relative POSIX paths")
        normalized.append(core + "/" if is_dir else core)
    return tuple(sorted(set(normalized)))


def is_excluded(rel_path: str, exclusions: Sequence[str] = ()) -> bool:
    """True when built-in or user exclusions remove ``rel_path`` from identity."""
    parts = rel_path.split("/")
    if any(part in BUILTIN_EXCLUDED_SEGMENTS for part in parts):
        return True
    for item in exclusions:
        if item.endswith("/"):
            if rel_path.startswith(item) or rel_path + "/" == item:
                return True
        elif rel_path == item:
            return True
    return False


def link_digest(target: str) -> tuple[str, int]:
    """Identity digest and size of a link: its target text, domain-separated from file bytes."""
    data = target.encode("utf-8", "surrogateescape")
    return digest_bytes(LINK_DIGEST_DOMAIN + data), len(data)


class StatCache:
    """MAC-authenticated stat cache in the ``stat_cache`` table.

    A row that fails verification is treated as a miss (and reported by doctor); the cache
    never turns an unauthenticated row into a digest.
    """

    def __init__(self, table: RecordTable) -> None:
        self._table = table

    @staticmethod
    def _row_id(namespace_key: str, rel_path: str) -> str:
        return hashlib.sha256(canonical_json([namespace_key, rel_path])).hexdigest()

    @staticmethod
    def namespace_key(namespace: str) -> str:
        return hashlib.sha256(namespace.encode("utf-8", "surrogateescape")).hexdigest()

    def load(self, namespace: str) -> dict[str, StatRecord]:
        """Verified entries of one namespace by ``rel_path``; failing rows are skipped and logged."""
        key = self.namespace_key(namespace)
        entries: dict[str, StatRecord] = {}
        rows, failures = self._table.check_where("WHERE namespace = ?", (key,))
        for failure in failures:
            emit(logging.WARNING, "identity.stat_cache_rejected", record_id=failure.record_id, reason=failure.reason)
        for row in rows:
            try:
                record = StatRecord.model_validate_json(row.body)
            except ValueError:
                continue
            if row.record_id == self._row_id(key, record.rel_path):
                entries[record.rel_path] = record
        return entries

    def store(self, namespace: str, records: Iterable[StatRecord]) -> int:
        """Write entries in one transaction (replacing any old row, valid or not); returns the count.

        Old rows are overwritten without being trusted: a cache row is disposable, never evidence.
        """
        key = self.namespace_key(namespace)
        written = 0
        stamp = now_ms()
        with self._table.db.write():
            for record in records:
                row_id = self._row_id(key, record.rel_path)
                self._table.delete([row_id])
                self._table.insert(row_id, canonical_json(record), {"namespace": key}, created_ms=stamp)
                written += 1
        return written


def _identity_files(rows: Sequence[IdentityFile]) -> tuple[IdentityFile, ...]:
    return tuple(sorted(rows, key=lambda f: unicodedata.normalize("NFC", f.rel_path).encode("utf-8")))


def _build(
    files: list[IdentityFile],
    *,
    adapter: str,
    adapter_format_version: str,
    exclusions: tuple[str, ...],
    warnings: tuple[str, ...],
    hits: int,
    misses: int,
    verified: bool,
) -> EnvironmentIdentity:
    try:
        environment_id = derive_environment_id(files, adapter, adapter_format_version)
        components = derive_component_digests(files)
    except ValueError as exc:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"environment identity: {exc}") from None
    ordered = _identity_files(files)
    return EnvironmentIdentity(
        environment_id=environment_id,
        adapter=adapter,
        adapter_format_version=adapter_format_version,
        files=ordered,
        component_digests=components,
        exclusions=exclusions,
        warnings=warnings,
        cache_hits=hits,
        cache_misses=misses,
        verified=verified,
        file_index={f.rel_path: f for f in ordered},
    )


def _entry_digest(
    entry: FileEntry, source: TreeSource, cached: Mapping[str, StatRecord] | None, fresh: list[StatRecord]
) -> tuple[str, int, bool]:
    """``(digest, size, cache_hit)`` of one entry."""
    if entry.kind == "symlink":
        digest, size = link_digest(source.link_target(entry.rel_path))
        return digest, size, False
    if cached is None:
        digest, size = source.digest(entry.rel_path)
        return digest, size, False
    before = source.stat(entry.rel_path)
    hit = cached.get(entry.rel_path)
    if (
        hit is not None
        and hit.size == before.size
        and hit.mtime_ns == str(before.mtime_ns)
        and hit.file_id == before.file_id
    ):
        return hit.sha256, hit.size, True
    digest, size = source.digest(entry.rel_path)
    after = source.stat(entry.rel_path)
    if after == before and size == before.size and is_digest(digest):
        fresh.append(
            StatRecord(
                rel_path=entry.rel_path,
                size=size,
                mtime_ns=str(before.mtime_ns),
                file_id=before.file_id[:128],
                sha256=digest,
            )
        )
    return digest, size, False


def _hashed_entries(entries: Iterable[FileEntry], exclusions: tuple[str, ...]) -> tuple[list[FileEntry], list[str]]:
    selected: list[FileEntry] = []
    warnings: list[str] = []
    for entry in entries:
        if entry.kind == "dir" or is_excluded(entry.rel_path, exclusions):
            continue
        if posixpath.basename(entry.rel_path) in REPOSITORY_EXCLUSION_FILES:
            warnings.append(
                f"{display_id(entry.rel_path)} is ignored for exclusion purposes (repository files cannot "
                "exclude anything from identity); it is hashed as an ordinary file"
            )
            emit(logging.WARNING, "identity.repository_exclusion_ignored", rel_path=display_id(entry.rel_path))
        selected.append(entry)
    return selected, warnings


def hash_tree(
    entries: Iterable[FileEntry],
    classifier: Classifier,
    *,
    source: TreeSource,
    adapter: str,
    adapter_format_version: str,
    cache: StatCache | None = None,
    exclusions: Sequence[str] = (),
) -> EnvironmentIdentity:
    """Hash a walked tree into an :class:`EnvironmentIdentity`.

    ``classifier`` (supplied by the caller, e.g. BM-06) assigns each relative path a
    ``ComponentClass``. With ``cache`` the stat cache may supply digests (``verified`` is then
    ``False``); new digests are written back only when the file's stat did not change while
    it was hashed. Raises INVALID_ARGUMENT for duplicate paths after NFC normalization or bad
    exclusions, and whatever ``source`` raises for unreadable files.
    """
    normalized = _normalize_exclusions(exclusions)
    selected, warnings = _hashed_entries(entries, normalized)
    cached = cache.load(source.namespace) if cache is not None else None
    fresh: list[StatRecord] = []
    files: list[IdentityFile] = []
    hits = 0
    for entry in selected:
        digest, size, hit = _entry_digest(entry, source, cached, fresh)
        hits += int(hit)
        files.append(IdentityFile(entry.rel_path, classifier(entry.rel_path), digest, size))
    if cache is not None and fresh:
        cache.store(source.namespace, fresh)
    identity = _build(
        files,
        adapter=adapter,
        adapter_format_version=adapter_format_version,
        exclusions=normalized,
        warnings=tuple(warnings),
        hits=hits,
        misses=len(files) - hits,
        verified=cache is None,
    )
    emit(
        logging.INFO,
        "identity.hashed",
        environment_id=identity.environment_id,
        files=len(files),
        cache_hits=hits,
        verified=identity.verified,
    )
    return identity


def verify_tree(identity: EnvironmentIdentity, *, entries: Iterable[FileEntry], source: TreeSource) -> list[Change]:
    """Re-hash every file of the current tree without the cache and list what differs.

    ``entries`` is a fresh walk of the same root. Files are compared by path and digest:
    MODIFIED (digest or size differs), REMOVED (recorded, now absent) and ADDED (present, not
    recorded); the identity's own exclusions apply. An empty list means the tree still has
    exactly this identity.
    """
    selected, _ = _hashed_entries(entries, identity.exclusions)
    recorded = {unicodedata.normalize("NFC", f.rel_path): f for f in identity.files}
    seen: set[str] = set()
    changes: list[Change] = []
    for entry in selected:
        path = unicodedata.normalize("NFC", entry.rel_path)
        seen.add(path)
        digest, size, _ = _entry_digest(entry, source, None, [])
        before = recorded.get(path)
        if before is None:
            changes.append(Change(path, ChangeKind.ADDED, None, digest))
        elif before.sha256 != digest or before.size != size:
            changes.append(Change(path, ChangeKind.MODIFIED, before.sha256, digest))
    changes.extend(
        Change(path, ChangeKind.REMOVED, file.sha256, None) for path, file in recorded.items() if path not in seen
    )
    changes.sort(key=lambda c: c.rel_path.encode("utf-8", "surrogateescape"))
    emit(logging.INFO, "identity.verified", environment_id=identity.environment_id, changes=len(changes))
    return changes


def ensure_current(
    identity: EnvironmentIdentity,
    *,
    entries: Iterable[FileEntry],
    source: TreeSource,
    classifier: Classifier,
) -> EnvironmentIdentity:
    """The fully verified identity to bind evidence to; CONFLICT if the tree changed.

    Used at audit start and before evidence finalization: it runs :func:`verify_tree` (no
    cache) and, when nothing changed, returns the identity rebuilt from the re-hashed files
    with ``verified=True``. A stale cached identity therefore fails here with CONFLICT naming
    how many paths changed, never silently binding evidence to the old digests.
    """
    fresh = hash_tree(
        entries,
        classifier,
        source=source,
        adapter=identity.adapter,
        adapter_format_version=identity.adapter_format_version,
        cache=None,
        exclusions=identity.exclusions,
    )
    changes = _diff(identity, fresh)
    if changes or fresh.environment_id != identity.environment_id:
        emit(logging.WARNING, "identity.changed", environment_id=identity.environment_id, changes=len(changes))
        raise BoundaryError(
            ErrorCode.CONFLICT,
            f"the environment changed since {identity.environment_id} was computed ({len(changes)} path(s) differ); "
            "re-run inspection",
        )
    return fresh


def _diff(old: EnvironmentIdentity, new: EnvironmentIdentity) -> list[Change]:
    before = {f.rel_path: f for f in old.files}
    after = {f.rel_path: f for f in new.files}
    changes = [
        Change(p, ChangeKind.MODIFIED, before[p].sha256, f.sha256)
        for p, f in after.items()
        if p in before and (before[p].sha256 != f.sha256 or before[p].size != f.size)
    ]
    changes += [Change(p, ChangeKind.ADDED, None, f.sha256) for p, f in after.items() if p not in before]
    changes += [Change(p, ChangeKind.REMOVED, f.sha256, None) for p, f in before.items() if p not in after]
    return changes


def identity_from_record(record: IdentityRecord) -> EnvironmentIdentity:
    """Rebuild an identity from its stored manifest; STORE_INTEGRITY_ERROR if it does not re-derive."""
    files = [IdentityFile(path, cls, sha, size) for path, cls, sha, size in record.files]
    identity = _build(
        files,
        adapter=record.adapter,
        adapter_format_version=record.adapter_format_version,
        exclusions=record.exclusions,
        warnings=(),
        hits=0,
        misses=0,
        verified=False,
    )
    if identity.environment_id != record.environment_id or dict(identity.component_digests) != dict(
        record.component_digests
    ):
        raise BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, "a stored identity manifest does not re-derive its ID")
    return identity

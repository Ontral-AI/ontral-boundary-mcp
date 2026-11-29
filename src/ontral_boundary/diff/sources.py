"""Loading and verifying diff bases and targets: the store, evidence packets and directories.

Sources (:data:`DiffSource`):

``StoreEnvironment(environment_id)`` / ``StoreAudit(audit_id)``
    Read through BM-02's public repositories, every row MAC-verified by the store: the manifest
    (``store.environments``), the identity manifest with per-file digests (``store.identities``,
    whose row is also re-derived from its files), the audit (``store.audits``) and the evidence
    packets (``store.packets``, content ID and integrity digest checked on read) plus
    ``store.verify_packet`` for every artifact a packet references. Any failure is
    STORE_INTEGRITY_ERROR and nothing is decided.
``PacketFile(path)``
    A Boundary Evidence Format v1 packet read offline through BM-01 (``SafePath`` inside the
    approved roots, bounded ``read_bytes``). Before use: schema (the BM-00 ``EvidencePacket``
    model), ``integrity.content_digest`` (BM-00 ``canonical.integrity_digest``), ``packet_id``
    (``ids.derive_content_id``) and, when present, the file-manifest artifact (its ``sha256`` and
    size, and that its rows re-derive the packet's ``environment_id`` and component digests). Any
    failure is EVIDENCE_INCOMPLETE and nothing is decided. Signatures are BM-13's: their status is
    reported as not checked, never assumed.
``TargetPath(path)``
    A directory, inspected by BM-06's ``InspectionService`` (SCOPE_VIOLATION outside the approved
    roots), or a regular file, read as a packet. A directory's digests count as content-verified
    only when the inspection re-hashed every file (``stats.verified``); a stat-cache hit never
    suffices for reuse.

The file-manifest artifact format BM-12 accepts is the canonical JSON object whose digest is
BM-00's ``environment_manifest_digest``: ``{"adapter", "adapter_format_version", "files":
[[path, class, sha256, size], ...]}``. An optional ``environment_manifest.json`` artifact (an
``EnvironmentManifest``) supplies the base-image pin status. Artifacts are read only from the
packet's own bundle (paths relative to the packet file, no ``..``).
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Final, Literal, Protocol

from pydantic import ValidationError

from ontral_boundary.contracts.canonical import digest_bytes, integrity_digest
from ontral_boundary.contracts.engine import CallContext
from ontral_boundary.contracts.enums import AuditMode, ComponentClass
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import (
    AUDIT_ID_PATTERN,
    ENVIRONMENT_ID_PATTERN,
    IdentityFile,
    derive_component_digests,
    derive_content_id,
    derive_environment_id,
)
from ontral_boundary.contracts.records import (
    Artifact,
    EnvironmentManifest,
    EvidenceItem,
    EvidencePacket,
    Subject,
)
from ontral_boundary.inspection.dockerfile import DockerfileFacts
from ontral_boundary.inspection.service import InspectionService
from ontral_boundary.store.models import IdentityRecord
from ontral_boundary.store.store import Store
from ontral_boundary.workspace.readers import read_bytes
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.scope import RootScope

from .changes import CATCH_ALL_CLASSES, MAX_FILES, FileRow, copy_covered

MAX_PACKET_BYTES: Final = 32 * 1024 * 1024
MAX_ARTIFACT_BYTES: Final = 128 * 1024 * 1024
MAX_STORE_PACKETS: Final = 10_000
"""Packets an environment-ID base may decode while scanning the store (beyond: INPUT_TOO_LARGE)."""
MAX_ENV_PACKETS: Final = 100
"""Packets of one environment used as evidence; beyond, the rest is not read and every item is UNKNOWN."""
MAX_EVIDENCE_ITEMS: Final = 2000
ENVIRONMENT_MANIFEST_ARTIFACT: Final = "environment_manifest.json"
FILE_MANIFEST_KEYS: Final = frozenset({"adapter", "adapter_format_version", "files"})
SIGNATURE_NOTE: Final = "packet signature status: not checked (signature verification is BM-13's and is not available)"
_MODE_RANK: Final = {AuditMode.QUICK: 0, AuditMode.STANDARD: 1, AuditMode.DEEP: 2}
_ENV_RE: Final = ENVIRONMENT_ID_PATTERN
_AUD_RE: Final = AUDIT_ID_PATTERN

VersionKind = Literal["environment", "audit", "packet", "path"]


@dataclass(frozen=True, slots=True)
class StoreEnvironment:
    """A stored environment version (``env_`` ID); as a base, its stored packets are the evidence."""

    environment_id: str


@dataclass(frozen=True, slots=True)
class StoreAudit:
    """A stored audit (``aud_`` handle); its evidence packets are the base evidence."""

    audit_id: str


@dataclass(frozen=True, slots=True)
class PacketFile:
    """An evidence packet file inside the approved roots, read offline."""

    path: str


@dataclass(frozen=True, slots=True)
class TargetPath:
    """A directory to inspect, or a packet file (decided by what the path is)."""

    path: str


DiffSource = StoreEnvironment | StoreAudit | PacketFile | TargetPath


@dataclass(frozen=True, slots=True)
class LoadedVersion:
    """One verified version: identity, file manifest (or ``None``), evidence and provenance notes.

    ``ref_id`` is exact (an ID, or the requested path for a directory target); callers mask it
    before showing it. ``item_requirements`` maps each evidence ID to the requirement IDs it
    concerns. ``content_verified`` is fail-closed (default ``False``): only a directory inspected
    with every file re-read sets it. Stored identity records carry no proof of how their digests
    were obtained (BM-06's default inspection may serve them from the stat cache), so a stored
    environment never counts as content-verified.
    """

    kind: VersionKind
    ref_id: str
    environment_id: str
    adapter: str | None
    files: Mapping[str, FileRow] | None
    components: Mapping[ComponentClass, str]
    manifest: EnvironmentManifest | None = None
    image_digests: tuple[tuple[str, str], ...] = ()
    specific_runtime: frozenset[str] = frozenset()
    content_verified: bool = False
    evidence: tuple[EvidenceItem, ...] = ()
    item_requirements: Mapping[str, tuple[str, ...]] = field(default_factory=lambda: MappingProxyType({}))
    spec_id: str | None = None
    mode: AuditMode | None = None
    notes: tuple[str, ...] = ()
    packet_ids: tuple[str, ...] = ()
    evidence_incomplete: str | None = None
    """Set when the base's evidence may be incomplete (a bounded scan hit its bound): no item is reused."""
    images_literal: bool = False
    """Fail-closed: true only when no base image of this version may come from a build argument
    (:func:`base_images_literal`). A pinned default behind ``ARG`` can be overridden at build time."""


class FileReader(Protocol):
    """Read access to packet files inside the approved roots (a structural collaborator).

    The default :class:`WorkspaceReader` uses BM-01's public ``SafePath`` and ``readers``; BM-12
    reaches BM-01 only through it (BM-01 is a dependency of BM-06, BM-12's declared dependency).
    Every method raises ``BoundaryError``: SCOPE_VIOLATION outside the roots, NOT_FOUND when
    missing (``read_beside`` returns ``None`` instead), INPUT_TOO_LARGE past ``max_bytes``.
    """

    def is_file(self, path: str, ctx: CallContext) -> bool:
        """True when ``path`` (inside the roots) is a regular file rather than a directory."""
        ...

    def read(self, path: str, ctx: CallContext, *, max_bytes: int) -> bytes:
        """The bytes of the file at ``path``."""
        ...

    def read_beside(self, path: str, relative: str, ctx: CallContext, *, max_bytes: int) -> bytes | None:
        """The bytes of ``relative`` (a normalized relative POSIX path) next to the file ``path``."""
        ...


class WorkspaceReader:
    """:class:`FileReader` on BM-01: scope-checked, link-refusing, bounded reads."""

    @staticmethod
    def _scope(ctx: CallContext) -> RootScope:
        if not isinstance(ctx.roots, RootScope):
            raise BoundaryError(ErrorCode.INTERNAL_ERROR, "diff needs the approved roots as a BM-01 RootScope")
        return ctx.roots

    def is_file(self, path: str, ctx: CallContext) -> bool:
        """See :meth:`FileReader.is_file`."""
        return os.path.isfile(SafePath.resolve(self._scope(ctx), path).path)

    def read(self, path: str, ctx: CallContext, *, max_bytes: int) -> bytes:
        """See :meth:`FileReader.read`."""
        return read_bytes(SafePath.resolve(self._scope(ctx), path), max_bytes)

    def read_beside(self, path: str, relative: str, ctx: CallContext, *, max_bytes: int) -> bytes | None:
        """See :meth:`FileReader.read_beside`."""
        scope = self._scope(ctx)
        located = SafePath.resolve(scope, path)
        bundle = SafePath.resolve(scope, os.path.dirname(str(located.path)))
        try:
            return read_bytes(bundle.join(relative), max_bytes)
        except BoundaryError as exc:
            if exc.code is ErrorCode.NOT_FOUND:
                return None
            raise


def _incomplete(detail: str) -> BoundaryError:
    return BoundaryError(ErrorCode.EVIDENCE_INCOMPLETE, detail)


def _integrity(detail: str) -> BoundaryError:
    return BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, detail)


def _nfc(path: str) -> str:
    return unicodedata.normalize("NFC", path)


def _rows(files: Iterable[tuple[str, ComponentClass, str, int]]) -> dict[str, FileRow]:
    return {_nfc(p): FileRow(_nfc(p), cls, sha, size) for p, cls, sha, size in files}


def _components(digests: Mapping[ComponentClass, str]) -> Mapping[ComponentClass, str]:
    return MappingProxyType(dict(sorted(digests.items())))


# ------------------------------------------------------------------------------ packets
class DuplicateKeyError(ValueError):
    """A JSON object repeats a key: two parsers could read different documents from the same bytes."""


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise DuplicateKeyError("duplicate JSON object key")
        out[key] = value
    return out


def strict_json(data: bytes) -> object:
    """Parse UTF-8 JSON, refusing any object that repeats a key (``DuplicateKeyError``).

    Raises ``UnicodeDecodeError``, ``ValueError`` (including ``DuplicateKeyError``) or
    ``RecursionError`` for anything else that is not one unambiguous JSON document.
    """
    return json.loads(data.decode("utf-8"), object_pairs_hook=_unique_pairs)


def parse_packet(data: bytes) -> EvidencePacket:
    """A verified ``EvidencePacket`` from packet bytes; EVIDENCE_INCOMPLETE on any failure.

    Checks, in order: UTF-8 JSON with no repeated object key (a packet from someone else must
    read the same to every parser), the BM-00 model (the schema), ``integrity.content_digest``
    over the canonical packet without its integrity block, and ``packet_id`` derived from the
    content. Nothing from the packet is echoed in the error.
    """
    try:
        raw = strict_json(data)
    except DuplicateKeyError:
        raise _incomplete("the evidence packet repeats a JSON object key; nothing was reused") from None
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise _incomplete("the evidence packet is not valid UTF-8 JSON; nothing was reused") from None
    try:
        packet = EvidencePacket.model_validate(raw)
    except ValidationError:
        raise _incomplete(
            "the evidence packet does not validate against Boundary Evidence Format v1; nothing was reused"
        ) from None
    try:
        content = integrity_digest(packet)
        packet_id = derive_content_id("evp", packet, "packet_id")
    except (TypeError, ValueError):
        raise _incomplete("the evidence packet cannot be canonicalized; nothing was reused") from None
    if content != packet.integrity.content_digest:
        raise _incomplete(
            "the evidence packet failed integrity verification (content digest mismatch); nothing was reused"
        )
    if packet_id != packet.packet_id:
        raise _incomplete("the evidence packet's packet_id does not derive from its content; nothing was reused")
    return packet


def parse_file_manifest(data: bytes, *, sha256: str, size: int | None, subject: Subject) -> dict[str, FileRow]:
    """Rows of a verified file-manifest artifact; EVIDENCE_INCOMPLETE when it does not verify.

    The bytes must hash to ``sha256`` (and have ``size`` bytes when given); the object must have
    exactly the keys ``adapter``, ``adapter_format_version`` and ``files`` (at most
    ``MAX_FILES`` ``[path, class, sha256, size]`` rows); and its rows must re-derive the
    subject's ``environment_id`` and component digests, with the subject's adapter.
    """
    if digest_bytes(data) != sha256 or (size is not None and len(data) != size):
        raise _incomplete("the file-manifest artifact does not match its recorded digest; nothing was reused")
    try:
        raw = strict_json(data)
    except DuplicateKeyError:
        raise _incomplete("the file-manifest artifact repeats a JSON object key; nothing was reused") from None
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise _incomplete("the file-manifest artifact is not valid JSON; nothing was reused") from None
    if not isinstance(raw, dict) or set(raw) != FILE_MANIFEST_KEYS:
        raise _incomplete("the file-manifest artifact has an unexpected shape; nothing was reused")
    adapter, fmt, rows = raw["adapter"], raw["adapter_format_version"], raw["files"]
    if not isinstance(adapter, str) or not isinstance(fmt, str) or not isinstance(rows, list) or len(rows) > MAX_FILES:
        raise _incomplete("the file-manifest artifact has an unexpected shape; nothing was reused")
    try:
        files = [_identity_row(row) for row in rows]
        environment_id = derive_environment_id(files, adapter, fmt)
        components = derive_component_digests(files)
    except ValueError:
        raise _incomplete("the file-manifest artifact has a malformed row; nothing was reused") from None
    if adapter != subject.adapter or environment_id != subject.environment_id:
        raise _incomplete(
            "the file-manifest artifact does not re-derive the packet's environment_id; nothing was reused"
        )
    if dict(components) != dict(subject.component_digests):
        raise _incomplete("the file-manifest artifact does not re-derive the packet's component digests")
    return _rows((f.rel_path, f.component_class, f.sha256, f.size) for f in files)


def _identity_row(row: object) -> IdentityFile:
    """One ``[path, class, sha256, size]`` row; ``ValueError`` for any other shape or value."""
    if not (isinstance(row, list) and len(row) == 4):
        raise ValueError("a file-manifest row is [path, class, sha256, size]")
    path, cls, sha, nbytes = row
    valid = isinstance(path, str) and isinstance(cls, str) and isinstance(sha, str)
    if not valid or not isinstance(nbytes, int) or isinstance(nbytes, bool):
        raise ValueError("a file-manifest row has a value of the wrong type")
    return IdentityFile(path, ComponentClass(cls), sha, nbytes)


def parse_environment_manifest(data: bytes, artifact: Artifact, subject: Subject) -> EnvironmentManifest:
    """A verified environment-manifest artifact (digest, size, model, same environment and components)."""
    if digest_bytes(data) != artifact.sha256 or len(data) != artifact.bytes:
        raise _incomplete("the environment-manifest artifact does not match its recorded digest")
    try:
        manifest = EnvironmentManifest.model_validate(strict_json(data))
    except DuplicateKeyError:
        raise _incomplete("the environment-manifest artifact repeats a JSON object key") from None
    except (UnicodeDecodeError, ValueError, RecursionError):
        # pydantic's ValidationError is a ValueError, so schema failures land here too.
        raise _incomplete("the environment-manifest artifact is not a valid EnvironmentManifest") from None
    digests = {cls: c.digest for cls, c in manifest.components.items()}
    if manifest.environment_id != subject.environment_id or digests != dict(subject.component_digests):
        raise _incomplete("the environment-manifest artifact describes a different environment than the packet")
    return manifest


def _bundle_path(text: str) -> str:
    """An artifact path that stays inside the packet's bundle; EVIDENCE_INCOMPLETE otherwise."""
    if not text or text.startswith("/") or "\\" in text or ":" in text or "\x00" in text:
        raise _incomplete("an artifact path in the packet leaves the packet bundle; nothing was reused")
    norm = posixpath.normpath(text)
    if norm != text or any(part in ("", ".", "..") for part in text.split("/")):
        raise _incomplete("an artifact path in the packet leaves the packet bundle; nothing was reused")
    return text


def requirement_attribution(items: Sequence[tuple[EvidencePacket, EvidenceItem, str]]) -> dict[str, tuple[str, ...]]:
    """Requirement IDs per (possibly renamed) evidence ID.

    An item that depends on an ORACLE digest some requirement's oracle has concerns those
    requirements; otherwise it concerns the requirement IDs its packet lists for its property.
    """
    out: dict[str, tuple[str, ...]] = {}
    for packet, item, evidence_id in items:
        by_oracle: dict[str, set[str]] = {}
        for req in packet.spec.requirements:
            if req.oracle is not None and req.oracle.digest is not None:
                by_oracle.setdefault(req.oracle.digest, set()).add(req.id)
        found: set[str] = set()
        for dep in item.depends_on:
            if dep.component_class is ComponentClass.ORACLE:
                found |= by_oracle.get(dep.digest, set())
        if not found and item.property is not None:
            for prop in packet.properties:
                if prop.property.value == item.property:
                    found |= set(prop.requirement_ids)
        out[evidence_id] = tuple(sorted(found))
    return out


def merge_evidence(packets: Sequence[EvidencePacket]) -> tuple[tuple[EvidenceItem, ...], dict[str, tuple[str, ...]]]:
    """Evidence items of one or more packets (deterministic order) and their requirement attribution.

    Identical items with the same ID are kept once; different items that share an ID are both kept,
    each renamed ``<packet_id>/<evidence_id>``, so no evidence is silently dropped. Raises
    INPUT_TOO_LARGE above ``MAX_EVIDENCE_ITEMS``.
    """
    ordered = sorted(packets, key=lambda p: (p.created_at, p.packet_id))
    seen: dict[str, tuple[EvidencePacket, EvidenceItem]] = {}
    clashes: set[str] = set()
    for packet in ordered:
        for item in packet.evidence_items:
            first = seen.get(item.evidence_id)
            if first is None:
                seen[item.evidence_id] = (packet, item)
            elif first[1] != item:
                clashes.add(item.evidence_id)
    chosen: list[tuple[EvidencePacket, EvidenceItem, str]] = []
    done: set[str] = set()
    for packet in ordered:
        for item in packet.evidence_items:
            if item.evidence_id in clashes:
                chosen.append((packet, item, f"{packet.packet_id}/{item.evidence_id}"[:256]))
            elif item.evidence_id not in done:
                done.add(item.evidence_id)
                chosen.append((packet, item, item.evidence_id))
    if len(chosen) > MAX_EVIDENCE_ITEMS:
        raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, f"the base has more than {MAX_EVIDENCE_ITEMS} evidence items")
    attribution = requirement_attribution(chosen)
    items = tuple(
        item if evidence_id == item.evidence_id else item.model_copy(update={"evidence_id": evidence_id})
        for _, item, evidence_id in chosen
    )
    items = tuple(sorted(items, key=lambda i: i.evidence_id.encode("utf-8", "surrogateescape")))
    return items, attribution


def _highest_mode(packets: Sequence[EvidencePacket]) -> AuditMode | None:
    modes = [p.audit.mode for p in packets]
    return max(modes, key=lambda m: _MODE_RANK[m]) if modes else None


def _image_digests(packets: Sequence[EvidencePacket]) -> tuple[tuple[str, str], ...]:
    if not packets:
        return ()
    sets = {tuple(sorted((d.service, d.digest) for d in p.subject.image_digests)) for p in packets}
    # Several packets that recorded different images: no single verified identity.
    return next(iter(sets)) if len(sets) == 1 else ()


BUILD_ARGUMENT_MARKERS: Final = (
    "build argument",
    "known unknowns were omitted",
    "Dockerfile notes were omitted",
)
"""Known-unknown and observation phrases (BM-06/BM-04) that mean a base image may come from a build
argument, or that such a note may have been dropped by a bound."""


def base_images_literal(manifest: EnvironmentManifest | None, dockerfiles: Sequence[DockerfileFacts] = ()) -> bool:
    """True only when no base image of the version can come from a build argument (R12-2).

    A ``FROM ${BASE}`` with a pinned ``ARG BASE=<image@sha256:...>`` default is recorded by BM-06 as
    the pinned default, while a build-time override (``--build-arg``, compose ``build.args``) can
    replace it with an unpinned image. Fail closed: false without a manifest, when any Dockerfile
    was not parsed, when any non-stage ``FROM`` is ``from_build_arg`` or unresolved, or when any
    known unknown or observation mentions a build argument (or that such notes were omitted).
    """
    if manifest is None:
        return False
    for facts in dockerfiles:
        if not facts.parsed:
            return False
        if any(ref.from_build_arg or not ref.resolved for ref in facts.base_images if not ref.stage_ref):
            return False
    texts = [*manifest.known_unknowns, *(o.detail or "" for o in manifest.observations)]
    return not any(marker in text for text in texts for marker in BUILD_ARGUMENT_MARKERS)


def specific_runtime_paths(
    manifest: EnvironmentManifest | None, dockerfiles: Sequence[DockerfileFacts], files: Mapping[str, FileRow]
) -> frozenset[str]:
    """Build-context files a trusted rule classifies: the manifest's Dockerfile and COPY/ADD-covered files.

    Only COPY/ADD instructions that copy from the build context with literal sources count
    (``--from`` stages, heredocs, remote sources and unresolved variables cover nothing).
    """
    specific: set[str] = set()
    if manifest is not None and manifest.runtime is not None and manifest.runtime.dockerfile:
        specific.add(_nfc(manifest.runtime.dockerfile))
    candidates = [p for p, row in files.items() if row.component_class in CATCH_ALL_CLASSES]
    for facts in dockerfiles:
        if not facts.parsed:
            continue
        sources = [
            s
            for copy in facts.copies
            if copy.from_stage is None and not copy.heredoc and not copy.unresolved
            for s in copy.sources
        ]
        specific |= copy_covered(candidates, posixpath.dirname(_nfc(facts.path)), sources)
    return frozenset(specific)


# ------------------------------------------------------------------------------ loader
@dataclass(frozen=True, slots=True)
class SourceLimits:
    """Read bounds for packet files and their artifacts, and for packets scanned in the store."""

    max_packet_bytes: int = MAX_PACKET_BYTES
    max_artifact_bytes: int = MAX_ARTIFACT_BYTES
    max_store_packets: int = MAX_STORE_PACKETS
    max_env_packets: int = MAX_ENV_PACKETS


class SourceLoader:
    """Loads and verifies sources (see the module docstring). Raises only ``BoundaryError``."""

    def __init__(
        self,
        store: Store | None,
        inspection: InspectionService | None,
        reader: FileReader | None = None,
        limits: SourceLimits | None = None,
    ) -> None:
        self._store = store
        self._inspection = inspection
        self._reader: FileReader = reader if reader is not None else WorkspaceReader()
        self._limits = limits or SourceLimits()

    # -- dispatch
    def load_base(self, source: DiffSource, ctx: CallContext) -> LoadedVersion:
        """A base version with its evidence: a stored environment or audit, or a packet."""
        if isinstance(source, StoreEnvironment):
            return self._store_environment(source.environment_id, evidence=True)
        if isinstance(source, StoreAudit):
            return self._store_audit(source.audit_id)
        if isinstance(source, PacketFile) or self._reader.is_file(source.path, ctx):
            return self._packet(source.path, ctx)
        raise BoundaryError(
            ErrorCode.INVALID_ARGUMENT, "a diff base is an environment ID, an audit ID or an evidence packet"
        )

    def load_target(self, source: DiffSource, ctx: CallContext) -> LoadedVersion:
        """A target version: a stored environment, a packet, or a directory (inspected)."""
        if isinstance(source, StoreEnvironment):
            return self._store_environment(source.environment_id, evidence=False)
        if isinstance(source, StoreAudit):
            raise BoundaryError(
                ErrorCode.INVALID_ARGUMENT, "a diff target is a path, an environment ID or an evidence packet"
            )
        if isinstance(source, PacketFile) or self._reader.is_file(source.path, ctx):
            return self._packet(source.path, ctx)
        return self._directory(source.path, ctx)

    # -- helpers
    def _need_store(self) -> Store:
        if self._store is None:
            raise BoundaryError(
                ErrorCode.INVALID_ARGUMENT, "this diff needs the local store, and none is configured (packet-only mode)"
            )
        return self._store

    # -- store sources
    def _store_environment(
        self,
        environment_id: str,
        *,
        evidence: bool,
        packets: Sequence[EvidencePacket] | None = None,
        evidence_of: str | None = None,
    ) -> LoadedVersion:
        if re.fullmatch(_ENV_RE, environment_id) is None:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "environment_id must look like env_<16 hex>")
        store = self._need_store()
        manifest = store.environments.get(environment_id)
        identity = store.identities.find(environment_id)
        notes: list[str] = []
        manifest_digests = {cls: c.digest for cls, c in manifest.components.items()}
        files: Mapping[str, FileRow] | None
        if identity is not None:
            components = dict(identity.component_digests)
            if manifest_digests != components:
                raise _integrity("the stored manifest and identity manifest disagree on component digests")
            files = _rows(identity.files)
        else:
            components = manifest_digests
            files = None
        incomplete: str | None = None
        if packets is not None:
            chosen = list(packets)
        elif evidence:
            chosen, incomplete = self._env_packets(environment_id)
        else:
            chosen = []
        if incomplete is not None:
            notes.append(incomplete)
        for packet in chosen:
            self._verify_stored_packet(packet, components)
        if files is None:
            files = self._cas_file_manifest(chosen)
            if files is None:
                notes.append(f"{environment_id} has no stored file-level manifest: the diff is component-level")
        items, attribution = merge_evidence(chosen)
        if evidence and not chosen:
            notes.append(
                f"no evidence packet is stored for {evidence_of or environment_id}: there is no evidence to decide"
            )
        return LoadedVersion(
            kind="environment",
            ref_id=environment_id,
            environment_id=environment_id,
            adapter=manifest.adapter,
            files=MappingProxyType(files) if files is not None else None,
            components=_components(components),
            manifest=manifest,
            image_digests=_image_digests(chosen),
            specific_runtime=specific_runtime_paths(manifest, (), files or {}),
            images_literal=base_images_literal(manifest),
            evidence=items,
            item_requirements=MappingProxyType(attribution),
            spec_id=next((p.spec.spec_id for p in chosen if p.spec.spec_id), None),
            mode=_highest_mode(chosen),
            notes=tuple(notes),
            packet_ids=tuple(sorted(p.packet_id for p in chosen)),
            evidence_incomplete=incomplete,
        )

    def _env_packets(self, environment_id: str) -> tuple[list[EvidencePacket], str | None]:
        """Stored packets of one environment (bounded) and a reason when the bound cut the list short.

        BM-02 indexes packets by audit only, so an environment-ID base decodes every stored packet
        (each MAC-verified) and filters by subject; above ``max_store_packets`` that is refused
        (INPUT_TOO_LARGE). At most ``max_env_packets`` of the environment's packets (oldest first)
        are used; when there are more, the evidence may be incomplete and every item is UNKNOWN.
        """
        store = self._need_store()
        if store.packets.count() > self._limits.max_store_packets:
            raise BoundaryError(
                ErrorCode.INPUT_TOO_LARGE,
                f"the store holds more than {self._limits.max_store_packets} evidence packets; "
                "diff an audit ID instead",
            )
        found = [p for p in store.packets.query() if p.subject.environment_id == environment_id]
        found.sort(key=lambda p: (p.created_at, p.packet_id))
        bound = self._limits.max_env_packets
        if len(found) <= bound:
            return found, None
        return found[:bound], (
            f"{len(found)} evidence packets are stored for {environment_id}; the bounded scan used the oldest "
            f"{bound}, so the base evidence may be incomplete and no item is reused"
        )

    def _verify_stored_packet(self, packet: EvidencePacket, components: Mapping[ComponentClass, str]) -> None:
        store = self._need_store()
        verification = store.verify_packet(packet.packet_id)
        if not verification.ok:
            raise _integrity(
                f"stored evidence packet {packet.packet_id} references artifacts that are missing or corrupt; "
                "run boundary doctor"
            )
        if dict(packet.subject.component_digests) != dict(components):
            raise _integrity(f"stored evidence packet {packet.packet_id} does not match its environment's identity")

    def _cas_file_manifest(self, packets: Sequence[EvidencePacket]) -> dict[str, FileRow] | None:
        store = self._need_store()
        for packet in packets:
            if packet.file_manifest is None:
                continue
            data = store.cas.read(packet.file_manifest.sha256)
            try:
                return parse_file_manifest(data, sha256=packet.file_manifest.sha256, size=None, subject=packet.subject)
            except BoundaryError as exc:
                raise _integrity(f"stored evidence packet {packet.packet_id}: {exc.detail}") from None
        return None

    def _store_audit(self, audit_id: str) -> LoadedVersion:
        if re.fullmatch(_AUD_RE, audit_id) is None:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "audit_id must look like aud_<ULID>")
        store = self._need_store()
        audit = store.audits.get(audit_id)
        packets = store.packets.query(audit_id=audit_id)
        version = self._store_environment(
            audit.subject.environment_id, evidence=True, packets=packets, evidence_of=audit_id
        )
        mode = audit.profile.mode if audit.profile is not None else version.mode
        return LoadedVersion(
            kind="audit",
            ref_id=audit_id,
            environment_id=version.environment_id,
            adapter=version.adapter,
            files=version.files,
            components=version.components,
            manifest=version.manifest,
            image_digests=version.image_digests,
            specific_runtime=version.specific_runtime,
            images_literal=version.images_literal,
            evidence=version.evidence,
            item_requirements=version.item_requirements,
            spec_id=version.spec_id or audit.subject.spec_id,
            mode=mode,
            notes=version.notes,
            packet_ids=version.packet_ids,
            evidence_incomplete=version.evidence_incomplete,
        )

    # -- packets
    def _packet(self, path: str, ctx: CallContext) -> LoadedVersion:
        packet = parse_packet(self._reader.read(path, ctx, max_bytes=self._limits.max_packet_bytes))
        notes = [SIGNATURE_NOTE]
        files = self._packet_file_manifest(packet, path, ctx, notes)
        manifest = self._packet_environment_manifest(packet, path, ctx, notes)
        components = dict(packet.subject.component_digests)
        items, attribution = merge_evidence([packet])
        if packet.audit.status.value != "COMPLETED":
            notes.append(
                f"the base audit is {packet.audit.status.value}: reused items keep their recorded verdicts, "
                "never better ones"
            )
        return LoadedVersion(
            kind="packet",
            ref_id=packet.packet_id,
            environment_id=packet.subject.environment_id,
            adapter=packet.subject.adapter,
            files=MappingProxyType(files) if files is not None else None,
            components=_components(components),
            manifest=manifest,
            image_digests=_image_digests([packet]),
            specific_runtime=specific_runtime_paths(manifest, (), files or {}),
            images_literal=base_images_literal(manifest),
            evidence=items,
            item_requirements=MappingProxyType(attribution),
            spec_id=packet.spec.spec_id,
            mode=packet.audit.mode,
            notes=tuple(notes),
            packet_ids=(packet.packet_id,),
        )

    def _artifact_bytes(self, path: str, artifact: Artifact, ctx: CallContext) -> bytes | None:
        if artifact.path is None:
            return None
        relative = _bundle_path(artifact.path)
        return self._reader.read_beside(path, relative, ctx, max_bytes=self._limits.max_artifact_bytes)

    def _packet_file_manifest(
        self, packet: EvidencePacket, path: str, ctx: CallContext, notes: list[str]
    ) -> dict[str, FileRow] | None:
        ref = packet.file_manifest
        if ref is None:
            notes.append(f"packet {packet.packet_id} has no file-level manifest: the diff is component-level")
            return None
        artifact = next((a for a in packet.artifacts if a.sha256 == ref.sha256 and a.path is not None), None)
        data = self._artifact_bytes(path, artifact, ctx) if artifact is not None else None
        if data is None:
            notes.append(
                f"packet {packet.packet_id}: the file-manifest artifact is absent from the bundle: the diff is "
                "component-level"
            )
            return None
        return parse_file_manifest(
            data, sha256=ref.sha256, size=artifact.bytes if artifact else None, subject=packet.subject
        )

    def _packet_environment_manifest(
        self, packet: EvidencePacket, path: str, ctx: CallContext, notes: list[str]
    ) -> EnvironmentManifest | None:
        artifact = next((a for a in packet.artifacts if a.name == ENVIRONMENT_MANIFEST_ARTIFACT), None)
        data = self._artifact_bytes(path, artifact, ctx) if artifact is not None else None
        if artifact is None or data is None:
            notes.append(
                f"packet {packet.packet_id} carries no environment manifest: base-image pinning is not recorded"
            )
            return None
        return parse_environment_manifest(data, artifact, packet.subject)

    # -- directories
    def _directory(self, path: str, ctx: CallContext) -> LoadedVersion:
        if self._inspection is None:
            raise BoundaryError(
                ErrorCode.INVALID_ARGUMENT, "diffing a directory needs inspection, and none is configured"
            )
        store = self._need_store()
        report = self._inspection.inspect_report(path, ctx=ctx)
        manifest = report.manifest
        identity: IdentityRecord = store.identities.get(manifest.environment_id)
        files = _rows(identity.files)
        notes: list[str] = []
        if not report.stats.verified:
            notes.append(
                "the target was inspected with the stat cache: its digests are not all from a content read, so "
                "nothing is reused"
            )
        return LoadedVersion(
            kind="path",
            ref_id=path,
            environment_id=manifest.environment_id,
            adapter=manifest.adapter,
            files=MappingProxyType(files),
            components=_components(dict(identity.component_digests)),
            manifest=manifest,
            specific_runtime=specific_runtime_paths(manifest, report.dockerfiles, files),
            images_literal=base_images_literal(manifest, report.dockerfiles),
            content_verified=report.stats.verified,
            notes=tuple(notes),
        )


__all__ = [
    "ENVIRONMENT_MANIFEST_ARTIFACT",
    "MAX_ARTIFACT_BYTES",
    "MAX_ENV_PACKETS",
    "MAX_EVIDENCE_ITEMS",
    "MAX_PACKET_BYTES",
    "MAX_STORE_PACKETS",
    "SIGNATURE_NOTE",
    "DiffSource",
    "FileReader",
    "LoadedVersion",
    "PacketFile",
    "SourceLimits",
    "SourceLoader",
    "StoreAudit",
    "StoreEnvironment",
    "TargetPath",
    "WorkspaceReader",
    "merge_evidence",
    "parse_environment_manifest",
    "parse_file_manifest",
    "parse_packet",
    "requirement_attribution",
    "specific_runtime_paths",
]

"""``Store``: the composed local store of one state directory, plus ``doctor``.

``Store.open(state_dir, key_provider, approved_roots=...)`` creates the layout if absent, refuses a key file
inside the state directory or an approved root, opens and migrates the database, and loads
the key. If the key is missing while records exist it refuses to open (the records cannot be
verified); ``rekey=True`` (``boundary doctor --rekey``) creates a new key and marks every old
row UNVERIFIED instead of re-signing it, so old records stay untrusted.

All persistence goes through the typed repositories on this object; consumers never write
SQL. Every read verifies the row's MAC first; content-addressed records (witnesses, packets,
diffs, identity manifests) are also checked against the ID they are stored under.
"""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
import stat
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType
from typing import Any, BinaryIO, Final, Literal

from pydantic import BaseModel

from ontral_boundary.contracts.canonical import integrity_digest
from ontral_boundary.contracts.engine import HumanApproval
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import derive_content_id, is_valid_id
from ontral_boundary.contracts.records import (
    Artifact,
    BoundaryDiff,
    BoundarySpec,
    EnvironmentManifest,
    EvidencePacket,
    ExecutionReceipt,
    LogRecord,
    Witness,
)

from ._display import masked, masked_all
from ._log import emit
from ._platform import is_link
from .cas import ContentStore, ObjectStatus
from .db import (
    DEFAULT_BUSY_TIMEOUT_S,
    DEFAULT_MAX_LOCK_WAIT_S,
    TABLES,
    Database,
    IntegrityFailure,
    RecordIntegrityError,
    RecordTable,
    Repository,
    now_ms,
)
from .handles import HandleRegistry
from .idempotency import IdempotencyRegistry
from .identity import StatCache, identity_from_record
from .layout import StateLayout
from .mac import KeyProvider, MacKey, check_key_location
from .models import ArtifactKind, ArtifactRecord, IdentityRecord, RunRecord
from .records import AuditRepository, FindingRepository
from .recovery import orphaned_snapshots, verified_runs

_RECORD_ID_RE: Final = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
MAX_LOG_LINE_BYTES: Final = 64 * 1024
LookupKind = Literal["environment", "spec", "audit", "finding", "witness", "evidence", "diff"]


def _check_witness(record: Witness, record_id: str) -> None:
    if derive_content_id("wit", record, "witness_id") != record_id:
        raise ValueError("witness_id does not derive from the witness content")
    if record.integrity.content_digest != integrity_digest(record):
        raise ValueError("integrity.content_digest does not match the witness content")


def _check_packet(record: EvidencePacket, record_id: str) -> None:
    if derive_content_id("evp", record, "packet_id") != record_id:
        raise ValueError("packet_id does not derive from the packet content")
    if record.integrity.content_digest != integrity_digest(record):
        raise ValueError("integrity.content_digest does not match the packet content")


def _check_diff(record: BoundaryDiff, record_id: str) -> None:
    if derive_content_id("dif", record, "diff_id") != record_id:
        raise ValueError("diff_id does not derive from the diff content")


def _check_identity(record: IdentityRecord, record_id: str) -> None:
    if record.environment_id != record_id:
        raise ValueError("environment_id does not match the record ID")
    try:
        identity_from_record(record)
    except BoundaryError:
        raise ValueError("the identity manifest does not re-derive its environment ID") from None


def _check_named(pattern: str) -> Callable[[BaseModel, str], None]:
    compiled = re.compile(pattern)

    def check(_: BaseModel, record_id: str) -> None:
        if not compiled.fullmatch(record_id):
            raise ValueError("malformed record ID")

    return check


@dataclass(frozen=True, slots=True)
class LookupResult:
    """A verified record found by ID, with the ``boundary_get`` kind it belongs to."""

    kind: LookupKind
    record: BaseModel


@dataclass(frozen=True, slots=True)
class ArtifactCheck:
    name: str
    digest: str
    status: ObjectStatus


@dataclass(frozen=True, slots=True)
class EvidenceVerification:
    """Result of :meth:`Store.verify_packet`: the packet verified, and each artifact's object."""

    packet_id: str
    artifacts: tuple[ArtifactCheck, ...]
    file_manifest: ObjectStatus | None

    @property
    def ok(self) -> bool:
        return all(a.status == "OK" for a in self.artifacts) and self.file_manifest in (None, "OK")

    def to_json(self) -> dict[str, Any]:
        return {
            "packet_id": self.packet_id,
            "ok": self.ok,
            "artifacts": [{"name": a.name, "digest": a.digest, "status": a.status} for a in self.artifacts],
            "file_manifest": self.file_manifest,
        }


@dataclass(frozen=True, slots=True)
class DoctorReport:
    """Store health: schema, key, record counts, integrity failures, orphans and disk usage.

    Fields hold exact values for programmatic use (cleanup, quarantine). Render it only through
    :meth:`to_json`, which credential-masks every path and name in full (Phase D S5).
    """

    state_dir: str
    schema_version: int
    key_id: str
    database_ok: bool
    record_counts: dict[str, int]
    integrity_failures: tuple[IntegrityFailure, ...]
    object_count: int
    object_bytes: int
    corrupt_objects: tuple[str, ...]
    orphaned_snapshots: tuple[str, ...]
    disk_usage: dict[str, int] = field(default_factory=dict)

    @property
    def healthy(self) -> bool:
        return self.database_ok and not self.integrity_failures and not self.corrupt_objects

    def to_json(self) -> dict[str, Any]:
        return {
            "state_dir": masked(self.state_dir),
            "schema_version": self.schema_version,
            "key_id": self.key_id,
            "database_ok": self.database_ok,
            "healthy": self.healthy,
            "record_counts": dict(self.record_counts),
            "integrity_failures": [
                {"table": f.table, "record_id": f.record_id, "reason": f.reason} for f in self.integrity_failures
            ],
            "object_count": self.object_count,
            "object_bytes": self.object_bytes,
            "corrupt_objects": list(self.corrupt_objects),
            "orphaned_snapshots": masked_all(self.orphaned_snapshots),
            "disk_usage": dict(self.disk_usage),
        }


def _tree_bytes(path: Path, limit: int = 200_000) -> int:
    total = 0
    seen = 0
    stack = [path]
    while stack and seen < limit:
        current = stack.pop()
        try:
            with os.scandir(current) as items:
                for item in items:
                    seen += 1
                    info = item.stat(follow_symlinks=False)
                    if is_link(info):
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        stack.append(Path(item.path))
                    elif stat.S_ISREG(info.st_mode):
                        total += info.st_size
        except OSError:
            continue
    return total


class Store:
    """The local store. Use :meth:`open`; close it (or use ``with``) when done."""

    def __init__(self, layout: StateLayout, db: Database, key: MacKey) -> None:
        self.layout = layout
        self.db = db
        self.key_id = key.key_id
        self.cas = ContentStore(layout)
        tables = {name: RecordTable(db, key, spec) for name, spec in TABLES.items()}
        self._tables = tables
        self.environments = Repository(
            tables["environments"], EnvironmentManifest, kind="environment", id_field="environment_id", mode="replace"
        )
        self.identities = Repository(
            tables["components"],
            IdentityRecord,
            kind="identity manifest",
            id_field="environment_id",
            mode="immutable",
            check=_check_identity,
        )
        self.specs = Repository(
            tables["specs"],
            BoundarySpec,
            kind="spec",
            id_field=None,
            mode="immutable",
            check=_check_named(r"^spec_[0-9a-f]{16}$"),
        )
        self.approvals = Repository(
            tables["approvals"],
            HumanApproval,
            kind="approval",
            id_field=None,
            mode="immutable",
            meta_of=lambda r: {"spec_id": r.spec_id},
            check=_check_named(_RECORD_ID_RE.pattern),
        )
        self.audits = AuditRepository(tables["audits"])
        self.runs = Repository(
            tables["runs"],
            RunRecord,
            kind="run",
            id_field="run_id",
            mode="replace",
            meta_of=lambda r: {"audit_id": r.audit_id},
        )
        self.receipts = Repository(
            tables["receipts"],
            ExecutionReceipt,
            kind="receipt",
            id_field="run_id",
            mode="immutable",
            meta_of=lambda r: {"audit_id": r.audit_id},
        )
        self.findings = FindingRepository(tables["findings"], tables["finding_events"])
        self.witnesses = Repository(
            tables["witnesses"], Witness, kind="witness", id_field="witness_id", mode="immutable", check=_check_witness
        )
        self.packets = Repository(
            tables["packets"],
            EvidencePacket,
            kind="evidence",
            id_field="packet_id",
            mode="immutable",
            meta_of=lambda r: {"audit_id": r.audit.audit_id},
            check=_check_packet,
        )
        self.diffs = Repository(
            tables["diffs"], BoundaryDiff, kind="diff", id_field="diff_id", mode="immutable", check=_check_diff
        )
        self.artifacts = Repository(
            tables["artifacts"],
            ArtifactRecord,
            kind="artifact",
            id_field="artifact_id",
            mode="immutable",
            meta_of=lambda r: {"digest": r.artifact.sha256, "kind": r.kind, "audit_id": r.audit_id},
        )
        self.handles = HandleRegistry(tables["handles"])
        self.idempotency = IdempotencyRegistry(tables["idempotency_keys"])
        self.stat_cache = StatCache(tables["stat_cache"])

    # -- lifecycle ----------------------------------------------------------------------------
    @classmethod
    def open(
        cls,
        state_dir: str | os.PathLike[str],
        key_provider: KeyProvider,
        *,
        approved_roots: Sequence[str | os.PathLike[str]],
        rekey: bool = False,
        busy_timeout_s: float = DEFAULT_BUSY_TIMEOUT_S,
        max_lock_wait_s: float = DEFAULT_MAX_LOCK_WAIT_S,
    ) -> Store:
        """Open the store of ``state_dir`` (see the module docstring).

        ``approved_roots`` is required (keyword-only, no default): the caller must state the
        scope's roots so the key-inside-a-root check can never be skipped by omission. Pass
        ``()`` only deliberately, when no root is approved. A single path instead of a sequence
        raises ``TypeError``.

        Raises ``KeyLocationError`` (INVALID_ARGUMENT) when the key file would lie inside the
        state directory or an approved root; STORE_INTEGRITY_ERROR for a link in the layout,
        a database that is not one Boundary created, an unusable key file, or a missing key
        while records exist (unless ``rekey``); INVALID_ARGUMENT for ``rekey`` while a key
        exists; CONFLICT when the database stays locked.
        """
        if isinstance(approved_roots, str | bytes | os.PathLike):
            raise TypeError("approved_roots is a sequence of paths, not a single path")
        roots = [Path(os.fspath(r)) for r in approved_roots]
        location = key_provider.location()
        # Checked before anything is created, and again on the real layout path.
        check_key_location(location, state_dir=Path(os.path.abspath(os.fspath(state_dir))), approved_roots=roots)
        layout = StateLayout.create(state_dir)
        check_key_location(location, state_dir=layout.root, approved_roots=roots)
        layout.check_db_files()
        db = Database.open(layout.db_path, busy_timeout_s=busy_timeout_s, max_lock_wait_s=max_lock_wait_s)
        try:
            key = _load_key(db, key_provider, rekey=rekey)
        except BaseException:
            db.close()
            raise
        emit(logging.INFO, "store.opened", key_id=key.key_id, schema_version=db.schema_version())
        return cls(layout, db, key)

    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        self.close()

    def table(self, name: str) -> RecordTable:
        """One record table (for doctor-style inspection inside the store package)."""
        return self._tables[name]

    # -- lookups ------------------------------------------------------------------------------
    def lookup(self, record_id: str) -> LookupResult:
        """Find any record by ID prefix (``aud_``, ``fnd_``, ``env_``, ``spec_``, ``wit_``, ``evp_``, ``dif_``).

        Raises NOT_FOUND for an unknown or malformed ID and STORE_INTEGRITY_ERROR for a record
        that fails verification (for example one planted from another user's state directory).
        """
        prefix = record_id.partition("_")[0]
        if not is_valid_id(prefix, record_id):
            raise BoundaryError(ErrorCode.NOT_FOUND, "no record with this ID")
        if prefix == "aud":
            return LookupResult("audit", self.audits.get(record_id))
        if prefix == "fnd":
            return LookupResult("finding", self.findings.get(record_id))
        if prefix == "env":
            return LookupResult("environment", self.environments.get(record_id))
        if prefix == "spec":
            return LookupResult("spec", self.specs.get(record_id))
        if prefix == "wit":
            return LookupResult("witness", self.witnesses.get(record_id))
        if prefix == "evp":
            return LookupResult("evidence", self.packets.get(record_id))
        if prefix == "dif":
            return LookupResult("diff", self.diffs.get(record_id))
        raise BoundaryError(ErrorCode.NOT_FOUND, "no record with this ID")

    # -- artifacts and evidence ---------------------------------------------------------------
    def register_artifact(
        self,
        data: bytes | BinaryIO,
        *,
        name: str,
        media_type: str,
        kind: ArtifactKind,
        audit_id: str | None = None,
        run_id: str | None = None,
        path: str | None = None,
    ) -> ArtifactRecord:
        """Store ``data`` in the CAS and register it (kind decides retention; see ``retention``)."""
        digest, size = self.cas.put_object(data)
        record = ArtifactRecord(
            artifact_id="art_" + secrets.token_hex(16),
            kind=kind,
            artifact=Artifact(name=name, media_type=media_type, sha256=digest, bytes=size, path=path),
            audit_id=audit_id,
            run_id=run_id,
            created_ms=now_ms(),
        )
        self.artifacts.put(record)
        return record

    def verify_packet(self, packet_id: str) -> EvidenceVerification:
        """Verify a stored packet and every artifact object it references.

        The packet itself must pass MAC and content-ID checks (STORE_INTEGRITY_ERROR
        otherwise); each artifact is reported OK, MISSING or CORRUPT (size and digest checked).
        """
        packet = self.packets.get(packet_id)
        checks = tuple(
            ArtifactCheck(a.name, a.sha256, self.cas.verify(a.sha256, expected_size=a.bytes)) for a in packet.artifacts
        )
        manifest = None if packet.file_manifest is None else self.cas.verify(packet.file_manifest.sha256)
        verification = EvidenceVerification(packet_id, checks, manifest)
        emit(
            logging.INFO if verification.ok else logging.ERROR,
            "store.packet_verified",
            packet_id=packet_id,
            ok=verification.ok,
            failed=sum(1 for c in checks if c.status != "OK"),
        )
        return verification

    # -- logs -----------------------------------------------------------------------------------
    def log_path(self, audit_id: str) -> Path:
        if not is_valid_id("aud", audit_id):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "audit logs are named by aud_ handles")
        return self.layout.logs_dir / f"{audit_id}.jsonl"

    def append_log(self, record: LogRecord) -> None:
        """Append one JSON line to the record's per-audit log (``logs/<audit_id>.jsonl``)."""
        if record.audit_id is None:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "per-audit log records need an audit_id")
        path = self.log_path(record.audit_id)
        line = (json.dumps(record.model_dump(mode="json"), ensure_ascii=True, sort_keys=True) + "\n").encode("ascii")
        if len(line) > MAX_LOG_LINE_BYTES:
            raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, f"a log line exceeds {MAX_LOG_LINE_BYTES} bytes")
        try:
            if is_link(os.lstat(path)):
                raise BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, "an audit log is a link; refusing to follow it")
        except FileNotFoundError:
            pass
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags, 0o600)
        try:
            os.write(descriptor, line)
        finally:
            os.close(descriptor)

    # -- doctor ---------------------------------------------------------------------------------
    def _decoders(self) -> dict[str, Callable[[Any], object]]:
        return {
            "environments": self.environments.decode,
            "components": self.identities.decode,
            "specs": self.specs.decode,
            "approvals": self.approvals.decode,
            "runs": self.runs.decode,
            "receipts": self.receipts.decode,
            "witnesses": self.witnesses.decode,
            "packets": self.packets.decode,
            "diffs": self.diffs.decode,
            "artifacts": self.artifacts.decode,
        }

    def integrity_failures(self) -> list[IntegrityFailure]:
        """Every row in every table that fails verification (MAC, schema, ID binding, history)."""
        failures: list[IntegrityFailure] = []
        decoders = self._decoders()
        for name, table in self._tables.items():
            rows, bad = table.check_all()
            failures.extend(bad)
            decode = decoders.get(name)
            for row in rows:
                try:
                    if decode is not None:
                        decode(row)
                    elif name == "audits":
                        self.audits.stored(row.record_id)
                    elif name == "findings":
                        self.findings.get(row.record_id)
                except RecordIntegrityError as exc:
                    failures.append(exc.failure)
        return failures

    def doctor(self, *, verify_objects: bool = True) -> DoctorReport:
        """Store health (never raises for bad records: they are listed by ID only).

        ``verify_objects`` re-hashes every CAS object (bounded by the per-object read limit).
        """
        failures = self.integrity_failures()
        objects = list(self.cas.iter_objects())
        corrupt = tuple(o.digest for o in objects if verify_objects and self.cas.verify(o.digest) != "OK")
        live, _ = self.audits.non_terminal_rows()
        runs, _ = verified_runs(self)
        orphans = orphaned_snapshots(self, [a.result.audit_id for a in live], runs)
        db_bytes = sum(
            os.lstat(self.layout.root / n).st_size
            for n in (self.db.path.name, self.db.path.name + "-wal", self.db.path.name + "-shm")
            if os.path.lexists(self.layout.root / n)
        )
        report = DoctorReport(
            state_dir=str(self.layout.root),
            schema_version=self.db.schema_version(),
            key_id=self.key_id,
            database_ok=self.db.quick_check(),
            record_counts={name: table.count() for name, table in self._tables.items()},
            integrity_failures=tuple(failures),
            object_count=len(objects),
            object_bytes=sum(o.size for o in objects),
            corrupt_objects=corrupt,
            orphaned_snapshots=tuple(orphans),
            disk_usage={
                "database": db_bytes,
                "objects": sum(o.size for o in objects),
                "logs": _tree_bytes(self.layout.logs_dir),
                "snapshots": _tree_bytes(self.layout.tmp_dir),
            },
        )
        emit(
            logging.WARNING if not report.healthy else logging.INFO,
            "store.doctor",
            integrity_failures=len(failures),
            corrupt_objects=len(corrupt),
            orphaned_snapshots=len(orphans),
        )
        return report

    def quarantine(self, failures: Sequence[IntegrityFailure]) -> int:
        """Mark the listed rows QUARANTINED (never returned again, never re-signed); returns the count."""
        marked = 0
        with self.db.write():
            for failure in failures:
                if failure.table in self._tables:
                    marked += self._tables[failure.table].mark(failure.record_id, "QUARANTINED")
        emit(logging.WARNING, "store.quarantined", count=marked)
        return marked


def _record_total(db: Database) -> int:
    total = 0
    for name in TABLES:
        row = db.query_one(f"SELECT count(*) FROM {name}")  # noqa: S608 - fixed registry names
        total += int(row[0]) if row else 0
    return total


def _load_key(db: Database, provider: KeyProvider, *, rekey: bool) -> MacKey:
    """Load the key, or create one when none exists (see ``Store.open`` for the refusals)."""
    key = provider.load()
    if key is not None:
        if rekey:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "rekey is only possible when the MAC key is missing")
        return key
    existing = _record_total(db)
    if existing and not rekey:
        emit(logging.ERROR, "store.key_missing", records=existing)
        raise BoundaryError(
            ErrorCode.STORE_INTEGRITY_ERROR,
            f"the store MAC key is missing but the store holds {existing} records, which cannot be verified; "
            "run boundary doctor --rekey to mark them UNVERIFIED and start a new key",
        )
    key = provider.create()
    if existing:
        with db.write():
            marked = sum(RecordTable(db, key, spec).mark_all("UNVERIFIED") for spec in TABLES.values())
        emit(logging.WARNING, "store.rekeyed", key_id=key.key_id, unverified=marked)
    return key

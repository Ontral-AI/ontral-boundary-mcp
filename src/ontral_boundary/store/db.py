"""SQLite persistence: connections, transactions, migrations and MAC-authenticated record tables.

Connections use WAL journaling (a CLI and an MCP server can share one state directory), a
busy timeout, ``foreign_keys=ON``, ``synchronous=FULL`` and ``trusted_schema=OFF``. Every write
runs in a ``BEGIN IMMEDIATE`` transaction. If the database stays locked beyond the busy
timeout the begin is retried with bounded exponential backoff (5 s in total by default) and
then fails with CONFLICT (retryable); ``database is locked`` never escapes to callers.

Because the state directory may hold a planted database, :meth:`Database.open` accepts a file
only if its schema objects (tables, indexes, triggers) equal exactly the ones this version
creates; anything else is STORE_INTEGRITY_ERROR. Every row of a record table is checked by
:class:`RecordTable` against its HMAC before any byte of it is parsed: the MAC covers the
table name, record ID, schema version, key ID, creation time, the indexed ("meta") columns
and the exact canonical record bytes. No SQL is built from caller input; table and column
names come from the fixed :data:`TABLES` registry.
"""

from __future__ import annotations

import functools
import hashlib
import importlib.resources
import json
import logging
import secrets
import sqlite3
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Generic, Literal, TypeVar

from pydantic import BaseModel, ValidationError

from ontral_boundary.contracts.canonical import canonical_json
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

from ._display import masked
from ._log import emit
from .mac import MacKey, mac_input

SCHEMA_VERSION: Final = 1
SCHEMA_RESOURCE: Final = "schema.sql"
DEFAULT_BUSY_TIMEOUT_S: Final = 1.0
DEFAULT_MAX_LOCK_WAIT_S: Final = 5.0
MAX_RECORD_BYTES: Final = 32 * 1024 * 1024
_SQLITE_BUSY: Final = 5
_SQLITE_LOCKED: Final = 6
_SQLITE_FULL: Final = 13
_MAX_BACKOFF_S: Final = 0.25

MetaValue = str | int | None
Meta = Mapping[str, MetaValue]
VerifyState = Literal["SIGNED", "UNVERIFIED", "QUARANTINED"]
M = TypeVar("M", bound=BaseModel)


def now_ms() -> int:
    """Current Unix time in milliseconds (integers only: canonical JSON has no floats)."""
    return time.time_ns() // 1_000_000


def _integrity(detail: str) -> BoundaryError:
    return BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, detail)


def _base_code(exc: sqlite3.Error) -> int | None:
    code = getattr(exc, "sqlite_errorcode", None)
    return code & 0xFF if isinstance(code, int) else None


def _is_busy(exc: sqlite3.Error) -> bool:
    code = _base_code(exc)
    if code is not None:
        return code in (_SQLITE_BUSY, _SQLITE_LOCKED)
    text = str(exc).lower()
    return "locked" in text or "busy" in text


def map_sqlite_error(exc: sqlite3.Error, what: str) -> BoundaryError:
    """Translate an SQLite failure into the store's error contract (never echoing row data).

    Trigger aborts and constraint violations are CONFLICT; a full disk is INTERNAL_ERROR
    (retryable) with a ``store.write_failed`` log entry; anything that says the file is not a
    sound database is STORE_INTEGRITY_ERROR.
    """
    if isinstance(exc, sqlite3.IntegrityError):
        return BoundaryError(ErrorCode.CONFLICT, f"the store refused {what}: a constraint or append-only rule")
    if _is_busy(exc):
        return BoundaryError(ErrorCode.CONFLICT, f"the store database is locked; retry {what}")
    code = _base_code(exc)
    if code == _SQLITE_FULL or "full" in str(exc).lower():
        error = BoundaryError(ErrorCode.INTERNAL_ERROR, "disk full")
        emit(logging.ERROR, "store.write_failed", what=what, reason="disk full", correlation_id=error.correlation_id)
        return error
    if isinstance(exc, sqlite3.DatabaseError) and not isinstance(exc, sqlite3.OperationalError):
        return _integrity(f"the store database is damaged or not a Boundary database ({what})")
    error = BoundaryError(ErrorCode.INTERNAL_ERROR, "sqlite failure")
    emit(logging.ERROR, "store.sqlite_error", what=what, error=type(exc).__name__, correlation_id=error.correlation_id)
    return error


def _statements(script: str) -> list[str]:
    """Split ``script`` into complete SQL statements (trigger bodies included)."""
    statements: list[str] = []
    buffer: list[str] = []
    for line in script.splitlines(keepends=True):
        if not buffer and (not line.strip() or line.lstrip().startswith("--")):
            continue
        buffer.append(line)
        text = "".join(buffer)
        if sqlite3.complete_statement(text):
            statements.append(text.strip())
            buffer = []
    if "".join(buffer).strip():
        raise ValueError("schema script ends with an incomplete statement")
    return statements


@functools.cache
def _schema_script() -> str:
    return importlib.resources.files("ontral_boundary.store").joinpath(SCHEMA_RESOURCE).read_text(encoding="utf-8")


SchemaObject = tuple[str, str, str, str | None]


@functools.cache
def expected_schema() -> frozenset[SchemaObject]:
    """The exact ``sqlite_master`` objects of a database built by this version's migrations."""
    connection = sqlite3.connect(":memory:", isolation_level=None)
    try:
        for statement in _statements(_schema_script()):
            connection.execute(statement)
        return frozenset(_schema_objects(connection))
    finally:
        connection.close()


def _schema_objects(connection: sqlite3.Connection) -> list[SchemaObject]:
    rows = connection.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_stat%' "
        "AND name != 'sqlite_sequence'"
    ).fetchall()
    return [(str(t), str(n), str(tb), None if s is None else str(s)) for t, n, tb, s in rows]


def _decode_text(data: bytes) -> str:
    # Planted rows may hold invalid UTF-8; keep it lossless so the MAC check (not a decode
    # error) is what rejects the row.
    return data.decode("utf-8", "surrogateescape")


class Database:
    """One SQLite connection with explicit transactions. Not shared between threads."""

    def __init__(self, connection: sqlite3.Connection, path: Path, busy_timeout_s: float, max_lock_wait_s: float):
        self._connection = connection
        self.path = path
        self._busy_timeout_s = busy_timeout_s
        self._max_lock_wait_s = max_lock_wait_s
        self._depth = 0
        self._mode: Literal["read", "write"] = "read"
        self._closed = False

    @classmethod
    def open(
        cls,
        path: Path,
        *,
        busy_timeout_s: float = DEFAULT_BUSY_TIMEOUT_S,
        max_lock_wait_s: float = DEFAULT_MAX_LOCK_WAIT_S,
    ) -> Database:
        """Open (creating if needed) the database at ``path``, migrate it and verify its schema.

        Raises STORE_INTEGRITY_ERROR when the file is not an SQLite database, holds objects
        this version does not create (for example a planted trigger or view), lacks expected
        ones, or was migrated by a newer version; CONFLICT when it stays locked.
        """
        if not 0 < busy_timeout_s <= 60 or not 0 < max_lock_wait_s <= 60:
            raise ValueError("busy timeout and lock wait must be between 0 and 60 seconds")
        try:
            connection = sqlite3.connect(
                str(path), timeout=busy_timeout_s, isolation_level=None, check_same_thread=True
            )
        except sqlite3.Error as exc:
            raise map_sqlite_error(exc, "opening the database") from None
        connection.text_factory = _decode_text
        database = cls(connection, path, busy_timeout_s, max_lock_wait_s)
        try:
            database._configure()
            database._migrate()
            database._verify_schema()
        except BaseException:
            database.close()
            raise
        return database

    def close(self) -> None:
        """Close the connection (idempotent)."""
        if not self._closed:
            self._closed = True
            self._connection.close()

    # -- configuration and migrations ------------------------------------------------------
    def _configure(self) -> None:
        connection = self._connection
        defensive = getattr(sqlite3, "SQLITE_DBCONFIG_DEFENSIVE", None)
        if defensive is not None and hasattr(connection, "setconfig"):
            connection.setconfig(defensive, True)

        def pragmas() -> None:
            connection.execute("PRAGMA trusted_schema = OFF")
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute(f"PRAGMA busy_timeout = {int(self._busy_timeout_s * 1000)}")
            mode = connection.execute("PRAGMA journal_mode = WAL").fetchone()
            if mode is None or str(mode[0]).lower() != "wal":
                raise _integrity("the store database cannot use WAL journaling")
            connection.execute("PRAGMA synchronous = FULL")

        self._retrying(pragmas, "configuring the database")

    def _migrate(self) -> None:
        with self.write():
            objects = _schema_objects(self._connection)
            names = {name for _, name, _, _ in objects}
            if "schema_migrations" not in names:
                if any(not name.startswith("sqlite_") for name in names):
                    raise _integrity("the database holds tables Boundary did not create")
                script = _schema_script()
                for statement in _statements(script):
                    self._connection.execute(statement)
                self._connection.execute(
                    "INSERT INTO schema_migrations (version, name, sql_sha256, applied_ms) VALUES (?, ?, ?, ?)",
                    (SCHEMA_VERSION, "initial", hashlib.sha256(script.encode("utf-8")).hexdigest(), now_ms()),
                )
                emit(logging.INFO, "store.migration_applied", version=SCHEMA_VERSION, name="initial")
            row = self._connection.execute("SELECT max(version) FROM schema_migrations").fetchone()
            version = row[0] if row else None
            if not isinstance(version, int) or version < 1:
                raise _integrity("the schema version table is damaged")
            if version > SCHEMA_VERSION:
                raise _integrity(
                    f"the store uses schema version {version}; this Boundary supports up to {SCHEMA_VERSION}"
                )

    def _verify_schema(self) -> None:
        actual = frozenset(self._retrying(lambda: _schema_objects(self._connection), "reading the schema"))
        expected = expected_schema()
        if actual != expected:
            unexpected = sorted(name for _, name, _, _ in actual - expected)
            missing = sorted(name for _, name, _, _ in expected - actual)
            emit(
                logging.ERROR,
                "store.schema_mismatch",
                unexpected=len(unexpected),
                missing=len(missing),
                names=json.dumps((unexpected + missing)[:10], ensure_ascii=True),
            )
            raise _integrity(
                f"the database schema differs from the one Boundary creates ({len(unexpected)} unexpected, "
                f"{len(missing)} missing or altered objects); run boundary doctor"
            )

    def schema_version(self) -> int:
        row = self.query_one("SELECT max(version) FROM schema_migrations")
        return int(row[0]) if row and isinstance(row[0], int) else 0

    # -- locking ------------------------------------------------------------------------------
    def _retrying(self, operation: Callable[[], Any], what: str) -> Any:
        deadline = time.monotonic() + self._max_lock_wait_s
        delay = 0.01
        while True:
            try:
                return operation()
            except sqlite3.Error as exc:
                if not _is_busy(exc):
                    raise map_sqlite_error(exc, what) from None
                if time.monotonic() + delay > deadline:
                    emit(logging.WARNING, "store.db_locked", what=what, waited_s=int(self._max_lock_wait_s))
                    raise BoundaryError(
                        ErrorCode.CONFLICT,
                        f"the store database stayed locked for {self._max_lock_wait_s:g} s while {what}; retry",
                    ) from None
                time.sleep(delay + secrets.randbelow(10) / 1000)
                delay = min(delay * 2, _MAX_BACKOFF_S)

    @contextmanager
    def write(self) -> Iterator[None]:
        """A ``BEGIN IMMEDIATE`` transaction; nested uses join the outer one.

        Commits on normal exit and rolls back on any exception. The begin waits with bounded
        backoff for the write lock and raises CONFLICT (retryable) after the lock wait.
        """
        if self._depth:
            if self._mode != "write":
                raise RuntimeError("a write cannot join a read transaction")
            self._depth += 1
            try:
                yield
            finally:
                self._depth -= 1
            return
        self._retrying(lambda: self._connection.execute("BEGIN IMMEDIATE"), "starting a write")
        self._depth = 1
        self._mode = "write"
        try:
            yield
        except BaseException:
            self._depth = 0
            self._rollback()
            raise
        self._depth = 0
        try:
            self._retrying(lambda: self._connection.execute("COMMIT"), "committing a write")
        except BaseException:
            self._rollback()
            raise

    @contextmanager
    def read(self) -> Iterator[None]:
        """A read transaction (one consistent snapshot); joins an enclosing write or read."""
        if self._depth:
            self._depth += 1
            try:
                yield
            finally:
                self._depth -= 1
            return
        self._retrying(lambda: self._connection.execute("BEGIN"), "starting a read")
        self._depth = 1
        self._mode = "read"
        try:
            yield
        finally:
            self._depth = 0
            self._rollback()

    def _rollback(self) -> None:
        if self._connection.in_transaction:
            try:
                self._connection.execute("ROLLBACK")
            except sqlite3.Error as exc:
                emit(logging.WARNING, "store.rollback_failed", error=type(exc).__name__)

    @property
    def in_transaction(self) -> bool:
        return self._depth > 0

    # -- statements -----------------------------------------------------------------------
    def execute(self, sql: str, params: Sequence[Any] = (), *, what: str = "a store operation") -> sqlite3.Cursor:
        """Run one statement (inside a transaction, or with lock retries outside one)."""
        if self._depth:
            try:
                return self._connection.execute(sql, params)
            except sqlite3.Error as exc:
                raise map_sqlite_error(exc, what) from None
        cursor: sqlite3.Cursor = self._retrying(lambda: self._connection.execute(sql, params), what)
        return cursor

    def query_all(self, sql: str, params: Sequence[Any] = (), *, what: str = "a store query") -> list[tuple[Any, ...]]:
        with self.read():
            try:
                return [tuple(row) for row in self._connection.execute(sql, params).fetchall()]
            except sqlite3.Error as exc:
                raise map_sqlite_error(exc, what) from None

    def query_one(self, sql: str, params: Sequence[Any] = (), *, what: str = "a store query") -> tuple[Any, ...] | None:
        rows = self.query_all(sql, params, what=what)
        return rows[0] if rows else None

    def quick_check(self) -> bool:
        """``PRAGMA quick_check`` (used by doctor): True when SQLite reports ``ok``."""
        rows = self.query_all("PRAGMA quick_check", what="checking the database")
        return len(rows) == 1 and str(rows[0][0]).lower() == "ok"


# --------------------------------------------------------------------------------------------
# MAC-authenticated record tables
# --------------------------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class TableSpec:
    """A record table: its name, its indexed (meta) columns and its record schema version."""

    name: str
    meta: tuple[str, ...]
    schema_version: str


TABLES: Final[Mapping[str, TableSpec]] = {
    spec.name: spec
    for spec in (
        TableSpec("environments", ("updated_ms",), "boundary.manifest.v1"),
        TableSpec("components", (), "store.identity.v1"),
        TableSpec("specs", (), "boundary.spec.v1"),
        TableSpec("approvals", ("spec_id",), "store.approval.v1"),
        TableSpec(
            "audits",
            ("status", "owner_pid", "owner_start", "owner_host", "terminal_reason", "updated_ms"),
            "store.audit.v1",
        ),
        TableSpec("runs", ("audit_id", "updated_ms"), "store.run.v1"),
        TableSpec("receipts", ("audit_id",), "boundary.receipt.v1"),
        TableSpec("findings", ("audit_id", "evidence_level", "event_count", "updated_ms"), "store.finding.v1"),
        TableSpec("finding_events", ("finding_id", "seq"), "store.finding_event.v1"),
        TableSpec("witnesses", (), "boundary.witness.v1"),
        TableSpec("packets", ("audit_id",), "boundary.evidence.v1"),
        TableSpec("diffs", (), "boundary.diff.v1"),
        TableSpec("artifacts", ("digest", "kind", "audit_id"), "store.artifact.v1"),
        TableSpec("idempotency_keys", (), "store.idempotency.v1"),
        TableSpec("handles", ("handle", "state", "state_ms"), "store.handle.v1"),
        TableSpec("stat_cache", ("namespace",), "store.stat.v1"),
    )
}

FailureReason = Literal[
    "MAC_MISMATCH",
    "KEY_MISMATCH",
    "MISSING_MAC",
    "UNVERIFIED",
    "QUARANTINED",
    "SCHEMA_VERSION",
    "MALFORMED",
    "TOO_LARGE",
    "ID_MISMATCH",
    "HISTORY_MISMATCH",
]


MAX_DISPLAY_SOURCE: Final = 4096
"""Longest ID or path :func:`display_id` masks and shows; longer values are withheld (bounded cost)."""


def display_id(value: object) -> str:
    """An untrusted record ID or path made safe for logs and reports (ASCII, at most 80 characters).

    The full value is credential-masked first (Phase D S5), then escaped, then clipped, so a clip
    never leaves part of a credential-shaped name behind. A value longer than
    ``MAX_DISPLAY_SOURCE`` characters (no genuine ID or path is) is withheld, never partly shown.
    """
    raw = value if isinstance(value, str) else str(value) if isinstance(value, int) else repr(value)
    if len(raw) > MAX_DISPLAY_SOURCE:
        return f"[WITHHELD {len(raw)} characters]"
    text = json.dumps(masked(raw), ensure_ascii=True)
    text = text[1:-1] if text.startswith('"') else text
    return text if len(text) <= 80 else text[:77] + "..."


@dataclass(frozen=True, slots=True)
class IntegrityFailure:
    """A row that failed verification: table, display-safe record ID and why."""

    table: str
    record_id: str
    reason: FailureReason


class RecordIntegrityError(BoundaryError):
    """STORE_INTEGRITY_ERROR raised for one specific row (``failure`` names it)."""

    def __init__(self, failure: IntegrityFailure) -> None:
        super().__init__(
            ErrorCode.STORE_INTEGRITY_ERROR,
            f"{failure.table} record {failure.record_id} failed verification ({failure.reason}); "
            "run boundary doctor and do not trust it",
        )
        self.failure = failure


@dataclass(frozen=True, slots=True)
class StoredRow:
    """A verified row: its ID, creation time, exact record bytes, meta columns and MAC."""

    record_id: str
    created_ms: int
    body: bytes
    meta: dict[str, MetaValue]
    mac: str


class RecordTable:
    """Rows of one table, each authenticated by an HMAC under the store key."""

    def __init__(self, db: Database, key: MacKey, spec: TableSpec) -> None:
        self.db = db
        self.spec = spec
        self._key = key
        meta = "".join(f", {column}" for column in spec.meta)
        self._columns = (
            "id, schema_version, key_id, created_ms, record_mac, verify_state, "
            f"CASE WHEN length(CAST(record_json AS BLOB)) <= {MAX_RECORD_BYTES} "
            f"THEN CAST(record_json AS BLOB) END{meta}"
        )
        self._select = f"SELECT {self._columns} FROM {spec.name}"  # noqa: S608 - fixed registry names

    @property
    def name(self) -> str:
        return self.spec.name

    def _header(self, record_id: str, key_id: str, created_ms: int, meta: Meta) -> dict[str, Any]:
        return {
            "table": self.spec.name,
            "id": record_id,
            "schema_version": self.spec.schema_version,
            "key_id": key_id,
            "created_ms": created_ms,
            "meta": {column: meta.get(column) for column in self.spec.meta},
        }

    def _sign(self, record_id: str, created_ms: int, body: bytes, meta: Meta) -> str:
        return self._key.sign(mac_input(self._header(record_id, self._key.key_id, created_ms, meta), body))

    def _check_meta(self, meta: Meta) -> None:
        unknown = set(meta) - set(self.spec.meta)
        if unknown:
            raise ValueError(f"unknown meta columns for {self.spec.name}: {sorted(unknown)}")

    def insert(self, record_id: str, body: bytes, meta: Meta, *, created_ms: int) -> None:
        """Insert a new signed row; CONFLICT if the ID exists."""
        self._check_meta(meta)
        if len(body) > MAX_RECORD_BYTES:
            raise BoundaryError(
                ErrorCode.INPUT_TOO_LARGE, f"a {self.spec.name} record exceeds {MAX_RECORD_BYTES} bytes"
            )
        values = [meta.get(column) for column in self.spec.meta]
        placeholders = ", ".join("?" for _ in range(6 + len(values)))
        columns = "id, schema_version, key_id, created_ms, record_json, record_mac" + "".join(
            f", {c}" for c in self.spec.meta
        )
        mac = self._sign(record_id, created_ms, body, meta)
        self.db.execute(
            f"INSERT INTO {self.spec.name} ({columns}) VALUES ({placeholders})",  # noqa: S608 - fixed registry names
            (record_id, self.spec.schema_version, self._key.key_id, created_ms, body.decode("utf-8"), mac, *values),
            what=f"writing a {self.spec.name} record",
        )

    def update(self, row: StoredRow, body: bytes, meta: Meta) -> None:
        """Replace a verified row; CONFLICT if it changed since ``row`` was read (compare-and-swap)."""
        self._check_meta(meta)
        if len(body) > MAX_RECORD_BYTES:
            raise BoundaryError(
                ErrorCode.INPUT_TOO_LARGE, f"a {self.spec.name} record exceeds {MAX_RECORD_BYTES} bytes"
            )
        mac = self._sign(row.record_id, row.created_ms, body, meta)
        assignments = "key_id = ?, record_json = ?, record_mac = ?" + "".join(f", {c} = ?" for c in self.spec.meta)
        cursor = self.db.execute(
            f"UPDATE {self.spec.name} SET {assignments} WHERE id = ? AND record_mac = ?",  # noqa: S608 - fixed names
            (
                self._key.key_id,
                body.decode("utf-8"),
                mac,
                *(meta.get(column) for column in self.spec.meta),
                row.record_id,
                row.mac,
            ),
            what=f"updating a {self.spec.name} record",
        )
        if cursor.rowcount != 1:
            raise BoundaryError(ErrorCode.CONFLICT, f"the {self.spec.name} record changed concurrently; retry")

    def _verify(self, raw: tuple[Any, ...]) -> StoredRow | IntegrityFailure:
        record_id, schema_version, key_id, created_ms, mac, verify_state, body = raw[:7]
        meta = dict(zip(self.spec.meta, raw[7:], strict=True))
        shown = display_id(record_id)

        def failure(reason: FailureReason) -> IntegrityFailure:
            return IntegrityFailure(self.spec.name, shown, reason)

        if verify_state == "UNVERIFIED":
            return failure("UNVERIFIED")
        if verify_state != "SIGNED":
            return failure("QUARANTINED")
        if not mac:
            return failure("MISSING_MAC")
        if body is None:
            return failure("TOO_LARGE")
        if not isinstance(body, bytes) or not isinstance(record_id, str) or not isinstance(created_ms, int):
            return failure("MALFORMED")
        try:
            header = self._header(record_id, str(key_id), created_ms, meta)
            header["schema_version"] = schema_version
            data = mac_input(header, body)
        except (TypeError, ValueError):
            return failure("MALFORMED")
        if not self._key.verify(data, mac):
            return failure("KEY_MISMATCH" if key_id != self._key.key_id else "MAC_MISMATCH")
        if schema_version != self.spec.schema_version:
            return failure("SCHEMA_VERSION")
        return StoredRow(record_id, created_ms, body, meta, str(mac))

    def _log_failure(self, failure: IntegrityFailure) -> None:
        emit(
            logging.ERROR,
            "store.integrity_failure",
            table=failure.table,
            record_id=failure.record_id,
            reason=failure.reason,
        )

    def fetch(self, record_id: str) -> StoredRow | None:
        """The verified row for ``record_id``; ``None`` if absent; RecordIntegrityError if it fails."""
        with self.db.read():
            raw = self.db.execute(f"{self._select} WHERE id = ?", (record_id,), what="reading a record").fetchone()
        if raw is None:
            return None
        result = self._verify(tuple(raw))
        if isinstance(result, IntegrityFailure):
            self._log_failure(result)
            raise RecordIntegrityError(result)
        return result

    def select(self, where: str = "", params: Sequence[Any] = ()) -> list[StoredRow]:
        """All rows matching an internal ``where`` clause, every one verified (strict).

        Raises RecordIntegrityError on the first row that fails, so a query never silently
        drops a tampered or planted record.
        """
        sql = f"{self._select} {where} ORDER BY id" if where else f"{self._select} ORDER BY id"
        with self.db.read():
            rows = self.db.execute(sql, params, what="querying records").fetchall()
        verified: list[StoredRow] = []
        for raw in rows:
            result = self._verify(tuple(raw))
            if isinstance(result, IntegrityFailure):
                self._log_failure(result)
                raise RecordIntegrityError(result)
            verified.append(result)
        return verified

    def check_all(self) -> tuple[list[StoredRow], list[IntegrityFailure]]:
        """Every row, split into verified rows and failures (doctor; never raises for bad rows)."""
        return self.check_where()

    def check_where(
        self, where: str = "", params: Sequence[Any] = ()
    ) -> tuple[list[StoredRow], list[IntegrityFailure]]:
        """Rows matching an internal ``where`` clause, split into verified rows and failures."""
        with self.db.read():
            rows = self.db.execute(f"{self._select} {where} ORDER BY rowid", params, what="checking records").fetchall()
        good: list[StoredRow] = []
        bad: list[IntegrityFailure] = []
        for raw in rows:
            result = self._verify(tuple(raw))
            if isinstance(result, IntegrityFailure):
                bad.append(result)
            else:
                good.append(result)
        return good, bad

    def count(self) -> int:
        row = self.db.query_one(f"SELECT count(*) FROM {self.spec.name}")  # noqa: S608 - fixed registry names
        return int(row[0]) if row else 0

    def delete(self, record_ids: Sequence[str]) -> int:
        """Delete rows by ID (retention only); returns how many were removed."""
        removed = 0
        for record_id in record_ids:
            cursor = self.db.execute(
                f"DELETE FROM {self.spec.name} WHERE id = ?",  # noqa: S608 - fixed registry names
                (record_id,),
                what=f"deleting a {self.spec.name} record",
            )
            removed += max(cursor.rowcount, 0)
        return removed

    def mark_all(self, state: VerifyState) -> int:
        """Set ``verify_state`` on every row (rekey marks old rows UNVERIFIED; never re-signs)."""
        cursor = self.db.execute(
            f"UPDATE {self.spec.name} SET verify_state = ? WHERE verify_state != ?",  # noqa: S608 - fixed names
            (state, state),
            what=f"marking {self.spec.name} records",
        )
        return max(cursor.rowcount, 0)

    def mark(self, record_id: str, state: VerifyState) -> int:
        cursor = self.db.execute(
            f"UPDATE {self.spec.name} SET verify_state = ? WHERE id = ?",  # noqa: S608 - fixed registry names
            (state, record_id),
            what=f"marking a {self.spec.name} record",
        )
        return max(cursor.rowcount, 0)


# --------------------------------------------------------------------------------------------
# Typed repositories
# --------------------------------------------------------------------------------------------
def encode_record(record: BaseModel) -> bytes:
    """Canonical JSON bytes of a record (JSON-mode dump, NFC, sorted keys, no floats)."""
    return canonical_json(record)


def not_found(kind: str) -> BoundaryError:
    """NOT_FOUND for ``kind``; never echoes the requested ID."""
    return BoundaryError(ErrorCode.NOT_FOUND, f"no {kind} record with this ID")


class Repository(Generic[M]):
    """Typed access to one record table.

    ``mode="immutable"``: a second ``put`` of the same ID must carry identical bytes (no-op),
    otherwise CONFLICT. ``mode="replace"``: ``put`` replaces the verified current row.
    ``check`` validates a record's binding to its ID (raises ``ValueError`` when broken); it
    runs on ``put`` (INVALID_ARGUMENT) and on every read (STORE_INTEGRITY_ERROR).
    """

    def __init__(
        self,
        table: RecordTable,
        model: type[M],
        *,
        kind: str,
        id_field: str | None,
        mode: Literal["immutable", "replace"],
        meta_of: Callable[[M], Meta] | None = None,
        check: Callable[[M, str], None] | None = None,
    ) -> None:
        self.table = table
        self.model = model
        self.kind = kind
        self._id_field = id_field
        self._mode = mode
        self._meta_of = meta_of
        self._check = check

    def _id_for(self, record: M, record_id: str | None) -> str:
        if self._id_field is None:
            if record_id is None:
                raise ValueError(f"{self.kind} records need an explicit record_id")
            return record_id
        own = str(getattr(record, self._id_field))
        if record_id is not None and record_id != own:
            raise ValueError(f"record_id does not match the record's {self._id_field}")
        return own

    def _meta(self, record: M, extra: Meta | None) -> dict[str, MetaValue]:
        meta: dict[str, MetaValue] = dict(self._meta_of(record)) if self._meta_of else {}
        meta.update(extra or {})
        if "updated_ms" in self.table.spec.meta and "updated_ms" not in meta:
            meta["updated_ms"] = now_ms()
        return meta

    def put(self, record: M, *, record_id: str | None = None, meta: Meta | None = None) -> str:
        """Store ``record`` (validated by its model) and return its ID; see the class docstring."""
        record = self.model.model_validate(record.model_dump(mode="json", by_alias=True))
        rid = self._id_for(record, record_id)
        if self._check is not None:
            try:
                self._check(record, rid)
            except ValueError as exc:
                raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{self.kind} record: {exc}") from None
        body = encode_record(record)
        row_meta = self._meta(record, meta)
        with self.table.db.write():
            existing = self.table.fetch(rid)
            if existing is None:
                self.table.insert(rid, body, row_meta, created_ms=now_ms())
            elif self._mode == "replace":
                self.table.update(existing, body, row_meta)
            elif existing.body != body:
                raise BoundaryError(ErrorCode.CONFLICT, f"a different {self.kind} record already has this ID")
        return rid

    def decode(self, row: StoredRow) -> M:
        """Parse a verified row into the model; STORE_INTEGRITY_ERROR if it no longer fits."""
        failure: FailureReason | None = None
        try:
            record = self.model.model_validate_json(row.body)
        except ValidationError:
            failure = "MALFORMED"
        else:
            if self._id_field is not None and str(getattr(record, self._id_field)) != row.record_id:
                failure = "ID_MISMATCH"
            elif self._check is not None:
                try:
                    self._check(record, row.record_id)
                except ValueError:
                    failure = "ID_MISMATCH"
        if failure is not None:
            item = IntegrityFailure(self.table.name, display_id(row.record_id), failure)
            emit(logging.ERROR, "store.integrity_failure", table=item.table, record_id=item.record_id, reason=failure)
            raise RecordIntegrityError(item)
        return record

    def find(self, record_id: str) -> M | None:
        """The verified record or ``None``; STORE_INTEGRITY_ERROR if the row fails verification."""
        row = self.table.fetch(record_id)
        return None if row is None else self.decode(row)

    def get(self, record_id: str) -> M:
        """The verified record; NOT_FOUND if absent; STORE_INTEGRITY_ERROR if it fails verification."""
        record = self.find(record_id)
        if record is None:
            raise not_found(self.kind)
        return record

    def query(self, **filters: MetaValue) -> list[M]:
        """Records whose meta columns equal ``filters`` (strict: any failing row raises)."""
        unknown = set(filters) - set(self.table.spec.meta)
        if unknown:
            raise ValueError(f"cannot filter {self.kind} records by {sorted(unknown)}")
        clauses = [f"{column} IS ?" for column in filters]
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        return [self.decode(row) for row in self.table.select(where, list(filters.values()))]

    def count(self) -> int:
        return self.table.count()

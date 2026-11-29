"""Deep-mode requester consent, wired (OCR-BM00-6; BM-00's frozen contract in ``contracts.consent``).

Two pieces, both built once by :func:`ontral_boundary.app.compose.compose`:

* :class:`DeepConsentSubjects`: **the one resolution of a deep audit's consent subject.** It runs
  BM-08's own ``AuditEngine._start`` steps, in BM-08's order, over the same collaborators the
  composition hands BM-08 (its ``EnvironmentVerifier``, ``SpecStatusSource`` and model provider)
  and BM-08's own functions (``refuse_offline_deep``, ``check_enabled``, ``effective_budget``,
  ``mode_spec``):

  1. the request is validated as BM-08 validates it; deep mode only;
  2. offline refusal, then ``check_enabled`` (BM-08 checks 1 and 2);
  3. ``verifier.verify(environment_id, ctx)`` (the caller's own located copy), and the same
     CONFLICT when the environment changed;
  4. the spec status exactly as ``AuditEngine._spec_view`` reads it;
  5. ``effective_budget(mode, requested=, configured=, ceiling=, max_concurrency=)``;
  6. ``provider.describe()``, then BM-08 check 3 (a cost-reporting provider needs
     ``max_cost_usd``);
  7. the effective check families, ``mode_spec(mode).families`` filtered by ``req.checks``: the
     expression ``build_plan`` computes ``AuditPlan.families`` with (``audit/planner.py``).
     ``build_plan`` itself is not called, because BM-10's strategy estimates resolve a workspace
     (a snapshot) and asking for consent must not run or snapshot anything;
  8. BM-00's ``deep_consent_subject``.

  BM-08's enforcement (OCR-BM00-7) must call :meth:`DeepConsentSubjects.subject`, which the
  composition passes to BM-08, rather than keep a copy, so the digest BM-14 compares on its retry
  is the one BM-08 checks.
* :class:`StateDeepConsentLedger`: BM-00's ``DeepConsentLedger`` over one SQLite file in the shared
  state directory (``<state>/mcp/deep-consent.sqlite3``), next to BM-02's store, so every replica
  on that state directory sees the same requests and decisions. BM-02 has no consent table yet
  (OCR-BM15-15), so every row carries an HMAC-SHA256 under a key derived from BM-02's store key
  (:func:`consent_ledger_key`, as :func:`~ontral_boundary.app.request_state.request_state_key`):
  a row planted in the state directory, or moved to another principal or digest, fails its MAC
  and reads as absent. Rows are keyed by BM-02's ``principal_key`` and the binding digest, so a
  foreign principal's digest reads exactly as an unknown one. ``consume`` is one ``BEGIN
  IMMEDIATE`` transaction under a primary key: True exactly once per consent, across threads,
  processes and restarts. Any SQLite error reads as absent (fail closed).
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import logging
import os
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final

from pydantic import ValidationError

from ontral_boundary.contracts.consent import (
    DeepConsentRecord,
    DeepConsentRequest,
    DeepConsentSubject,
    deep_consent_subject,
)
from ontral_boundary.contracts.engine import AuditRequest, CallContext, Principal
from ontral_boundary.contracts.enums import ApprovalChannel, AuditMode, SpecStatus
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode, invalid_argument_from

_LOG: Final = logging.getLogger("ontral_boundary.app")
LEDGER_DOMAIN: Final = b"ontral-boundary-deep-consent-ledger-v1\x00"
LEDGER_DIR: Final = "mcp"
LEDGER_FILE: Final = "deep-consent.sqlite3"
MAX_LEDGER_ROWS: Final = 100_000
MAX_BODY_BYTES: Final = 256 * 1024
BUSY_TIMEOUT_S: Final = 30.0


class DeepConsentSubjects:
    """The single subject resolution BM-14's request, BM-15's ``deep_consent_request`` and BM-08 share."""

    def __init__(self, *, verifier: Any, specs: Any, provider: Any, boundary_version: str) -> None:
        self._verifier = verifier
        self._specs = specs
        self._provider = provider
        self._version = boundary_version

    def subject(self, req: AuditRequest, channel: ApprovalChannel, ctx: CallContext) -> DeepConsentSubject:
        """The consent subject of the deep audit ``req`` would start for ``ctx`` (steps in the module docstring).

        Calls no model and starts, records or snapshots nothing. Raises ``BoundaryError``: what
        BM-08's ``start`` raises for the same request before it plans (INVALID_ARGUMENT offline or
        not deep, AUTHORIZATION_REQUIRED model audits not enabled, CONFLICT changed environment,
        NOT_FOUND not inspected by this caller).
        """
        from ontral_boundary.audit.authorization import check_enabled, refuse_offline_deep  # noqa: PLC0415
        from ontral_boundary.audit.modes import effective_budget, mode_spec  # noqa: PLC0415

        try:
            request = AuditRequest.model_validate(req.model_dump(mode="json"))
        except ValidationError as exc:
            raise invalid_argument_from(exc, what="audit arguments") from None
        if request.mode is not AuditMode.DEEP:
            raise BoundaryError(
                ErrorCode.INVALID_ARGUMENT, "deep-mode consent applies to deep audits only", fields=["mode"]
            )
        authority = ctx.authority
        if request.offline or authority.offline:
            raise refuse_offline_deep()
        check_enabled(authority, self._provider)
        manifest = self._verifier.verify(request.environment_id, ctx)
        if manifest.environment_id != request.environment_id:
            raise BoundaryError(ErrorCode.CONFLICT, "the environment changed since inspection")
        spec_status = self._spec_status(request.spec_id, manifest)
        budget = effective_budget(
            request.mode,
            requested=request.budget,
            configured=authority.budget_defaults.get(request.mode),
            ceiling=authority.budget_ceiling,
            max_concurrency=authority.max_concurrency,
        )
        identity = self._provider.describe()
        if self._provider.capabilities().reports_cost and budget.max_cost_usd is None:
            raise BoundaryError(
                ErrorCode.INVALID_ARGUMENT,
                "deep mode with a provider that reports cost requires budget.max_cost_usd",
                fields=("budget.max_cost_usd",),
            )
        families = tuple(f for f in mode_spec(request.mode).families if request.checks is None or f in request.checks)
        return deep_consent_subject(
            request,
            ctx,
            spec_status=spec_status,
            boundary_version=self._version,
            checks=families,
            provider=identity.provider,
            model_id=identity.model_id,
            model_parameters=dict(identity.parameters),
            budget=budget,
            channel=channel,
        )

    def _spec_status(self, spec_id: str | None, manifest: Any) -> SpecStatus:
        """``AuditEngine._spec_view``'s status: ABSENT without a spec, DRAFT without a status source."""
        if spec_id is None:
            return SpecStatus.ABSENT
        if self._specs is None:
            return SpecStatus.DRAFT
        return SpecStatus(self._specs.status_report(spec_id, manifest).status)


def consent_ledger_key(config_dir: Path, state_dir: Path) -> bytes:
    """The 32-byte MAC key of the consent ledger on ``state_dir`` (BM-02's store key, a domain tag, the directory).

    Raises ``BoundaryError(STORE_INTEGRITY_ERROR)`` when the store key does not exist yet.
    """
    from ontral_boundary.store.mac import FileKeyProvider  # noqa: PLC0415

    key = FileKeyProvider(config_dir).load()
    if key is None:
        raise BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, "the store key is missing; open the store first")
    where = os.fsencode(os.path.normcase(os.path.realpath(state_dir)))
    return bytes.fromhex(key.sign(LEDGER_DOMAIN + where))


def _principal_key(principal: Principal) -> str:
    from ontral_boundary.store.handles import principal_key  # noqa: PLC0415

    return principal_key(principal)


class StateDeepConsentLedger:
    """BM-00 ``DeepConsentLedger`` over a MAC'd SQLite file in the shared state directory (module docstring)."""

    def __init__(self, state_dir: Path, key: bytes, *, max_rows: int = MAX_LEDGER_ROWS) -> None:
        if len(key) < 32:
            raise ValueError("the ledger key must be at least 32 bytes")
        folder = Path(state_dir) / LEDGER_DIR
        folder.mkdir(parents=True, exist_ok=True)
        self.path = folder / LEDGER_FILE
        self._key = key
        self._max = max_rows
        with self._connection() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS pending (pkey TEXT NOT NULL, digest TEXT NOT NULL, body BLOB NOT NULL, "
                "mac TEXT NOT NULL, PRIMARY KEY (pkey, digest))"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS decisions (seq INTEGER PRIMARY KEY AUTOINCREMENT, pkey TEXT NOT NULL, "
                "digest TEXT NOT NULL, record_id TEXT NOT NULL UNIQUE, body BLOB NOT NULL, mac TEXT NOT NULL)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS consumed (record_id TEXT PRIMARY KEY, audit_id TEXT NOT NULL, "
                "mac TEXT NOT NULL)"
            )

    # -- plumbing
    @contextlib.contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=BUSY_TIMEOUT_S, isolation_level=None)
        try:
            yield conn
        finally:
            conn.close()

    def _mac(self, table: str, *parts: str | bytes) -> str:
        message = b"\x00".join([table.encode(), *(p.encode() if isinstance(p, str) else p for p in parts)])
        return hmac.new(self._key, message, hashlib.sha256).hexdigest()

    def _valid(self, mac: object, table: str, *parts: str | bytes) -> bool:
        return isinstance(mac, str) and hmac.compare_digest(mac, self._mac(table, *parts))

    def _count(self, conn: sqlite3.Connection, table: str) -> int:
        (count,) = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()  # noqa: S608 - fixed table names
        return int(count)

    # -- the port
    def remember(self, request: DeepConsentRequest) -> None:
        """Keep ``request`` as pending for its principal and digest (replacing an older one)."""
        pkey, digest_ = _principal_key(request.subject.principal), request.binding_digest
        body = request.model_dump_json().encode("utf-8")
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                if self._count(conn, "pending") >= self._max:
                    conn.execute(
                        "DELETE FROM pending WHERE rowid IN (SELECT rowid FROM pending ORDER BY rowid LIMIT 1)"
                    )
                conn.execute(
                    "INSERT OR REPLACE INTO pending (pkey, digest, body, mac) VALUES (?, ?, ?, ?)",
                    (pkey, digest_, body, self._mac("pending", pkey, digest_, body)),
                )
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")

    def pending(self, principal: Principal, binding_digest: str) -> DeepConsentRequest | None:
        """The pending request for exactly this principal and digest, or ``None`` (foreign = unknown)."""
        pkey = _principal_key(principal)
        try:
            with self._connection() as conn:
                row = conn.execute(
                    "SELECT body, mac FROM pending WHERE pkey = ? AND digest = ?", (pkey, binding_digest)
                ).fetchone()
        except sqlite3.Error:
            return None
        if (
            row is None
            or len(row[0]) > MAX_BODY_BYTES
            or not self._valid(row[1], "pending", pkey, binding_digest, row[0])
        ):
            return None
        try:
            request = DeepConsentRequest.model_validate_json(row[0])
        except ValidationError:
            return None
        if request.subject.principal != principal or request.binding_digest != binding_digest:
            return None
        return request

    def record(self, record: DeepConsentRecord) -> None:
        """Store a decision; a later decision for the same key supersedes the earlier one."""
        pkey, digest_ = _principal_key(record.principal), record.binding_digest
        body = record.model_copy(update={"consumed_by": None}).model_dump_json().encode("utf-8")
        mac = self._mac("decisions", pkey, digest_, record.consent_record_id, body)
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if self._count(conn, "decisions") >= self._max:
                conn.execute("ROLLBACK")
                raise BoundaryError(ErrorCode.CONFLICT, "the deep-mode consent ledger is full")
            try:
                conn.execute(
                    "INSERT INTO decisions (pkey, digest, record_id, body, mac) VALUES (?, ?, ?, ?, ?)",
                    (pkey, digest_, record.consent_record_id, body, mac),
                )
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")

    def latest(self, principal: Principal, binding_digest: str) -> DeepConsentRecord | None:
        """The latest decision for exactly this principal and digest (with ``consumed_by``), or ``None``."""
        pkey = _principal_key(principal)
        try:
            with self._connection() as conn:
                row = conn.execute(
                    "SELECT record_id, body, mac FROM decisions WHERE pkey = ? AND digest = ? "
                    "ORDER BY seq DESC LIMIT 1",
                    (pkey, binding_digest),
                ).fetchone()
                used = (
                    None
                    if row is None
                    else conn.execute("SELECT audit_id, mac FROM consumed WHERE record_id = ?", (row[0],)).fetchone()
                )
        except sqlite3.Error:
            return None
        if row is None:
            return None
        record_id, body, mac = row
        if len(body) > MAX_BODY_BYTES or not self._valid(mac, "decisions", pkey, binding_digest, record_id, body):
            _LOG.warning("bm15 consent ledger: a decision row failed its MAC and is ignored")
            return None
        try:
            record = DeepConsentRecord.model_validate_json(body)
        except ValidationError:
            return None
        if record.principal != principal or record.consent_record_id != record_id:
            return None
        if used is not None and self._valid(used[1], "consumed", record_id, used[0]):
            record = record.model_copy(update={"consumed_by": used[0]})
        return record

    def consume(self, consent_record_id: str, audit_id: str) -> bool:
        """Atomically mark the latest recorded consent as used by ``audit_id``; False if unknown, declined or used."""
        try:
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    row = conn.execute(
                        "SELECT pkey, digest, body, mac FROM decisions WHERE record_id = ?", (consent_record_id,)
                    ).fetchone()
                    valid = row is not None and self._valid(
                        row[3], "decisions", row[0], row[1], consent_record_id, row[2]
                    )
                    if not valid or DeepConsentRecord.model_validate_json(row[2]).decision != "consent":
                        conn.execute("ROLLBACK")
                        return False
                    # A later decision for the same principal and digest supersedes this one (BM-00's port
                    # semantics): only the latest decision can be consumed, checked in this transaction.
                    latest = conn.execute(
                        "SELECT record_id FROM decisions WHERE pkey = ? AND digest = ? ORDER BY seq DESC LIMIT 1",
                        (row[0], row[1]),
                    ).fetchone()
                    if latest is None or latest[0] != consent_record_id:
                        conn.execute("ROLLBACK")
                        return False
                    conn.execute(
                        "INSERT INTO consumed (record_id, audit_id, mac) VALUES (?, ?, ?)",
                        (consent_record_id, audit_id, self._mac("consumed", consent_record_id, audit_id)),
                    )
                except sqlite3.IntegrityError:
                    conn.execute("ROLLBACK")
                    return False
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
                conn.execute("COMMIT")
                return True
        except (sqlite3.Error, ValidationError):
            return False


__all__ = [
    "LEDGER_FILE",
    "DeepConsentSubjects",
    "StateDeepConsentLedger",
    "consent_ledger_key",
]

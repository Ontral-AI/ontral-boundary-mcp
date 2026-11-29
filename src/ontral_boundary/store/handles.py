"""Principal-bound handles: ACTIVE -> EXPIRED (retention) -> PURGED.

A handle (``aud_``/``fnd_`` handles and the content IDs of records a principal produced) is
bound to the principal that created it: locally the OS user, remotely the OAuth issuer and
subject. :meth:`HandleRegistry.check_access` answers a foreign principal exactly as it answers
an ID that does not exist (the same NOT_FOUND error, the same message), so handles cannot be
probed. Only the binding principal sees HANDLE_EXPIRED; a purged handle is NOT_FOUND for all.
"""

from __future__ import annotations

import getpass
import hashlib
import hmac
import logging
import os
import sys
from collections.abc import Sequence
from enum import StrEnum
from typing import Final

from ontral_boundary.contracts.canonical import canonical_json
from ontral_boundary.contracts.engine import Principal
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import is_valid_id

from ._log import emit
from ._platform import current_user_sid
from .db import RecordIntegrityError, RecordTable, Repository, now_ms
from .models import HandleRecord

_HANDLE_PREFIXES: Final = ("aud", "fnd", "env", "spec", "wit", "evp", "dif")
RUN_SCOPED_PREFIXES: Final = ("aud", "fnd")
NOT_FOUND_DETAIL: Final = "no record with this ID is visible to the caller"


class HandleState(StrEnum):
    ACTIVE = "ACTIVE"
    EXPIRED = "EXPIRED"
    PURGED = "PURGED"


def principal_key(principal: Principal) -> str:
    """Stable 64-hex digest of a principal's kind, issuer and subject (what a handle is bound to)."""
    canonical = canonical_json({"kind": principal.kind, "issuer": principal.issuer, "subject": principal.subject})
    return hashlib.sha256(b"ontral-boundary-principal-v1\x00" + canonical).hexdigest()


def local_principal() -> Principal:
    """The principal for local mode: the OS user (the SID on Windows, ``uid:<n>`` elsewhere)."""
    if sys.platform == "win32":
        subject = current_user_sid()
    else:
        subject = f"uid:{os.geteuid()}"
    return Principal(kind="local", subject=subject or getpass.getuser())


def handle_not_found() -> BoundaryError:
    """The single NOT_FOUND answer for unknown, malformed, foreign and purged handles."""
    return BoundaryError(ErrorCode.NOT_FOUND, NOT_FOUND_DETAIL)


def _well_formed(handle: object) -> bool:
    if not isinstance(handle, str):
        return False
    prefix = handle.partition("_")[0]
    return prefix in _HANDLE_PREFIXES and is_valid_id(prefix, handle)


class HandleRegistry:
    """Bindings in the ``handles`` table (one row per handle and principal, MAC-authenticated)."""

    def __init__(self, table: RecordTable) -> None:
        self._table = table
        self._repo = Repository(table, HandleRecord, kind="handle", id_field=None, mode="replace")

    @staticmethod
    def _row_id(handle: str, key: str) -> str:
        return f"{handle}|{key}"

    def bind(self, handle: str, principal: Principal) -> None:
        """Bind ``handle`` to ``principal`` (idempotent; a lapsed binding is not revived).

        Raises INVALID_ARGUMENT for a malformed handle. Several principals may hold the same
        content ID (identical content), each with its own binding.
        """
        if not _well_formed(handle):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "malformed handle")
        key = principal_key(principal)
        row_id = self._row_id(handle, key)
        with self._table.db.write():
            if self._repo.find(row_id) is not None:
                return
            stamp = now_ms()
            record = HandleRecord(handle=handle, principal_key=key, state="ACTIVE", state_ms=stamp)
            self._repo.put(record, record_id=row_id, meta={"handle": handle, "state": "ACTIVE", "state_ms": stamp})

    def check_access(self, principal: Principal, handle: str) -> HandleState:
        """``ACTIVE`` when ``principal`` may read ``handle``.

        Raises NOT_FOUND (identical for unknown, malformed, foreign and purged handles),
        HANDLE_EXPIRED for the binding principal after retention, and STORE_INTEGRITY_ERROR
        when the binding row fails verification.
        """
        if not _well_formed(handle):
            raise handle_not_found()
        key = principal_key(principal)
        record = self._repo.find(self._row_id(handle, key))
        if record is None or not hmac.compare_digest(record.principal_key, key) or record.handle != handle:
            raise handle_not_found()
        if record.state == "EXPIRED":
            raise BoundaryError(ErrorCode.HANDLE_EXPIRED, "the retention period of this handle lapsed")
        if record.state == "PURGED":
            raise handle_not_found()
        return HandleState.ACTIVE

    def _transition(
        self, current: str, new: str, cutoff_ms: int, prefixes: Sequence[str], keep: frozenset[str] = frozenset()
    ) -> list[str]:
        changed: list[str] = []
        stamp = now_ms()
        with self._table.db.write():
            rows, failures = self._table.check_where("WHERE state = ? AND state_ms < ?", (current, cutoff_ms))
            for failure in failures:
                # A row that fails verification is never rewritten (or re-signed); doctor lists it.
                emit(
                    logging.ERROR,
                    "store.integrity_failure",
                    table=failure.table,
                    record_id=failure.record_id,
                    reason=failure.reason,
                )
            for row in rows:
                try:
                    record = self._repo.decode(row)
                except RecordIntegrityError:
                    continue
                if record.handle.partition("_")[0] not in prefixes or record.handle in keep:
                    continue
                updated = record.model_copy(update={"state": new, "state_ms": stamp})
                self._table.update(
                    row, updated_body(updated), {"handle": record.handle, "state": new, "state_ms": stamp}
                )
                changed.append(record.handle)
        if changed:
            emit(logging.INFO, "store.handles_" + new.lower(), count=len(changed))
        return sorted(set(changed))

    def expire(self, cutoff_ms: int, *, keep: frozenset[str] = frozenset()) -> list[str]:
        """Mark run-scoped (``aud_``/``fnd_``) handles bound before ``cutoff_ms`` EXPIRED.

        Handles in ``keep`` (for example audits still running) stay ACTIVE. Content IDs of
        evidence, witnesses and other retained records never expire.
        """
        return self._transition("ACTIVE", "EXPIRED", cutoff_ms, RUN_SCOPED_PREFIXES, keep)

    def purge(self, cutoff_ms: int) -> list[str]:
        """Mark handles EXPIRED before ``cutoff_ms`` PURGED (NOT_FOUND for everyone from then on)."""
        return self._transition("EXPIRED", "PURGED", cutoff_ms, _HANDLE_PREFIXES)


def updated_body(record: HandleRecord) -> bytes:
    """Canonical bytes of a handle record (re-validated)."""
    return canonical_json(HandleRecord.model_validate(record.model_dump(mode="json")))

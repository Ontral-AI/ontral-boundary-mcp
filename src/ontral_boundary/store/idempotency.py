"""Idempotency keys: same key and request digest return the existing audit; another digest conflicts.

Reservations are scoped to the principal (another principal's identical key is a different
reservation, so keys cannot be used to probe someone else's audits) and are MAC-authenticated
like every other row. The reservation is atomic: it happens inside one ``BEGIN IMMEDIATE``
transaction, so two concurrent ``reserve`` calls with one key can never both win.
"""

from __future__ import annotations

import hashlib
import logging
import re
from typing import Final

from ontral_boundary.contracts.canonical import canonical_json, is_digest
from ontral_boundary.contracts.engine import Principal
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import is_valid_id

from ._log import emit
from .db import RecordTable, Repository
from .handles import principal_key
from .models import IdempotencyRecord

KEY_PATTERN: Final = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


class IdempotencyRegistry:
    """Reservations in the ``idempotency_keys`` table."""

    def __init__(self, table: RecordTable) -> None:
        self._table = table
        self._repo = Repository(table, IdempotencyRecord, kind="idempotency key", id_field=None, mode="immutable")

    @staticmethod
    def _row_id(key: str, owner: str) -> str:
        return hashlib.sha256(canonical_json({"principal": owner, "key": key})).hexdigest()

    def reserve(self, key: str, principal: Principal, request_digest: str, *, audit_id: str) -> str | None:
        """Reserve ``key`` for ``audit_id``, or return the audit an earlier identical request got.

        Returns ``None`` when the key was free (it now maps to ``audit_id``, which the caller
        should go on to create) and the existing audit ID when the same principal already
        reserved the key with the same ``request_digest``. Raises CONFLICT when the key was
        reserved with a different digest, INVALID_ARGUMENT for a malformed key, digest or
        audit ID, and STORE_INTEGRITY_ERROR when the stored reservation fails verification.
        """
        if not KEY_PATTERN.fullmatch(key):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "idempotency_key must match ^[A-Za-z0-9_.:-]{1,128}$")
        if not is_digest(request_digest):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "request_digest must be sha256:<64 hex>")
        if not is_valid_id("aud", audit_id):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "audit_id must be an aud_ handle")
        owner = principal_key(principal)
        row_id = self._row_id(key, owner)
        with self._table.db.write():
            existing = self._repo.find(row_id)
            if existing is None:
                record = IdempotencyRecord(
                    principal_key=owner, key=key, request_digest=request_digest, audit_id=audit_id
                )
                self._repo.put(record, record_id=row_id)
                return None
        if existing.key != key or existing.principal_key != owner:
            raise BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, "an idempotency reservation does not match its key")
        if existing.request_digest != request_digest:
            emit(logging.INFO, "store.idempotency_conflict", audit_id=existing.audit_id)
            raise BoundaryError(
                ErrorCode.CONFLICT, "this idempotency key was already used with different request arguments"
            )
        return existing.audit_id

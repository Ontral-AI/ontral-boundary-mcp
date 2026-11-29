"""Lifecycle-aware repositories: audits (terminal states immutable) and findings (append-only events).

Audit records move CREATED/QUEUED -> RUNNING -> {COMPLETED, INCOMPLETE, CANCELLED, FAILED}.
Every update first verifies the current row's MAC (a tampered row is never re-signed), then
checks the transition, then writes with compare-and-swap. A terminal audit can never be
updated: the repository refuses with CONFLICT and an SQLite trigger refuses again underneath.
Each audit row also records its owner process (PID, start token, host) for crash recovery.

Findings are stored twice: the materialized current ``Finding`` and its ``history`` as one
append-only ``finding_events`` row per event. A new version of a finding must extend the
recorded history; rewriting any earlier event (for example a CONFIRMED one) is CONFLICT. On
every read the materialized history must equal the event log, so a deleted or edited event
is STORE_INTEGRITY_ERROR.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Final

from ontral_boundary.contracts.canonical import canonical_json
from ontral_boundary.contracts.enums import TERMINAL_AUDIT_STATUSES, AuditStatus, CostStatus, OverallVerdict
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import (
    AuditResult,
    Consumption,
    Finding,
    FindingEvent,
    Limits,
    NextAction,
    Overall,
)

from ._log import emit
from ._platform import ProcessIdentity, current_process
from .db import (
    IntegrityFailure,
    RecordIntegrityError,
    RecordTable,
    Repository,
    StoredRow,
    display_id,
    not_found,
    now_ms,
)

_NON_TERMINAL: Final = frozenset({AuditStatus.CREATED, AuditStatus.QUEUED, AuditStatus.RUNNING})
_ALLOWED: Final[dict[AuditStatus, frozenset[AuditStatus]]] = {
    AuditStatus.CREATED: frozenset(
        {
            AuditStatus.CREATED,
            AuditStatus.QUEUED,
            AuditStatus.RUNNING,
            AuditStatus.INCOMPLETE,
            AuditStatus.CANCELLED,
            AuditStatus.FAILED,
        }
    ),
    AuditStatus.QUEUED: frozenset(
        {AuditStatus.QUEUED, AuditStatus.RUNNING, AuditStatus.INCOMPLETE, AuditStatus.CANCELLED, AuditStatus.FAILED}
    ),
    AuditStatus.RUNNING: frozenset(
        {AuditStatus.RUNNING, AuditStatus.COMPLETED, AuditStatus.INCOMPLETE, AuditStatus.CANCELLED, AuditStatus.FAILED}
    ),
}
_REASON_RE: Final = re.compile(r"^[A-Z][A-Z_]{0,63}$")
OWNER_EXITED: Final = "OWNER_EXITED"


@dataclass(frozen=True, slots=True)
class StoredAudit:
    """A verified audit row: the result, its owner and the store's lifecycle columns."""

    result: AuditResult
    owner: ProcessIdentity
    terminal_reason: str | None
    created_ms: int
    updated_ms: int

    @property
    def status(self) -> AuditStatus:
        return self.result.status


class AuditRepository:
    """Audit records in the ``audits`` table."""

    def __init__(self, table: RecordTable) -> None:
        self._table = table
        self._repo = Repository(table, AuditResult, kind="audit", id_field="audit_id", mode="replace")

    @staticmethod
    def _meta(result: AuditResult, owner: ProcessIdentity, reason: str | None) -> dict[str, str | int | None]:
        return {
            "status": result.status.value,
            "owner_pid": owner.pid,
            "owner_start": owner.start_token,
            "owner_host": owner.host,
            "terminal_reason": reason,
            "updated_ms": now_ms(),
        }

    def _stored(self, row: StoredRow) -> StoredAudit:
        result = self._repo.decode(row)
        meta = row.meta
        if meta.get("status") != result.status.value:
            failure = IntegrityFailure(self._table.name, display_id(row.record_id), "MALFORMED")
            raise RecordIntegrityError(failure)
        owner_pid = meta.get("owner_pid")
        owner_start = meta.get("owner_start")
        reason = meta.get("terminal_reason")
        updated = meta.get("updated_ms")
        return StoredAudit(
            result=result,
            owner=ProcessIdentity(
                owner_pid if isinstance(owner_pid, int) else -1,
                owner_start if isinstance(owner_start, str) else None,
                str(meta.get("owner_host")),
            ),
            terminal_reason=reason if isinstance(reason, str) else None,
            created_ms=row.created_ms,
            updated_ms=updated if isinstance(updated, int) else row.created_ms,
        )

    def create(self, result: AuditResult, *, owner: ProcessIdentity | None = None) -> None:
        """Record a new, non-terminal audit owned by ``owner`` (default: the calling process).

        Raises INVALID_ARGUMENT for a terminal status or a missing ``profile`` (a crash must
        be recordable without inventing the profile) and CONFLICT when the ID exists.
        """
        result = AuditResult.model_validate(result.model_dump(mode="json"))
        if result.status not in _NON_TERMINAL:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a new audit record must not be terminal")
        if result.profile is None:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a new audit record must carry its profile")
        owner = owner or current_process()
        with self._table.db.write():
            if self._table.fetch(result.audit_id) is not None:
                raise BoundaryError(ErrorCode.CONFLICT, "an audit with this ID already exists")
            self._table.insert(
                result.audit_id, canonical_json(result), self._meta(result, owner, None), created_ms=now_ms()
            )
        emit(logging.INFO, "store.audit_created", audit_id=result.audit_id, status=result.status.value)

    def update(self, result: AuditResult, *, terminal_reason: str | None = None) -> None:
        """Replace an audit's result, keeping its owner; terminal records are immutable.

        Raises NOT_FOUND for an unknown audit, STORE_INTEGRITY_ERROR when the current row fails
        verification (it is never re-signed), CONFLICT for an update of a terminal audit, a
        transition the lifecycle does not allow (e.g. CREATED -> COMPLETED) or a concurrent
        change, and INVALID_ARGUMENT for a malformed ``terminal_reason``.
        """
        result = AuditResult.model_validate(result.model_dump(mode="json"))
        if terminal_reason is not None and (
            not _REASON_RE.fullmatch(terminal_reason) or result.status not in TERMINAL_AUDIT_STATUSES
        ):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "terminal_reason is an UPPER_CASE code on terminal updates")
        with self._table.db.write():
            row = self._table.fetch(result.audit_id)
            if row is None:
                raise not_found("audit")
            current = self._stored(row)
            if current.status in TERMINAL_AUDIT_STATUSES:
                raise BoundaryError(ErrorCode.CONFLICT, "terminal audit records are immutable")
            if result.status not in _ALLOWED[current.status]:
                raise BoundaryError(
                    ErrorCode.CONFLICT,
                    f"an audit cannot move from {current.status.value} to {result.status.value}",
                )
            self._table.update(row, canonical_json(result), self._meta(result, current.owner, terminal_reason))
        if result.status in TERMINAL_AUDIT_STATUSES:
            emit(
                logging.INFO,
                "store.audit_finished",
                audit_id=result.audit_id,
                status=result.status.value,
                reason=terminal_reason,
            )

    def find(self, audit_id: str) -> StoredAudit | None:
        row = self._table.fetch(audit_id)
        return None if row is None else self._stored(row)

    def stored(self, audit_id: str) -> StoredAudit:
        """The verified audit with its owner; NOT_FOUND / STORE_INTEGRITY_ERROR like :meth:`get`."""
        found = self.find(audit_id)
        if found is None:
            raise not_found("audit")
        return found

    def get(self, audit_id: str) -> AuditResult:
        """The verified ``AuditResult``; NOT_FOUND if absent, STORE_INTEGRITY_ERROR if it fails."""
        return self.stored(audit_id).result

    def query(self, *, status: AuditStatus | None = None) -> list[StoredAudit]:
        """Verified audits (optionally with one status); any failing row raises."""
        rows = self._table.select("WHERE status = ?", (status.value,)) if status else self._table.select()
        return [self._stored(row) for row in rows]

    def non_terminal_rows(self) -> tuple[list[StoredAudit], list[IntegrityFailure]]:
        """Audits not yet terminal, split from rows that fail verification (for recovery)."""
        placeholders = ", ".join("?" for _ in _NON_TERMINAL)
        rows, failures = self._table.check_where(
            f"WHERE status IN ({placeholders})", sorted(s.value for s in _NON_TERMINAL)
        )
        stored: list[StoredAudit] = []
        for row in rows:
            try:
                stored.append(self._stored(row))
            except RecordIntegrityError as exc:
                failures.append(exc.failure)
        return stored, failures

    def mark_owner_exited(self, audit_id: str, *, expected_owner: ProcessIdentity, at_ms: int) -> StoredAudit | None:
        """Make a non-terminal audit INCOMPLETE with reason OWNER_EXITED (crash recovery).

        Rechecks inside the write transaction that the audit is still non-terminal and still
        owned by ``expected_owner``; returns ``None`` (and changes nothing) otherwise.
        """
        with self._table.db.write():
            row = self._table.fetch(audit_id)
            if row is None:
                return None
            current = self._stored(row)
            if current.status in TERMINAL_AUDIT_STATUSES or current.owner != expected_owner:
                return None
            result = incomplete_result(current, at_ms=at_ms)
            self._table.update(row, canonical_json(result), self._meta(result, current.owner, OWNER_EXITED))
        emit(logging.WARNING, "store.audit_owner_exited", audit_id=audit_id, owner_pid=expected_owner.pid)
        return StoredAudit(result, current.owner, OWNER_EXITED, current.created_ms, at_ms)


def incomplete_result(current: StoredAudit, *, at_ms: int) -> AuditResult:
    """The INCOMPLETE result recorded when an audit's owner exited mid-audit.

    Everything already recorded (properties, findings, profile, last consumption) is kept;
    the status and overall verdict become INCOMPLETE, nothing is claimable, and the limits
    say that work after the owner exited is untested. Consumption is never invented: the last
    recorded figures are kept, else elapsed wall time with zero recorded executions and an
    UNKNOWN cost.
    """
    result = current.result
    audit_id = result.audit_id
    consumption = result.consumption or Consumption(
        wall_time_s=max(0, (at_ms - current.created_ms) // 1000), executions=0, cost_status=CostStatus.UNKNOWN
    )
    untested = (*result.limits.untested, "all work after the audit's owner process exited (OWNER_EXITED)")[-100:]
    data = result.model_dump(mode="json")
    data.pop("poll_after_ms", None)
    data.update(
        status=AuditStatus.INCOMPLETE.value,
        overall=Overall(
            verdict=OverallVerdict.INCOMPLETE,
            statement=f"Audit {audit_id} is INCOMPLETE: its owner process exited before it finished (OWNER_EXITED); "
            "nothing can be claimed from it.",
        ).model_dump(mode="json"),
        consumption=consumption.model_dump(mode="json"),
        limits=Limits(
            tested=result.limits.tested,
            untested=untested,
            unsupported=result.limits.unsupported,
            may_claim=False,
            statement="Not claimable: the audit did not complete because its owner process exited.",
        ).model_dump(mode="json"),
        next_actions=[
            NextAction(
                tool="boundary_audit", why="start a new audit; this one ended INCOMPLETE because its owner exited"
            ).model_dump(mode="json")
        ],
    )
    return AuditResult.model_validate(data)


class FindingRepository:
    """Findings (materialized) and their append-only ``finding_events``."""

    def __init__(self, finding_table: RecordTable, event_table: RecordTable) -> None:
        self._findings = finding_table
        self._events = event_table
        self._repo = Repository(finding_table, Finding, kind="finding", id_field="finding_id", mode="replace")
        self._event_repo = Repository(event_table, FindingEvent, kind="finding event", id_field=None, mode="immutable")

    @staticmethod
    def _event_id(finding_id: str, seq: int) -> str:
        return f"{finding_id}:{seq:06d}"

    def _recorded_events(self, finding_id: str) -> list[FindingEvent]:
        rows = self._events.select("WHERE finding_id = ?", (finding_id,))
        events: list[FindingEvent] = []
        for expected_seq, row in enumerate(sorted(rows, key=lambda r: int(r.meta.get("seq") or 0))):
            if row.meta.get("seq") != expected_seq or row.record_id != self._event_id(finding_id, expected_seq):
                failure = IntegrityFailure(self._events.name, display_id(row.record_id), "HISTORY_MISMATCH")
                raise RecordIntegrityError(failure)
            events.append(self._event_repo.decode(row))
        return events

    def _verified(self, row: StoredRow) -> tuple[Finding, list[FindingEvent]]:
        finding = self._repo.decode(row)
        events = self._recorded_events(finding.finding_id)
        recorded = [canonical_json(e) for e in events]
        materialized = [canonical_json(e) for e in finding.history]
        if recorded != materialized or row.meta.get("event_count") != len(events):
            failure = IntegrityFailure(self._findings.name, display_id(row.record_id), "HISTORY_MISMATCH")
            emit(
                logging.ERROR,
                "store.integrity_failure",
                table=failure.table,
                record_id=failure.record_id,
                reason=failure.reason,
            )
            raise RecordIntegrityError(failure)
        return finding, events

    def record(self, finding: Finding, *, audit_id: str | None = None) -> None:
        """Insert a finding or append to its history.

        A new version must keep every recorded event unchanged and in order and may only add
        events after them; otherwise CONFLICT ("history is append-only"). The finding row and
        the new event rows are written in one transaction.
        """
        finding = Finding.model_validate(finding.model_dump(mode="json"))
        with self._findings.db.write():
            row = self._findings.fetch(finding.finding_id)
            start = 0
            if row is not None:
                _, events = self._verified(row)
                stored_audit = row.meta.get("audit_id")
                if audit_id is not None and stored_audit is not None and audit_id != stored_audit:
                    raise BoundaryError(ErrorCode.CONFLICT, "a finding cannot move to another audit")
                audit_id = audit_id or (stored_audit if isinstance(stored_audit, str) else None)
                old_events = [canonical_json(e) for e in events]
                new_prefix = [canonical_json(e) for e in finding.history[: len(events)]]
                if len(finding.history) < len(events) or new_prefix != old_events:
                    raise BoundaryError(
                        ErrorCode.CONFLICT, "finding history is append-only; recorded events cannot change"
                    )
                start = len(events)
            meta = {
                "audit_id": audit_id,
                "evidence_level": finding.evidence_level.value,
                "event_count": len(finding.history),
                "updated_ms": now_ms(),
            }
            if row is None:
                self._findings.insert(finding.finding_id, canonical_json(finding), meta, created_ms=now_ms())
            else:
                self._findings.update(row, canonical_json(finding), meta)
            for seq in range(start, len(finding.history)):
                self._event_repo.put(
                    finding.history[seq],
                    record_id=self._event_id(finding.finding_id, seq),
                    meta={"finding_id": finding.finding_id, "seq": seq},
                )

    def find(self, finding_id: str) -> Finding | None:
        row = self._findings.fetch(finding_id)
        return None if row is None else self._verified(row)[0]

    def get(self, finding_id: str) -> Finding:
        """The verified finding (its history checked against the event log)."""
        finding = self.find(finding_id)
        if finding is None:
            raise not_found("finding")
        return finding

    def events(self, finding_id: str) -> tuple[FindingEvent, ...]:
        """The verified event log of a finding (oldest first)."""
        return tuple(self._verified_row(finding_id)[1])

    def _verified_row(self, finding_id: str) -> tuple[Finding, list[FindingEvent]]:
        row = self._findings.fetch(finding_id)
        if row is None:
            raise not_found("finding")
        return self._verified(row)

    def query(self, *, audit_id: str | None = None) -> list[Finding]:
        """Verified findings, optionally of one audit (strict)."""
        rows = self._findings.select("WHERE audit_id = ?", (audit_id,)) if audit_id else self._findings.select()
        return [self._verified(row)[0] for row in rows]

    def count(self) -> int:
        return self._findings.count()

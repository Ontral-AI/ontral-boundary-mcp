"""Retention: keep evidence and witnesses, expire logs and run artifacts, never delete referenced objects.

:func:`gc` with a retention window of N days:

* keeps every evidence packet, witness and ``evidence``/``witness``/``manifest`` artifact;
* deletes ``run_artifact``/``log``/``other`` artifact registrations older than the window
  unless a packet or witness references their digest;
* deletes a content-addressed object only when nothing still registered or referenced uses
  it and it is older than the window (a just-written, not-yet-registered object survives);
* deletes per-audit logs older than the window whose audit is terminal (or unknown);
* expires ``aud_``/``fnd_`` handles of terminal audits older than the window and purges
  handles that have been expired for longer than the window.

If any packet, witness or artifact row fails verification, references cannot be read
reliably, so gc deletes no artifact or object at all and reports the failures.
"""

from __future__ import annotations

import logging
import os
import re
import stat
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final

from ontral_boundary.contracts.enums import TERMINAL_AUDIT_STATUSES

from ._display import masked_all
from ._log import emit
from ._platform import is_link
from .db import IntegrityFailure, RecordIntegrityError, now_ms
from .models import RETAINED_KINDS, ArtifactRecord

if TYPE_CHECKING:
    from .store import Store

DAY_MS: Final = 86_400_000
_DIGEST_RE: Final = re.compile(rb"sha256:[0-9a-f]{64}")
_LOG_RE: Final = re.compile(r"^(aud_[0-9A-HJKMNP-TV-Z]{26})\.jsonl$")


@dataclass(frozen=True, slots=True)
class GcReport:
    """What one garbage collection deleted, kept and refused to touch.

    Fields hold exact values for programmatic use (cleanup, quarantine). Render it only through
    :meth:`to_json`, which credential-masks every path and name in full (Phase D S5).
    """

    at_ms: int
    retention_days: int
    deleted_logs: tuple[str, ...]
    deleted_artifacts: tuple[str, ...]
    deleted_objects: tuple[str, ...]
    deleted_temporaries: tuple[str, ...]
    kept_referenced: tuple[str, ...]
    expired_handles: tuple[str, ...]
    purged_handles: tuple[str, ...]
    object_deletion_skipped: bool
    integrity_failures: tuple[IntegrityFailure, ...] = field(default=())

    def to_json(self) -> dict[str, Any]:
        return {
            "at_ms": self.at_ms,
            "retention_days": self.retention_days,
            "deleted_logs": masked_all(self.deleted_logs),
            "deleted_artifacts": list(self.deleted_artifacts),
            "deleted_objects": list(self.deleted_objects),
            "deleted_temporaries": masked_all(self.deleted_temporaries),
            "kept_referenced": list(self.kept_referenced),
            "expired_handles": list(self.expired_handles),
            "purged_handles": list(self.purged_handles),
            "object_deletion_skipped": self.object_deletion_skipped,
            "integrity_failures": [
                {"table": f.table, "record_id": f.record_id, "reason": f.reason} for f in self.integrity_failures
            ],
        }


def _referenced_by_evidence(store: Store, failures: list[IntegrityFailure]) -> set[str]:
    referenced: set[str] = set()
    for repository in (store.packets, store.witnesses):
        rows, bad = repository.table.check_all()
        failures.extend(bad)
        for row in rows:
            try:
                repository.decode(row)
            except RecordIntegrityError as exc:
                failures.append(exc.failure)
                continue
            referenced.update(match.decode("ascii") for match in _DIGEST_RE.findall(row.body))
    return referenced


def _artifacts(store: Store, failures: list[IntegrityFailure]) -> list[ArtifactRecord]:
    rows, bad = store.artifacts.table.check_all()
    failures.extend(bad)
    records: list[ArtifactRecord] = []
    for row in rows:
        try:
            records.append(store.artifacts.decode(row))
        except RecordIntegrityError as exc:
            failures.append(exc.failure)
    return records


def _expired_logs(store: Store, cutoff_ms: int) -> list[str]:
    deletable: list[str] = []
    with os.scandir(store.layout.logs_dir) as items:
        names = sorted(item.name for item in items)
    for name in names:
        match = _LOG_RE.fullmatch(name)
        if match is None:
            continue
        path = store.layout.logs_dir / name
        info = os.lstat(path)
        if is_link(info) or not stat.S_ISREG(info.st_mode) or info.st_mtime_ns // 1_000_000 >= cutoff_ms:
            continue
        try:
            audit = store.audits.find(match.group(1))
        except RecordIntegrityError:
            continue
        if audit is not None and audit.status not in TERMINAL_AUDIT_STATUSES:
            continue
        deletable.append(name)
    return deletable


def gc(store: Store, *, retention_days: int, now: int | None = None) -> GcReport:
    """Collect garbage with a ``retention_days`` window (1..36500); ``now`` is Unix milliseconds."""
    if not 1 <= retention_days <= 36500:
        raise ValueError("retention_days must be between 1 and 36500")
    at_ms = now if now is not None else now_ms()
    cutoff_ms = at_ms - retention_days * DAY_MS
    failures: list[IntegrityFailure] = []
    evidence_refs = _referenced_by_evidence(store, failures)
    artifacts = _artifacts(store, failures)
    skip = bool(failures)

    expired = [
        a
        for a in artifacts
        if a.kind not in RETAINED_KINDS and a.created_ms < cutoff_ms and a.artifact.sha256 not in evidence_refs
    ]
    kept_by_reference = sorted(
        {
            a.artifact.sha256
            for a in artifacts
            if a.kind not in RETAINED_KINDS and a.created_ms < cutoff_ms and a.artifact.sha256 in evidence_refs
        }
    )
    deleted_artifacts: list[str] = []
    deleted_objects: list[str] = []
    deleted_temporaries: list[str] = []
    if not skip:
        expired_ids = {a.artifact_id for a in expired}
        with store.db.write():
            store.artifacts.table.delete(sorted(expired_ids))
        deleted_artifacts = sorted(expired_ids)
        still_used = evidence_refs | {a.artifact.sha256 for a in artifacts if a.artifact_id not in expired_ids}
        for item in store.cas.iter_objects():
            if item.digest in still_used or item.mtime_ns // 1_000_000 >= cutoff_ms:
                continue
            if store.cas.delete(item.digest):
                deleted_objects.append(item.digest)
        for name in store.cas.stale_temporaries(cutoff_ms * 1_000_000):
            store.cas.remove_temporary(name)
            deleted_temporaries.append(name)

    deleted_logs = _expired_logs(store, cutoff_ms)
    for name in deleted_logs:
        os.unlink(store.layout.logs_dir / name)

    live, audit_failures = store.audits.non_terminal_rows()
    failures.extend(audit_failures)
    expired_handles = store.handles.expire(cutoff_ms, keep=frozenset(a.result.audit_id for a in live))
    purged_handles = store.handles.purge(cutoff_ms)
    report = GcReport(
        at_ms=at_ms,
        retention_days=retention_days,
        deleted_logs=tuple(deleted_logs),
        deleted_artifacts=tuple(deleted_artifacts),
        deleted_objects=tuple(sorted(deleted_objects)),
        deleted_temporaries=tuple(deleted_temporaries),
        kept_referenced=tuple(kept_by_reference),
        expired_handles=tuple(expired_handles),
        purged_handles=tuple(purged_handles),
        object_deletion_skipped=skip,
        integrity_failures=tuple(failures),
    )
    emit(
        logging.INFO,
        "store.gc",
        retention_days=retention_days,
        deleted_logs=len(deleted_logs),
        deleted_artifacts=len(deleted_artifacts),
        deleted_objects=len(deleted_objects),
        kept_referenced=len(kept_by_reference),
        expired_handles=len(expired_handles),
        purged_handles=len(purged_handles),
        object_deletion_skipped=skip,
    )
    return report

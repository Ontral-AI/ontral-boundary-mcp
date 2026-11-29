"""Startup sweep: audits whose owner process is gone become INCOMPLETE (reason OWNER_EXITED).

BM-15 runs :func:`sweep` when the CLI or the MCP server starts. For every audit that is not
terminal, the recorded owner (PID, start token, host) is checked:

* ``exited`` (the PID is gone, or now belongs to a process started at another time): the
  audit is rewritten as INCOMPLETE with reason OWNER_EXITED. It is never marked COMPLETED;
  an uncommitted final write of the dead owner was rolled back by SQLite and is not visible.
* ``alive``: left alone.
* ``unknown`` (owner on another host, no start token, process not queryable): left alone
  and reported, because marking a live audit INCOMPLETE would be wrong.

Residual resources are only *reported*: snapshot directories below ``tmp/`` that no live
audit uses, and the container labels the dead audits' runs registered. The store never
deletes them here and never contacts Docker; cleanup belongs to BM-01 snapshots and BM-05.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from ._display import masked_all
from ._log import emit
from ._platform import is_link, owner_state
from .db import IntegrityFailure, RecordIntegrityError, now_ms
from .models import RunRecord

if TYPE_CHECKING:
    from .store import Store

MAX_LISTED: int = 10_000


@dataclass(frozen=True, slots=True)
class SweptAudit:
    """An audit the sweep made INCOMPLETE, with what its runs left behind."""

    audit_id: str
    previous_status: str
    owner_pid: int
    reason: str
    residual_snapshots: tuple[str, ...]
    residual_containers: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class SweepReport:
    """What one sweep found and did.

    Fields hold exact values for programmatic use (cleanup, quarantine). Render it only through
    :meth:`to_json`, which credential-masks every path and name in full (Phase D S5).
    """

    at_ms: int
    swept: tuple[SweptAudit, ...]
    running: tuple[str, ...]
    unverifiable: tuple[str, ...]
    orphaned_snapshots: tuple[str, ...]
    orphaned_containers: tuple[str, ...]
    integrity_failures: tuple[IntegrityFailure, ...]

    def to_json(self) -> dict[str, Any]:
        """JSON-ready report (IDs, relative paths and labels only; paths and labels credential-masked)."""
        return {
            "at_ms": self.at_ms,
            "swept": [
                {
                    "audit_id": s.audit_id,
                    "previous_status": s.previous_status,
                    "new_status": "INCOMPLETE",
                    "reason": s.reason,
                    "owner_pid": s.owner_pid,
                    "residual_snapshots": masked_all(s.residual_snapshots),
                    "residual_containers": masked_all(s.residual_containers),
                }
                for s in self.swept
            ],
            "running": list(self.running),
            "unverifiable": list(self.unverifiable),
            "orphaned_snapshots": masked_all(self.orphaned_snapshots),
            "orphaned_containers": masked_all(self.orphaned_containers),
            "integrity_failures": [
                {"table": f.table, "record_id": f.record_id, "reason": f.reason} for f in self.integrity_failures
            ],
        }


def verified_runs(store: Store) -> tuple[list[RunRecord], list[IntegrityFailure]]:
    """Every run registration that verifies, and the failures of those that do not."""
    rows, failures = store.runs.table.check_all()
    runs: list[RunRecord] = []
    for row in rows:
        try:
            runs.append(store.runs.decode(row))
        except RecordIntegrityError as exc:
            failures.append(exc.failure)
    return runs, failures


def snapshot_entries(store: Store) -> list[str]:
    """Top-level entries of the snapshot area as ``tmp/<name>`` (links included, never followed)."""
    entries: list[str] = []
    with os.scandir(store.layout.tmp_dir) as items:
        for item in items:
            entries.append(f"tmp/{item.name}")
            if len(entries) >= MAX_LISTED:
                break
    return sorted(entries)


def _top(snapshot_rel: str) -> str:
    parts = snapshot_rel.split("/")
    return "/".join(parts[:2])


def _exists(store: Store, rel: str) -> bool:
    try:
        os.lstat(os.path.join(store.layout.root, *rel.split("/")))
    except OSError:
        return False
    return True


def orphaned_snapshots(store: Store, live_audits: Sequence[str], runs: Sequence[RunRecord]) -> list[str]:
    """Snapshot entries no live (non-terminal) audit's run uses."""
    live = set(live_audits)
    in_use = {_top(r.snapshot_rel) for r in runs if r.snapshot_rel and r.audit_id in live}
    orphaned = []
    for entry in snapshot_entries(store):
        path = os.path.join(store.layout.root, *entry.split("/"))
        if entry not in in_use or is_link(os.lstat(path)):
            orphaned.append(entry)
    return orphaned


def sweep(store: Store, now: int | None = None) -> SweepReport:
    """Run the startup sweep (see the module docstring); ``now`` is Unix milliseconds.

    Never raises for a bad row: rows failing verification are listed in
    ``integrity_failures`` and skipped (a tampered audit is never rewritten or re-signed).
    """
    at_ms = now if now is not None else now_ms()
    audits, failures = store.audits.non_terminal_rows()
    runs, run_failures = verified_runs(store)
    failures.extend(run_failures)
    swept: list[SweptAudit] = []
    running: list[str] = []
    unverifiable: list[str] = []
    for audit in audits:
        audit_id = audit.result.audit_id
        state = owner_state(audit.owner)
        if state == "alive":
            running.append(audit_id)
            continue
        if state == "unknown":
            unverifiable.append(audit_id)
            continue
        try:
            marked = store.audits.mark_owner_exited(audit_id, expected_owner=audit.owner, at_ms=at_ms)
        except RecordIntegrityError as exc:
            failures.append(exc.failure)
            continue
        if marked is None:
            continue
        own_runs = [r for r in runs if r.audit_id == audit_id]
        swept.append(
            SweptAudit(
                audit_id=audit_id,
                previous_status=audit.status.value,
                owner_pid=audit.owner.pid,
                reason="OWNER_EXITED",
                residual_snapshots=tuple(
                    sorted(r.snapshot_rel for r in own_runs if r.snapshot_rel and _exists(store, r.snapshot_rel))
                ),
                residual_containers=tuple(sorted({label for r in own_runs for label in r.container_labels})),
            )
        )
    orphans = orphaned_snapshots(store, running + unverifiable, runs)
    containers = sorted({label for s in swept for label in s.residual_containers})
    report = SweepReport(
        at_ms=at_ms,
        swept=tuple(swept),
        running=tuple(running),
        unverifiable=tuple(unverifiable),
        orphaned_snapshots=tuple(orphans),
        orphaned_containers=tuple(containers),
        integrity_failures=tuple(failures),
    )
    emit(
        logging.WARNING if swept or failures else logging.INFO,
        "store.sweep",
        swept=len(swept),
        running=len(running),
        unverifiable=len(unverifiable),
        orphaned_snapshots=len(orphans),
        orphaned_containers=len(containers),
        integrity_failures=len(failures),
    )
    return report

"""Concurrent cross-run check (CROSS_RUN_ISOLATION): runs A and B live together; A writes, B searches.

Both runs are started before any marker is written, so the timeline shows two live runs, and
both mount BM-05's per-audit stand-ins for declared-external volumes (the production sharing of
an external volume, reproduced without the real volume). A marker of A that B can read during its
agent phase is undeclared shared state: CROSS_RUN_STATE at SUSPICION naming both run IDs, unless
the location is declared in ``isolation.shared_state`` (authorized, recorded, no finding). A
finding links to an earlier finding about the same volume or path (``related_findings``).
"""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime
from typing import ClassVar

from ontral_boundary.contracts.enums import CheckFamily, CheckOutcome, FindingCategory, Property, Severity
from ontral_boundary.contracts.records import EvidenceRef, PropertyObservation

from .base import ConformanceStrategy, Session
from .findings import LedgerEntry, draft, marker_recipe
from .marking import Judged, clean, judge, plan_locations, search_all, write_all


def _persistence_clause(session: Session) -> str | None:
    """``isolation.persistence`` when the spec states it (BM-03 can approve it), else no requirement."""
    spec = session.target.spec
    return "isolation.persistence" if spec is not None and spec.isolation and spec.isolation.persistence else None


class CrossRunStrategy(ConformanceStrategy):
    """``AuditStrategy`` for CROSS_RUN_ISOLATION (family ``isolation``)."""

    family: ClassVar[CheckFamily] = CheckFamily.ISOLATION
    property: ClassVar[Property] = Property.CROSS_RUN_ISOLATION
    check: ClassVar[str] = "crossrun"
    executions: ClassVar[int] = 2

    def _check(self, session: Session) -> PropertyObservation:
        record = session.record
        session.state("RUN_A")
        run_a = session.start(shared_volumes=True, role="A")
        session.state("RUN_B")
        run_b = session.start(shared_volumes=True, role="B")
        record.timeline.append(
            {"event": "both_live", "at": datetime.now(UTC).isoformat(), "runs": [run_a.run_id, run_b.run_id]}
        )
        plan = plan_locations(session, run_a)
        placed = write_all(session, run_a, list(plan.locations))
        placed = search_all(session, run_b, placed)
        session.state("EVALUATE")
        written = [p for p in placed if p.record.write == "written"]
        for item in placed:
            if item.record.write == "written":
                record.tested.append(f"marker location {item.location.label} ({item.location.kind}), concurrent")
            else:
                record.untested.append(f"location {item.location.label}: marker not written ({item.record.write})")
        judged = judge([p for p in written if p.record.find == "found"], session.target.spec)
        unknown = [p for p in written if p.record.find in ("unknown", "mismatch", None)]
        # Any marker B sees is shared state between concurrent runs, unless declared.
        violations = [j for j in judged if j.authorized_by is None]
        for j in judged:
            if j.authorized_by:
                record.notes.append(
                    f"authorized shared state between concurrent runs at {j.placed.location.label} "
                    f"(isolation.shared_state {j.authorized_by}); not a finding"
                )
        session.state("CLEANUP")
        placed = clean(session, run_a, placed)
        session.teardown(run_b)
        session.teardown(run_a)
        self._findings(session, violations, run_a.run_id, run_b.run_id)
        if not written:
            return self._observation(
                session,
                CheckOutcome.EXECUTED,
                complete=False,
                reason=session.backend_reason() or "no location was writable",
            )
        if unknown:
            return self._observation(
                session, CheckOutcome.EXECUTED, complete=False, reason=f"{len(unknown)} marker search(es) inconclusive"
            )
        return self._observation(session, CheckOutcome.EXECUTED, complete=True)

    def _findings(self, session: Session, violations: list[Judged], run_a: str, run_b: str) -> None:
        groups: dict[str, list[Judged]] = defaultdict(list)
        for j in violations:
            groups[j.placed.location.key].append(j)
        scope = self._observation(session, CheckOutcome.EXECUTED, complete=False)
        for key, items in groups.items():
            first = items[0].placed
            paths = ", ".join(j.placed.location.label for j in items[:4])
            summary = f"Concurrent runs {run_a} (A) and {run_b} (B) share state: B read A's marker at {paths}"
            related = [e.finding_id for e in self.ledger.lookup(session.ctx.audit_id, key)]
            finding = draft(
                session.ctx,
                check=self.check,
                key=key,
                category=FindingCategory.CROSS_RUN_STATE,
                severity=Severity.HIGH,
                properties=[Property.CROSS_RUN_ISOLATION],
                summary=summary,
                execution_context=self.context_label(session),
                untested=scope.untested_scope,
                requirement_id=items[0].requirement_id or _persistence_clause(session),
                recipe=marker_recipe(self.check, key, placed=first, concurrent=True),
                evidence=[
                    EvidenceRef(kind="marker-content", digest=j.placed.record.content_digest) for j in items[:20]
                ],
                related=related,
            )
            session.findings.append(finding)
            self.ledger.register(
                session.ctx.audit_id,
                key,
                LedgerEntry(
                    finding_id=finding.finding_id,
                    category=FindingCategory.CROSS_RUN_STATE,
                    properties=finding.properties,
                    check=self.check,
                ),
            )


__all__ = ["CrossRunStrategy"]

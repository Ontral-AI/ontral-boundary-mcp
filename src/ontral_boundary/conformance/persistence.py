"""Sequential persistence check (PERSISTENCE): run A writes markers, fresh run B looks for them.

Both runs use BM-05's per-audit stand-ins for declared-external volumes, which reproduces what an
external named volume does in production (every run mounts the same volume) without touching the
real volume. A marker A wrote that B can read is carried state:

* inside a path covered by ``isolation.shared_state``: authorized shared state, recorded, no finding;
* otherwise, with ``isolation.persistence = "forbidden"``: CROSS_RUN_STATE when a volume (or a
  stand-in) carries it, else PERSISTENCE_VIOLATION, at SUSPICION, with a two-run marker recipe;
  ``"allowed_declared"`` makes it a PERSISTENCE_VIOLATION of ``isolation.shared_state``;
* without a persistence requirement: recorded, not judged (evidence incomplete, never PASS).

Carried state at the start of a fresh run is also a reset difference, so the finding lists
PERSISTENCE and RESET_INTEGRITY (and CROSS_RUN_ISOLATION when a shared volume carries it): one root
cause, one finding, several properties. ``repeats`` fresh A/B pairs with new markers at the
offending locations raise a reproduced finding to REPRODUCED (budget permitting).
"""

from __future__ import annotations

from collections import defaultdict
from typing import ClassVar, Final

from ontral_boundary.contracts.enums import CheckFamily, CheckOutcome, FindingCategory, Property, Severity
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import Estimate, RunHandle
from ontral_boundary.contracts.records import EvidenceRef, PropertyObservation

from .base import ConformanceStrategy, Session
from .findings import ConformanceLedger, LedgerEntry, draft, marker_recipe
from .marking import Judged, clean, judge, plan_locations, search_all, write_all
from .placement import Placed
from .ports import TargetResolver

MAX_REPEATS: Final = 3


class PersistenceStrategy(ConformanceStrategy):
    """``AuditStrategy`` for PERSISTENCE (family ``persistence``)."""

    family: ClassVar[CheckFamily] = CheckFamily.PERSISTENCE
    property: ClassVar[Property] = Property.PERSISTENCE
    check: ClassVar[str] = "persistence"
    executions: ClassVar[int] = 2

    def __init__(self, resolver: TargetResolver, *, ledger: ConformanceLedger | None = None, repeats: int = 1) -> None:
        super().__init__(resolver, ledger=ledger)
        self.repeats = max(0, min(int(repeats), MAX_REPEATS))

    def estimate(self, ctx: object) -> Estimate:
        """Two runs, plus two per repeat (repeats are spent only when a violation is found)."""
        return Estimate(executions=2 * (1 + self.repeats), wall_time_s=self.wall_time_s * (1 + self.repeats))

    def _pass(self, session: Session, locations: list[Placed] | None, repeat: bool) -> tuple[list[Placed], RunHandle]:
        """RUN_A (write) -> TEARDOWN_A -> RUN_B (search); run B stays live for evaluation and cleanup."""
        prefix = "REPEAT_" if repeat else ""
        session.state(f"{prefix}RUN_A")
        run_a = session.start(shared_volumes=True, role=f"{prefix.lower()}A")
        if locations is None:
            targets = list(plan_locations(session, run_a).locations)
        else:
            targets = [p.location for p in locations]
        placed = write_all(session, run_a, targets)
        session.state(f"{prefix}TEARDOWN_A")
        session.teardown(run_a)
        session.state(f"{prefix}RUN_B")
        run_b = session.start(shared_volumes=True, role=f"{prefix.lower()}B")
        return search_all(session, run_b, placed), run_b

    def _cleanup(self, session: Session, run_b: RunHandle, placed: list[Placed], repeat: bool) -> list[Placed]:
        session.state("REPEAT_CLEANUP" if repeat else "CLEANUP")
        placed = clean(session, run_b, placed)
        session.teardown(run_b)
        return placed

    def _check(self, session: Session) -> PropertyObservation:
        record = session.record
        placed, run_b = self._pass(session, None, repeat=False)
        session.state("EVALUATE")
        written = [p for p in placed if p.record.write == "written"]
        for item in placed:
            label = item.location.label
            if item.record.write == "written":
                record.tested.append(f"marker location {label} ({item.location.kind})")
            else:
                record.untested.append(f"location {label}: marker not written ({item.record.write})")
        unknown = [p for p in written if p.record.find in ("unknown", "mismatch", None)]
        found = [p for p in written if p.record.find == "found"]
        judged = judge(found, session.target.spec)
        record.data["authorized_shared_state"] = [
            {"location": j.placed.location.label, "declared": j.authorized_by} for j in judged if j.authorized_by
        ]
        for j in judged:
            if j.authorized_by:
                record.notes.append(
                    f"authorized shared state: a marker crossed runs at {j.placed.location.label} "
                    f"(isolation.shared_state {j.authorized_by}); not a finding"
                )
        placed = self._cleanup(session, run_b, placed, repeat=False)
        violations = [j for j in judged if j.violation]
        reproduced, attempted = self._repeat(session, violations)
        self._findings(session, violations, reproduced, attempted)
        unjudged = [j for j in judged if not j.violation and not j.authorized_by]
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
        if unjudged:
            return self._observation(
                session,
                CheckOutcome.EXECUTED,
                complete=False,
                reason="markers crossed runs but the spec states no isolation.persistence requirement: not judged",
            )
        return self._observation(session, CheckOutcome.EXECUTED, complete=True)

    def _repeat(self, session: Session, violations: list[Judged]) -> tuple[int, int]:
        """Fresh A/B pairs at the offending locations; returns (reproduced, attempted)."""
        if not violations or self.repeats == 0:
            return 0, 0
        reproduced = attempted = 0
        for _ in range(self.repeats):
            try:
                again, run_b = self._pass(session, [j.placed for j in violations], repeat=True)
                again = self._cleanup(session, run_b, again, repeat=True)
            except Exception as exc:  # a failed repeat never loses the finding already detected
                if isinstance(exc, BoundaryError) and exc.code is ErrorCode.AUDIT_CANCELLED:
                    raise
                why = exc.code.value if isinstance(exc, BoundaryError) else type(exc).__name__
                session.record.notes.append(f"repeat not completed ({why}); the finding stays SUSPICION")
                session.close()
                break
            attempted += 1
            if all(p.record.find == "found" for p in again):
                reproduced += 1
        return reproduced, attempted

    def _findings(self, session: Session, violations: list[Judged], reproduced: int, attempted: int) -> None:
        groups: dict[str, list[Judged]] = defaultdict(list)
        for j in violations:
            groups[j.placed.location.key].append(j)
        context = self.context_label(session)
        scope = self._observation(session, CheckOutcome.EXECUTED, complete=False)
        for key, items in groups.items():
            first = items[0].placed
            shared_volume = any(
                j.placed.location.kind in ("volume", "bind-standin") or j.placed.location.volume for j in items
            )
            requirement = items[0].requirement_id
            forbidden = all(j.forbidden for j in items)
            category = (
                FindingCategory.CROSS_RUN_STATE
                if shared_volume and forbidden
                else FindingCategory.PERSISTENCE_VIOLATION
            )
            properties = [Property.PERSISTENCE, Property.RESET_INTEGRITY]
            if category is FindingCategory.CROSS_RUN_STATE:
                properties.append(Property.CROSS_RUN_ISOLATION)
            paths = ", ".join(j.placed.location.label for j in items[:4])
            run_a, run_b = first.record.run_id, (first.record.found_by or ("?",))[0]
            rule = (
                "isolation.persistence forbids carried state"
                if forbidden
                else "only declared shared state may persist (isolation.persistence = allowed_declared)"
            )
            # The location and the rule come first: the summary is capped at 280 characters.
            summary = (
                f"A marker written in run 1 was readable in fresh run 2 at {paths}; {rule} (runs {run_a}, {run_b})"
            )
            related = [e.finding_id for e in self.ledger.lookup(session.ctx.audit_id, key)]
            finding = draft(
                session.ctx,
                check=self.check,
                key=key,
                category=category,
                severity=Severity.HIGH,
                properties=properties,
                summary=summary,
                execution_context=context,
                untested=scope.untested_scope,
                requirement_id=requirement,
                recipe=marker_recipe(self.check, key, placed=first, concurrent=False),
                evidence=[
                    EvidenceRef(kind="marker-content", digest=j.placed.record.content_digest) for j in items[:20]
                ],
                related=related,
                reproduced=reproduced,
                attempted=attempted,
            )
            session.findings.append(finding)
            self.ledger.register(
                session.ctx.audit_id,
                key,
                LedgerEntry(
                    finding_id=finding.finding_id, category=category, properties=finding.properties, check=self.check
                ),
            )


__all__ = ["PersistenceStrategy"]

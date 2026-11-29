"""Aggregation: plan + step results + findings + spec status -> properties, overall, limits, statement.

Every verdict comes from BM-00's pure functions (``derive_property_verdict``, ``derive_overall``,
``may_claim``, ``claim_blockers``, ``scoped_statement``). BM-08 only decides which observations a
step contributes:

* DONE: the strategy's validated observations; a step property it said nothing about is NOT_RUN.
* UNSUPPORTED (including BM-05's offline missing-image ``unsupported_reason``): UNSUPPORTED.
* SKIPPED_BUDGET / SKIPPED_CANCEL: BUDGET_EXHAUSTED / CANCELLED, so the property is NOT_RUN.
* FAILED: an executed check with incomplete evidence (INCONCLUSIVE). If another observation of
  the property lacks an independent oracle (which BM-00 would turn into UNKNOWN), the failed step
  is reported NOT_RUN instead, so a property with failed work is always NOT_RUN, INCONCLUSIVE or
  UNSUPPORTED (AUDIT-NEVERPASS-001), never PASS and never a plain UNKNOWN that hides the failure.
* Unplanned properties: UNSUPPORTED or NOT_RUN with the planner's reason as the check name.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from ontral_boundary.contracts.enums import (
    AuditMode,
    AuditStatus,
    CheckOutcome,
    EvidenceLevel,
    OracleAvailability,
    Property,
    Severity,
    SpecStatus,
    Verdict,
)
from ontral_boundary.contracts.records import (
    Finding,
    FindingCounts,
    Limits,
    NextAction,
    Overall,
    PropertyObservation,
    PropertyResult,
)
from ontral_boundary.contracts.verdicts import (
    derive_overall,
    derive_property_verdict,
    may_claim,
    neutralize,
    scoped_statement,
)

from .planner import BACKEND_UNAVAILABLE, AuditPlan
from .runner import StepResult, StepState

SEVERITY_RANK: Final = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3}
LEVEL_RANK: Final = {
    EvidenceLevel.CONFIRMED: 0,
    EvidenceLevel.REPRODUCED: 1,
    EvidenceLevel.SUSPICION: 2,
    EvidenceLevel.INCONCLUSIVE: 3,
    EvidenceLevel.NOT_REPRODUCED: 4,
    EvidenceLevel.UNSUPPORTED: 5,
    EvidenceLevel.OBSERVATION: 6,
}
UNCONFIRMED: Final = frozenset({EvidenceLevel.SUSPICION, EvidenceLevel.REPRODUCED})
SETTLED_EVENTS: Final = frozenset({"CONFIRMATION_INCONCLUSIVE", "CONFIRMATION_UNSUPPORTED"})
"""History events after which re-running the same confirmation is not offered as a next action: the
finding keeps SUSPICION or REPRODUCED (OCR-BM11-2) only because the confirmation was blocked."""
MAX_LIMIT_ITEMS: Final = 100


@dataclass(frozen=True, slots=True)
class SpecView:
    """What the aggregation needs from BM-03: ID, status, statement and next actions."""

    spec_id: str | None
    status: SpecStatus
    statement: str | None = None
    next_actions: tuple[NextAction, ...] = ()
    approval_record_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class AggregateResult:
    properties: tuple[PropertyResult, ...]
    counts: FindingCounts
    overall: Overall
    limits: Limits
    next_actions: tuple[NextAction, ...]


def finding_order(finding: Finding) -> tuple[int, int, str]:
    """Sort key: severity first (CRITICAL first), then evidence level (CONFIRMED first), then ID."""
    return (SEVERITY_RANK[finding.severity], LEVEL_RANK[finding.evidence_level], finding.finding_id)


def _obs(prop: Property, check: str, outcome: CheckOutcome, reason: str | None = None) -> PropertyObservation:
    return PropertyObservation(
        property=prop,
        check=check[:64],
        outcome=outcome,
        evidence_complete=False,
        oracle=OracleAvailability.NOT_APPLICABLE,
        controls_passed=None,
        reason=reason[:280] if reason else None,
        untested_scope=(f"{check[:200]} ({outcome.value})",) if outcome is not CheckOutcome.EXECUTED else (),
    )


def step_observations(result: StepResult) -> list[PropertyObservation]:
    """Observations one step contributes (see the module docstring); FAILED steps excluded."""
    step = result.step
    if result.state is StepState.DONE and result.output is not None:
        seen = {o.property for o in result.output.property_observations}
        extra = [
            _obs(p, f"{step.strategy}: no observation", CheckOutcome.NOT_RUN, "the strategy reported nothing")
            for p in step.properties
            if p not in seen
        ]
        return [*result.output.property_observations, *extra]
    if result.state is StepState.UNSUPPORTED:
        why = result.reason or "unsupported"
        return [_obs(p, why, CheckOutcome.UNSUPPORTED, why) for p in step.properties]
    if result.state is StepState.SKIPPED_BUDGET:
        return [
            _obs(p, step.strategy, CheckOutcome.BUDGET_EXHAUSTED, result.reason or "BUDGET_EXHAUSTED")
            for p in step.properties
        ]
    if result.state in (StepState.SKIPPED_CANCEL, StepState.PENDING, StepState.RUNNING):
        return [_obs(p, step.strategy, CheckOutcome.CANCELLED, result.reason or "CANCELLED") for p in step.properties]
    return []


def _failed_observation(result: StepResult, prop: Property, *, as_not_run: bool) -> PropertyObservation:
    why = f"step FAILED: {result.reason or 'error'}"
    if result.correlation_id:
        why += f" (correlation {result.correlation_id})"
    if as_not_run:
        return _obs(prop, f"{result.step.strategy} (FAILED)", CheckOutcome.NOT_RUN, why)
    return PropertyObservation(
        property=prop,
        check=f"{result.step.strategy} (FAILED)"[:64],
        outcome=CheckOutcome.EXECUTED,
        evidence_complete=False,
        oracle=OracleAvailability.AVAILABLE,
        controls_passed=None,
        reason=why[:280],
        untested_scope=(f"{result.step.strategy}: {why}"[:280],),
    )


def property_results(
    plan: AuditPlan, steps: Sequence[StepResult], findings: Sequence[Finding]
) -> tuple[PropertyResult, ...]:
    """In-scope property verdicts through ``derive_property_verdict`` (plan order)."""
    out: list[PropertyResult] = []
    for prop in plan.properties:
        observations = [o for r in steps for o in step_observations(r) if o.property is prop]
        observations += [
            _obs(prop, u.reason, CheckOutcome(u.verdict.value), u.reason) for u in plan.unplanned if u.property is prop
        ]
        failed = [r for r in steps if r.state is StepState.FAILED and prop in r.step.properties]
        result = derive_property_verdict(
            prop, [*observations, *(_failed_observation(r, prop, as_not_run=False) for r in failed)], findings
        )
        if failed and result.verdict is Verdict.UNKNOWN:
            result = derive_property_verdict(
                prop, [*observations, *(_failed_observation(r, prop, as_not_run=True) for r in failed)], findings
            )
        out.append(result)
    return tuple(out)


def _cap_items(items: Sequence[str]) -> tuple[str, ...]:
    unique: list[str] = []
    for item in items:
        clean = neutralize(item[:280])
        if clean not in unique:
            unique.append(clean)
    return tuple(unique[:MAX_LIMIT_ITEMS])


def next_actions(
    *,
    audit_id: str,
    status: AuditStatus,
    spec: SpecView,
    findings: Sequence[Finding],
    backend_available: bool,
) -> tuple[NextAction, ...]:
    """At most five next actions, most important first."""
    actions: list[NextAction] = []
    if spec.status is not SpecStatus.APPROVED:
        if spec.next_actions:
            actions.extend(spec.next_actions[:2])
        elif spec.spec_id is None:
            actions.append(
                NextAction(tool="boundary_spec_draft", why="no BoundarySpec: draft one and have a human approve it")
            )
        else:
            actions.append(
                NextAction(
                    tool="boundary_spec_approve",
                    arguments={"spec_id": spec.spec_id},
                    why="the spec is not approved; findings cannot be confirmed and nothing can be claimed",
                    requires_user=True,
                )
            )
    pending = sorted(
        (
            f
            for f in findings
            if f.evidence_level in UNCONFIRMED and not any(e.event in SETTLED_EVENTS for e in f.history)
        ),
        key=finding_order,
    )
    actions.extend(
        NextAction(
            tool="boundary_confirm",
            arguments={"finding_id": finding.finding_id},
            why=f"confirm this {finding.evidence_level.value} finding with fresh reproductions",
        )
        for finding in pending[:2]
    )
    if not backend_available:
        actions.append(
            NextAction(
                tool="cli",
                arguments={"command": "boundary doctor"},
                why=f"{BACKEND_UNAVAILABLE}: runtime checks were UNSUPPORTED",
            )
        )
    if status in (AuditStatus.INCOMPLETE, AuditStatus.CANCELLED, AuditStatus.FAILED):
        actions.append(NextAction(tool="boundary_audit", why=f"the audit ended {status.value}; start a new one"))
    elif status is AuditStatus.COMPLETED:
        actions.append(
            NextAction(tool="boundary_evidence", arguments={"audit_id": audit_id}, why="write the evidence packet")
        )
    return tuple(actions[:5])


def aggregate(
    plan: AuditPlan,
    steps: Sequence[StepResult],
    findings: Sequence[Finding],
    spec: SpecView,
    *,
    audit_status: AuditStatus,
    environment_id: str,
    backend_name: str | None,
    backend_available: bool,
    mode: AuditMode | None = None,
) -> AggregateResult:
    """Properties, counts, overall verdict, limits and next actions for a terminal audit."""
    mode = mode or plan.mode
    results = property_results(plan, steps, findings)
    overall_verdict = derive_overall(results, audit_status)
    tested = [s for r in results for s in r.tested_scope]
    untested = [s for r in results for s in r.untested_scope]
    unsupported = [f"{u.property.value}: {u.reason}" for u in plan.unplanned if u.verdict is Verdict.UNSUPPORTED]
    unsupported += [
        f"{r.step.step_id}: {r.reason}" for r in steps if r.state is StepState.UNSUPPORTED and r.reason is not None
    ]
    statement = scoped_statement(
        spec_id=spec.spec_id,
        spec_status=spec.status,
        environment_id=environment_id,
        mode=mode,
        backend=backend_name or "no execution backend",
        results=results,
        untested=untested,
        audit_status=audit_status,
    )
    claim = may_claim(spec.status, audit_status, mode, results)
    limits_statement = statement
    if spec.status is not SpecStatus.APPROVED:
        spec_note = spec.statement or (
            "No BoundarySpec is in force: requirements are unapproved and nothing can be claimed."
            if spec.spec_id is None
            else f"Spec {spec.spec_id} is {spec.status.value}: requirements are unapproved and nothing can be claimed."
        )
        limits_statement = neutralize(f"{statement} {spec_note}")[:2000]
    counts = FindingCounts(
        confirmed=sum(f.evidence_level is EvidenceLevel.CONFIRMED for f in findings),
        suspected=sum(f.evidence_level in UNCONFIRMED for f in findings),
        unknown_properties=sum(r.verdict not in (Verdict.PASS, Verdict.FAIL) for r in results),
    )
    limits = Limits(
        tested=_cap_items(tested),
        untested=_cap_items(untested),
        unsupported=_cap_items(unsupported),
        may_claim=claim,
        statement=limits_statement,
    )
    actions = next_actions(
        audit_id=plan.audit_id,
        status=audit_status,
        spec=spec,
        findings=findings,
        backend_available=backend_available,
    )
    return AggregateResult(
        properties=results,
        counts=counts,
        overall=Overall(verdict=overall_verdict, statement=statement),
        limits=limits,
        next_actions=actions,
    )


__all__ = [
    "LEVEL_RANK",
    "SEVERITY_RANK",
    "AggregateResult",
    "SpecView",
    "aggregate",
    "finding_order",
    "next_actions",
    "property_results",
    "step_observations",
]

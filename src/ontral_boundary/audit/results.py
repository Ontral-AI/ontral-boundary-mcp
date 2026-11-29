"""Result shaping: the concise ``AuditResult`` and the full audit record behind the resources.

The concise result lists at most 20 findings (severity first, then evidence level), summaries of
at most 280 characters, full counts, at most five next actions and resource URIs for the full
findings list, the plan and the timeline; its serialized size stays under 24 KB (findings are
dropped from the tail until it fits). The full :class:`AuditRecord` (plan, step outcomes, the
complete reproducibility subject, consumption, ledger totals, confirmation hand-offs and every
finding ID) is written once, at the terminal state, as a retained BM-02 artifact.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Final

from pydantic import BaseModel, ConfigDict, Field

from ontral_boundary.contracts.enums import AuditKind, AuditMode, AuditStatus
from ontral_boundary.contracts.records import (
    AuditProfile,
    AuditResult,
    Consumption,
    Finding,
    FindingSummary,
    Limits,
    NextAction,
    Subject,
    SubjectSummary,
)
from ontral_boundary.contracts.verdicts import neutralize

from .aggregate import AggregateResult, finding_order
from .planner import AuditPlan

MAX_FINDINGS: Final = 20
MAX_RESULT_BYTES: Final = 24 * 1024
MAX_SUMMARY_CHARS: Final = 280
POLL_MIN_MS: Final = 2000
POLL_MAX_MS: Final = 10000


def resources(audit_id: str) -> tuple[str, ...]:
    """Resource URIs of an audit: record, full findings list, plan and timeline."""
    return (
        f"boundary://audit/{audit_id}",
        f"boundary://audit/{audit_id}/findings",
        f"boundary://audit/{audit_id}/plan",
        f"boundary://audit/{audit_id}/timeline",
    )


def poll_hint(polls: int) -> int:
    """Poll interval hint growing from 2 s by 1.5x per poll, capped at 10 s."""
    value = POLL_MIN_MS * (1.5 ** max(0, polls))
    return int(min(POLL_MAX_MS, max(POLL_MIN_MS, value)))


def summarize(finding: Finding) -> FindingSummary:
    """The concise view of one finding (summary neutralized and capped at 280 characters)."""
    reps = finding.reproductions
    return FindingSummary(
        finding_id=finding.finding_id,
        category=finding.category,
        severity=finding.severity,
        evidence_level=finding.evidence_level,
        requirement_id=finding.requirement_id,
        summary=neutralize(finding.summary)[:MAX_SUMMARY_CHARS],
        observed_reward=finding.observed_reward,
        independent_outcome=finding.independent_outcome,
        reproductions=f"{reps.reproduced}/{reps.attempted}" if reps is not None else None,
    )


def running_result(
    *,
    audit_id: str,
    status: AuditStatus,
    subject: SubjectSummary,
    profile: AuditProfile,
    poll_after_ms: int,
    consumption: Consumption | None = None,
    kind: AuditKind = AuditKind.AUDIT,
) -> AuditResult:
    """A non-terminal result: no verdicts, nothing claimable, a poll hint and the status next action."""
    return AuditResult(
        audit_id=audit_id,
        kind=kind,
        status=status,
        subject=subject,
        profile=profile,
        consumption=consumption,
        limits=Limits(
            tested=(),
            untested=("audit still running",),
            may_claim=False,
            statement="The audit is still running; nothing can be claimed until it ends.",
        ),
        poll_after_ms=poll_after_ms,
        next_actions=(
            NextAction(
                tool="boundary_status",
                arguments={"audit_id": audit_id, "wait_s": 25},
                why="poll the audit; waiting never cancels it",
            ),
        ),
        resources=resources(audit_id),
    )


def terminal_result(
    *,
    audit_id: str,
    status: AuditStatus,
    subject: SubjectSummary,
    profile: AuditProfile,
    aggregate: AggregateResult,
    findings: Sequence[Finding],
    consumption: Consumption,
    kind: AuditKind = AuditKind.AUDIT,
) -> AuditResult:
    """The concise terminal result, kept within 20 findings and 24 KB serialized."""
    ordered = sorted(findings, key=finding_order)
    keep = min(MAX_FINDINGS, len(ordered))
    while True:
        result = AuditResult(
            audit_id=audit_id,
            kind=kind,
            status=status,
            subject=subject,
            profile=profile,
            properties=aggregate.properties,
            findings=tuple(summarize(f) for f in ordered[:keep]),
            counts=aggregate.counts,
            overall=aggregate.overall,
            consumption=consumption,
            limits=aggregate.limits,
            next_actions=aggregate.next_actions,
            resources=resources(audit_id),
        )
        if keep == 0 or result_size(result) < MAX_RESULT_BYTES:
            return result
        keep -= 1


def result_size(result: AuditResult) -> int:
    """Bytes of the result as a tool payload (compact JSON)."""
    return len(json.dumps(result.model_dump(mode="json"), separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


class StepOutcome(BaseModel):
    """How one step ended, as kept in the full record."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    step_id: str
    state: str
    reason: str | None = None
    correlation_id: str | None = None
    executions: int = 0
    findings: int = 0
    observations: int = 0


class ConfirmationHandoff(BaseModel):
    """One hand-off to the confirmer; ``reason`` says why it ended without an outcome (BUDGET_EXHAUSTED)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    finding_id: str
    severity: str
    level_before: str
    level_after: str
    outcome: str | None = None
    confirmation_id: str | None = None
    reason: str | None = None


class AuditRecord(BaseModel):
    """The full audit record (``boundary://audit/{audit_id}``): everything needed to reproduce it."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: str = "boundary.bm08.audit_record.v1"
    audit_id: str
    kind: AuditKind
    mode: AuditMode
    status: AuditStatus
    terminal_reason: str | None = None
    request_digest: str
    subject: Subject
    plan: AuditPlan
    steps: tuple[StepOutcome, ...]
    consumption: Consumption
    ledger: dict[str, int] = Field(default_factory=dict)
    confirmations: tuple[ConfirmationHandoff, ...] = ()
    finding_ids: tuple[str, ...] = ()
    timeline: str


__all__ = [
    "MAX_FINDINGS",
    "MAX_RESULT_BYTES",
    "AuditRecord",
    "ConfirmationHandoff",
    "StepOutcome",
    "poll_hint",
    "resources",
    "result_size",
    "running_result",
    "summarize",
    "terminal_result",
]

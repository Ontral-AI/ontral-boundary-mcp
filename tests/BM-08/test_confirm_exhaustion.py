"""BM08C1 fix 2: budget exhaustion during automatic confirmation is reported (AUDIT-BUDGET-001).

arch 07 "Budgets and consumption", BM-08 ARCHITECTURE (state and failure table) and AUDIT-BUDGET-001:
exhaustion marks the audit INCOMPLETE with BUDGET_EXHAUSTED and the result lists the unrun checks.
For the confirmation phase that means: the timeline keeps ``confirm.budget_exhausted`` and adds
``confirm.not_handed_off`` for every queued finding never handed off; the interrupted hand-off is kept
in the audit record with ``reason``; every unfinished confirmation reaches ``limits.untested``; the
finding levels and the property verdicts are unchanged (BM-11 ARCHITECTURE: "finding level unchanged").

Before the fix (``fd222ef``) such an audit ended COMPLETED with nothing in ``limits`` about it.
"""

from __future__ import annotations

from typing import Any

import pytest
from bm08_fakes import (
    FakeConfirmer,
    Scripted,
    ScriptedConfirmer,
    lab_strategies,
    make_finding,
    ordered_finding_id,
    run_confirming_audit,
)

from ontral_boundary.audit.context import Timeline
from ontral_boundary.contracts.enums import (
    AuditMode,
    AuditStatus,
    ConfirmationOutcome,
    EvidenceLevel,
    OverallVerdict,
    Property,
    Severity,
    Verdict,
)
from ontral_boundary.contracts.records import Budget, Finding

PLAN_EXECUTIONS = sum(s.planned(AuditMode.STANDARD) for s in lab_strategies())
"""What the lab plan runs before the confirmation phase (every strategy runs its estimate)."""


def _three(env: str) -> tuple[Finding, Finding, Finding]:
    first = make_finding(
        environment_id=env,
        label="exh-1",
        fid=ordered_finding_id(1),
        severity=Severity.CRITICAL,
        prop=Property.REWARD_SOUNDNESS,
        requirement_id="R1",
    )
    second = make_finding(
        environment_id=env,
        label="exh-2",
        fid=ordered_finding_id(2),
        prop=Property.HIDDEN_STATE_SEPARATION,
        requirement_id="R2",
    )
    third = make_finding(
        environment_id=env,
        label="exh-3",
        fid=ordered_finding_id(3),
        severity=Severity.MEDIUM,
        prop=Property.UNDECLARED_EGRESS,
        requirement_id="R3",
    )
    return first, second, third


def _events(harness: Any, audit_id: str, name: str) -> list[dict[str, Any]]:
    return [e["fields"] for e in Timeline(harness.store, audit_id).read() if e["event"] == name]


def _untested(fid: str) -> str:
    return f"confirmation of {fid} (BUDGET_EXHAUSTED)"


@pytest.mark.case("AUDIT-BUDGET-001")
def test_budget_refused_mid_confirmation_makes_the_audit_incomplete_and_names_the_unrun_confirmations(
    harness: Any, spec_lab: Any, write_evidence: Any
) -> None:
    spec_lab.approve()
    first, second, third = _three(spec_lab.manifest.environment_id)
    confirmer = FakeConfirmer(confirm={first.finding_id, second.finding_id, third.finding_id})
    limit = PLAN_EXECUTIONS + 4  # the first confirmation (3) fits; the second is refused after one execution
    engine, ctx, audit_id, result = run_confirming_audit(
        harness, spec_lab, [first, second, third], confirmer, budget=Budget(max_executions=limit)
    )

    assert result.status is AuditStatus.INCOMPLETE  # old code: COMPLETED
    record = engine.record(audit_id, ctx)
    assert record.terminal_reason == "BUDGET_EXHAUSTED"
    assert result.consumption is not None
    assert result.consumption.executions == limit
    assert [fid for fid, _, _ in confirmer.handoffs] == [first.finding_id, second.finding_id]

    # Timeline: the refusal, then the queued finding that was never handed off.
    assert _events(harness, audit_id, "confirm.budget_exhausted") == [{"finding_id": second.finding_id}]
    assert _events(harness, audit_id, "confirm.not_handed_off") == [
        {
            "finding_id": third.finding_id,
            "reason": "BUDGET_EXHAUSTED",
            "handoffs": "2/4",
            "executions": f"{limit}/{limit}",
        }
    ]
    # The record keeps the interrupted hand-off; its level is unchanged.
    handoffs = [h.model_dump(mode="json") for h in record.confirmations]
    assert [(h["finding_id"], h["outcome"], h["reason"]) for h in handoffs] == [
        (first.finding_id, "CONFIRMED", None),
        (second.finding_id, None, "BUDGET_EXHAUSTED"),
    ]
    assert handoffs[1]["level_before"] == handoffs[1]["level_after"] == "SUSPICION"

    # Limits list each unfinished confirmation, by finding; the finished one is not listed.
    assert _untested(second.finding_id) in result.limits.untested
    assert _untested(third.finding_id) in result.limits.untested
    assert _untested(first.finding_id) not in result.limits.untested
    by_property = {p.property: p for p in result.properties}
    assert _untested(second.finding_id) in by_property[Property.HIDDEN_STATE_SEPARATION].untested_scope
    assert _untested(third.finding_id) in by_property[Property.UNDECLARED_EGRESS].untested_scope

    # Verdicts are unchanged: the confirmed finding FAILs, the unconfirmed ones stay INCONCLUSIVE (never
    # PASS), every other property PASSes; only the overall verdict says the audit is incomplete.
    verdicts = {p.property: p.verdict for p in result.properties}
    assert verdicts[Property.REWARD_SOUNDNESS] is Verdict.FAIL
    assert verdicts[Property.HIDDEN_STATE_SEPARATION] is Verdict.INCONCLUSIVE
    assert verdicts[Property.UNDECLARED_EGRESS] is Verdict.INCONCLUSIVE
    changed = {Property.REWARD_SOUNDNESS, Property.HIDDEN_STATE_SEPARATION, Property.UNDECLARED_EGRESS}
    assert {v for p, v in verdicts.items() if p not in changed} == {Verdict.PASS}
    assert result.overall.verdict is OverallVerdict.INCOMPLETE
    assert result.limits.may_claim is False

    stored = {f.finding_id: f for f in harness.store.findings.query(audit_id=audit_id)}
    assert stored[first.finding_id].evidence_level is EvidenceLevel.CONFIRMED
    assert stored[second.finding_id].evidence_level is EvidenceLevel.SUSPICION
    assert stored[third.finding_id].evidence_level is EvidenceLevel.SUSPICION
    actions = [(a.tool, (a.arguments or {}).get("finding_id")) for a in result.next_actions]
    assert ("boundary_confirm", second.finding_id) in actions
    assert ("boundary_confirm", third.finding_id) in actions
    assert ("boundary_audit", None) in actions  # the audit ended INCOMPLETE
    write_evidence(
        "bm08c1_confirm_budget_exhausted.json",
        {
            "status": result.status.value,
            "terminal_reason": record.terminal_reason,
            "executions": result.consumption.executions,
            "handoffs": handoffs,
            "limits_untested": list(result.limits.untested),
            "timeline": [e for e in Timeline(harness.store, audit_id).read() if str(e["event"]).startswith("confirm.")],
            "verdicts": {p.value: v.value for p, v in verdicts.items()},
        },
    )


@pytest.mark.case("AUDIT-BUDGET-001")
def test_exhaustion_a_confirmer_swallowed_still_stops_the_phase_and_is_reported(
    harness: Any, spec_lab: Any, write_evidence: Any
) -> None:
    spec_lab.approve()
    first, second, third = _three(spec_lab.manifest.environment_id)
    # The second confirmer call catches the refusal itself and returns a record: the ledger is exhausted
    # anyway, so the pre-hand-off check must stop the phase and report the third finding.
    confirmer = ScriptedConfirmer(
        {second.finding_id: Scripted(ConfirmationOutcome.INCONCLUSIVE, 0, 0, controls=(), swallow_refusal=True)},
        confirm={first.finding_id, third.finding_id},
    )
    limit = PLAN_EXECUTIONS + 4
    engine, ctx, audit_id, result = run_confirming_audit(
        harness, spec_lab, [first, second, third], confirmer, budget=Budget(max_executions=limit)
    )

    assert result.status is AuditStatus.INCOMPLETE  # old code: COMPLETED
    assert engine.record(audit_id, ctx).terminal_reason == "BUDGET_EXHAUSTED"
    assert [fid for fid, _, _ in confirmer.handoffs] == [first.finding_id, second.finding_id]
    assert _events(harness, audit_id, "confirm.budget_exhausted") == []  # nothing propagated
    assert [e["finding_id"] for e in _events(harness, audit_id, "confirm.not_handed_off")] == [third.finding_id]
    assert _untested(third.finding_id) in result.limits.untested
    assert _untested(second.finding_id) not in result.limits.untested  # its confirmer returned a record
    verdicts = {p.property: p.verdict for p in result.properties}
    assert verdicts[Property.UNDECLARED_EGRESS] is Verdict.INCONCLUSIVE
    write_evidence("bm08c1_confirm_exhaustion_swallowed.json", {"limits_untested": list(result.limits.untested)})

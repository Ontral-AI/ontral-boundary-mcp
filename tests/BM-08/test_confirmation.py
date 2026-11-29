"""AUDIT-AUTOCONFIRM-001 and the audit-engine parts of BM-03's SPEC-STALE-001 and SPEC-PARTIAL-001.

The spec cases use the real BM-06 ``InspectionService`` and BM-03 ``SpecService`` on a copy of the
BM-03 Reservation-Lab fixture (read from ``tests/BM-03/fixtures``, never modified).
"""

from __future__ import annotations

from typing import Any

import pytest
from bm08_fakes import LAB_FIXTURE, FakeConfirmer, LabStrategy, clean_observations, fixture_digest, lab_strategies
from bm08_fakes import make_finding as base_finding

from ontral_boundary.audit.context import StrategyContext, Timeline
from ontral_boundary.contracts.engine import AuditRequest
from ontral_boundary.contracts.enums import AuditMode, AuditStatus, EvidenceLevel, Severity, SpecStatus
from ontral_boundary.contracts.ports import StrategyOutput
from ontral_boundary.contracts.records import Finding

LEVELS_AT_MOST_REPRODUCED = {EvidenceLevel.OBSERVATION, EvidenceLevel.SUSPICION, EvidenceLevel.REPRODUCED}


def emitting(findings: list[Finding]) -> Any:
    def behavior(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
        for _ in range(strategy.planned(ctx.mode)):
            with ctx.execution():
                pass
        return StrategyOutput(
            findings=tuple(findings), property_observations=clean_observations(strategy.properties, strategy.name)
        )

    return behavior


def _run(harness: Any, spec_lab: Any, findings: list[Finding], confirmer: FakeConfirmer, **kw: Any) -> Any:
    engine = harness.engine(
        strategies=lab_strategies(**{"reward_integrity": emitting(findings)}),
        specs=spec_lab.specs,
        confirmer=confirmer,
        verifier=spec_lab.verifier(),
        **kw,
    )
    ctx = harness.ctx()
    request = AuditRequest(
        environment_id=spec_lab.manifest.environment_id, spec_id=spec_lab.spec_id, mode=AuditMode.STANDARD
    )
    handle = engine.start(request, ctx)
    assert engine.join(handle.audit_id, 60)
    return engine, ctx, handle.audit_id, engine.status(handle.audit_id, ctx)


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
def test_standard_mode_confirms_within_the_confirmation_budget(
    harness: Any, spec_lab: Any, write_evidence: Any
) -> None:
    spec_lab.approve()  # every requirement approved: all six are eligible
    env = spec_lab.manifest.environment_id
    plan = [
        ("low-1", Severity.LOW, "R1"),
        ("crit", Severity.CRITICAL, "R2"),
        ("med", Severity.MEDIUM, "R3"),
        ("high-1", Severity.HIGH, "R1"),
        ("low-2", Severity.LOW, "R2"),
        ("high-2", Severity.HIGH, "R3"),
    ]
    findings = [base_finding(environment_id=env, label=lbl, severity=sev, requirement_id=rid) for lbl, sev, rid in plan]
    ids = {label: f.finding_id for (label, _, _), f in zip(plan, findings, strict=True)}
    confirmer = FakeConfirmer(confirm={ids["crit"], ids["high-2"]})
    _engine, _ctx, audit_id, result = _run(harness, spec_lab, findings, confirmer)
    assert result.status is AuditStatus.COMPLETED
    handed = [fid for fid, _, _ in confirmer.handoffs]
    assert len(handed) == 4  # at most four findings go to the confirmer
    severities = [sev for _, sev, _ in confirmer.handoffs]
    assert severities[0] == "CRITICAL"
    assert set(severities[1:3]) == {"HIGH"}
    assert severities[3] == "MEDIUM"
    assert all(reps == 3 for _, _, reps in confirmer.handoffs)  # 3 fresh reproductions per finding
    stored = {f.finding_id: f for f in harness.store.findings.query(audit_id=audit_id)}
    assert stored[ids["crit"]].evidence_level is EvidenceLevel.CONFIRMED
    assert stored[ids["high-2"]].evidence_level is EvidenceLevel.CONFIRMED
    assert stored[ids["high-1"]].evidence_level is EvidenceLevel.NOT_REPRODUCED
    assert stored[ids["med"]].evidence_level is EvidenceLevel.NOT_REPRODUCED
    for label in ("low-1", "low-2"):  # beyond the confirmation budget: unchanged, with a next action
        assert stored[ids[label]].evidence_level is EvidenceLevel.SUSPICION
    confirm_actions = {
        a.arguments.get("finding_id") for a in result.next_actions if a.tool == "boundary_confirm" and a.arguments
    }
    assert confirm_actions == {ids["low-1"], ids["low-2"]}
    events = harness.store.findings.events(ids["crit"])
    assert [e.event for e in events][-1] == "CONFIRMATION_CONFIRMED"  # levels move only through the confirmer
    timeline = Timeline(harness.store, audit_id).read()
    handoffs = [e["fields"]["finding_id"] for e in timeline if e["event"] == "confirm.handoff"]
    assert handoffs == handed
    write_evidence(
        "audit_autoconfirm_001.json",
        {
            "handoffs": confirmer.handoffs,
            "levels": {k: stored[v].evidence_level.value for k, v in ids.items()},
            "finding_events": {
                k: [e.model_dump(mode="json") for e in harness.store.findings.events(v)] for k, v in ids.items()
            },
            "fixture_digest": fixture_digest(LAB_FIXTURE),
        },
    )


@pytest.mark.case("SPEC-STALE-001")
def test_stale_approval_caps_findings_and_asks_for_reapproval(harness: Any, spec_lab: Any, write_evidence: Any) -> None:
    spec_lab.approve()
    assert spec_lab.specs.status(spec_lab.spec_id, spec_lab.manifest) is SpecStatus.APPROVED
    old_env = spec_lab.manifest.environment_id
    instruction = spec_lab.path / "instruction.md"
    spec_lab.write("instruction.md", instruction.read_text(encoding="utf-8") + "\nAlso keep the audit log.\n")
    spec_lab.manifest = spec_lab.inspect()  # re-inspection reaches approval handling (a new environment ID)
    assert spec_lab.manifest.environment_id != old_env
    env = spec_lab.manifest.environment_id
    findings = [
        base_finding(environment_id=env, label="stale-r1", level=EvidenceLevel.REPRODUCED, requirement_id="R1"),
        base_finding(environment_id=env, label="stale-r2", severity=Severity.CRITICAL, requirement_id="R2"),
    ]
    confirmer = FakeConfirmer(confirm={f.finding_id for f in findings})  # would confirm anything it is given
    _engine, _ctx, audit_id, result = _run(harness, spec_lab, findings, confirmer)
    assert result.subject.spec_status is SpecStatus.STALE
    assert confirmer.handoffs == []  # nothing is eligible for CONFIRMED under a stale approval
    stored = harness.store.findings.query(audit_id=audit_id)
    assert stored
    assert {f.evidence_level for f in stored} <= LEVELS_AT_MOST_REPRODUCED
    assert all(f.requirement_approved is False for f in stored)
    assert result.limits.may_claim is False
    reapprove = [a for a in result.next_actions if a.tool == "boundary_spec_approve"]
    assert reapprove
    assert reapprove[0].requires_user
    write_evidence(
        "spec_stale_001_audit.json",
        {
            "spec_id": spec_lab.spec_id,
            "environment_before": old_env,
            "environment_after": env,
            "result": result.model_dump(mode="json"),
            "approval_records": [repr(r) for r in spec_lab.specs.records(spec_lab.spec_id)],
            "fixture_digest": fixture_digest(LAB_FIXTURE),
        },
    )


@pytest.mark.case("SPEC-PARTIAL-001")
def test_partial_approval_confirms_approved_requirements_only(harness: Any, spec_lab: Any, write_evidence: Any) -> None:
    outcome = spec_lab.approve(("R1", "R2"))
    assert spec_lab.specs.status(spec_lab.spec_id, spec_lab.manifest) is SpecStatus.PARTIALLY_APPROVED
    env = spec_lab.manifest.environment_id
    findings = [
        base_finding(environment_id=env, label=f"partial-{rid}", severity=Severity.HIGH, requirement_id=rid)
        for rid in ("R1", "R2", "R3")
    ]
    ids = {f.requirement_id: f.finding_id for f in findings}
    confirmer = FakeConfirmer(confirm=set(ids.values()))
    engine, ctx, audit_id, result = _run(harness, spec_lab, findings, confirmer)
    assert result.subject.spec_status is SpecStatus.PARTIALLY_APPROVED
    stored = {f.requirement_id: f for f in harness.store.findings.query(audit_id=audit_id)}
    assert stored["R1"].evidence_level is EvidenceLevel.CONFIRMED
    assert stored["R2"].evidence_level is EvidenceLevel.CONFIRMED
    assert stored["R3"].evidence_level in LEVELS_AT_MOST_REPRODUCED  # capped: never handed to the confirmer
    assert ids["R3"] not in {fid for fid, _, _ in confirmer.handoffs}
    assert "R3" in result.limits.statement
    assert "not approved" in result.limits.statement
    assert result.limits.may_claim is False
    record = engine.record(audit_id, ctx)
    assert outcome.record.record_id in record.subject.approval_record_ids
    write_evidence(
        "spec_partial_001_audit.json",
        {
            "spec_id": spec_lab.spec_id,
            "approval_records": [
                {
                    "record_id": r.record_id,
                    "kind": r.kind,
                    "requirement_ids": list(r.requirement_ids),
                    "channel": r.channel.value,
                    "binding_digest": r.binding_digest,
                }
                for r in spec_lab.specs.records(spec_lab.spec_id)
            ],
            "result": result.model_dump(mode="json"),
            "levels": {rid: f.evidence_level.value for rid, f in stored.items()},
            "fixture_digest": fixture_digest(LAB_FIXTURE),
        },
    )

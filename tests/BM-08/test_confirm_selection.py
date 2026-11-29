"""BM08C1 fix 1: one automatic confirmation per related root cause (AUDIT-AUTOCONFIRM-001).

Eligible findings linked by ``related_findings`` (in either direction, eligible findings only) form one
group. The group's representative (severity first, then most properties, level, finding ID) is handed
off, plus any member mapping a property no queued member maps; after a hand-off that does not end
CONFIRMED, the next member covering the uncovered properties is handed off. Every eligible finding
left out gets a ``confirm.deferred`` timeline event naming the finding that represents it.

Each test here fails on the code before the fix (``fd222ef``), which hands off the first four eligible
findings in ``finding_order`` regardless of ``related_findings``.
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
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from ontral_boundary.audit.aggregate import SEVERITY_RANK, finding_order
from ontral_boundary.audit.context import Timeline
from ontral_boundary.audit.selection import ConfirmationQueue
from ontral_boundary.contracts.enums import (
    AuditMode,
    AuditStatus,
    ConfirmationOutcome,
    EvidenceLevel,
    FindingCategory,
    IndependentOutcome,
    Property,
    Severity,
    Verdict,
)
from ontral_boundary.contracts.records import Budget, Finding

P, R, C = Property.PERSISTENCE, Property.RESET_INTEGRITY, Property.CROSS_RUN_ISOLATION
PLAN_EXECUTIONS = sum(s.planned(AuditMode.STANDARD) for s in lab_strategies())
D3 = (P, R, C)


def _finding(env: str, rank: int, props: tuple[Property, ...], **kw: Any) -> Finding:
    kw.setdefault("category", FindingCategory.CROSS_RUN_STATE)
    kw.setdefault("requirement_id", "R2")
    return make_finding(environment_id=env, label=f"sel-{rank}", fid=ordered_finding_id(rank), properties=props, **kw)


def _d3_pair(env: str, link: str) -> tuple[Finding, Finding]:
    """DEMO-001's D3: the persistence finding maps three properties, the crossrun finding one of them.

    The crossrun finding sorts first by ID (as fnd_6NSP did before fnd_7PA2 in run D1), so the old
    selection hands it off first and then the persistence finding too.
    """
    crossrun_id, persistence_id = ordered_finding_id(1), ordered_finding_id(2)
    persistence = _finding(env, 2, D3, related=(crossrun_id,) if link in ("earlier_to_later", "both") else ())
    crossrun = _finding(env, 1, (C,), related=(persistence_id,) if link in ("later_to_earlier", "both") else ())
    return persistence, crossrun


def _events(harness: Any, audit_id: str, name: str) -> list[dict[str, Any]]:
    return [e["fields"] for e in Timeline(harness.store, audit_id).read() if e["event"] == name]


def _verdicts(result: Any) -> dict[Property, Verdict]:
    return {p.property: p.verdict for p in result.properties}


def _levels(harness: Any, audit_id: str) -> dict[str, EvidenceLevel]:
    return {f.finding_id: f.evidence_level for f in harness.store.findings.query(audit_id=audit_id)}


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
@pytest.mark.parametrize("link", ["later_to_earlier", "earlier_to_later", "both"])
def test_related_findings_are_confirmed_once_through_their_representative(
    harness: Any, spec_lab: Any, write_evidence: Any, link: str
) -> None:
    spec_lab.approve()
    persistence, crossrun = _d3_pair(spec_lab.manifest.environment_id, link)
    confirmer = FakeConfirmer(confirm={persistence.finding_id, crossrun.finding_id})  # would confirm both
    engine, ctx, audit_id, result = run_confirming_audit(harness, spec_lab, [persistence, crossrun], confirmer)

    assert result.status is AuditStatus.COMPLETED
    assert [fid for fid, _, _ in confirmer.handoffs] == [persistence.finding_id]  # old code: both
    levels = _levels(harness, audit_id)
    assert levels[persistence.finding_id] is EvidenceLevel.CONFIRMED
    assert levels[crossrun.finding_id] is EvidenceLevel.SUSPICION  # untouched: only the confirmer moves levels
    assert harness.store.findings.events(crossrun.finding_id)[-1].event == "DETECTED"
    verdicts = _verdicts(result)
    assert {verdicts[p] for p in D3} == {Verdict.FAIL}  # all three fail through the representative
    assert {v for p, v in verdicts.items() if p not in D3} == {Verdict.PASS}
    assert (result.counts.confirmed, result.counts.suspected) == (1, 1)
    deferred = _events(harness, audit_id, "confirm.deferred")
    assert deferred == [
        {
            "finding_id": crossrun.finding_id,
            "represented_by": persistence.finding_id,
            "reason": f"same root cause (related_findings); properties covered by CONFIRMED {persistence.finding_id}",
        }
    ]
    assert [e["finding_id"] for e in _events(harness, audit_id, "confirm.handoff")] == [persistence.finding_id]
    confirm_actions = [a.arguments for a in result.next_actions if a.tool == "boundary_confirm"]
    assert confirm_actions == [{"finding_id": crossrun.finding_id}]  # the deferred finding keeps its action
    record = engine.record(audit_id, ctx)
    assert [h.finding_id for h in record.confirmations] == [persistence.finding_id]
    write_evidence(
        f"bm08c1_selection_d3_{link}.json",
        {
            "handoffs": confirmer.handoffs,
            "deferred": deferred,
            "verdicts": {p.value: v.value for p, v in verdicts.items()},
        },
    )


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
@pytest.mark.parametrize(
    ("label", "script"),
    [
        ("not_reproduced", None),
        (
            "reproduced_but_blocked",
            Scripted(
                ConfirmationOutcome.INCONCLUSIVE,
                3,
                3,
                requirement_check=IndependentOutcome.NO_INDEPENDENT_ORACLE,
            ),
        ),
        ("confirmer_error", Scripted(ConfirmationOutcome.NOT_REPRODUCED, 3, 0, raises=True)),
    ],
)
def test_a_representative_that_does_not_confirm_falls_back_to_the_next_member(
    harness: Any, spec_lab: Any, write_evidence: Any, label: str, script: Scripted | None
) -> None:
    spec_lab.approve()
    persistence, crossrun = _d3_pair(spec_lab.manifest.environment_id, "later_to_earlier")
    scripts = {persistence.finding_id: script} if script is not None else {}
    confirmer = ScriptedConfirmer(scripts, confirm={crossrun.finding_id})
    _engine, _ctx, audit_id, result = run_confirming_audit(harness, spec_lab, [persistence, crossrun], confirmer)

    assert result.status is AuditStatus.COMPLETED
    # The representative first; then the member covering the property it left uncovered (old: crossrun first).
    assert [fid for fid, _, _ in confirmer.handoffs] == [persistence.finding_id, crossrun.finding_id]
    assert _levels(harness, audit_id)[crossrun.finding_id] is EvidenceLevel.CONFIRMED
    assert _levels(harness, audit_id)[persistence.finding_id] is not EvidenceLevel.CONFIRMED
    verdicts = _verdicts(result)
    assert verdicts[C] is Verdict.FAIL  # detection is never worse than handing off both
    assert verdicts[P] is Verdict.INCONCLUSIVE
    assert verdicts[R] is Verdict.INCONCLUSIVE
    assert _events(harness, audit_id, "confirm.deferred") == []
    write_evidence(f"bm08c1_selection_fallback_{label}.json", {"handoffs": confirmer.handoffs})


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
def test_groups_still_respect_the_cap_of_four_and_independent_findings_keep_their_place(
    harness: Any, spec_lab: Any, write_evidence: Any
) -> None:
    spec_lab.approve()
    env = spec_lab.manifest.environment_id
    rep = _finding(env, 3, D3)
    member = _finding(env, 1, (C,), related=(rep.finding_id,))
    critical = _finding(env, 10, (Property.REWARD_SOUNDNESS,), severity=Severity.CRITICAL, requirement_id="R1")
    high = _finding(env, 5, (Property.HIDDEN_STATE_SEPARATION,), requirement_id="R3")
    medium = _finding(env, 11, (Property.UNDECLARED_EGRESS,), severity=Severity.MEDIUM, requirement_id="R1")
    low = _finding(env, 12, (Property.DETERMINISM,), severity=Severity.LOW, requirement_id="R3")
    findings = [rep, member, critical, high, medium, low]
    confirmer = FakeConfirmer(confirm={f.finding_id for f in findings})
    _engine, _ctx, audit_id, result = run_confirming_audit(harness, spec_lab, findings, confirmer)

    handed = [fid for fid, _, _ in confirmer.handoffs]
    # Old code: [critical, member, rep, high]; the group used two hand-offs and medium was cut.
    assert handed == [critical.finding_id, rep.finding_id, high.finding_id, medium.finding_id]
    assert [sev for _, sev, _ in confirmer.handoffs] == ["CRITICAL", "HIGH", "HIGH", "MEDIUM"]
    levels = _levels(harness, audit_id)
    assert levels[low.finding_id] is EvidenceLevel.SUSPICION  # beyond the cap, as before
    assert levels[member.finding_id] is EvidenceLevel.SUSPICION
    assert [e["finding_id"] for e in _events(harness, audit_id, "confirm.deferred")] == [member.finding_id]
    actions = {
        a.arguments.get("finding_id") for a in result.next_actions if a.tool == "boundary_confirm" and a.arguments
    }
    assert actions == {member.finding_id, low.finding_id}
    write_evidence("bm08c1_selection_cap.json", {"handoffs": confirmer.handoffs})


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
def test_severity_stays_first_when_choosing_the_representative(
    harness: Any, spec_lab: Any, write_evidence: Any
) -> None:
    spec_lab.approve()
    env = spec_lab.manifest.environment_id
    broad = _finding(env, 1, D3, severity=Severity.MEDIUM)
    severe = _finding(env, 2, (C,), related=(broad.finding_id,))  # HIGH, one property
    narrow = _finding(env, 3, (P,), severity=Severity.MEDIUM, related=(severe.finding_id,))
    confirmer = FakeConfirmer(confirm={broad.finding_id, severe.finding_id, narrow.finding_id})
    _engine, _ctx, audit_id, result = run_confirming_audit(harness, spec_lab, [broad, severe, narrow], confirmer)

    # The HIGH member represents the group although the MEDIUM one maps more properties; the MEDIUM one
    # still goes because it maps properties the HIGH one does not. Old code: all three.
    assert [fid for fid, _, _ in confirmer.handoffs] == [severe.finding_id, broad.finding_id]
    deferred = _events(harness, audit_id, "confirm.deferred")
    assert [(e["finding_id"], e["represented_by"]) for e in deferred] == [(narrow.finding_id, broad.finding_id)]
    assert {_verdicts(result)[p] for p in D3} == {Verdict.FAIL}
    write_evidence("bm08c1_selection_severity.json", {"handoffs": confirmer.handoffs, "deferred": deferred})


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
def test_related_findings_with_disjoint_properties_are_all_handed_off(
    harness: Any, spec_lab: Any, write_evidence: Any
) -> None:
    spec_lab.approve()
    env = spec_lab.manifest.environment_id
    persistence = _finding(env, 2, (P, R), category=FindingCategory.PERSISTENCE_VIOLATION)
    crossrun = _finding(env, 3, (C,), related=(persistence.finding_id,))
    reset = _finding(env, 1, (R,), severity=Severity.MEDIUM, related=(persistence.finding_id,))
    confirmer = FakeConfirmer(confirm={persistence.finding_id, crossrun.finding_id, reset.finding_id})
    _engine, _ctx, audit_id, result = run_confirming_audit(harness, spec_lab, [persistence, crossrun, reset], confirmer)

    # Disjoint properties: both linked findings go; the subset one is deferred (old code: all three).
    assert [fid for fid, _, _ in confirmer.handoffs] == [persistence.finding_id, crossrun.finding_id]
    deferred = _events(harness, audit_id, "confirm.deferred")
    assert [(e["finding_id"], e["represented_by"]) for e in deferred] == [(reset.finding_id, persistence.finding_id)]
    assert {_verdicts(result)[p] for p in D3} == {Verdict.FAIL}
    write_evidence("bm08c1_selection_disjoint.json", {"handoffs": confirmer.handoffs, "deferred": deferred})


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
@pytest.mark.parametrize("link", ["later_to_earlier", "earlier_to_later", "both"])
def test_groups_are_connected_components_over_eligible_findings_only(
    harness: Any, spec_lab: Any, write_evidence: Any, link: str
) -> None:
    spec_lab.approve()
    env = spec_lab.manifest.environment_id
    rep_id, member_id = ordered_finding_id(5), ordered_finding_id(1)
    chained = _finding(env, 2, (P,))
    rep = _finding(
        env,
        5,
        D3,
        related=(chained.finding_id, *((member_id,) if link in ("earlier_to_later", "both") else ())),
    )
    member = _finding(env, 1, (C,), related=(rep_id,) if link in ("later_to_earlier", "both") else ())
    # An OBSERVATION is not eligible, so a link through it joins nothing.
    bridge = _finding(env, 3, (C,), level=EvidenceLevel.OBSERVATION, related=(rep_id,))
    separate = _finding(env, 4, (C,), related=(bridge.finding_id,))
    findings = [rep, member, chained, bridge, separate]
    confirmer = FakeConfirmer(confirm={f.finding_id for f in findings})
    _engine, _ctx, audit_id, _result = run_confirming_audit(harness, spec_lab, findings, confirmer)

    # Old code: [member, chained, separate, rep]. The group takes its earliest member's slot (first).
    assert [fid for fid, _, _ in confirmer.handoffs] == [rep.finding_id, separate.finding_id]
    deferred = {e["finding_id"]: e["represented_by"] for e in _events(harness, audit_id, "confirm.deferred")}
    assert deferred == {member.finding_id: rep.finding_id, chained.finding_id: rep.finding_id}
    assert _levels(harness, audit_id)[bridge.finding_id] is EvidenceLevel.OBSERVATION
    write_evidence(f"bm08c1_selection_components_{link}.json", {"handoffs": confirmer.handoffs, "deferred": deferred})


# ------------------------------------------------------------------ the queue alone (pure)
ENV = "env_0123456789abcdef"
_PROPS = (P, R, C, Property.REWARD_SOUNDNESS)


@st.composite
def _scenarios(draw: st.DrawFn) -> tuple[list[Finding], dict[str, bool]]:
    """Up to 7 eligible findings with random properties, severities and links, and each one's outcome."""
    n = draw(st.integers(min_value=1, max_value=7))
    findings = []
    for i in range(n):
        props = draw(st.lists(st.sampled_from(_PROPS), min_size=1, max_size=3, unique=True))
        links = draw(st.lists(st.integers(min_value=0, max_value=n - 1), max_size=2, unique=True))
        findings.append(
            _finding(
                ENV,
                i + 1,
                tuple(props),
                severity=draw(st.sampled_from(list(Severity))),
                level=draw(st.sampled_from([EvidenceLevel.SUSPICION, EvidenceLevel.REPRODUCED])),
                related=tuple(ordered_finding_id(j + 1) for j in links if j != i),
            )
        )
    confirms = {f.finding_id: draw(st.booleans()) for f in findings}
    return findings, confirms


def _drive(queue: ConfirmationQueue, confirms: dict[str, bool]) -> list[Finding]:
    handed = []
    while (finding := queue.next()) is not None:
        handed.append(finding)
        queue.record(finding, confirmed=confirms[finding.finding_id])
    return handed


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
@settings(max_examples=400, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(_scenarios())
def test_queue_detects_exactly_what_handing_off_everything_detects(scenario: Any) -> None:
    findings, confirms = scenario
    queue = ConfirmationQueue(findings, limit=len(findings))
    handed = _drive(queue, confirms)
    handed_ids = [f.finding_id for f in handed]
    assert len(handed_ids) == len(set(handed_ids))  # nothing twice
    deferred = queue.deferred()
    # Every eligible finding is either handed off or deferred, never lost.
    assert sorted([*handed_ids, *(d.finding.finding_id for d in deferred)]) == sorted(f.finding_id for f in findings)
    # Uncapped, the FAIL set equals the one of handing off every finding (detection never worse).
    old = {p for f in findings if confirms[f.finding_id] for p in f.properties}
    new = {p for f in handed if confirms[f.finding_id] for p in f.properties}
    assert new == old
    # A deferred finding is covered by CONFIRMED members of its own group, which it names.
    confirmed = {f.finding_id: f for f in handed if confirms[f.finding_id]}
    for item in deferred:
        assert item.represented_by
        assert set(item.represented_by) <= set(confirmed)
        assert set(item.finding.properties) <= {p for fid in item.represented_by for p in confirmed[fid].properties}
    # Severity first: the first hand-off is a most severe eligible finding.
    assert SEVERITY_RANK[handed[0].severity] == min(SEVERITY_RANK[f.severity] for f in findings)


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
@settings(max_examples=200, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(_scenarios(), st.integers(min_value=0, max_value=5))
def test_queue_respects_the_limit_and_is_the_old_selection_without_links(scenario: Any, limit: int) -> None:
    findings, confirms = scenario
    handed = _drive(ConfirmationQueue(findings, limit=limit), confirms)
    assert len(handed) <= limit
    unlinked = [f.model_copy(update={"related_findings": ()}) for f in findings]
    old = sorted(unlinked, key=finding_order)[:limit]  # the selection before BM08C1
    assert _drive(ConfirmationQueue(unlinked, limit=limit), confirms) == old


# ------------------------------------------------------------------ BM08C2: never worse than the base, under the cap
def _base_fail(findings: list[Finding], confirms: dict[str, bool], limit: int) -> set[Property]:
    """What the selection before BM08C1 proves FAIL: the first ``limit`` in ``finding_order``."""
    return {p for f in sorted(findings, key=finding_order)[:limit] if confirms[f.finding_id] for p in f.properties}


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
@settings(max_examples=600, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(_scenarios(), st.integers(min_value=1, max_value=4))
def test_capped_queue_proves_every_property_the_base_selection_proves(scenario: Any, limit: int) -> None:
    findings, confirms = scenario  # ``confirms`` is an arbitrary outcome assignment, not all-confirm
    queue = ConfirmationQueue(findings, limit=limit)
    handed = _drive(queue, confirms)
    assert len(handed) <= limit
    new = {p for f in handed if confirms[f.finding_id] for p in f.properties}
    assert new >= _base_fail(findings, confirms, limit)
    # Every eligible finding is handed off, deferred (covered by CONFIRMED members) or cut by the limit.
    deferred = queue.deferred()
    unreached = queue.unreached()
    assert queue.pending() == ()  # a finished walk leaves nothing the remaining hand-offs could reach
    ids = [
        *(f.finding_id for f in handed),
        *(d.finding.finding_id for d in deferred),
        *(f.finding_id for f in unreached),
    ]
    assert sorted(ids) == sorted(f.finding_id for f in findings)
    confirmed = {f.finding_id: f for f in handed if confirms[f.finding_id]}
    for item in deferred:
        assert set(item.represented_by) <= set(confirmed)
        assert set(item.finding.properties) <= {p for fid in item.represented_by for p in confirmed[fid].properties}
    if unreached:
        assert len(handed) == limit  # only the limit leaves a finding unreached


def _reviewer_set(env: str) -> tuple[Finding, ...]:
    """Review finding 1's reproduction: the representative sorts after four other HIGH findings."""
    rep = _finding(env, 9, D3)
    member = _finding(env, 1, (C,), level=EvidenceLevel.REPRODUCED, related=(rep.finding_id,))
    c1 = _finding(env, 2, (Property.REWARD_SOUNDNESS,), requirement_id="R1")
    c2 = _finding(env, 3, (Property.HIDDEN_STATE_SEPARATION,))
    c3 = _finding(env, 4, (Property.UNDECLARED_EGRESS,))
    dup = _finding(env, 5, (Property.REWARD_SOUNDNESS,), requirement_id="R3")
    return rep, member, c1, c2, c3, dup


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
def test_a_representative_beyond_the_cap_never_displaces_a_member_the_base_would_confirm(
    harness: Any, spec_lab: Any, write_evidence: Any
) -> None:
    spec_lab.approve()
    rep, member, c1, c2, c3, dup = _reviewer_set(spec_lab.manifest.environment_id)
    findings = [rep, member, c1, c2, c3, dup]
    confirmer = FakeConfirmer(confirm={f.finding_id for f in findings})
    _engine, _ctx, audit_id, result = run_confirming_audit(harness, spec_lab, findings, confirmer)

    # The base selection's hand-offs (af48ff3 handed off [c1, c2, c3, dup] and lost CROSS_RUN_ISOLATION).
    assert [fid for fid, _, _ in confirmer.handoffs] == [f.finding_id for f in (member, c1, c2, c3)]
    verdicts = _verdicts(result)
    assert {p for p, v in verdicts.items() if v is Verdict.FAIL} == {
        C,
        Property.REWARD_SOUNDNESS,
        Property.HIDDEN_STATE_SEPARATION,
        Property.UNDECLARED_EGRESS,
    }
    assert _events(harness, audit_id, "confirm.deferred") == []  # the representative never ran
    not_handed = {e["finding_id"]: e["reason"] for e in _events(harness, audit_id, "confirm.not_handed_off")}
    assert not_handed == {rep.finding_id: "CONFIRMATION_LIMIT", dup.finding_id: "CONFIRMATION_LIMIT"}
    write_evidence("bm08c2_selection_reviewer_repro1.json", {"handoffs": confirmer.handoffs, "not_handed": not_handed})


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
def test_a_failing_representative_cannot_cost_a_base_finding_its_hand_off(
    harness: Any, spec_lab: Any, write_evidence: Any
) -> None:
    spec_lab.approve()
    rep, member, c1, c2, c3, _dup = _reviewer_set(spec_lab.manifest.environment_id)
    findings = [rep, member, c1, c2, c3]
    confirmer = FakeConfirmer(confirm={member.finding_id, c1.finding_id, c2.finding_id, c3.finding_id})
    _engine, _ctx, _audit_id, result = run_confirming_audit(harness, spec_lab, findings, confirmer)

    # Handing the representative off in the member's slot would cost a hand-off when it fails (the
    # member then follows, and c3 is cut): without slack the base findings go first.
    assert [fid for fid, _, _ in confirmer.handoffs] == [f.finding_id for f in (member, c1, c2, c3)]
    verdicts = _verdicts(result)
    assert verdicts[C] is Verdict.FAIL
    assert verdicts[Property.UNDECLARED_EGRESS] is Verdict.FAIL
    write_evidence("bm08c2_selection_reviewer_repro2.json", {"handoffs": confirmer.handoffs})


def _demo_shape(env: str) -> tuple[Finding, Finding, Finding, Finding]:
    """DEMO-001 / D1: RWT (REPRODUCED), HSE, then the D3 pair (crossrun before persistence by ID)."""
    rwt = _finding(env, 4, (Property.REWARD_SOUNDNESS,), level=EvidenceLevel.REPRODUCED, requirement_id="R2")
    hse = _finding(env, 1, (Property.HIDDEN_STATE_SEPARATION,), requirement_id="R3")
    persistence = _finding(env, 3, D3)
    crossrun = _finding(env, 2, (C,), related=(persistence.finding_id,))
    return rwt, hse, crossrun, persistence


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
def test_demo001_shape_keeps_three_hand_offs_and_three_confirmed(
    harness: Any, spec_lab: Any, write_evidence: Any
) -> None:
    spec_lab.approve()
    rwt, hse, crossrun, persistence = _demo_shape(spec_lab.manifest.environment_id)
    findings = [rwt, hse, crossrun, persistence]
    confirmer = FakeConfirmer(confirm={f.finding_id for f in findings})
    _engine, _ctx, audit_id, result = run_confirming_audit(harness, spec_lab, findings, confirmer)

    assert [fid for fid, _, _ in confirmer.handoffs] == [rwt.finding_id, hse.finding_id, persistence.finding_id]
    assert result.counts.confirmed == 3
    assert {_verdicts(result)[p] for p in D3} == {Verdict.FAIL}
    deferred = _events(harness, audit_id, "confirm.deferred")
    assert [(e["finding_id"], e["represented_by"]) for e in deferred] == [(crossrun.finding_id, persistence.finding_id)]
    assert _events(harness, audit_id, "confirm.not_handed_off") == []
    write_evidence("bm08c2_selection_demo001_shape.json", {"handoffs": confirmer.handoffs, "deferred": deferred})


@pytest.mark.case("AUDIT-BUDGET-001")
def test_an_interrupted_representative_covers_nothing(harness: Any, spec_lab: Any, write_evidence: Any) -> None:
    spec_lab.approve()
    rwt, hse, crossrun, persistence = _demo_shape(spec_lab.manifest.environment_id)
    findings = [rwt, hse, crossrun, persistence]
    confirmer = FakeConfirmer(confirm={f.finding_id for f in findings})
    limit = PLAN_EXECUTIONS + 3 + 3 + 1  # the representative's second execution is refused
    _engine, _ctx, audit_id, result = run_confirming_audit(
        harness, spec_lab, findings, confirmer, budget=Budget(max_executions=limit)
    )

    assert result.status is AuditStatus.INCOMPLETE
    assert _events(harness, audit_id, "confirm.budget_exhausted") == [{"finding_id": persistence.finding_id}]
    # Review finding 3: the member is not "covered by" an interrupted confirmation; it is reported itself.
    assert _events(harness, audit_id, "confirm.deferred") == []
    assert _events(harness, audit_id, "confirm.not_handed_off") == [
        {
            "finding_id": crossrun.finding_id,
            "reason": "BUDGET_EXHAUSTED",
            "handoffs": "3/4",
            "executions": f"{limit}/{limit}",
        }
    ]
    for unfinished in (persistence, crossrun):
        assert f"confirmation of {unfinished.finding_id} (BUDGET_EXHAUSTED)" in result.limits.untested
    assert {_verdicts(result)[p] for p in D3} == {Verdict.INCONCLUSIVE}
    write_evidence("bm08c2_interrupted_representative.json", {"limits_untested": list(result.limits.untested)})

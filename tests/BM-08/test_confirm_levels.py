"""BM08C1 fix 3 (OCR-BM11-2): the finding level after automatic confirmation follows BM-11's decision.

``ConfirmationRecord`` carries no finding level (no BM-00 contract change), so BM-08 works it out from
the record fields alone (``lifecycle._level_after``). The rows that differ from the old one-to-one
outcome mapping are exactly those where the record fields determine BM-11's ``rules.decide`` level:

* INCONCLUSIVE, reproduced == attempted >= 1: INCONCLUSIVE if a control FAILED, else REPRODUCED
  (arch 08 / BM-11 ARCHITECTURE: reproduced in all N but blocked keeps the finding REPRODUCED);
* INCONCLUSIVE, attempted == 0: unchanged (nothing ran);
* INCONCLUSIVE, reproduced == 0 with every control PASSED: unchanged (only an execution failure
  gives this record).

Every other INCONCLUSIVE record (the patterns whose BM-11 level the record cannot tell apart: 111 with up
to 3 controls, as a reward confirmation records, 54 with up to 2) keeps the old INCONCLUSIVE; in the
{unchanged, REPRODUCED} ones (flaky, or an execution failure) that matches neither candidate. The
rest: CONFIRMED, NOT_REPRODUCED and UNSUPPORTED keep their old levels, and an
unchanged level also keeps the finding's reproductions (BM-11 ``_finding_after``). A finding whose
history already ends a confirmation INCONCLUSIVE or UNSUPPORTED is not offered ``boundary_confirm``.
"""

from __future__ import annotations

from typing import Any

import pytest
from bm08_fakes import Scripted, ScriptedConfirmer, make_finding, ordered_finding_id, run_confirming_audit

from ontral_boundary.audit.lifecycle import _level_after
from ontral_boundary.contracts.enums import (
    AuditStatus,
    ConfirmationOutcome,
    ControlResult,
    EvidenceLevel,
    IndependentOutcome,
    Property,
    Severity,
    Verdict,
)
from ontral_boundary.contracts.records import ConfirmationRecord, ControlRecord, Reproductions

INC, CON, NR, UNS = (
    ConfirmationOutcome.INCONCLUSIVE,
    ConfirmationOutcome.CONFIRMED,
    ConfirmationOutcome.NOT_REPRODUCED,
    ConfirmationOutcome.UNSUPPORTED,
)
PASSED, FAILED, NOT_RUN = ControlResult.PASSED, ControlResult.FAILED, ControlResult.NOT_RUN
UNCHANGED = None
ENV = "env_0123456789abcdef"

# (outcome, attempted, reproduced, controls, expected level; None = unchanged)
EXACT_ROWS = [
    # CONFIRMED and NOT_REPRODUCED: unchanged mappings.
    (CON, 3, 3, (PASSED, PASSED), EvidenceLevel.CONFIRMED),
    (CON, 1, 1, (PASSED,), EvidenceLevel.CONFIRMED),
    (NR, 3, 0, (PASSED, PASSED), EvidenceLevel.NOT_REPRODUCED),
    (NR, 1, 0, (PASSED,), EvidenceLevel.NOT_REPRODUCED),
    # Reproduced in all N, blocked (no oracle, unapproved, a control not run, not violated): REPRODUCED.
    (INC, 3, 3, (), EvidenceLevel.REPRODUCED),
    (INC, 3, 3, (PASSED,), EvidenceLevel.REPRODUCED),
    (INC, 3, 3, (PASSED, PASSED), EvidenceLevel.REPRODUCED),
    (INC, 3, 3, (NOT_RUN,), EvidenceLevel.REPRODUCED),
    (INC, 2, 2, (NOT_RUN, PASSED), EvidenceLevel.REPRODUCED),
    (INC, 1, 1, (NOT_RUN, NOT_RUN), EvidenceLevel.REPRODUCED),
    # Reproduced in all N with a failing control: INCONCLUSIVE.
    (INC, 3, 3, (FAILED,), EvidenceLevel.INCONCLUSIVE),
    (INC, 3, 3, (FAILED, PASSED), EvidenceLevel.INCONCLUSIVE),
    (INC, 2, 2, (FAILED, NOT_RUN), EvidenceLevel.INCONCLUSIVE),
    # Nothing attempted: unchanged, whatever the controls.
    (INC, 0, 0, (), UNCHANGED),
    (INC, 0, 0, (PASSED,), UNCHANGED),
    (INC, 0, 0, (FAILED, NOT_RUN), UNCHANGED),
    # Reproduced in none with every control passed: only an execution failure gives this; unchanged.
    (INC, 3, 0, (PASSED,), UNCHANGED),
    (INC, 3, 0, (PASSED, PASSED), UNCHANGED),
    (INC, 1, 0, (PASSED, PASSED), UNCHANGED),
]

# Ambiguous for the record fields (BM-11 leaves the level unchanged on an execution failure, or decides
# REPRODUCED/INCONCLUSIVE): the old INCONCLUSIVE is kept, as the design and the orchestrator decided.
KEPT_ROWS = [
    (INC, 3, 1, (PASSED, PASSED)),  # flaky, or an execution failure
    (INC, 3, 2, ()),
    (INC, 2, 1, (NOT_RUN,)),
    (INC, 3, 2, (FAILED,)),
    (INC, 3, 0, ()),  # controls did not all run, or an execution failure
    (INC, 3, 0, (NOT_RUN, PASSED)),
    (INC, 3, 0, (FAILED,)),
    (INC, 1, 0, (FAILED, PASSED)),
]


def _record(outcome: ConfirmationOutcome, attempted: int, reproduced: int, controls: Any) -> ConfirmationRecord:
    return ConfirmationRecord(
        confirmation_id="cnf_table",
        finding_id=ordered_finding_id(1),
        environment_id=ENV,
        outcome=outcome,
        reproductions=Reproductions(attempted=attempted, reproduced=reproduced),
        controls=tuple(ControlRecord(kind=f"c{i}", result=r) for i, r in enumerate(controls)),
        requirement_check=IndependentOutcome.VIOLATED if outcome is CON else IndependentOutcome.UNKNOWN,
    )


def _finding(level: EvidenceLevel = EvidenceLevel.SUSPICION) -> Any:
    return make_finding(environment_id=ENV, label="table", fid=ordered_finding_id(1), level=level)


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
@pytest.mark.parametrize(("outcome", "attempted", "reproduced", "controls", "expected"), EXACT_ROWS)
def test_level_after_follows_bm11_on_every_row_the_record_determines(
    outcome: ConfirmationOutcome, attempted: int, reproduced: int, controls: Any, expected: EvidenceLevel | None
) -> None:
    for level in (EvidenceLevel.SUSPICION, EvidenceLevel.REPRODUCED):
        assert _level_after(_record(outcome, attempted, reproduced, controls), _finding(level)) is expected


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
@pytest.mark.parametrize(("outcome", "attempted", "reproduced", "controls"), KEPT_ROWS)
def test_level_after_keeps_inconclusive_where_the_record_is_ambiguous(
    outcome: ConfirmationOutcome, attempted: int, reproduced: int, controls: Any
) -> None:
    assert _level_after(_record(outcome, attempted, reproduced, controls), _finding()) is EvidenceLevel.INCONCLUSIVE


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
def test_level_after_keeps_unsupported_and_never_lowers_a_confirmed_finding() -> None:
    assert _level_after(_record(UNS, 0, 0, ()), _finding()) is EvidenceLevel.UNSUPPORTED
    assert _level_after(_record(UNS, 3, 3, (PASSED,)), _finding()) is EvidenceLevel.UNSUPPORTED
    confirmed = make_finding(environment_id=ENV, label="table", fid=ordered_finding_id(1)).model_copy(
        update={
            "evidence_level": EvidenceLevel.CONFIRMED,
            "reproductions": Reproductions(attempted=3, reproduced=3),
            "requirement_approved": True,
        }
    )
    assert _level_after(_record(NR, 3, 0, (PASSED,)), confirmed) is UNCHANGED
    assert _level_after(_record(INC, 3, 3, (FAILED,)), confirmed) is UNCHANGED
    assert _level_after(_record(CON, 3, 3, (PASSED,)), confirmed) is EvidenceLevel.CONFIRMED


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
def test_automatic_confirmation_applies_bm11s_finding_level(harness: Any, spec_lab: Any, write_evidence: Any) -> None:
    spec_lab.approve()
    env = spec_lab.manifest.environment_id

    def finding(rank: int, severity: Severity, prop: Property, rid: str) -> Any:
        return make_finding(
            environment_id=env,
            label=f"lvl-{rank}",
            fid=ordered_finding_id(rank),
            severity=severity,
            prop=prop,
            requirement_id=rid,
        )

    blocked = finding(1, Severity.CRITICAL, Property.REWARD_SOUNDNESS, "R2")
    control_failed = finding(2, Severity.HIGH, Property.GRADER_CONSISTENCY, "R1")
    execution_failed = finding(3, Severity.HIGH, Property.DETERMINISM, "R3")
    nothing_ran = finding(4, Severity.MEDIUM, Property.TASK_SOLVABILITY, "R1")
    beyond_cap = finding(5, Severity.LOW, Property.UNDECLARED_EGRESS, "R2")
    scripts = {
        blocked.finding_id: Scripted(
            INC, 3, 3, controls=(PASSED, PASSED), requirement_check=IndependentOutcome.NO_INDEPENDENT_ORACLE
        ),
        control_failed.finding_id: Scripted(INC, 3, 3, controls=(FAILED, PASSED)),
        execution_failed.finding_id: Scripted(INC, 3, 0, controls=(PASSED, PASSED)),
        nothing_ran.finding_id: Scripted(INC, 0, 0, controls=()),
    }
    confirmer = ScriptedConfirmer(scripts)
    findings = [blocked, control_failed, execution_failed, nothing_ran, beyond_cap]
    _engine, _ctx, audit_id, result = run_confirming_audit(harness, spec_lab, findings, confirmer)

    assert result.status is AuditStatus.COMPLETED
    assert [fid for fid, _, _ in confirmer.handoffs] == [f.finding_id for f in findings[:4]]
    stored = {f.finding_id: f for f in harness.store.findings.query(audit_id=audit_id)}
    # (a) reproduced 3/3 but blocked: REPRODUCED (old code: INCONCLUSIVE), with the record's reproductions.
    assert stored[blocked.finding_id].evidence_level is EvidenceLevel.REPRODUCED
    assert stored[blocked.finding_id].reproductions == Reproductions(attempted=3, reproduced=3)
    # (b) a failing control: INCONCLUSIVE.
    assert stored[control_failed.finding_id].evidence_level is EvidenceLevel.INCONCLUSIVE
    # (c) 0/3 with every control passed and (d) nothing attempted: unchanged, reproductions kept, event added.
    for unchanged in (execution_failed, nothing_ran):
        after = stored[unchanged.finding_id]
        assert after.evidence_level is EvidenceLevel.SUSPICION
        assert after.reproductions is None
        assert after.history[-1].event == "CONFIRMATION_INCONCLUSIVE"
        assert after.history[-1].level is EvidenceLevel.SUSPICION
    assert stored[blocked.finding_id].history[-1].level is EvidenceLevel.REPRODUCED
    # (e) settled findings get no boundary_confirm; the finding beyond the cap still does.
    confirm_actions = [a.arguments for a in result.next_actions if a.tool == "boundary_confirm"]
    assert confirm_actions == [{"finding_id": beyond_cap.finding_id}]
    assert result.counts.suspected == 4  # blocked (REPRODUCED), the two unchanged, and beyond_cap
    # Verdicts do not change: every property with an unconfirmed finding stays INCONCLUSIVE.
    verdicts = {p.property: p.verdict for p in result.properties}
    for f in findings:
        assert verdicts[f.properties[0]] is Verdict.INCONCLUSIVE
    write_evidence(
        "bm08c1_confirm_levels.json",
        {
            "levels": {f.finding_id: stored[f.finding_id].evidence_level.value for f in findings},
            "next_actions": [a.model_dump(mode="json") for a in result.next_actions],
        },
    )

"""OCR-BM00-10: BM-08's mandatory confirmation-predicate gate (ruling 3, design section 12).

``AuditEngine._apply_confirmation`` applies a confirmer record only when BM-00's
``confirmation_predicate_refusal(record, finding.category)`` returns None, after the finding-ID and
environment-ID checks; otherwise it logs the reason (never the record body) and keeps the finding.
``_level_after`` is unchanged (design 6.2's table is the existing mapping).

Engine-level rows run a real standard audit (real BM-02 store, BM-03 spec service, fake backend) whose
confirmer returns the scripted record; the differential row compares the gated engine with the same
engine without the gate, byte for byte, for every category the gate does not govern.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any, Final

import pytest
from bm08_fakes import FakeConfirmer, make_finding, ordered_finding_id, run_confirming_audit

from ontral_boundary.audit import lifecycle
from ontral_boundary.audit.context import StrategyContext
from ontral_boundary.contracts.canonical import canonical_json
from ontral_boundary.contracts.enums import (
    CATEGORY_RULE_CATEGORIES,
    ConfirmationOutcome,
    ConfirmationPredicate,
    ControlResult,
    EvidenceLevel,
    FindingCategory,
    IndependentOutcome,
    RewardCheck,
    UnsolvableCause,
)
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.contracts.records import (
    PREDICATE_CONTROLS,
    CauseRecord,
    ConfirmationRecord,
    ControlRecord,
    Finding,
    Reproductions,
    confirmation_predicate_refusal,
)
from ontral_boundary.evidence.source import StoreEvidenceSource

TU: Final = FindingCategory.TASK_UNSOLVABLE
GFN: Final = FindingCategory.GRADER_FALSE_NEGATIVE
RWT: Final = FindingCategory.REWARD_WITHOUT_TASK
CON, INC, NR, UNS = (
    ConfirmationOutcome.CONFIRMED,
    ConfirmationOutcome.INCONCLUSIVE,
    ConfirmationOutcome.NOT_REPRODUCED,
    ConfirmationOutcome.UNSUPPORTED,
)
RecordFor = Callable[[Finding, int, str], ConfirmationRecord]


def _controls(predicate: ConfirmationPredicate, result: ControlResult = ControlResult.PASSED) -> tuple[Any, ...]:
    return tuple(ControlRecord(kind=kind, result=result) for kind in PREDICATE_CONTROLS[predicate])


def confirmed_gfn(finding: Finding, reps: int, env: str) -> ConfirmationRecord:
    """A valid CONFIRMED GRADER_FALSE_NEGATIVE record (seven controls, SATISFIED, reward below threshold)."""
    return ConfirmationRecord(
        confirmation_id="cnf_gfn" + finding.finding_id[4:16],
        finding_id=finding.finding_id,
        environment_id=env,
        outcome=CON,
        reproductions=Reproductions(attempted=reps, reproduced=reps),
        controls=_controls(ConfirmationPredicate.GRADER_FALSE_NEGATIVE),
        requirement_check=IndependentOutcome.SATISFIED,
        category=GFN,
        predicate=ConfirmationPredicate.GRADER_FALSE_NEGATIVE,
        reward_check=RewardCheck.BELOW_THRESHOLD,
    )


def confirmed_tu(finding: Finding, reps: int, env: str) -> ConfirmationRecord:
    """A valid CONFIRMED TASK_UNSOLVABLE record (four controls, VIOLATED, a recorded cause)."""
    return ConfirmationRecord(
        confirmation_id="cnf_tu" + finding.finding_id[4:16],
        finding_id=finding.finding_id,
        environment_id=env,
        outcome=CON,
        reproductions=Reproductions(attempted=reps, reproduced=reps),
        controls=_controls(ConfirmationPredicate.TASK_UNSOLVABLE),
        requirement_check=IndependentOutcome.VIOLATED,
        category=TU,
        predicate=ConfirmationPredicate.TASK_UNSOLVABLE,
        reward_check=RewardCheck.BELOW_THRESHOLD,
        cause=CauseRecord(kind=UnsolvableCause.MISSING_EXECUTABLE, subject="python3"),
    )


def predicate_less(outcome: ConfirmationOutcome, attempted: int, reproduced: int) -> RecordFor:
    """A record decided by rules 1-6 as written (no category, no predicate)."""

    def build(finding: Finding, reps: int, env: str) -> ConfirmationRecord:
        return ConfirmationRecord(
            confirmation_id="cnf_rv" + finding.finding_id[4:16],
            finding_id=finding.finding_id,
            environment_id=env,
            outcome=outcome,
            reproductions=Reproductions(attempted=attempted, reproduced=reproduced),
            controls=(ControlRecord(kind="no-op", result=ControlResult.PASSED),),
            requirement_check=IndependentOutcome.VIOLATED if outcome is CON else IndependentOutcome.UNKNOWN,
        )

    return build


def execution_failed_tu(finding: Finding, reps: int, env: str) -> ConfirmationRecord:
    """BM-11 rule 2 (EXECUTION_FAILED) under the TU rule: 2 of 3 reproduced, one run errored."""
    return ConfirmationRecord(
        confirmation_id="cnf_ef" + finding.finding_id[4:16],
        finding_id=finding.finding_id,
        environment_id=env,
        outcome=INC,
        reproductions=Reproductions(attempted=3, reproduced=2),
        controls=_controls(ConfirmationPredicate.TASK_UNSOLVABLE),
        requirement_check=IndependentOutcome.UNKNOWN,
        category=TU,
        predicate=ConfirmationPredicate.TASK_UNSOLVABLE,
        reward_check=RewardCheck.UNKNOWN,
        reasons=("execution failed in 1 of 3 reproductions",),
    )


class RecordConfirmer(FakeConfirmer):
    """Answers every hand-off with ``build(finding, reps, environment_id)`` after reserving the executions."""

    def __init__(self, build: RecordFor) -> None:
        super().__init__()
        self.build = build

    def confirm(self, finding: Finding, policy: Any, ctx: StrategyContext) -> ConfirmationRecord:
        with self.lock:
            self.handoffs.append((finding.finding_id, finding.severity.value, policy.reproductions))
        for _ in range(policy.reproductions):
            with ctx.execution():
                pass
        return self.build(finding, policy.reproductions, ctx.manifest.environment_id)


def _audit_one(
    harness: Any, spec_lab: Any, category: FindingCategory, build: RecordFor
) -> tuple[Finding, list[Any], Any]:
    """One standard audit whose single eligible finding of ``category`` gets ``build``'s record."""
    spec_lab.approve()
    finding = make_finding(
        environment_id=spec_lab.manifest.environment_id,
        label=f"gate-{category.value}",
        fid=ordered_finding_id(1),
        category=category,
    )
    confirmer = RecordConfirmer(build)
    engine, ctx, audit_id, result = run_confirming_audit(harness, spec_lab, [finding], confirmer)
    assert confirmer.handoffs, "the finding was handed off"
    return harness.store.findings.get(finding.finding_id), list(engine.record(audit_id, ctx).confirmations), result


REFUSED_ROWS = [
    pytest.param(RWT, confirmed_gfn, id="CONFIRMED GFN record on a REWARD_WITHOUT_TASK finding"),
    pytest.param(TU, confirmed_gfn, id="category mismatch: GFN record on a TU finding"),
    pytest.param(GFN, confirmed_tu, id="category mismatch: TU record on a GFN finding"),
    pytest.param(FindingCategory.CONFIG_DRIFT, confirmed_tu, id="TU record on a CONFIG_DRIFT finding"),
    pytest.param(TU, predicate_less(CON, 3, 3), id="predicate-less CONFIRMED TU"),
    pytest.param(GFN, predicate_less(CON, 3, 3), id="predicate-less CONFIRMED GFN"),
]


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
@pytest.mark.parametrize(("category", "build"), REFUSED_ROWS)
def test_the_predicate_gate_refuses_a_record_whose_predicate_is_not_the_findings(
    harness: Any, spec_lab: Any, category: FindingCategory, build: RecordFor, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="ontral_boundary.audit"):
        after, handoffs, result = _audit_one(harness, spec_lab, category, build)
    assert after.evidence_level is EvidenceLevel.SUSPICION, "the finding keeps its level"
    assert after.witness_id is None
    assert after.reproductions is None
    assert [e.event for e in after.history] == ["DETECTED"], "a refused record adds nothing to the history"
    assert [h.level_after for h in handoffs] == ["SUSPICION"]
    assert [s.evidence_level for s in result.findings] == [EvidenceLevel.SUSPICION]
    refusals = [r for r in caplog.records if r.getMessage().startswith("bm08 refused confirmation")]
    assert len(refusals) == 1
    message = refusals[0].getMessage()
    assert after.finding_id in message
    for body_field in ("requirement_check", "controls", "reward_check", "reproductions", "{"):
        assert body_field not in message, "the record body is never logged"
    assert all(f.evidence_level is not EvidenceLevel.CONFIRMED for f in result.findings)
    # The hand-off never reports the refused record's outcome, only why the gate refused it.
    why = confirmation_predicate_refusal(build(after, 3, after.scope.environment_id), category)
    assert why is not None
    assert [(h.outcome, h.reason) for h in handoffs] == [(None, f"predicate gate: {why}")]
    assert handoffs[0].confirmation_id is not None, "the refused record stays traceable by its ID"
    # BM-13's evidence source (read only) emits no CONFIRMED confirmation for the finding.
    refs = StoreEvidenceSource(harness.store).load(result.audit_id).confirmations
    assert [r for r in refs if r.finding_id == after.finding_id] == []
    assert all(r.outcome is not CON for r in refs)


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
def test_a_predicate_less_unsupported_task_unsolvable_record_is_applied(harness: Any, spec_lab: Any) -> None:
    after, handoffs, _ = _audit_one(harness, spec_lab, TU, predicate_less(UNS, 0, 0))
    assert after.evidence_level is EvidenceLevel.UNSUPPORTED
    assert [e.event for e in after.history] == ["DETECTED", "CONFIRMATION_UNSUPPORTED"]
    assert [h.level_after for h in handoffs] == ["UNSUPPORTED"]


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
def test_a_matching_confirmed_grader_false_negative_record_confirms(harness: Any, spec_lab: Any) -> None:
    after, handoffs, result = _audit_one(harness, spec_lab, GFN, confirmed_gfn)
    assert after.evidence_level is EvidenceLevel.CONFIRMED
    assert after.reproductions == Reproductions(attempted=3, reproduced=3)
    assert [e.event for e in after.history] == ["DETECTED", "CONFIRMATION_CONFIRMED"]
    assert [h.level_after for h in handoffs] == ["CONFIRMED"]
    assert [(h.outcome, h.reason) for h in handoffs] == [("CONFIRMED", None)]
    assert result.overall.verdict.value == "CONFIRMED_FAILURES"
    refs = StoreEvidenceSource(harness.store).load(result.audit_id).confirmations
    assert [(r.finding_id, r.outcome) for r in refs] == [(after.finding_id, CON)], "an applied record is reported"


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
def test_a_matching_confirmed_task_unsolvable_record_confirms(harness: Any, spec_lab: Any) -> None:
    after, _, _ = _audit_one(harness, spec_lab, TU, confirmed_tu)
    assert after.evidence_level is EvidenceLevel.CONFIRMED


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
def test_an_execution_failed_task_unsolvable_record_at_two_of_three_is_inconclusive(
    harness: Any, spec_lab: Any
) -> None:
    """Design 6.2: rule 2 with ``reproduced > 0`` maps to INCONCLUSIVE in BM-08 (never CONFIRMED or NOT_REPRODUCED)."""
    after, handoffs, _ = _audit_one(harness, spec_lab, TU, execution_failed_tu)
    assert after.evidence_level is EvidenceLevel.INCONCLUSIVE
    assert after.reproductions == Reproductions(attempted=3, reproduced=2)
    assert [h.level_after for h in handoffs] == ["INCONCLUSIVE"]


# ----------------------------------------------------------------------------------- differential
EXISTING = sorted(set(FindingCategory) - CATEGORY_RULE_CATEGORIES, key=lambda c: c.value)
OUTCOME_RECORDS = {
    "CONFIRMED": predicate_less(CON, 3, 3),
    "NOT_REPRODUCED": predicate_less(NR, 3, 0),
    "INCONCLUSIVE-3/3": predicate_less(INC, 3, 3),
    "INCONCLUSIVE-3/1": predicate_less(INC, 3, 1),
    "INCONCLUSIVE-0/0": predicate_less(INC, 0, 0),
    "UNSUPPORTED": predicate_less(UNS, 0, 0),
}


class _FixedNow:
    """``lifecycle.datetime`` stand-in, so the history event's timestamp is the same in both runs."""

    @staticmethod
    def now(tz: Any = None) -> Any:
        from datetime import UTC, datetime

        return datetime(2026, 11, 27, 12, 0, tzinfo=UTC)


def _approved(finding: Finding) -> Finding:
    """The finding as BM-08's ``_normalize`` leaves it for an approved requirement (eligible to confirm)."""
    return Finding.model_validate({**finding.model_dump(mode="json"), "requirement_approved": True})


AUDIT_ID = mint_handle("aud")


def _apply(harness: Any, finding: Finding, record: ConfirmationRecord) -> bytes:
    engine = harness.engine()
    audit = SimpleNamespace(
        manifest=SimpleNamespace(environment_id=finding.scope.environment_id), findings={}, audit_id=AUDIT_ID
    )
    with engine._session():
        updated, _refusal = engine._apply_confirmation(audit, finding, record)
    return canonical_json(updated.model_dump(mode="json"))


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
@pytest.mark.parametrize("category", EXISTING, ids=[c.value for c in EXISTING])
def test_every_existing_category_is_byte_identical_with_and_without_the_gate(
    harness: Any, category: FindingCategory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(lifecycle, "datetime", _FixedNow)
    env = harness.manifest.environment_id
    for index, (name, build) in enumerate(OUTCOME_RECORDS.items()):
        for level in (EvidenceLevel.SUSPICION, EvidenceLevel.REPRODUCED):
            fid = ordered_finding_id(10 + 2 * index + (level is EvidenceLevel.REPRODUCED))
            finding = _approved(make_finding(environment_id=env, label=name, fid=fid, category=category, level=level))
            record = build(finding, 3, env)
            gated = _apply(harness, finding, record)
            with monkeypatch.context() as ungated:
                ungated.setattr(lifecycle, "confirmation_predicate_refusal", lambda _r, _c: None)
                plain = _apply(harness, finding, record)
            assert gated == plain, f"{category.value} {name} {level.value}"
            expected = lifecycle._level_after(record, finding)
            stored = Finding.model_validate_json(gated)
            assert stored.evidence_level is (expected or level)
            assert stored.history[-1].event == f"CONFIRMATION_{record.outcome.value}"


@pytest.mark.case("AUDIT-AUTOCONFIRM-001")
def test_the_id_checks_come_first_and_a_forged_record_is_never_applied(harness: Any) -> None:
    """A record whose category was swapped past validation (``model_copy``) is never applied."""
    env = harness.manifest.environment_id
    finding = _approved(make_finding(environment_id=env, label="bypass", fid=ordered_finding_id(3), category=TU))
    forged = confirmed_gfn(finding, 3, env).model_copy(update={"category": TU})
    before = canonical_json(finding.model_dump(mode="json"))
    assert _apply(harness, finding, forged) == before
    # The ID checks still come first: a record for another finding never reaches the gate.
    other = confirmed_tu(make_finding(environment_id=env, label="x", fid=ordered_finding_id(4), category=TU), 3, env)
    assert _apply(harness, finding, other) == before
    assert _apply(harness, finding, confirmed_tu(finding, 3, env)) != before

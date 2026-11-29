"""Rerun plans: minimal, covering every non-REUSE item, executable as ``boundary_audit`` checks (DIFF-PLAN-001).

The audit input schema is the committed, generated ``schemas/tools/boundary_audit.input.schema.json``
(the provisional wire authority), validated with ``jsonschema``'s Draft 2020-12 validator. Mode
budgets are *configured* in the test's authority, as the user config would; the module itself never
invents a number. The configured standard value 40 is the pack's documented default
(docs/pack/architecture/07_AUDIT_ENGINE.md), used here only as a configuration input.
"""

from __future__ import annotations

from typing import Any

import pytest
from bm12_lab import schema
from jsonschema import Draft202012Validator

from ontral_boundary.contracts.enums import AuditMode, CheckFamily, DiffDecision, Property
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import Budget, DiffResult, EvidenceDecision, NextAction, RerunPlan
from ontral_boundary.diff.plan import estimate_note, rerun, static_followups
from ontral_boundary.diff.service import check_static_coverage

AUDIT_INPUT = Draft202012Validator(schema("tools/boundary_audit.input.schema.json"))
STANDARD = {AuditMode.STANDARD: Budget(max_executions=40)}
ENV = "env_0123456789abcdef"


def _d(prop: str, decision: DiffDecision, eid: str | None = None) -> EvidenceDecision:
    return EvidenceDecision(
        evidence_id=eid or f"ev_{prop}", property=prop, decision=decision, reason="unit test decision", depends_on=()
    )


def _audit_input(plan: RerunPlan, mode: AuditMode = AuditMode.STANDARD) -> dict[str, Any]:
    return {"environment_id": ENV, "mode": mode.value, "checks": [c.value for c in plan.checks]}


@pytest.mark.case("DIFF-PLAN-001")
def test_plan_is_minimal_and_validates_as_boundary_audit_checks(evidence: Any) -> None:
    decisions = [
        _d(Property.REWARD_SOUNDNESS.value, DiffDecision.INVALID),
        _d(Property.TASK_SOLVABILITY.value, DiffDecision.INVALID),  # dependent on the same change
        _d(Property.RESET_INTEGRITY.value, DiffDecision.UNKNOWN),
        *[
            _d(p.value, DiffDecision.REUSE)
            for p in Property
            if p not in (Property.REWARD_SOUNDNESS, Property.TASK_SOLVABILITY, Property.RESET_INTEGRITY)
        ],
    ]
    plan = rerun(decisions, AuditMode.STANDARD, budgets=STANDARD)
    payload = _audit_input(plan)
    errors = [e.message for e in AUDIT_INPUT.iter_errors(payload)]
    evidence(
        "DIFF-PLAN-001.plan.json",
        {"plan": plan.model_dump(mode="json"), "boundary_audit_input": payload, "schema_errors": errors},
    )
    assert plan.checks == (CheckFamily.SOLVABILITY, CheckFamily.REWARD_INTEGRITY, CheckFamily.RESET)
    assert errors == []
    assert plan.estimated_executions == 40
    note = estimate_note(plan, AuditMode.STANDARD, STANDARD)
    assert note is not None
    assert "configured standard-mode max_executions budget (40)" in note
    # The result model's own invariant: every non-REUSE property is planned.
    DiffResult(diff_id="dif_0123456789abcdef", changed=(), evidence=tuple(decisions), rerun_plan=plan, next_actions=())


@pytest.mark.case("DIFF-PLAN-001")
def test_solvability_is_planned_only_where_its_evidence_depends_on_the_change() -> None:
    decisions = [
        _d(Property.REWARD_SOUNDNESS.value, DiffDecision.INVALID),
        _d(Property.TASK_SOLVABILITY.value, DiffDecision.REUSE),
        _d(Property.RESET_INTEGRITY.value, DiffDecision.UNKNOWN),
    ]
    plan = rerun(decisions, AuditMode.STANDARD, budgets=STANDARD)
    assert plan.checks == (CheckFamily.REWARD_INTEGRITY, CheckFamily.RESET)
    assert not list(AUDIT_INPUT.iter_errors(_audit_input(plan)))


@pytest.mark.case("DIFF-PLAN-001")
def test_estimate_uses_only_configured_mode_budgets() -> None:
    decisions = [_d(Property.RESET_INTEGRITY.value, DiffDecision.UNKNOWN)]
    for mode, budgets, want in [
        (AuditMode.DEEP, {AuditMode.DEEP: Budget(max_executions=80)}, 80),
        (AuditMode.QUICK, {AuditMode.QUICK: Budget(max_executions=6)}, 6),
        (AuditMode.STANDARD, {AuditMode.DEEP: Budget(max_executions=80)}, 0),  # no standard budget configured
        (AuditMode.STANDARD, {AuditMode.STANDARD: Budget(wall_time_s=600)}, 0),  # no executions bound configured
        (AuditMode.STANDARD, {}, 0),
    ]:
        plan = rerun(decisions, mode, budgets=budgets)
        assert plan.estimated_executions == want, (mode, budgets)
        note = estimate_note(plan, mode, budgets)
        assert note is not None
        assert ("NOT ESTIMATED" in note) is (want == 0)


def test_empty_plan_needs_no_executions_and_no_note() -> None:
    plan = rerun([_d(p.value, DiffDecision.REUSE) for p in Property], AuditMode.STANDARD, budgets=STANDARD)
    assert plan == RerunPlan(checks=(), requirements=(), estimated_executions=0)
    assert estimate_note(plan, AuditMode.STANDARD, STANDARD) is None


def test_every_non_reuse_decision_kind_is_planned() -> None:
    for decision in (DiffDecision.RERUN, DiffDecision.INVALID, DiffDecision.UNKNOWN):
        plan = rerun([_d(Property.PERSISTENCE.value, decision)], AuditMode.STANDARD)
        assert plan.checks == (CheckFamily.PERSISTENCE,), decision


def test_requirements_are_the_sorted_union_of_planned_items_only() -> None:
    decisions = [
        _d(Property.REWARD_SOUNDNESS.value, DiffDecision.INVALID, "a"),
        _d(Property.TASK_SOLVABILITY.value, DiffDecision.REUSE, "b"),
        _d("oracle coverage", DiffDecision.INVALID, "c"),
    ]
    plan = rerun(decisions, AuditMode.STANDARD, requirements={"a": ["R2"], "b": ["R1", "R3"], "c": ["R2", "R4"]})
    assert plan.requirements == ("R2", "R4")


def test_non_property_items_are_static_followups_not_check_families() -> None:
    decisions = [_d("spec validation", DiffDecision.INVALID), _d("oracle coverage", DiffDecision.UNKNOWN)]
    plan = rerun(decisions, AuditMode.STANDARD)
    assert plan.checks == ()
    assert static_followups(decisions) == ("oracle coverage", "spec validation")
    assert static_followups([_d("spec validation", DiffDecision.REUSE)]) == ()


def test_static_coverage_invariant_fails_closed_without_a_validate_action() -> None:
    decisions = [_d("spec validation", DiffDecision.INVALID)]
    validate = NextAction(tool="boundary_spec_validate", arguments={"environment_id": ENV}, why="validate")
    check_static_coverage(decisions, static_followups(decisions), [validate])
    with pytest.raises(BoundaryError) as missing_action:
        check_static_coverage(decisions, static_followups(decisions), [])
    assert missing_action.value.code is ErrorCode.INTERNAL_ERROR
    with pytest.raises(BoundaryError) as missing_followup:
        check_static_coverage(decisions, (), [validate])
    assert missing_followup.value.code is ErrorCode.INTERNAL_ERROR
    check_static_coverage([_d("spec validation", DiffDecision.REUSE)], (), [])


def test_static_coverage_requires_the_requirements_of_non_property_items_in_the_plan() -> None:
    decisions = [_d("oracle coverage", DiffDecision.INVALID, "ev_oracle_R2")]
    validate = NextAction(tool="boundary_spec_validate", arguments={"environment_id": ENV}, why="validate")
    attribution = {"ev_oracle_R2": ["R2"]}
    covering = rerun(decisions, AuditMode.STANDARD, requirements=attribution)
    assert covering.requirements == ("R2",)
    followups = static_followups(decisions)
    check_static_coverage(decisions, followups, [validate], plan=covering, requirements=attribution)
    missing = rerun(decisions, AuditMode.STANDARD)
    with pytest.raises(BoundaryError) as caught:
        check_static_coverage(decisions, followups, [validate], plan=missing, requirements=attribution)
    assert caught.value.code is ErrorCode.INTERNAL_ERROR

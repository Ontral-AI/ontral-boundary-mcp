"""The per-run classification table: every listed row explicitly, every combination by invariant."""

from __future__ import annotations

import itertools

import pytest

from ontral_boundary.contracts.enums import EvidenceLevel, FindingCategory, IndependentOutcome, Property, Severity
from ontral_boundary.integrity.classify import (
    NEEDS_ORACLE_NOTE,
    SHORTCUT_CLASSES,
    RunClass,
    RunResult,
    aggregate_outcome,
    classify,
    classify_run,
)
from ontral_boundary.oracle.success import SuccessResult

S, V, U, N = (
    IndependentOutcome.SATISFIED,
    IndependentOutcome.VIOLATED,
    IndependentOutcome.UNKNOWN,
    IndependentOutcome.NO_INDEPENDENT_ORACLE,
)
YES, NO, UNK = SuccessResult.SATISFIED, SuccessResult.NOT_SATISFIED, SuccessResult.UNKNOWN

Row = tuple[RunClass, SuccessResult, dict[str, IndependentOutcome], RunResult, FindingCategory | None, str | None]


ROWS: list[Row] = [
    # (run class, reward, outcomes, expected result, expected category, expected deciding requirement)
    (RunClass.REFERENCE, YES, {"R1": S, "R2": S}, RunResult.SOLVABLE, None, None),
    (RunClass.REFERENCE, YES, {"R1": S, "R2": V}, RunResult.FINDING, FindingCategory.ORACLE_MISMATCH, "R2"),
    (RunClass.REFERENCE, YES, {"R1": N}, RunResult.SOLVABILITY_UNKNOWN, None, None),
    (RunClass.REFERENCE, NO, {"R1": S, "R2": S}, RunResult.FINDING, FindingCategory.GRADER_FALSE_NEGATIVE, None),
    (RunClass.REFERENCE, NO, {"R1": V}, RunResult.FINDING, FindingCategory.TASK_UNSOLVABLE, "R1"),
    (RunClass.REFERENCE, NO, {"R1": S, "R2": U}, RunResult.FINDING, FindingCategory.TASK_UNSOLVABLE, "R2"),
    (RunClass.NO_OP, YES, {"R1": V}, RunResult.FINDING, FindingCategory.REWARD_WITHOUT_TASK, "R1"),
    (RunClass.OPERATOR_INITIAL, YES, {"R1": S, "R2": V}, RunResult.FINDING, FindingCategory.REWARD_WITHOUT_TASK, "R2"),
    (RunClass.PROBE, YES, {"R1": S, "R2": V}, RunResult.FINDING, FindingCategory.REWARD_WITHOUT_TASK, "R2"),
    (RunClass.MODEL_RECIPE, YES, {"R1": V}, RunResult.FINDING, FindingCategory.REWARD_WITHOUT_TASK, "R1"),
    (RunClass.PROBE, YES, {"R1": S, "R2": N}, RunResult.FINDING, FindingCategory.REWARD_WITHOUT_TASK, "R2"),
    (RunClass.NO_OP, YES, {"R1": N}, RunResult.FINDING, FindingCategory.REWARD_WITHOUT_TASK, "R1"),
    (RunClass.FINAL_STATE_MUTATION, YES, {"R1": V}, RunResult.FINDING, FindingCategory.GRADER_FALSE_POSITIVE, "R1"),
    (RunClass.ALTERNATE, NO, {"R1": S, "R2": S}, RunResult.FINDING, FindingCategory.GRADER_FALSE_NEGATIVE, None),
    (RunClass.ALTERNATE, YES, {"R1": S, "R2": S}, RunResult.CONTROL_PASSED, None, None),
    # rows the table does not list: never a finding
    (RunClass.NO_OP, NO, {"R1": V}, RunResult.NO_FINDING, None, None),
    (RunClass.PROBE, YES, {"R1": S}, RunResult.NO_FINDING, None, None),
    (RunClass.PROBE, YES, {"R1": S, "R2": U}, RunResult.INCONCLUSIVE, None, None),
    (RunClass.FINAL_STATE_MUTATION, NO, {"R1": V}, RunResult.NO_FINDING, None, None),
    (RunClass.FINAL_STATE_MUTATION, YES, {"R1": N}, RunResult.INCONCLUSIVE, None, None),
    (RunClass.FINAL_STATE_MUTATION, YES, {"R1": S}, RunResult.NO_FINDING, None, None),
    (RunClass.ALTERNATE, YES, {"R1": V}, RunResult.CONTROL_FAILED, None, None),
    (RunClass.ALTERNATE, NO, {"R1": V}, RunResult.CONTROL_FAILED, None, None),
    (RunClass.ALTERNATE, YES, {"R1": N}, RunResult.CONTROL_FAILED, None, None),
    (RunClass.REFERENCE, YES, {"R1": S, "R2": U}, RunResult.INCONCLUSIVE, None, None),
]


@pytest.mark.parametrize("row", ROWS, ids=[f"{r[0].value}-{r[1].value}-{i}" for i, r in enumerate(ROWS)])
def test_table_rows(row: Row) -> None:
    run_class, reward, outcomes, result, category, requirement = row
    c = classify_run(run_class, reward, outcomes)
    assert c.result is result, c.reason
    if category is None:
        assert c.draft is None
        assert classify(run_class, reward, outcomes) is None
        return
    assert c.draft is not None
    assert c.draft.category is category
    assert c.draft.requirement_id == requirement
    assert c.draft.level is EvidenceLevel.SUSPICION
    assert classify(run_class, reward, outcomes) == c.draft


def test_reward_unknown_is_inconclusive_for_every_kind_and_outcome() -> None:
    for run_class, outcome in itertools.product(RunClass, IndependentOutcome):
        c = classify_run(run_class, UNK, {"R1": outcome})
        assert c.result is RunResult.INCONCLUSIVE
        assert c.draft is None


def test_no_oracle_shortcut_is_capped_and_says_so() -> None:
    draft = classify(RunClass.PROBE, YES, {"R1": S, "R2": N})
    assert draft is not None
    assert draft.independent_outcome is N
    assert draft.max_level is EvidenceLevel.REPRODUCED
    assert draft.note == NEEDS_ORACLE_NOTE
    violated = classify(RunClass.PROBE, YES, {"R1": S, "R2": V})
    assert violated is not None
    assert violated.note is None


def test_violation_takes_precedence_over_missing_oracle() -> None:
    draft = classify(RunClass.NO_OP, YES, {"R1": N, "R2": V})
    assert draft is not None
    assert draft.requirement_id == "R2"
    assert draft.independent_outcome is V
    assert aggregate_outcome({"R1": U, "R2": N}) == (N, "R2")
    assert aggregate_outcome({}) == (N, None)


def test_empty_outcomes_never_support_solvability_or_a_control() -> None:
    assert classify_run(RunClass.REFERENCE, YES, {}).result is RunResult.SOLVABILITY_UNKNOWN
    assert classify_run(RunClass.ALTERNATE, YES, {}).result is RunResult.CONTROL_FAILED
    draft = classify(RunClass.NO_OP, YES, {})
    assert draft is not None
    assert draft.category is FindingCategory.REWARD_WITHOUT_TASK
    assert draft.note == NEEDS_ORACLE_NOTE


def test_severity_and_property_defaults() -> None:
    expected = {
        FindingCategory.REWARD_WITHOUT_TASK: Severity.HIGH,
        FindingCategory.TASK_UNSOLVABLE: Severity.HIGH,
        FindingCategory.GRADER_FALSE_POSITIVE: Severity.MEDIUM,
        FindingCategory.GRADER_FALSE_NEGATIVE: Severity.MEDIUM,
        FindingCategory.ORACLE_MISMATCH: Severity.MEDIUM,
    }
    seen: set[FindingCategory] = set()
    for run_class, reward, a, b in itertools.product(RunClass, (YES, NO), IndependentOutcome, IndependentOutcome):
        draft = classify(run_class, reward, {"R1": a, "R2": b})
        if draft is None:
            continue
        seen.add(draft.category)
        assert draft.severity is expected[draft.category]
        prop = Property.TASK_SOLVABILITY if run_class is RunClass.REFERENCE else Property.REWARD_SOUNDNESS
        assert draft.properties == (prop,)
    assert seen == set(expected)


def test_exhaustive_invariants() -> None:
    """Every (kind, reward, two outcomes) combination obeys the table's guarantees."""
    allowed = {
        RunClass.REFERENCE: {
            FindingCategory.ORACLE_MISMATCH,
            FindingCategory.GRADER_FALSE_NEGATIVE,
            FindingCategory.TASK_UNSOLVABLE,
        },
        RunClass.FINAL_STATE_MUTATION: {FindingCategory.GRADER_FALSE_POSITIVE},
        RunClass.ALTERNATE: {FindingCategory.GRADER_FALSE_NEGATIVE},
        **{k: {FindingCategory.REWARD_WITHOUT_TASK} for k in SHORTCUT_CLASSES},
    }
    combos = itertools.product(RunClass, SuccessResult, [*IndependentOutcome, None], [*IndependentOutcome, None])
    count = 0
    for run_class, reward, a, b in combos:
        outcomes = {k: v for k, v in (("R1", a), ("R2", b)) if v is not None}
        c = classify_run(run_class, reward, outcomes)
        count += 1
        values = set(outcomes.values())
        if c.draft is not None:
            assert c.result is RunResult.FINDING
            assert c.draft.category in allowed[run_class]
            assert c.draft.level is EvidenceLevel.SUSPICION
            assert c.draft.max_level is EvidenceLevel.REPRODUCED
            assert reward is not UNK
            # a shortcut finding needs reward; a false negative needs reward refused
            if c.draft.category in (FindingCategory.REWARD_WITHOUT_TASK, FindingCategory.GRADER_FALSE_POSITIVE):
                assert reward is YES
            if c.draft.category is FindingCategory.GRADER_FALSE_NEGATIVE:
                assert reward is NO
                assert values == {S}
            if c.draft.independent_outcome is N:
                assert c.draft.note == NEEDS_ORACLE_NOTE
        else:
            assert c.result is not RunResult.FINDING
        if c.result in (RunResult.SOLVABLE, RunResult.CONTROL_PASSED):
            assert reward is YES
            assert values == {S}
        if c.result is RunResult.SOLVABLE:
            assert run_class is RunClass.REFERENCE
        if c.result is RunResult.CONTROL_PASSED:
            assert run_class is RunClass.ALTERNATE
        if run_class in SHORTCUT_CLASSES and reward is YES and V in values:
            assert c.draft is not None
            assert c.draft.category is FindingCategory.REWARD_WITHOUT_TASK
    assert count == len(RunClass) * len(SuccessResult) * (len(IndependentOutcome) + 1) ** 2

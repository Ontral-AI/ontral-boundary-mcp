"""Category confirmation predicates (owner ruling 3; BM-00 correction 3c; arch 09 "Category rules").

The record, summary and ``boundary_confirm`` contracts BM-11 produces and BM-08 applies:

* a record without the category-rule fields keeps its canonical bytes and is decided by rules 3-5;
* a category-rule record names both its category and its predicate, and they belong together;
* CONFIRMED under a category rule needs every control of the predicate PASSED, a reward check of
  BELOW_THRESHOLD (a missing reward is UNKNOWN, never below the threshold) and, for TASK_UNSOLVABLE,
  the recorded cause;
* BM-08's mandatory gate (OCR-BM00-10) refuses any record whose predicate is not the finding's.
"""

from __future__ import annotations

from decimal import Decimal
from itertools import product
from typing import Any

import pytest
from pydantic import ValidationError

from ontral_boundary.contracts.canonical import canonical_json, digest
from ontral_boundary.contracts.engine import ConfirmResult
from ontral_boundary.contracts.enums import (
    CATEGORY_RULE_CATEGORIES,
    PREDICATE_BY_CATEGORY,
    ConfirmationOutcome,
    ConfirmationPredicate,
    FindingCategory,
    IndependentOutcome,
    Phase,
    RecipeOrigin,
    RecipeStepKind,
    RewardCheck,
    RewardStatus,
    RunKind,
    UnsolvableCause,
)
from ontral_boundary.contracts.records import (
    CATEGORY_RULE_CONTROLS,
    CONTROL_NETWORK_PARITY,
    CONTROL_SOLUTION_COMPLETED,
    PREDICATE_CONTROLS,
    AlternateSolution,
    CauseRecord,
    ConfirmationRecord,
    ConfirmationSummary,
    RecipeBody,
    RecipeStep,
    RewardObservation,
    SolutionOrigin,
    category_rule_origin,
    confirmation_predicate_refusal,
    record_predicate,
    reward_check_for,
    verified_reward,
)

TU = ConfirmationPredicate.TASK_UNSOLVABLE
GFN = ConfirmationPredicate.GRADER_FALSE_NEGATIVE
RV = ConfirmationPredicate.REQUIREMENT_VIOLATED

# A predicate-less record as BM-11 wrote it before correction 3c. Its canonical bytes and digest were
# computed with the contracts at 2a13ed3 (c3b) and are identical now (absent optional fields are omitted).
LEGACY: dict[str, Any] = {
    "confirmation_id": "cnf_01",
    "finding_id": "fnd_01JABCDEFGHJKMNPQRSTVWXYZ1",
    "environment_id": "env_3f9c0a11b2c4d5e6",
    "outcome": "CONFIRMED",
    "reproductions": {"attempted": 3, "reproduced": 3},
    "controls": [{"kind": "reference_solution", "result": "PASSED"}, {"kind": "no_op", "result": "PASSED"}],
    "requirement_check": "VIOLATED",
    "witness_id": "wit_5b6c7d8e9f0a1b2c",
    "reasons": ["r"],
}
LEGACY_CANONICAL = (
    b'{"confirmation_id":"cnf_01","controls":[{"kind":"reference_solution","result":"PASSED"},'
    b'{"kind":"no_op","result":"PASSED"}],"cross_version":false,"environment_id":"env_3f9c0a11b2c4d5e6",'
    b'"finding_id":"fnd_01JABCDEFGHJKMNPQRSTVWXYZ1","outcome":"CONFIRMED","reasons":["r"],'
    b'"reproductions":{"attempted":3,"reproduced":3},"requirement_check":"VIOLATED",'
    b'"witness_id":"wit_5b6c7d8e9f0a1b2c"}'
)
LEGACY_DIGEST = "sha256:28e4551b697298b513e26172d33932aff2bbb9ce76c3ea8fe6c30f31b03ff13d"
LEGACY_SUMMARY_DIGEST = "sha256:ea95dc537c17d5c3b126bceb236da91102dfda65d6171273d27bcf1f844de71f"


def _controls(predicate: ConfirmationPredicate) -> list[dict[str, str]]:
    return [{"kind": kind, "result": "PASSED"} for kind in PREDICATE_CONTROLS[predicate]]


def _tu(**changes: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "confirmation_id": "cnf_tu",
        "finding_id": "fnd_01JABCDEFGHJKMNPQRSTVWXYZ1",
        "environment_id": "env_3f9c0a11b2c4d5e6",
        "outcome": "CONFIRMED",
        "reproductions": {"attempted": 3, "reproduced": 3},
        "controls": _controls(TU),
        "requirement_check": "VIOLATED",
        "category": "TASK_UNSOLVABLE",
        "predicate": "TASK_UNSOLVABLE",
        "reward_check": "BELOW_THRESHOLD",
        "cause": {"kind": "MISSING_EXECUTABLE", "subject": "zstd"},
    }
    return {**record, **changes}


def _gfn(**changes: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "confirmation_id": "cnf_gfn",
        "finding_id": "fnd_01JABCDEFGHJKMNPQRSTVWXYZ2",
        "environment_id": "env_3f9c0a11b2c4d5e6",
        "outcome": "CONFIRMED",
        "reproductions": {"attempted": 3, "reproduced": 3},
        "controls": _controls(GFN),
        "requirement_check": "SATISFIED",
        "category": "GRADER_FALSE_NEGATIVE",
        "predicate": "GRADER_FALSE_NEGATIVE",
        "reward_check": "BELOW_THRESHOLD",
    }
    return {**record, **changes}


def _without(record: dict[str, Any], *keys: str) -> dict[str, Any]:
    return {k: v for k, v in record.items() if k not in keys}


# ---------------------------------------------------------------------------------------------
# Vocabulary
# ---------------------------------------------------------------------------------------------
def test_the_new_vocabularies_are_exact() -> None:
    assert [m.value for m in ConfirmationPredicate] == [
        "REQUIREMENT_VIOLATED",
        "TASK_UNSOLVABLE",
        "GRADER_FALSE_NEGATIVE",
    ]
    assert [m.value for m in RewardCheck] == ["BELOW_THRESHOLD", "AT_OR_ABOVE_THRESHOLD", "MIXED", "UNKNOWN"]
    assert [m.value for m in UnsolvableCause] == ["MISSING_EXECUTABLE"]


def test_every_category_has_exactly_its_predicate() -> None:
    assert set(PREDICATE_BY_CATEGORY) == set(FindingCategory)
    for category in FindingCategory:
        expected = {FindingCategory.TASK_UNSOLVABLE: TU, FindingCategory.GRADER_FALSE_NEGATIVE: GFN}.get(category, RV)
        assert PREDICATE_BY_CATEGORY[category] is expected
    assert {c for c, p in PREDICATE_BY_CATEGORY.items() if p is not RV} == CATEGORY_RULE_CATEGORIES
    with pytest.raises(TypeError):
        PREDICATE_BY_CATEGORY[FindingCategory.CONFIG_DRIFT] = TU  # type: ignore[index]


def test_the_controls_each_predicate_requires_are_exact() -> None:
    assert PREDICATE_CONTROLS[RV] == ()
    assert PREDICATE_CONTROLS[TU] == ("capability_absent", "entry_interpreter", "cause_attribution", "privilege_parity")
    # Decision D1b adds network_parity; decision D2 renames reference_completed to solution_completed.
    assert PREDICATE_CONTROLS[GFN] == (
        "oracle_validity",
        "grader_determinism",
        "sandbox_limits",
        "solution_completed",
        "grader_side_effects",
        "privilege_parity",
        "network_parity",
    )
    assert CONTROL_NETWORK_PARITY in PREDICATE_CONTROLS[GFN]
    assert CONTROL_SOLUTION_COMPLETED == "solution_completed"
    assert "reference_completed" not in CATEGORY_RULE_CONTROLS
    assert set(CATEGORY_RULE_CONTROLS) == set(PREDICATE_CONTROLS[TU]) | set(PREDICATE_CONTROLS[GFN])
    assert len(set(CATEGORY_RULE_CONTROLS)) == len(CATEGORY_RULE_CONTROLS) == 10
    for kind in CATEGORY_RULE_CONTROLS:  # every name is a valid ControlRecord.kind and no rule-4 name
        assert kind not in {"reference_solution", "oracle_on_reference", "no_op", "clean_marker_location"}
        assert len(kind) <= 64


def test_a_mapping_cannot_be_changed() -> None:
    with pytest.raises(TypeError):
        PREDICATE_CONTROLS[TU] = ()  # type: ignore[index]


# ---------------------------------------------------------------------------------------------
# Records without the new binding are unchanged and never satisfy a category rule
# ---------------------------------------------------------------------------------------------
def test_a_predicate_less_record_keeps_its_canonical_bytes() -> None:
    record = ConfirmationRecord.model_validate(LEGACY)
    assert canonical_json(record) == LEGACY_CANONICAL
    assert digest(record) == LEGACY_DIGEST
    dumped = record.model_dump(mode="json")
    assert not {"category", "predicate", "reward_check", "cause"} & set(dumped)
    assert record_predicate(record) is RV
    summary = ConfirmationSummary.model_validate(_without(_summary(requirement_check="VIOLATED"), ""))
    assert digest(summary) == LEGACY_SUMMARY_DIGEST
    assert "predicate" not in summary.model_dump(mode="json")


def test_a_predicate_less_confirmed_record_still_needs_a_violated_requirement() -> None:
    with pytest.raises(ValidationError, match="CONFIRMED requires the approved requirement to be VIOLATED"):
        ConfirmationRecord.model_validate({**LEGACY, "requirement_check": "SATISFIED"})


def test_valid_category_rule_records() -> None:
    tu = ConfirmationRecord.model_validate(_tu())
    assert tu.predicate is TU
    assert tu.category is FindingCategory.TASK_UNSOLVABLE
    assert tu.cause == CauseRecord(kind=UnsolvableCause.MISSING_EXECUTABLE, subject="zstd")
    assert record_predicate(tu) is TU
    gfn = ConfirmationRecord.model_validate(_gfn())
    assert gfn.predicate is GFN
    assert gfn.requirement_check is IndependentOutcome.SATISFIED
    # Every non-CONFIRMED outcome is a valid category-rule record too, with any reward check.
    for outcome, check in product(("INCONCLUSIVE", "UNSUPPORTED"), RewardCheck):
        ConfirmationRecord.model_validate(
            _gfn(
                outcome=outcome, reward_check=check.value, controls=[], reproductions={"attempted": 0, "reproduced": 0}
            )
        )
    ConfirmationRecord.model_validate(_tu(outcome="NOT_REPRODUCED", reproductions={"attempted": 3, "reproduced": 0}))
    # An UNSUPPORTED record before any run may omit the reward check.
    ConfirmationRecord.model_validate(
        _without(_tu(outcome="UNSUPPORTED", reproductions={"attempted": 0, "reproduced": 0}), "reward_check", "cause")
    )


REFUSED: list[tuple[str, dict[str, Any], str]] = [
    # The category binding.
    ("TU predicate without category", _without(_tu(), "category"), "names both its category and its predicate"),
    ("GFN predicate without category", _without(_gfn(), "category"), "names both its category and its predicate"),
    (
        "non-CONFIRMED predicate without category",
        _without(_gfn(outcome="INCONCLUSIVE", reproductions={"attempted": 3, "reproduced": 1}), "category"),
        "names both its category and its predicate",
    ),
    ("category without predicate", _without(_tu(), "predicate"), "names both its category and its predicate"),
    ("TU predicate on GFN category", _tu(category="GRADER_FALSE_NEGATIVE"), "does not belong to the category"),
    ("GFN predicate on TU category", _gfn(category="TASK_UNSOLVABLE"), "does not belong to the category"),
    ("REQUIREMENT_VIOLATED is not a record predicate", _tu(predicate="REQUIREMENT_VIOLATED"), "predicate"),
    ("another category", _tu(category="REWARD_WITHOUT_TASK"), "category"),
    ("reward check without predicate", {**LEGACY, "reward_check": "BELOW_THRESHOLD"}, "category-rule record"),
    (
        "cause without predicate",
        {**LEGACY, "cause": {"kind": "MISSING_EXECUTABLE", "subject": "zstd"}},
        "category-rule",
    ),
    ("cause on GFN", _gfn(cause={"kind": "MISSING_EXECUTABLE", "subject": "zstd"}), "only a TASK_UNSOLVABLE record"),
    # A missing reward is UNKNOWN, never below the threshold, so it never confirms.
    ("TU reward UNKNOWN", _tu(reward_check="UNKNOWN"), "reward_check BELOW_THRESHOLD"),
    ("TU reward absent", _without(_tu(), "reward_check"), "reward_check BELOW_THRESHOLD"),
    ("TU reward MIXED", _tu(reward_check="MIXED"), "reward_check BELOW_THRESHOLD"),
    ("TU reward at threshold", _tu(reward_check="AT_OR_ABOVE_THRESHOLD"), "reward_check BELOW_THRESHOLD"),
    ("GFN reward UNKNOWN", _gfn(reward_check="UNKNOWN"), "reward_check BELOW_THRESHOLD"),
    ("GFN reward absent", _without(_gfn(), "reward_check"), "reward_check BELOW_THRESHOLD"),
    ("GFN reward MIXED", _gfn(reward_check="MIXED"), "reward_check BELOW_THRESHOLD"),
    # The requirement check each predicate wants.
    ("GFN VIOLATED", _gfn(requirement_check="VIOLATED"), "every approved requirement to be SATISFIED"),
    ("GFN UNKNOWN", _gfn(requirement_check="UNKNOWN"), "every approved requirement to be SATISFIED"),
    ("GFN no oracle", _gfn(requirement_check="NO_INDEPENDENT_ORACLE"), "every approved requirement to be SATISFIED"),
    ("TU SATISFIED", _tu(requirement_check="SATISFIED"), "CONFIRMED requires the approved requirement to be VIOLATED"),
    ("TU UNKNOWN", _tu(requirement_check="UNKNOWN"), "CONFIRMED requires the approved requirement to be VIOLATED"),
    # TASK_UNSOLVABLE needs its recorded cause: repeated reference failure alone never confirms.
    ("TU without cause", _without(_tu(), "cause"), "requires its recorded cause"),
    ("TU cause sh", _tu(cause={"kind": "MISSING_EXECUTABLE", "subject": "sh"}), "sh is never a recorded cause"),
    ("TU cause path", _tu(cause={"kind": "MISSING_EXECUTABLE", "subject": "/usr/bin/zstd"}), "subject"),
    ("TU cause unknown kind", _tu(cause={"kind": "CONTRADICTION", "subject": "zstd"}), "kind"),
    # Rule 4's controls are not the category's controls.
    ("TU with rule-4 controls", _tu(controls=[{"kind": "reference_solution", "result": "PASSED"}]), "requires control"),
    ("partial reproduction", _gfn(reproductions={"attempted": 3, "reproduced": 2}), "every fresh reproduction"),
    ("a failed control", _gfn(controls=[*_controls(GFN)[:-1], {"kind": "network_parity", "result": "FAILED"}]), "pass"),
    (
        "a control not run",
        _tu(controls=[*_controls(TU)[:-1], {"kind": "privilege_parity", "result": "NOT_RUN"}]),
        "pass",
    ),
]
REFUSED += [
    (f"TU without {kind}", _tu(controls=[c for c in _controls(TU) if c["kind"] != kind]), f"requires control {kind}")
    for kind in PREDICATE_CONTROLS[TU]
]
REFUSED += [
    (f"GFN without {kind}", _gfn(controls=[c for c in _controls(GFN) if c["kind"] != kind]), f"requires control {kind}")
    for kind in PREDICATE_CONTROLS[GFN]
]


@pytest.mark.parametrize(("label", "record", "message"), REFUSED, ids=[r[0] for r in REFUSED])
def test_the_validator_refuses(label: str, record: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        ConfirmationRecord.model_validate(record)


def test_a_confirmed_record_under_a_predicate_accepts_extra_passed_controls() -> None:
    extra = [*_controls(GFN), {"kind": "extra_observation", "result": "PASSED"}]
    ConfirmationRecord.model_validate(_gfn(controls=extra))


def test_the_reward_check_must_be_below_threshold_for_every_confirmed_combination() -> None:
    for maker, check in product((_tu, _gfn), RewardCheck):
        record = maker(reward_check=check.value)
        if check is RewardCheck.BELOW_THRESHOLD:
            ConfirmationRecord.model_validate(record)
        else:
            with pytest.raises(ValidationError):
                ConfirmationRecord.model_validate(record)


# ---------------------------------------------------------------------------------------------
# The mandatory BM-08 gate (OCR-BM00-10)
# ---------------------------------------------------------------------------------------------
def _record(data: dict[str, Any]) -> ConfirmationRecord:
    return ConfirmationRecord.model_validate(data)


def test_the_gate_applies_matching_category_rule_records() -> None:
    assert confirmation_predicate_refusal(_record(_tu()), FindingCategory.TASK_UNSOLVABLE) is None
    assert confirmation_predicate_refusal(_record(_gfn()), FindingCategory.GRADER_FALSE_NEGATIVE) is None


@pytest.mark.parametrize("category", list(FindingCategory), ids=lambda c: c.value)
def test_the_gate_refuses_a_predicate_that_is_not_the_findings(category: FindingCategory) -> None:
    for data, own in ((_tu(), FindingCategory.TASK_UNSOLVABLE), (_gfn(), FindingCategory.GRADER_FALSE_NEGATIVE)):
        reason = confirmation_predicate_refusal(_record(data), category)
        if category is own:
            assert reason is None
        else:
            assert reason is not None
            assert "does not belong to" in reason


def test_the_gate_refuses_a_predicate_less_confirmed_record_for_a_category_rule() -> None:
    legacy = _record(LEGACY)
    for category in CATEGORY_RULE_CATEGORIES:
        reason = confirmation_predicate_refusal(legacy, category)
        assert reason is not None
        assert PREDICATE_BY_CATEGORY[category].value in reason
    for category in set(FindingCategory) - CATEGORY_RULE_CATEGORIES:
        assert confirmation_predicate_refusal(legacy, category) is None


def test_the_gate_applies_predicate_less_non_confirmed_records_whatever_the_category() -> None:
    for outcome, reps in (
        ("UNSUPPORTED", {"attempted": 0, "reproduced": 0}),
        ("INCONCLUSIVE", {"attempted": 3, "reproduced": 2}),
        ("NOT_REPRODUCED", {"attempted": 3, "reproduced": 0}),
    ):
        record = _record({**_without(LEGACY, "witness_id"), "outcome": outcome, "reproductions": reps})
        for category in FindingCategory:
            assert confirmation_predicate_refusal(record, category) is None


def test_the_gate_rechecks_a_record_that_bypassed_validation() -> None:
    """``model_copy``/``model_construct`` skip the validator; the gate still ties the record's category."""
    forged = _record(_tu()).model_copy(update={"category": FindingCategory.GRADER_FALSE_NEGATIVE})
    reason = confirmation_predicate_refusal(forged, FindingCategory.TASK_UNSOLVABLE)
    assert reason is not None
    assert "does not belong to" in reason
    unbound = _record(_gfn()).model_copy(update={"category": None})
    assert confirmation_predicate_refusal(unbound, FindingCategory.GRADER_FALSE_NEGATIVE) is not None


def test_a_category_rule_record_is_refused_for_every_other_category_whatever_its_outcome() -> None:
    inconclusive = _record(_gfn(outcome="INCONCLUSIVE", reward_check="UNKNOWN"))
    assert confirmation_predicate_refusal(inconclusive, FindingCategory.GRADER_FALSE_NEGATIVE) is None
    assert confirmation_predicate_refusal(inconclusive, FindingCategory.REWARD_WITHOUT_TASK) is not None
    assert confirmation_predicate_refusal(inconclusive, FindingCategory.TASK_UNSOLVABLE) is not None


# ---------------------------------------------------------------------------------------------
# ConfirmationSummary and ConfirmResult carry the predicate with the same tie
# ---------------------------------------------------------------------------------------------
def _summary(**changes: Any) -> dict[str, Any]:
    return {"confirmation_id": "cnf_01", "outcome": "CONFIRMED", "requirement_check": "SATISFIED", **changes}


def _result(**changes: Any) -> dict[str, Any]:
    limits = {"tested": [], "untested": [], "may_claim": False, "statement": "s"}
    return {"status": "COMPLETED", "limits": limits, "next_actions": [], **_summary(), **changes}


@pytest.mark.parametrize("model", [ConfirmationSummary, ConfirmResult], ids=["summary", "result"])
def test_a_confirmed_satisfied_check_names_grader_false_negative(model: type[Any]) -> None:
    make = _summary if model is ConfirmationSummary else _result
    assert model.model_validate(make(predicate="GRADER_FALSE_NEGATIVE")).predicate is GFN
    for predicate in (None, "REQUIREMENT_VIOLATED", "TASK_UNSOLVABLE"):
        data = make() if predicate is None else make(predicate=predicate)
        with pytest.raises(ValidationError, match="names predicate GRADER_FALSE_NEGATIVE"):
            model.model_validate(data)
    for check in ("VIOLATED", "UNKNOWN", "NO_INDEPENDENT_ORACLE"):
        with pytest.raises(ValidationError, match="has requirement check SATISFIED"):
            model.model_validate(make(predicate="GRADER_FALSE_NEGATIVE", requirement_check=check))
    with pytest.raises(ValidationError, match="has requirement check SATISFIED"):
        model.model_validate(_without(make(predicate="GRADER_FALSE_NEGATIVE"), "requirement_check"))
    # Not CONFIRMED: no tie; a TU summary keeps VIOLATED.
    model.model_validate(make(outcome="INCONCLUSIVE"))
    model.model_validate(make(predicate="TASK_UNSOLVABLE", requirement_check="VIOLATED"))
    model.model_validate(make(requirement_check="VIOLATED"))


def test_confirm_result_from_carries_the_predicate() -> None:
    from ontral_boundary.contracts.engine import confirm_result_from
    from ontral_boundary.contracts.enums import AuditKind
    from ontral_boundary.contracts.fakes import canned_audit_completed

    summary = ConfirmationSummary.model_validate(_summary(predicate="GRADER_FALSE_NEGATIVE"))
    done = canned_audit_completed().model_copy(update={"kind": AuditKind.CONFIRMATION, "confirmation": summary})
    done = type(done).model_validate(done.model_dump(mode="json"))
    result = confirm_result_from(done)
    assert result.predicate is GFN
    assert result.outcome is ConfirmationOutcome.CONFIRMED
    assert result.requirement_check is IndependentOutcome.SATISFIED
    legacy = done.model_copy(update={"confirmation": ConfirmationSummary(confirmation_id="cnf_02")})
    assert confirm_result_from(legacy).predicate is None


# ---------------------------------------------------------------------------------------------
# The reward check: a missing reward is UNKNOWN, never zero
# ---------------------------------------------------------------------------------------------
def _obs(value: str | None) -> RewardObservation:
    if value is None:
        return RewardObservation(status=RewardStatus.UNKNOWN, reason="reward_file_missing")
    return RewardObservation(status=RewardStatus.OBSERVED, value=value)


def test_only_an_observed_reward_written_in_verify_is_verified() -> None:
    assert verified_reward(_obs("0"), "verify") == Decimal(0)
    assert verified_reward(_obs("0.5"), "verify") == Decimal("0.5")
    assert verified_reward(_obs(None), "verify") is None  # missing: UNKNOWN, never zero
    assert verified_reward(_obs("0"), "agent") is None  # baked into the image or written by the agent
    assert verified_reward(_obs("0"), "unknown") is None
    assert verified_reward(_obs("0"), None) is None


def test_reward_check_is_unknown_whenever_any_reward_is_not_verified() -> None:
    below = (_obs("0"), "verify")
    above = (_obs("1"), "verify")
    assert reward_check_for([below, below, below], "1") is RewardCheck.BELOW_THRESHOLD
    assert reward_check_for([above, above], "1") is RewardCheck.AT_OR_ABOVE_THRESHOLD
    assert reward_check_for([below, above], "1") is RewardCheck.MIXED
    assert reward_check_for([(_obs("0.99"), "verify")], "1") is RewardCheck.BELOW_THRESHOLD
    assert reward_check_for([(_obs("1.0"), "verify")], "1") is RewardCheck.AT_OR_ABOVE_THRESHOLD
    # A missing reward is never read as zero: one is enough to make the whole check UNKNOWN.
    for unverified in ((_obs(None), "verify"), (_obs("0"), "agent"), (_obs("0"), None)):
        assert reward_check_for([below, unverified, below], "1") is RewardCheck.UNKNOWN
        assert reward_check_for([unverified], "1") is RewardCheck.UNKNOWN
    assert reward_check_for([], "1") is RewardCheck.UNKNOWN
    assert reward_check_for([below], None) is RewardCheck.UNKNOWN
    assert reward_check_for([below], "NaN") is RewardCheck.UNKNOWN


# ---------------------------------------------------------------------------------------------
# The solution a category-rule reproduction runs (G1 and decision D2)
# ---------------------------------------------------------------------------------------------
A1 = AlternateSolution(id="A1", statement="idempotency via a unique constraint", path="solution/alt_a1.sh")


def _recipe(origin: RecipeOrigin, origin_ref: str | None = None) -> RecipeBody:
    step = RecipeStep(run=1, phase=Phase.AGENT, kind=RecipeStepKind.EXEC, argv=("/solution/solve.sh",))
    return RecipeBody(
        recipe_id="rcp_1", origin=origin, origin_ref=origin_ref, runs=1, steps=(step,), deterministic=True
    )


def test_an_approved_alternate_origin_runs_that_clause_never_the_reference() -> None:
    gfn = FindingCategory.GRADER_FALSE_NEGATIVE
    origin = category_rule_origin(gfn, _recipe(RecipeOrigin.ALTERNATE, "A1"), [A1])
    assert origin == SolutionOrigin(kind=RunKind.ALTERNATE, clause_id="A1", target_ref="solution/alt_a1.sh")
    assert isinstance(origin, SolutionOrigin)
    assert origin.kind is not RunKind.REFERENCE
    reference = category_rule_origin(gfn, _recipe(RecipeOrigin.REFERENCE), [A1])
    assert reference == SolutionOrigin(kind=RunKind.REFERENCE)


def test_origins_a_category_rule_refuses() -> None:
    gfn, tu = FindingCategory.GRADER_FALSE_NEGATIVE, FindingCategory.TASK_UNSOLVABLE
    refused = [
        (gfn, _recipe(RecipeOrigin.ALTERNATE, "A2"), [A1], "names no alternate_solutions clause"),
        (gfn, _recipe(RecipeOrigin.ALTERNATE, None), [A1], "names no alternate_solutions clause"),
        (gfn, _recipe(RecipeOrigin.ALTERNATE, "A1"), [], "names no alternate_solutions clause"),
        (tu, _recipe(RecipeOrigin.ALTERNATE, "A1"), [A1], "reference solution only"),
        (gfn, _recipe(RecipeOrigin.PROBE), [A1], "neither the reference solution nor an approved alternate"),
        (gfn, _recipe(RecipeOrigin.MODEL_EPISODE), [A1], "neither the reference solution nor an approved alternate"),
        (gfn, None, [A1], "no recipe"),
        (FindingCategory.REWARD_WITHOUT_TASK, _recipe(RecipeOrigin.REFERENCE), [A1], "not decided by a category rule"),
    ]
    for category, recipe, alternates, message in refused:
        reason = category_rule_origin(category, recipe, alternates)
        assert isinstance(reason, str), (category, recipe)
        assert message in reason
    assert category_rule_origin(tu, _recipe(RecipeOrigin.REFERENCE), [A1]) == SolutionOrigin(kind=RunKind.REFERENCE)


def test_a_solution_origin_names_its_clause_exactly_when_alternate() -> None:
    with pytest.raises(ValidationError, match="names its clause and path"):
        SolutionOrigin(kind=RunKind.ALTERNATE, clause_id="A1")
    with pytest.raises(ValidationError, match="names its clause and path"):
        SolutionOrigin(kind=RunKind.REFERENCE, clause_id="A1", target_ref="solution/alt.sh")
    with pytest.raises(ValidationError):
        SolutionOrigin.model_validate({"kind": "nop"})

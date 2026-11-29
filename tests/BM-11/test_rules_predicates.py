"""CONFIRM-RULES-001 (UNIT), the predicate dimension (ruling 3; design 6.1 and 15).

``decide`` gains ``predicate`` and ``required_controls``. This file restates the table per predicate
without calling the implementation and requires, for every combination:

* exactly one row matches, and CONFIRMED appears in exactly one row per predicate;
* the default arguments are byte-identical to ``REQUIREMENT_VIOLATED`` with no required controls;
* a required control that is absent counts as not run, so it blocks both CONFIRMED and NOT_REPRODUCED;
* GRADER_FALSE_NEGATIVE wants every approved requirement SATISFIED, every other predicate VIOLATED.

A Hypothesis property adds: CONFIRMED implies every required control present and PASSED, every run
reproduced, the wanted outcome, APPROVED and SAME.
"""

from __future__ import annotations

import itertools
import json
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from ontral_boundary.confirmation.rules import (
    REASON_NOT_SATISFIED,
    REASON_NOT_VIOLATED,
    ControlOutcome,
    Decision,
    Rule,
    VersionMatch,
    decide,
)
from ontral_boundary.contracts.enums import (
    ConfirmationOutcome,
    ConfirmationPredicate,
    ControlResult,
    EvidenceLevel,
    IndependentOutcome,
    SpecStatus,
)
from ontral_boundary.contracts.records import (
    CONTROL_CAPABILITY_ABSENT,
    CONTROL_NETWORK_PARITY,
    PREDICATE_CONTROLS,
)

P = ConfirmationPredicate
TU, GFN, RV = P.TASK_UNSOLVABLE, P.GRADER_FALSE_NEGATIVE, P.REQUIREMENT_VIOLATED
LEGACY = ("reference", "no_op")


def control_sets(predicate: ConfirmationPredicate) -> list[tuple[ControlOutcome, ...]]:
    """Empty; the legacy pair; the predicate's full set PASSED; one NOT_RUN; one FAILED; one missing."""
    kinds = PREDICATE_CONTROLS[predicate] or LEGACY
    full = tuple(ControlOutcome(k, ControlResult.PASSED) for k in kinds)
    return [
        (),
        tuple(ControlOutcome(k, ControlResult.PASSED) for k in LEGACY),
        full,
        (*full[:-1], ControlOutcome(kinds[-1], ControlResult.NOT_RUN)),
        (ControlOutcome(kinds[0], ControlResult.FAILED), *full[1:]),
        full[1:],
    ]


Combo = tuple[
    tuple[bool, ...], tuple[IndependentOutcome, ...], tuple[ControlOutcome, ...], SpecStatus, VersionMatch, bool, bool
]


ROW_OUTCOME = {
    "UNSUPPORTED": ConfirmationOutcome.UNSUPPORTED,
    "ENVIRONMENT_CHANGED": ConfirmationOutcome.UNSUPPORTED,
    "VERSION_UNREPRODUCIBLE": ConfirmationOutcome.UNSUPPORTED,
    "NO_ATTEMPTS": ConfirmationOutcome.INCONCLUSIVE,
    "EXECUTION_FAILED": ConfirmationOutcome.INCONCLUSIVE,
    "CONTROL_FAILED": ConfirmationOutcome.INCONCLUSIVE,
    "NOT_REPRODUCED": ConfirmationOutcome.NOT_REPRODUCED,
    "NOT_REPRODUCED_CONTROLS_NOT_RUN": ConfirmationOutcome.INCONCLUSIVE,
    "FLAKY": ConfirmationOutcome.INCONCLUSIVE,
    "REPRODUCED_BLOCKED": ConfirmationOutcome.INCONCLUSIVE,
    "CONFIRMED": ConfirmationOutcome.CONFIRMED,
}
ROW_LEVEL = {
    "UNSUPPORTED": None,
    "ENVIRONMENT_CHANGED": None,
    "VERSION_UNREPRODUCIBLE": None,
    "NO_ATTEMPTS": None,
    "EXECUTION_FAILED": None,
    "CONTROL_FAILED": EvidenceLevel.INCONCLUSIVE,
    "NOT_REPRODUCED": EvidenceLevel.NOT_REPRODUCED,
    "NOT_REPRODUCED_CONTROLS_NOT_RUN": EvidenceLevel.INCONCLUSIVE,
    "FLAKY": EvidenceLevel.REPRODUCED,
    "REPRODUCED_BLOCKED": EvidenceLevel.REPRODUCED,
    "CONFIRMED": EvidenceLevel.CONFIRMED,
}


def combinations(predicate: ConfirmationPredicate) -> Iterator[Combo]:
    for n in range(4):
        for reps in itertools.product((False, True), repeat=n):
            for checks in itertools.product(tuple(IndependentOutcome), repeat=n):
                for controls in control_sets(predicate):
                    for status in (SpecStatus.APPROVED, SpecStatus.DRAFT):
                        for version in VersionMatch:
                            for unsupported in (False, True):
                                for failed_run in (False, True):
                                    yield reps, checks, controls, status, version, unsupported, failed_run


def expected_row(predicate: ConfirmationPredicate, combo: Combo) -> list[str]:
    """The table, restated per predicate: each row is a predicate over the raw inputs."""
    reps, checks, controls, status, version, unsupported, failed_run = combo
    n, k = len(reps), sum(reps)
    required = PREDICATE_CONTROLS[predicate]
    kinds = {c.kind for c in controls}
    cannot_run = unsupported or version in (VersionMatch.CHANGED, VersionMatch.UNREPRODUCIBLE)
    any_failed = any(c.result is ControlResult.FAILED for c in controls)
    all_passed = (
        len(controls) > 0 and all(c.result is ControlResult.PASSED for c in controls) and set(required) <= kinds
    )
    wanted = IndependentOutcome.SATISFIED if predicate is GFN else IndependentOutcome.VIOLATED
    all_wanted = n > 0 and all(c is wanted for c in checks)
    executed = not cannot_run and n > 0 and not failed_run
    runnable = executed and not any_failed
    confirmed = (
        runnable
        and k == n
        and all_wanted
        and status is SpecStatus.APPROVED
        and all_passed
        and version is VersionMatch.SAME
    )
    rows = {
        "UNSUPPORTED": unsupported,
        "ENVIRONMENT_CHANGED": not unsupported and version is VersionMatch.CHANGED,
        "VERSION_UNREPRODUCIBLE": not unsupported and version is VersionMatch.UNREPRODUCIBLE,
        "NO_ATTEMPTS": not cannot_run and n == 0,
        "EXECUTION_FAILED": not cannot_run and n > 0 and failed_run,
        "CONTROL_FAILED": executed and any_failed,
        "NOT_REPRODUCED": runnable and k == 0 and all_passed,
        "NOT_REPRODUCED_CONTROLS_NOT_RUN": runnable and k == 0 and not all_passed,
        "FLAKY": runnable and 0 < k < n,
        "REPRODUCED_BLOCKED": runnable and k == n and not confirmed,
        "CONFIRMED": confirmed,
    }
    return [name for name, hit in rows.items() if hit]


def _decide(predicate: ConfirmationPredicate, combo: Combo) -> Decision:
    reps, checks, controls, status, version, unsupported, failed_run = combo
    return decide(
        reps,
        controls,
        checks,
        status,
        version,
        unsupported_reason="unsupported" if unsupported else None,
        execution_failures=("run 2 did not complete",) if failed_run else (),
        predicate=predicate,
        required_controls=PREDICATE_CONTROLS[predicate],
    )


@pytest.mark.case("CONFIRM-RULES-001")
@pytest.mark.parametrize("predicate", list(P), ids=lambda p: p.value)
def test_every_combination_maps_to_exactly_one_row_per_predicate(
    predicate: ConfirmationPredicate, tmp_path: Path, evidence_dir: Path | None
) -> None:
    """The predicate dimension's truth table (CONFIRM-RULES-001's amended required behaviour).

    Every combination of reproductions, checks, controls (with the predicate's required kinds), approval,
    version, support and execution maps to exactly one row; the outcome and level are the row's; CONFIRMED
    appears in exactly one row per predicate, once per attempt count and qualifying control set; and the
    generated truth table is written as evidence.
    """
    table: Counter[tuple[str, str]] = Counter()
    confirmed: list[dict[str, object]] = []
    total = 0
    for combo in combinations(predicate):
        total += 1
        rows = expected_row(predicate, combo)
        assert len(rows) == 1, (combo, rows)
        row = rows[0]
        decision = _decide(predicate, combo)
        assert decision.rule.value == row, (combo, decision)
        assert decision.outcome is ROW_OUTCOME[row], (row, decision)
        assert decision.finding_level is ROW_LEVEL[row], (row, decision)
        assert decision.predicate is predicate
        table[(row, decision.outcome.value)] += 1
        if decision.outcome is ConfirmationOutcome.CONFIRMED:
            reps, checks, controls, status, version, _unsupported, _failed = combo
            confirmed.append(
                {
                    "attempts": len(reps),
                    "checks": sorted({c.value for c in checks}),
                    "controls": sorted({f"{c.kind}:{c.result.value}" for c in controls}),
                    "spec_status": status.value,
                    "version": version.value,
                }
            )
    # CONFIRMED appears in exactly one row per predicate, and only for the qualifying inputs.
    assert {row for row, outcome in table if outcome == "CONFIRMED"} == {"CONFIRMED"}
    wanted = (IndependentOutcome.SATISFIED if predicate is GFN else IndependentOutcome.VIOLATED).value
    required = set(PREDICATE_CONTROLS[predicate])
    for item in confirmed:
        assert item["spec_status"] == "APPROVED"
        assert item["version"] == "SAME"
        assert item["checks"] == [wanted]
        kinds = {str(c).split(":")[0] for c in item["controls"]}  # type: ignore[attr-defined]
        assert {str(c).split(":")[1] for c in item["controls"]} == {"PASSED"}  # type: ignore[attr-defined]
        assert required <= kinds
    qualifying_sets = sum(
        1
        for controls in control_sets(predicate)
        if controls
        and all(c.result is ControlResult.PASSED for c in controls)
        and required <= {c.kind for c in controls}
    )
    assert len(confirmed) == 3 * qualifying_sets  # one per attempt count (1, 2, 3) and qualifying set
    # Rules 1-6 as written confirm on any non-empty all-PASSED set (the legacy pair, the full set, one
    # dropped); a category rule only on its full required set.
    assert qualifying_sets == (3 if predicate is RV else 1)
    assert {row for row, _outcome in table} == {r.value for r in Rule}  # every row is reachable
    report = {
        "case": "CONFIRM-RULES-001",
        "predicate": predicate.value,
        "required_controls": list(PREDICATE_CONTROLS[predicate]),
        "combinations": total,
        "rows": [{"row": r, "outcome": o, "count": n} for (r, o), n in sorted(table.items())],
        "confirmed_inputs": confirmed,
    }
    (tmp_path / "truth_table.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    if evidence_dir is not None:
        name = f"BM-11_CONFIRM-RULES-001_truth_table_{predicate.value}.json"
        (evidence_dir / name).write_text(json.dumps(report, indent=2), encoding="utf-8")


@pytest.mark.case("CONFIRM-RULES-001")
def test_the_default_arguments_are_byte_identical_to_rules_1_to_6() -> None:
    for combo in combinations(RV):
        reps, checks, controls, status, version, unsupported, failed_run = combo
        reason = "unsupported" if unsupported else None
        failures = ("run 2 did not complete",) if failed_run else ()
        default = decide(
            reps, controls, checks, status, version, unsupported_reason=reason, execution_failures=failures
        )
        explicit = decide(
            reps,
            controls,
            checks,
            status,
            version,
            unsupported_reason=reason,
            execution_failures=failures,
            predicate=RV,
            required_controls=(),
        )
        assert default == explicit
        assert default.predicate is RV
        assert repr(default) == repr(explicit)


@pytest.mark.case("CONFIRM-UNSOLV-002")
def test_rule_4_controls_never_confirm_a_category_rule() -> None:
    """Design 15's UNIT: today's reference/no-op controls would CONFIRM; the predicate needs its own."""
    args = (
        [True] * 3,
        [ControlOutcome("reference_solution", ControlResult.PASSED), ControlOutcome("no_op", ControlResult.PASSED)],
        [IndependentOutcome.VIOLATED] * 3,
        SpecStatus.APPROVED,
        VersionMatch.SAME,
    )
    assert decide(*args).outcome is ConfirmationOutcome.CONFIRMED  # rules 1-6 as written
    decision = decide(*args, predicate=TU, required_controls=PREDICATE_CONTROLS[TU])
    assert decision.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert f"control {CONTROL_CAPABILITY_ABSENT} did not run" in decision.reasons


def test_a_missing_required_control_blocks_not_reproduced_too() -> None:
    controls = [ControlOutcome(k, ControlResult.PASSED) for k in PREDICATE_CONTROLS[GFN] if k != CONTROL_NETWORK_PARITY]
    decision = decide(
        [False] * 3,
        controls,
        [IndependentOutcome.VIOLATED] * 3,
        SpecStatus.APPROVED,
        VersionMatch.SAME,
        predicate=GFN,
        required_controls=PREDICATE_CONTROLS[GFN],
    )
    assert decision.rule is Rule.NOT_REPRODUCED_CONTROLS_NOT_RUN
    assert f"control {CONTROL_NETWORK_PARITY} did not run" in decision.reasons


@pytest.mark.parametrize(
    ("predicate", "check", "outcome", "reason"),
    [
        (GFN, IndependentOutcome.SATISFIED, ConfirmationOutcome.CONFIRMED, None),
        (GFN, IndependentOutcome.VIOLATED, ConfirmationOutcome.INCONCLUSIVE, REASON_NOT_SATISFIED),
        (GFN, IndependentOutcome.UNKNOWN, ConfirmationOutcome.INCONCLUSIVE, REASON_NOT_SATISFIED),
        (TU, IndependentOutcome.VIOLATED, ConfirmationOutcome.CONFIRMED, None),
        (TU, IndependentOutcome.SATISFIED, ConfirmationOutcome.INCONCLUSIVE, REASON_NOT_VIOLATED),
    ],
)
def test_rule_6_wants_satisfied_only_for_a_grader_false_negative(
    predicate: ConfirmationPredicate, check: IndependentOutcome, outcome: ConfirmationOutcome, reason: str | None
) -> None:
    controls = [ControlOutcome(k, ControlResult.PASSED) for k in PREDICATE_CONTROLS[predicate]]
    decision = decide(
        [True] * 3,
        controls,
        [check] * 3,
        SpecStatus.APPROVED,
        VersionMatch.SAME,
        predicate=predicate,
        required_controls=PREDICATE_CONTROLS[predicate],
    )
    assert decision.outcome is outcome
    if reason is not None:
        assert reason in decision.reasons


_RESULTS = st.sampled_from(tuple(ControlResult))
_KINDS = st.sampled_from(("reference", "no_op", *PREDICATE_CONTROLS[TU], *PREDICATE_CONTROLS[GFN]))


@settings(max_examples=400, deadline=None)
@given(
    predicate=st.sampled_from(tuple(P)),
    reps=st.lists(st.booleans(), max_size=5),
    checks_seed=st.lists(st.sampled_from(tuple(IndependentOutcome)), min_size=5, max_size=5),
    controls=st.lists(st.tuples(_KINDS, _RESULTS), max_size=8),
    status=st.sampled_from(tuple(SpecStatus)),
    version=st.sampled_from(tuple(VersionMatch)),
)
def test_confirmed_implies_every_required_control_passed_and_the_wanted_outcome(  # noqa: PLR0917
    predicate: ConfirmationPredicate,
    reps: list[bool],
    checks_seed: list[IndependentOutcome],
    controls: list[tuple[str, ControlResult]],
    status: SpecStatus,
    version: VersionMatch,
) -> None:
    checks = checks_seed[: len(reps)]
    outcomes = [ControlOutcome(k, r) for k, r in controls]
    decision = decide(
        reps,
        outcomes,
        checks,
        status,
        version,
        predicate=predicate,
        required_controls=PREDICATE_CONTROLS[predicate],
    )
    if decision.outcome is not ConfirmationOutcome.CONFIRMED:
        return
    wanted = IndependentOutcome.SATISFIED if predicate is GFN else IndependentOutcome.VIOLATED
    assert reps
    assert all(reps)
    assert all(c is wanted for c in checks)
    assert status is SpecStatus.APPROVED
    assert version is VersionMatch.SAME
    assert all(c.result is ControlResult.PASSED for c in outcomes)
    assert set(PREDICATE_CONTROLS[predicate]) <= {c.kind for c in outcomes}

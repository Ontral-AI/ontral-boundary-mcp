"""CONFIRM-RULES-001 (UNIT): the outcome rule table is exhaustive and CONFIRMED has exactly one row.

The expected outcome is computed from an independent restatement of the build prompt's table (one
predicate per row, written without calling the implementation), every combination is required to
match exactly one row, and the generated truth table is written as evidence.
"""

from __future__ import annotations

import itertools
import json
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

import pytest

from ontral_boundary.confirmation.rules import (
    REASON_ENVIRONMENT_CHANGED,
    REASON_NO_ORACLE,
    REASON_NOT_APPROVED,
    ControlOutcome,
    Rule,
    VersionMatch,
    decide,
)
from ontral_boundary.contracts.enums import (
    ConfirmationOutcome,
    ControlResult,
    EvidenceLevel,
    IndependentOutcome,
    SpecStatus,
)

CONTROL_KINDS = ("reference", "no_op")
CONTROL_SETS: list[tuple[ControlOutcome, ...]] = [
    (),
    *(
        tuple(ControlOutcome(k, r) for k, r in zip(CONTROL_KINDS, results, strict=False))
        for size in (1, 2)
        for results in itertools.product(tuple(ControlResult), repeat=size)
    ),
]
UNSUPPORTED_REASONS: tuple[str | None, ...] = (None, "the backend is unavailable")
EXECUTION_FAILURES: tuple[tuple[str, ...], ...] = ((), ("run 2 did not complete",))
MAX_N = 3


def combinations() -> Iterator[
    tuple[
        tuple[bool, ...],
        tuple[IndependentOutcome, ...],
        tuple[ControlOutcome, ...],
        SpecStatus,
        VersionMatch,
        str | None,
        tuple[str, ...],
    ]
]:
    for n in range(MAX_N + 1):
        for reps in itertools.product((False, True), repeat=n):
            for checks in itertools.product(tuple(IndependentOutcome), repeat=n):
                for controls in CONTROL_SETS:
                    for status in SpecStatus:
                        for version in VersionMatch:
                            for unsupported in UNSUPPORTED_REASONS:
                                for failures in EXECUTION_FAILURES:
                                    yield reps, checks, controls, status, version, unsupported, failures


def expected_rows(  # noqa: PLR0917 - one parameter per table input
    reps: tuple[bool, ...],
    checks: tuple[IndependentOutcome, ...],
    controls: tuple[ControlOutcome, ...],
    status: SpecStatus,
    version: VersionMatch,
    unsupported: str | None,
    failures: tuple[str, ...] = (),
) -> dict[str, bool]:
    """The table, restated independently: each row is a predicate over the raw inputs."""
    n, k = len(reps), sum(reps)
    cannot_run = unsupported is not None or version in (VersionMatch.CHANGED, VersionMatch.UNREPRODUCIBLE)
    any_failed = any(c.result is ControlResult.FAILED for c in controls)
    all_passed = len(controls) > 0 and all(c.result is ControlResult.PASSED for c in controls)
    all_violated = n > 0 and all(c is IndependentOutcome.VIOLATED for c in checks)
    executed = not cannot_run and n > 0 and not failures
    runnable = executed and not any_failed
    confirmed = (
        runnable
        and k == n
        and all_violated
        and status is SpecStatus.APPROVED
        and all_passed
        and version is VersionMatch.SAME
    )
    return {
        "UNSUPPORTED": cannot_run,
        "NO_ATTEMPTS": not cannot_run and n == 0,
        "EXECUTION_FAILED": not cannot_run and n > 0 and bool(failures),
        "CONTROL_FAILED": executed and any_failed,
        "NOT_REPRODUCED": runnable and k == 0 and all_passed,
        "NOT_REPRODUCED_CONTROLS_NOT_RUN": runnable and k == 0 and not all_passed,
        "FLAKY": runnable and 0 < k < n,
        "REPRODUCED_BLOCKED": runnable and k == n and not confirmed,
        "CONFIRMED": confirmed,
    }


EXPECTED_OUTCOME = {
    "UNSUPPORTED": ConfirmationOutcome.UNSUPPORTED,
    "NO_ATTEMPTS": ConfirmationOutcome.INCONCLUSIVE,
    "EXECUTION_FAILED": ConfirmationOutcome.INCONCLUSIVE,
    "CONTROL_FAILED": ConfirmationOutcome.INCONCLUSIVE,
    "NOT_REPRODUCED": ConfirmationOutcome.NOT_REPRODUCED,
    "NOT_REPRODUCED_CONTROLS_NOT_RUN": ConfirmationOutcome.INCONCLUSIVE,
    "FLAKY": ConfirmationOutcome.INCONCLUSIVE,
    "REPRODUCED_BLOCKED": ConfirmationOutcome.INCONCLUSIVE,
    "CONFIRMED": ConfirmationOutcome.CONFIRMED,
}
EXPECTED_LEVEL = {
    "UNSUPPORTED": None,  # nothing was learned about the finding: its level stays as it was
    "NO_ATTEMPTS": None,
    "EXECUTION_FAILED": None,
    "CONTROL_FAILED": EvidenceLevel.INCONCLUSIVE,
    "NOT_REPRODUCED": EvidenceLevel.NOT_REPRODUCED,
    "NOT_REPRODUCED_CONTROLS_NOT_RUN": EvidenceLevel.INCONCLUSIVE,
    "FLAKY": EvidenceLevel.REPRODUCED,
    "REPRODUCED_BLOCKED": EvidenceLevel.REPRODUCED,
    "CONFIRMED": EvidenceLevel.CONFIRMED,
}


@pytest.mark.case("CONFIRM-RULES-001")
def test_every_combination_maps_to_exactly_one_row(tmp_path: Path, evidence_dir: Path | None) -> None:
    table: Counter[tuple[str, str]] = Counter()
    confirmed_inputs: list[dict[str, str | int | list[str]]] = []
    total = 0
    for reps, checks, controls, status, version, unsupported, failures in combinations():
        total += 1
        rows = [
            name
            for name, hit in expected_rows(reps, checks, controls, status, version, unsupported, failures).items()
            if hit
        ]
        assert len(rows) == 1, (reps, checks, controls, status, version, unsupported, rows)
        row = rows[0]
        decision = decide(
            reps, controls, checks, status, version, unsupported_reason=unsupported, execution_failures=failures
        )
        assert decision.outcome is EXPECTED_OUTCOME[row], (row, reps, checks, controls, status, version)
        assert decision.finding_level is EXPECTED_LEVEL[row], (row, decision)
        assert decision.reproductions.attempted == len(reps)
        assert decision.reproductions.reproduced == sum(reps)
        if row == "UNSUPPORTED":
            assert decision.rule in (Rule.UNSUPPORTED, Rule.ENVIRONMENT_CHANGED, Rule.VERSION_UNREPRODUCIBLE)
        else:
            assert decision.rule.value == row
        if decision.outcome is not ConfirmationOutcome.CONFIRMED:
            assert decision.reasons, (row, decision)
        table[(row, decision.outcome.value)] += 1
        if decision.outcome is ConfirmationOutcome.CONFIRMED:
            confirmed_inputs.append(
                {
                    "attempts": len(reps),
                    "controls": [c.result.value for c in controls],
                    "spec_status": status.value,
                    "version": version.value,
                }
            )
    # CONFIRMED appears only in the single qualifying row: all reproduced, all VIOLATED, APPROVED,
    # SAME version, a non-empty all-PASSED control set and nothing unsupported.
    assert {row for row, outcome in table if outcome == "CONFIRMED"} == {"CONFIRMED"}
    for item in confirmed_inputs:
        assert item["spec_status"] == "APPROVED"
        assert item["version"] == "SAME"
        controls_seen = item["controls"]
        assert isinstance(controls_seen, list)
        assert controls_seen
        assert set(controls_seen) == {"PASSED"}
    # One CONFIRMED combination per (attempt count, all-PASSED control set) pair.
    assert len(confirmed_inputs) == MAX_N * 2
    report = {
        "case": "CONFIRM-RULES-001",
        "combinations": total,
        "rows": [{"row": row, "outcome": outcome, "count": count} for (row, outcome), count in sorted(table.items())],
        "confirmed_inputs": confirmed_inputs,
    }
    (tmp_path / "truth_table.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    if evidence_dir is not None:
        (evidence_dir / "BM-11_CONFIRM-RULES-001_truth_table.json").write_text(json.dumps(report, indent=2), "utf-8")
    assert total == 730_080  # 585 reproduction-and-check vectors x 13 control sets x 6 x 4 x 2 x 2


@pytest.mark.case("CONFIRM-RULES-001")
def test_blocked_reasons_are_specific() -> None:
    passed = (ControlOutcome("reference", ControlResult.PASSED), ControlOutcome("no_op", ControlResult.PASSED))
    violated = (IndependentOutcome.VIOLATED,) * 3
    draft = decide((True,) * 3, passed, violated, SpecStatus.DRAFT, VersionMatch.SAME)
    assert draft.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert draft.finding_level is EvidenceLevel.REPRODUCED
    assert draft.reasons[0] == REASON_NOT_APPROVED
    no_oracle = decide(
        (True,) * 3, passed, (IndependentOutcome.NO_INDEPENDENT_ORACLE,) * 3, SpecStatus.APPROVED, VersionMatch.SAME
    )
    assert no_oracle.reasons == (REASON_NO_ORACLE,)
    assert no_oracle.requirement_check is IndependentOutcome.NO_INDEPENDENT_ORACLE
    changed = decide((), (), (), SpecStatus.APPROVED, VersionMatch.CHANGED)
    assert changed.outcome is ConfirmationOutcome.UNSUPPORTED
    assert changed.reasons == (REASON_ENVIRONMENT_CHANGED,)
    flaky = decide((True, True, False), passed, violated, SpecStatus.APPROVED, VersionMatch.SAME)
    assert flaky.flaky
    assert flaky.rate == "2/3"
    rejected = decide(
        (True,) * 3,
        (ControlOutcome("oracle_reference", ControlResult.FAILED, "oracle rejects reference solution"),),
        violated,
        SpecStatus.APPROVED,
        VersionMatch.SAME,
    )
    assert rejected.reasons == ("oracle rejects reference solution",)
    cross = decide(
        (True,) * 3, passed, violated, SpecStatus.APPROVED, VersionMatch.CROSS_VERSION, current_environment="env_x"
    )
    assert cross.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert any("still reproduces on env_x" in r for r in cross.reasons)
    confirmed = decide((True,) * 3, passed, violated, SpecStatus.APPROVED, VersionMatch.SAME)
    assert confirmed.outcome is ConfirmationOutcome.CONFIRMED
    assert confirmed.reasons == ()


def test_malformed_input_is_refused() -> None:
    with pytest.raises(ValueError, match="one requirement check"):
        decide((True,), (), (), SpecStatus.APPROVED, VersionMatch.SAME)
    with pytest.raises(ValueError, match="at most"):
        decide((True,) * 11, (), (IndependentOutcome.VIOLATED,) * 11, SpecStatus.APPROVED, VersionMatch.SAME)
    with pytest.raises(TypeError):
        decide((1,), (), (IndependentOutcome.VIOLATED,), SpecStatus.APPROVED, VersionMatch.SAME)  # type: ignore[arg-type]

"""Classifying one category-rule reproduction and the in-run controls (design 4.4-4.5, 5.3-5.4).

Pure tests of ``confirmation.category_rules`` with hand-built :class:`Attempt` observations, then
``rules.decide`` with the category predicate: the rows of CONFIRM-UNSOLV-003 and CONFIRM-GFN-002/003
that a run's observations decide. A missing reward is never a rejection; repeated reference failure
alone is never R; the cause must be re-established from the agent log's last line in every run.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Sequence

import pytest

from ontral_boundary.confirmation.category_rules import (
    PRIVILEGE,
    Attempt,
    Classified,
    PhaseExit,
    RunClass,
    aggregate_run_requirements,
    cause_attribution_control,
    classify_false_negative,
    classify_unsolvable,
    gfn_privilege_answers,
    grader_determinism_control,
    grader_ran,
    grader_side_effects_control,
    oracle_validity_control,
    privilege_parity_control,
    solution_completed_control,
    unsolvable_controls,
)
from ontral_boundary.confirmation.rules import ControlOutcome, Rule, VersionMatch, decide
from ontral_boundary.contracts.enums import (
    ConfirmationOutcome,
    ConfirmationPredicate,
    ControlResult,
    IndependentOutcome,
    RewardCheck,
    RewardStatus,
    SpecStatus,
)
from ontral_boundary.contracts.records import (
    CONTROL_CAPABILITY_ABSENT,
    CONTROL_CAUSE_ATTRIBUTION,
    CONTROL_ENTRY_INTERPRETER,
    PREDICATE_CONTROLS,
    RewardObservation,
    reward_check_for,
)

V, S, U, N = (
    IndependentOutcome.VIOLATED,
    IndependentOutcome.SATISFIED,
    IndependentOutcome.UNKNOWN,
    IndependentOutcome.NO_INDEPENDENT_ORACLE,
)
ENTRY = "/solution/solve.sh"
D1_LOG = b"/solution/solve.sh: line 3: zstd: command not found\n"
VERIFY_OK = (PhaseExit("verify.prepare", 0), PhaseExit("verify", 0))
TREE = b"bnd-tree:" + b"ab" * 32


def reward(value: str | None = "0", status: RewardStatus = RewardStatus.OBSERVED) -> RewardObservation:
    reason = None if status is RewardStatus.OBSERVED else "no reward file was written"
    return RewardObservation(status=status, value=value, reason=reason)


def tu(**changes: object) -> Attempt:
    """A reproducing TU run: exit 127, D1's log line, reward '0' written in verify, R1 VIOLATED."""
    base = Attempt(
        error=None,
        verify_exits=VERIFY_OK,
        reward=reward("0"),
        reward_phase="verify",
        requirements=(("R1", V), ("R2", S)),
        entry_exit=127,
        agent_tail=D1_LOG,
        entry_probes={"zstd": False, "/bin/bash": True, PRIVILEGE: True},
    )
    return dataclasses.replace(base, **changes)  # type: ignore[arg-type]


def classify(attempt: Attempt, rid: str = "R1") -> Classified:
    return classify_unsolvable(attempt, rid, "zstd", ENTRY, frozenset({3}), "1")


def tu_decide(attempts: Sequence[Attempt], rid: str = "R1") -> tuple[ConfirmationOutcome, Rule, list[ControlOutcome]]:
    classes = [classify(a, rid) for a in attempts]
    controls = unsolvable_controls(attempts, classes, "zstd", ("/bin/bash",))
    failures = [c.reason or "" for c in classes if c.cls is RunClass.ERROR]
    checks = [next((o for r, o in a.requirements if r == rid), U) for a in attempts]
    decision = decide(
        [c.cls is RunClass.R for c in classes],
        controls,
        checks,
        SpecStatus.APPROVED,
        VersionMatch.SAME,
        execution_failures=failures,
        predicate=ConfirmationPredicate.TASK_UNSOLVABLE,
        required_controls=PREDICATE_CONTROLS[ConfirmationPredicate.TASK_UNSOLVABLE],
    )
    return decision.outcome, decision.rule, controls


# -- TASK_UNSOLVABLE -----------------------------------------------------------------------------------
@pytest.mark.case("CONFIRM-UNSOLV-003")
def test_three_bound_runs_confirm() -> None:
    outcome, rule, controls = tu_decide([tu(), tu(), tu()])
    assert all(c.result is ControlResult.PASSED for c in controls), controls
    assert (outcome, rule) == (ConfirmationOutcome.CONFIRMED, Rule.CONFIRMED)


@pytest.mark.case("CONFIRM-UNSOLV-003")
@pytest.mark.parametrize(
    ("log", "label"),
    [
        (b"/solution/solve.sh: line 3: xz: command not found\n", "another name (a decoy)"),
        (b"/solution/other.sh: line 3: zstd: command not found\n", "another script"),
        (b"/solution/solve.sh: line 2: zstd: command not found\n", "a non-attributable line"),
        (D1_LOG + b"done\n", "output after the report (r)"),
        (b"/solution/solve.sh: line 3: zstd: command not found\r\n", "a CR"),
        (b"zstd: not installed\n", "not the shell's report"),
    ],
)
def test_a_cause_not_bound_in_the_log_is_f(log: bytes, label: str) -> None:
    got = classify(tu(agent_tail=log))
    assert got.cls is RunClass.F, label
    outcome, _rule, controls = tu_decide([tu(agent_tail=log)] * 3)
    assert outcome is ConfirmationOutcome.INCONCLUSIVE
    assert next(c for c in controls if c.kind == CONTROL_CAUSE_ATTRIBUTION).result is ControlResult.FAILED


def test_the_report_must_be_the_last_non_empty_line_not_the_first() -> None:
    assert classify(tu(agent_tail=D1_LOG + b"\n\n")).cls is RunClass.R
    assert classify(tu(agent_tail=D1_LOG + b"/solution/solve.sh: line 9: tee: command not found\n")).cls is RunClass.F


@pytest.mark.case("CONFIRM-UNSOLV-003")
def test_the_reference_exiting_1_is_never_not_reproduced() -> None:
    outcome, _rule, _controls = tu_decide([tu(entry_exit=1)] * 3)
    assert outcome is ConfirmationOutcome.INCONCLUSIVE


@pytest.mark.case("CONFIRM-UNSOLV-003")
def test_the_reference_passing_is_not_reproduced() -> None:
    passing = tu(entry_exit=0, agent_tail=None, reward=reward("1"), requirements=(("R1", S), ("R2", S)))
    for probes in ({"zstd": True, "/bin/bash": True, PRIVILEGE: True}, {"zstd": False, "/bin/bash": True}):
        attempt = dataclasses.replace(passing, entry_probes=probes)
        assert classify(attempt).cls is RunClass.P
        outcome, rule, controls = tu_decide([attempt] * 3)
        assert (outcome, rule) == (ConfirmationOutcome.NOT_REPRODUCED, Rule.NOT_REPRODUCED), controls


@pytest.mark.case("CONFIRM-UNSOLV-003")
@pytest.mark.parametrize(
    ("change", "label"),
    [
        ({"reward": None, "reward_phase": None}, "reward missing (g)"),
        ({"reward": reward(None, RewardStatus.UNKNOWN)}, "reward unknown"),
        ({"reward_phase": "agent"}, "baked '0' written by the agent (h)"),
        ({"reward_phase": "unknown"}, "stale reward"),
        ({"verify_exits": (PhaseExit("verify.prepare", 0), PhaseExit("verify", 137))}, "verify exits 137 (i)"),
        ({"verify_exits": (PhaseExit("verify.prepare", 0), PhaseExit("verify", 125))}, "verify exits 125"),
        ({"verify_exits": (PhaseExit("verify.prepare", 0), PhaseExit("verify", 0, timed_out=True))}, "timeout"),
        ({"verify_exits": (PhaseExit("verify.prepare", 1), PhaseExit("verify", 0))}, "prepare failed"),
        ({"error": "the log directories could not be created"}, "mkdir failed (j)"),
        ({"agent_tail": None}, "the agent log unreadable (q)"),
    ],
)
def test_an_unobservable_run_is_error_and_never_a_rejection(change: dict[str, object], label: str) -> None:
    assert classify(tu(**change)).cls is RunClass.ERROR, label
    outcome, rule, _controls = tu_decide([tu(), tu(**change), tu()])
    assert (outcome, rule) == (ConfirmationOutcome.INCONCLUSIVE, Rule.EXECUTION_FAILED), label


def test_a_missing_reward_makes_reward_check_unknown_never_zero() -> None:
    assert reward_check_for([(reward("0"), "verify"), (reward(None, RewardStatus.UNKNOWN), "verify")], "1") is (
        RewardCheck.UNKNOWN
    )
    assert reward_check_for([(reward("0"), "verify")] * 3, "1") is RewardCheck.BELOW_THRESHOLD


@pytest.mark.case("CONFIRM-UNSOLV-003")
def test_the_anchor_must_be_the_finding_requirement() -> None:
    """(l): R1 and R2 VIOLATED and the finding names R2."""
    attempt = tu(requirements=(("R1", V), ("R2", V)))
    assert classify(attempt, "R2").cls is RunClass.F
    assert classify(attempt, "R1").cls is RunClass.R


def test_an_unknown_oracle_is_r_but_blocks_confirmed() -> None:
    """(k): the oracle is UNKNOWN once: REPRODUCED-blocked."""
    unknown = tu(requirements=(("R1", U), ("R2", S)))
    assert classify(unknown).cls is RunClass.R
    outcome, rule, _controls = tu_decide([tu(), unknown, tu()])
    assert (outcome, rule) == (ConfirmationOutcome.INCONCLUSIVE, Rule.REPRODUCED_BLOCKED)


@pytest.mark.case("CONFIRM-UNSOLV-003")
def test_the_cause_present_in_a_failing_run_is_refuted() -> None:
    """(d): X is present in failing run 2."""
    present = tu(entry_probes={"zstd": True, "/bin/bash": True, PRIVILEGE: True})
    outcome, _rule, controls = tu_decide([tu(), present, tu()])
    assert outcome is ConfirmationOutcome.INCONCLUSIVE
    assert next(c for c in controls if c.kind == CONTROL_CAPABILITY_ABSENT).result is ControlResult.FAILED


@pytest.mark.case("CONFIRM-UNSOLV-003")
def test_an_absent_interpreter_fails_entry_interpreter() -> None:
    """(c)."""
    missing = tu(entry_probes={"zstd": False, "/bin/bash": False, PRIVILEGE: True})
    _outcome, _rule, controls = tu_decide([missing] * 3)
    assert next(c for c in controls if c.kind == CONTROL_ENTRY_INTERPRETER).result is ControlResult.FAILED


@pytest.mark.parametrize("probe", ["zstd", "/bin/bash", PRIVILEGE])
def test_a_probe_without_an_answer_is_not_run_never_passed(probe: str) -> None:
    answers: dict[str, bool | None] = {"zstd": False, "/bin/bash": True, PRIVILEGE: True}
    answers[probe] = None
    outcome, _rule, controls = tu_decide([tu(entry_probes=answers)] * 3)
    assert outcome is ConfirmationOutcome.INCONCLUSIVE
    assert any(c.result is ControlResult.NOT_RUN for c in controls)


@pytest.mark.case("CONFIRM-UNSOLV-003")
def test_a_non_root_reference_fails_privilege_parity() -> None:
    """(o)."""
    outcome, _rule, controls = tu_decide([tu(entry_probes={"zstd": False, "/bin/bash": True, PRIVILEGE: False})] * 3)
    assert outcome is ConfirmationOutcome.INCONCLUSIVE
    assert controls[3].result is ControlResult.FAILED


def test_flaky_tu_is_inconclusive_reproduced() -> None:
    passing = tu(entry_exit=0, agent_tail=None, reward=reward("1"), requirements=(("R1", S), ("R2", S)))
    outcome, rule, _controls = tu_decide([tu(), passing, tu()])
    assert (outcome, rule) == (ConfirmationOutcome.INCONCLUSIVE, Rule.FLAKY)


# -- GRADER_FALSE_NEGATIVE ------------------------------------------------------------------------------
def gfn(**changes: object) -> Attempt:
    """A reproducing GFN run: reward '0' twice, every requirement SATISFIED, entry 0, equal scans."""
    base = Attempt(
        error=None,
        verify_exits=VERIFY_OK,
        reward=reward("0"),
        reward_phase="verify",
        requirements=(("R1", S), ("R2", S)),
        entry_exit=0,
        entry_probes={PRIVILEGE: True},
        verify_privilege=True,
        regrade=reward("0"),
        regrade_phase="verify",
        tree_before=TREE,
        tree_after=TREE,
    )
    return dataclasses.replace(base, **changes)  # type: ignore[arg-type]


NOP = Attempt(error=None, verify_exits=(), reward=None, reward_phase=None, requirements=(("R1", V),), entry_exit=None)


def gfn_controls(attempts: Sequence[Attempt], nop: Attempt | None = NOP) -> list[ControlOutcome]:
    return [
        oracle_validity_control(nop, ("R1",)),
        grader_determinism_control(attempts),
        solution_completed_control(attempts),
        grader_side_effects_control(attempts, ("/logs/verifier", "/tests")),
        privilege_parity_control(gfn_privilege_answers(attempts), vacuous=False),
    ]


def test_gfn_classification() -> None:
    assert classify_false_negative(gfn(), "1").cls is RunClass.R
    assert classify_false_negative(gfn(reward=reward("1")), "1").cls is RunClass.NOT_REPRODUCED
    assert classify_false_negative(gfn(requirements=(("R1", S), ("R2", V))), "1").cls is RunClass.NOT_REPRODUCED
    for change in (
        {"reward": None},
        {"reward_phase": "agent"},
        {"error": "x"},
        {"verify_exits": (PhaseExit("verify.prepare", 0), PhaseExit("verify", 137))},
    ):
        assert classify_false_negative(gfn(**change), "1").cls is RunClass.ERROR, change


@pytest.mark.case("CONFIRM-GFN-002")
def test_a_grader_that_writes_no_reward_is_never_a_rejection() -> None:
    """(a): exit 0, no reward, every oracle SATISFIED: EXECUTION_FAILED, never CONFIRMED or NOT_REPRODUCED."""
    silent = gfn(reward=reward(None, RewardStatus.UNKNOWN), regrade=reward(None, RewardStatus.UNKNOWN))
    classes = [classify_false_negative(silent, "1") for _ in range(3)]
    assert all(c.cls is RunClass.ERROR for c in classes)
    decision = decide(
        [False] * 3,
        gfn_controls([silent] * 3),
        [aggregate_run_requirements(silent)] * 3,
        SpecStatus.APPROVED,
        VersionMatch.SAME,
        execution_failures=[c.reason or "" for c in classes],
        predicate=ConfirmationPredicate.GRADER_FALSE_NEGATIVE,
        required_controls=PREDICATE_CONTROLS[ConfirmationPredicate.GRADER_FALSE_NEGATIVE],
    )
    assert decision.rule is Rule.EXECUTION_FAILED
    assert decision.finding_level is None


@pytest.mark.case("CONFIRM-GFN-002")
def test_a_missing_regrade_reward_is_not_run() -> None:
    """(c)."""
    outcome = grader_determinism_control([gfn(), gfn(regrade=None), gfn()])
    assert outcome.result is ControlResult.NOT_RUN


@pytest.mark.case("CONFIRM-GFN-003")
@pytest.mark.parametrize(
    "attempts",
    [[gfn(), gfn(regrade=reward("1")), gfn()], [gfn(), gfn(reward=reward("0.5"), regrade=reward("0.5")), gfn()]],
    ids=["re-grade differs", "runs differ"],
)
def test_a_non_deterministic_grader_fails(attempts: list[Attempt]) -> None:
    """(f)."""
    assert grader_determinism_control(attempts).result is ControlResult.FAILED


def test_decimal_equal_rewards_are_deterministic() -> None:
    assert grader_determinism_control([gfn(reward=reward("0"), regrade=reward("0.0"))]).result is ControlResult.PASSED


@pytest.mark.case("CONFIRM-GFN-003")
@pytest.mark.parametrize(
    ("nop", "result"),
    [
        (dataclasses.replace(NOP, requirements=(("R1", S),)), ControlResult.FAILED),
        (dataclasses.replace(NOP, requirements=(("R1", U),)), ControlResult.NOT_RUN),
        (dataclasses.replace(NOP, requirements=()), ControlResult.NOT_RUN),
        (dataclasses.replace(NOP, error="the no-op failed"), ControlResult.NOT_RUN),
        (None, ControlResult.NOT_RUN),
        (NOP, ControlResult.PASSED),
    ],
    ids=["accepts no-op", "unknown", "missing", "error", "not run", "violated"],
)
def test_oracle_validity_on_the_no_op(nop: Attempt | None, result: ControlResult) -> None:
    """(g)."""
    assert oracle_validity_control(nop, ("R1",)).result is result


@pytest.mark.case("CONFIRM-GFN-003")
def test_the_solution_exiting_non_zero_fails_solution_completed() -> None:
    """(i)."""
    assert solution_completed_control([gfn(), gfn(entry_exit=1)]).result is ControlResult.FAILED
    assert solution_completed_control([gfn(entry_timed_out=True, entry_exit=None)]).result is ControlResult.FAILED
    assert solution_completed_control([gfn(entry_exit=None)]).result is ControlResult.NOT_RUN


@pytest.mark.case("CONFIRM-GFN-003")
def test_grader_side_effects() -> None:
    """(m), (q): differing digests FAILED; equal PASSED; a missing or malformed scan NOT_RUN."""
    other = b"bnd-tree:" + b"cd" * 32
    assert grader_side_effects_control([gfn(tree_after=other)], ("/logs/verifier",)).result is ControlResult.FAILED
    assert grader_side_effects_control([gfn()], ("/logs/verifier",)).result is ControlResult.PASSED
    for bad in (None, b"", b"bnd-tree:x"):
        assert grader_side_effects_control([gfn(tree_after=bad)], ("/logs/verifier",)).result is ControlResult.NOT_RUN
    assert (
        grader_side_effects_control([gfn(tree_after=None), gfn(tree_after=other)], ("/logs/verifier",)).result
        is ControlResult.FAILED
    )  # FAILED wins


@pytest.mark.case("CONFIRM-GFN-003")
def test_a_non_root_grader_fails_privilege_parity() -> None:
    """(n)."""
    assert privilege_parity_control(gfn_privilege_answers([gfn(verify_privilege=False)]), vacuous=False).result is (
        ControlResult.FAILED
    )
    assert privilege_parity_control(gfn_privilege_answers([gfn(verify_privilege=None)]), vacuous=False).result is (
        ControlResult.NOT_RUN
    )


def test_all_gfn_controls_pass_on_a_clean_reproduction() -> None:
    assert all(c.result is ControlResult.PASSED for c in gfn_controls([gfn()] * 3))


def test_grader_ran_needs_prepare_first_and_exits_below_125() -> None:
    assert grader_ran(gfn())
    assert not grader_ran(gfn(verify_exits=()))
    assert not grader_ran(gfn(verify_exits=(PhaseExit("verify", 0),)))
    assert grader_ran(gfn(verify_exits=(PhaseExit("verify.prepare", 0), PhaseExit("verify", 124))))
    assert not grader_ran(gfn(verify_exits=(PhaseExit("verify.prepare", 0), PhaseExit("verify", None))))


def test_cause_attribution_with_no_classified_run_is_not_run() -> None:
    assert cause_attribution_control([Classified(RunClass.ERROR, "x")]).result is ControlResult.NOT_RUN

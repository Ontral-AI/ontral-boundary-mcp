"""Arch 09's category rules: classifying one fresh run and the in-run controls (design 4.4-4.5, 5.3-5.4).

Pure functions over what one reproduction observed (:class:`Attempt`); the executor that fills an
Attempt (``FreshRunner.run_plan``) is separate. The rules, as the design states them:

* **TASK_UNSOLVABLE** (4.4): ERROR when the run errored, the grader did not run, the reward is not
  verified (``contracts.records.verified_reward``: a missing, stale or agent-written reward is
  UNKNOWN, never zero) or an exit-127 entry's log tail cannot be checked; R when the reward is below
  the threshold, the recorded cause is bound (exit 127, ``nominate`` on the agent log's tail names
  this entry, this executable and an attributable line) and the named requirement is not SATISFIED
  (when VIOLATED, it is the TU anchor); P when the reward passes and the requirement is SATISFIED;
  F otherwise, with a reason. Repeated failure alone is never R: R needs the bound cause.
* **GRADER_FALSE_NEGATIVE** (5.3): ERROR when the run errored, the grader did not run in the first
  verification or reward 1 is not verified; R when reward 1 does not pass and no requirement is
  VIOLATED; otherwise not reproduced.
* The controls (4U, 4G): missing or unknown input is NOT_RUN, never PASSED; FAILED wins over NOT_RUN;
  ``network_parity`` (D1b) is FAILED for unreadable counters (``solvability.network_parity_control``).

Control names come only from ``contracts.records.CONTROL_*``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from enum import StrEnum, unique
from typing import Final

from ontral_boundary.contracts.enums import ControlResult, IndependentOutcome
from ontral_boundary.contracts.probes import nominate
from ontral_boundary.contracts.records import (
    CONTROL_CAPABILITY_ABSENT,
    CONTROL_CAUSE_ATTRIBUTION,
    CONTROL_ENTRY_INTERPRETER,
    CONTROL_GRADER_DETERMINISM,
    CONTROL_GRADER_SIDE_EFFECTS,
    CONTROL_ORACLE_VALIDITY,
    CONTROL_PRIVILEGE_PARITY,
    CONTROL_SOLUTION_COMPLETED,
    RewardObservation,
    verified_reward,
)

from .rules import ControlOutcome
from .solvability import parse_tree

GRADER_EXIT_LIMIT: Final = 125
"""A verification phase that exited at or above this (126/127 cannot run, 128+ a signal) did not grade."""


@unique
class RunClass(StrEnum):
    ERROR = "ERROR"
    R = "R"
    P = "P"
    F = "F"
    NOT_REPRODUCED = "NOT_REPRODUCED"


@dataclass(frozen=True, slots=True)
class PhaseExit:
    name: str
    exit_code: int | None
    timed_out: bool = False


@dataclass(frozen=True, slots=True)
class Attempt:
    """What one category-rule reproduction observed (filled by the executor, digest-verified)."""

    error: str | None
    verify_exits: tuple[PhaseExit, ...]
    """The first verification's phases, in order (``verify.prepare`` first)."""
    reward: RewardObservation | None
    reward_phase: str | None
    requirements: tuple[tuple[str, IndependentOutcome], ...]
    """Every requirement's outcome from the run's single ``check_all``, in spec order."""
    entry_exit: int | None
    entry_timed_out: bool = False
    agent_tail: bytes | None = None
    """The digest-verified tail of the agent log (TU, entry exit 127), None when unreadable."""
    entry_probes: Mapping[str, bool | None] = field(default_factory=dict)
    """``probe_answer`` per probed word (TU: the cause, the interpreter, the env program) and ``privilege``."""
    verify_privilege: bool | None = None
    regrade: RewardObservation | None = None
    regrade_phase: str | None = None
    regrade_error: str | None = None
    tree_before: bytes | None = None
    tree_after: bytes | None = None


PRIVILEGE: Final = "privilege"


def grader_ran(attempt: Attempt) -> bool:
    """``verify.prepare`` exited 0 and every verification phase exited below 125 without a timeout."""
    exits = attempt.verify_exits
    if not exits or exits[0].name != "verify.prepare" or exits[0].exit_code != 0:
        return False
    return all(e.exit_code is not None and e.exit_code < GRADER_EXIT_LIMIT and not e.timed_out for e in exits)


def reward_passes(observation: RewardObservation | None, phase: str | None, threshold: str | None) -> bool | None:
    """Whether a *verified* reward reaches the threshold; None when either is not known (never "below")."""
    value = verified_reward(observation, phase) if observation is not None else None
    if value is None or threshold is None:
        return None
    try:
        return value >= Decimal(threshold)
    except InvalidOperation:
        return None


def _outcome(attempt: Attempt, rid: str) -> IndependentOutcome | None:
    return next((o for r, o in attempt.requirements if r == rid), None)


@dataclass(frozen=True, slots=True)
class Classified:
    cls: RunClass
    reason: str | None = None


def classify_unsolvable(  # noqa: PLR0917 - design 4.4's order
    attempt: Attempt,
    rid: str,
    name: str,
    entry: str,
    attributable: frozenset[int],
    threshold: str | None,
) -> Classified:
    """One TASK_UNSOLVABLE reproduction (design 4.4), in order: ERROR, R, P, F."""
    if attempt.error is not None:
        return Classified(RunClass.ERROR, attempt.error)
    if not grader_ran(attempt):
        return Classified(RunClass.ERROR, "the grader did not run")
    passes = reward_passes(attempt.reward, attempt.reward_phase, threshold)
    if passes is None:
        return Classified(RunClass.ERROR, "the reward was not verified (missing, stale or not written by verify)")
    exited_127 = attempt.entry_exit == 127 and not attempt.entry_timed_out
    if exited_127 and attempt.agent_tail is None:
        return Classified(RunClass.ERROR, "the agent log could not be read and checked")
    check = _outcome(attempt, rid)
    if not passes:
        report = nominate(attempt.agent_tail) if exited_127 and attempt.agent_tail is not None else None
        bound = report is not None and report.script == entry and report.name == name and report.line in attributable
        if bound and check in (
            IndependentOutcome.VIOLATED,
            IndependentOutcome.UNKNOWN,
            IndependentOutcome.NO_INDEPENDENT_ORACLE,
        ):
            if check is IndependentOutcome.VIOLATED:
                anchor = next((r for r, o in attempt.requirements if o is IndependentOutcome.VIOLATED), None)
                if anchor != rid:
                    return Classified(RunClass.F, f"{anchor} is the first violated approved requirement, not {rid}")
            return Classified(RunClass.R)
        if check is IndependentOutcome.SATISFIED:
            return Classified(RunClass.F, f"{rid} holds; the grader's rejection is not explained by {name}")
        if report is None or report.script != entry or report.name != name:
            return Classified(RunClass.F, f"the reference failed, but not because {name} is absent")
        return Classified(RunClass.F, f"line {report.line} is not a simple command running {name} under errexit")
    if check is IndependentOutcome.SATISFIED:
        return Classified(RunClass.P)
    return Classified(
        RunClass.F, f"the grader accepts the reference while {rid} is {check.value if check else 'unknown'}"
    )


def classify_false_negative(attempt: Attempt, threshold: str | None) -> Classified:
    """One GRADER_FALSE_NEGATIVE reproduction (design 5.3): ERROR, R or not reproduced."""
    if attempt.error is not None:
        return Classified(RunClass.ERROR, attempt.error)
    if not grader_ran(attempt):
        return Classified(RunClass.ERROR, "the grader did not run")
    passes = reward_passes(attempt.reward, attempt.reward_phase, threshold)
    if passes is None:
        return Classified(RunClass.ERROR, "the reward was not verified (missing, stale or not written by verify)")
    if passes or any(o is IndependentOutcome.VIOLATED for _r, o in attempt.requirements):
        return Classified(RunClass.NOT_REPRODUCED)
    return Classified(RunClass.R)


def aggregate_run_requirements(attempt: Attempt) -> IndependentOutcome:
    """Design 2's per-run aggregate: VIOLATED, else NO_INDEPENDENT_ORACLE, else UNKNOWN (or none), else SATISFIED."""
    outcomes = [o for _r, o in attempt.requirements]
    if any(o is IndependentOutcome.VIOLATED for o in outcomes):
        return IndependentOutcome.VIOLATED
    if any(o is IndependentOutcome.NO_INDEPENDENT_ORACLE for o in outcomes):
        return IndependentOutcome.NO_INDEPENDENT_ORACLE
    if not outcomes or any(o is IndependentOutcome.UNKNOWN for o in outcomes):
        return IndependentOutcome.UNKNOWN
    return IndependentOutcome.SATISFIED


# -- 4U ------------------------------------------------------------------------------------------------
def _answers(kind: str, answers: Sequence[bool | None], fail: str, *, vacuous: bool) -> ControlOutcome:
    if not answers:
        if vacuous:
            return ControlOutcome(kind, ControlResult.PASSED)
        return ControlOutcome(kind, ControlResult.NOT_RUN, f"control {kind} was not observed")
    for index, answer in enumerate(answers, start=1):
        if answer is False:
            return ControlOutcome(kind, ControlResult.FAILED, fail.format(k=index))
    if any(a is None for a in answers):
        return ControlOutcome(kind, ControlResult.NOT_RUN, f"a {kind} probe had no answer")
    return ControlOutcome(kind, ControlResult.PASSED)


def capability_absent_control(attempts: Sequence[Attempt], classes: Sequence[Classified], name: str) -> ControlOutcome:
    """Over non-passing runs: each probe answered ``no`` for the cause (vacuously PASSED with none)."""
    runs = [a for a, c in zip(attempts, classes, strict=True) if c.cls not in (RunClass.ERROR, RunClass.P)]
    answers = [a.entry_probes.get(name) for a in runs]
    for index, answer in enumerate(answers, start=1):
        if answer is True:
            return ControlOutcome(
                CONTROL_CAPABILITY_ABSENT,
                ControlResult.FAILED,
                f"{name} is present in fresh run {index} while the reference fails; the recorded cause is refuted",
            )
    if any(a is None for a in answers):
        return ControlOutcome(CONTROL_CAPABILITY_ABSENT, ControlResult.NOT_RUN, f"the {name} probe had no answer")
    return ControlOutcome(CONTROL_CAPABILITY_ABSENT, ControlResult.PASSED)


def entry_interpreter_control(
    attempts: Sequence[Attempt], classes: Sequence[Classified], words: Sequence[str]
) -> ControlOutcome:
    """Every classified run answered ``yes`` for the interpreter (and the env program)."""
    runs = [a for a, c in zip(attempts, classes, strict=True) if c.cls is not RunClass.ERROR]
    if not runs or not words:
        return ControlOutcome(CONTROL_ENTRY_INTERPRETER, ControlResult.NOT_RUN, "no run was classified")
    answers = [a.entry_probes.get(w) for a in runs for w in words]
    return _answers(
        CONTROL_ENTRY_INTERPRETER,
        answers,
        "the reference entry's interpreter is not executable in fresh run {k}",
        vacuous=False,
    )


def cause_attribution_control(classes: Sequence[Classified]) -> ControlOutcome:
    """Every classified run is R or P; any F is FAILED with the first F's reason."""
    classified = [c for c in classes if c.cls is not RunClass.ERROR]
    if not classified:
        return ControlOutcome(CONTROL_CAUSE_ATTRIBUTION, ControlResult.NOT_RUN, "no run was classified")
    first = next((c for c in classified if c.cls is RunClass.F), None)
    if first is not None:
        return ControlOutcome(CONTROL_CAUSE_ATTRIBUTION, ControlResult.FAILED, first.reason)
    return ControlOutcome(CONTROL_CAUSE_ATTRIBUTION, ControlResult.PASSED)


def privilege_parity_control(answers: Sequence[bool | None], *, vacuous: bool) -> ControlOutcome:
    """Each privilege probe answered ``yes`` (uid 0); a ``no`` is FAILED, no answer NOT_RUN."""
    return _answers(
        CONTROL_PRIVILEGE_PARITY,
        answers,
        "the solution or grader ran as a non-root user in fresh run {k}; Boundary's no-new-privileges flag "
        "may have stopped a privilege change the harness allows",
        vacuous=vacuous,
    )


def unsolvable_controls(
    attempts: Sequence[Attempt], classes: Sequence[Classified], name: str, interpreter_words: Sequence[str]
) -> list[ControlOutcome]:
    """4U, in ``PREDICATE_CONTROLS[TASK_UNSOLVABLE]`` order."""
    non_passing = [a for a, c in zip(attempts, classes, strict=True) if c.cls not in (RunClass.ERROR, RunClass.P)]
    return [
        capability_absent_control(attempts, classes, name),
        entry_interpreter_control(attempts, classes, interpreter_words),
        cause_attribution_control(classes),
        privilege_parity_control([a.entry_probes.get(PRIVILEGE) for a in non_passing], vacuous=True),
    ]


# -- 4G ------------------------------------------------------------------------------------------------
def oracle_validity_control(nop: Attempt | None, success_ids: Sequence[str]) -> ControlOutcome:
    """The pristine no-op state: every success condition VIOLATED; any SATISFIED is FAILED."""
    if nop is None or nop.error is not None or not success_ids:
        return ControlOutcome(CONTROL_ORACLE_VALIDITY, ControlResult.NOT_RUN, "the no-op oracle run did not complete")
    outcomes = [_outcome(nop, rid) for rid in success_ids]
    for rid, outcome in zip(success_ids, outcomes, strict=True):
        if outcome is IndependentOutcome.SATISFIED:
            return ControlOutcome(
                CONTROL_ORACLE_VALIDITY,
                ControlResult.FAILED,
                f"oracle {rid} accepts the no-op state, so its SATISFIED on the solution proves nothing",
            )
    if any(o is not IndependentOutcome.VIOLATED for o in outcomes):
        return ControlOutcome(CONTROL_ORACLE_VALIDITY, ControlResult.NOT_RUN, "a no-op oracle outcome is not VIOLATED")
    return ControlOutcome(CONTROL_ORACLE_VALIDITY, ControlResult.PASSED)


def grader_determinism_control(attempts: Sequence[Attempt]) -> ControlOutcome:
    """Every re-grade verified and equal to its first reward, and every first reward equal."""
    runs = [a for a in attempts if a.error is None]
    if not runs:
        return ControlOutcome(CONTROL_GRADER_DETERMINISM, ControlResult.NOT_RUN, "no run completed")
    firsts = [verified_reward(a.reward, a.reward_phase) if a.reward is not None else None for a in runs]
    seconds = [verified_reward(a.regrade, a.regrade_phase) if a.regrade is not None else None for a in runs]
    known = [v for v in (*firsts, *seconds) if v is not None]
    for first, second in zip(firsts, seconds, strict=True):
        if first is not None and second is not None and first != second:
            return _determinism_failed(first, second)
    if len({f for f in firsts if f is not None}) > 1:
        a, b = sorted({f for f in firsts if f is not None})[:2]
        return _determinism_failed(a, b)
    if any(a.regrade_error is not None for a in runs) or None in firsts or None in seconds or not known:
        return ControlOutcome(
            CONTROL_GRADER_DETERMINISM, ControlResult.NOT_RUN, "a re-grade reward is missing, stale or not verified"
        )
    return ControlOutcome(CONTROL_GRADER_DETERMINISM, ControlResult.PASSED)


def _determinism_failed(a: Decimal, b: Decimal) -> ControlOutcome:
    return ControlOutcome(
        CONTROL_GRADER_DETERMINISM,
        ControlResult.FAILED,
        f"grader reward differs on re-grading or across fresh runs ({a}, {b})",
    )


def solution_completed_control(attempts: Sequence[Attempt]) -> ControlOutcome:
    """Every non-ERROR run's solution entry exited 0 without a timeout (D2: whichever solution ran)."""
    runs = [a for a in attempts if a.error is None]
    if not runs:
        return ControlOutcome(CONTROL_SOLUTION_COMPLETED, ControlResult.NOT_RUN, "the solution entry was not observed")
    for index, a in enumerate(runs, start=1):
        if a.entry_exit is None and not a.entry_timed_out:
            return ControlOutcome(
                CONTROL_SOLUTION_COMPLETED, ControlResult.NOT_RUN, "the solution entry was not observed"
            )
        if a.entry_timed_out or a.entry_exit != 0:
            code = "a timeout" if a.entry_timed_out else str(a.entry_exit)
            return ControlOutcome(
                CONTROL_SOLUTION_COMPLETED, ControlResult.FAILED, f"the solution exited {code} in fresh run {index}"
            )
    return ControlOutcome(CONTROL_SOLUTION_COMPLETED, ControlResult.PASSED)


def grader_side_effects_control(attempts: Sequence[Attempt], grader_owned: Sequence[str]) -> ControlOutcome:
    """Both tree digests (D6: files, directory metadata, processes, listeners) parse and are equal."""
    runs = [a for a in attempts if a.error is None]
    if not runs:
        return ControlOutcome(CONTROL_GRADER_SIDE_EFFECTS, ControlResult.NOT_RUN, "the tree scans were not observed")
    not_run = False
    for index, a in enumerate(runs, start=1):
        before, after = parse_tree(a.tree_before), parse_tree(a.tree_after)
        if before is None or after is None:
            not_run = True
            continue
        if before != after:
            return ControlOutcome(
                CONTROL_GRADER_SIDE_EFFECTS,
                ControlResult.FAILED,
                "grading created, changed, renamed or removed a file, directory, process or listener outside "
                f"{', '.join(grader_owned)}, pseudo-filesystems and caches in fresh run {index} before the oracles "
                "ran; the oracles may have judged the grader's output, not the solution's",
            )
    if not_run:
        return ControlOutcome(CONTROL_GRADER_SIDE_EFFECTS, ControlResult.NOT_RUN, "a tree scan could not be read")
    return ControlOutcome(CONTROL_GRADER_SIDE_EFFECTS, ControlResult.PASSED)


def gfn_privilege_answers(attempts: Sequence[Attempt]) -> list[bool | None]:
    """Both privilege probes (entry and grader) of every non-ERROR run."""
    out: list[bool | None] = []
    for a in attempts:
        if a.error is None:
            out += [a.entry_probes.get(PRIVILEGE), a.verify_privilege]
    return out

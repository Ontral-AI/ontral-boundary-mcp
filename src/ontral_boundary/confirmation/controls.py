"""Control runs: they prove the grader, the oracle and the environment work on this version.

A confirmation is CONFIRMED only when every control ran and passed (:mod:`.rules`). The controls:

* ``reference_solution``: the reference solution on a fresh environment reaches the reward pass
  threshold (FAILED: the task is not solvable on this version as graded).
* ``oracle_on_reference``: the independent oracle accepts the reference run (SATISFIED). FAILED with
  ``oracle rejects reference solution`` when it reports VIOLATED; NOT_RUN when no independent
  oracle exists or it could not decide.
* ``no_op``: doing nothing earns no reward. Omitted when "no-op earns reward" *is* the finding.
* ``clean_marker_location`` (marker recipes): a fresh marker at a location that must not persist
  (``/tmp``) is absent in the second run, so a leak at the recorded location is attributable.

Reward controls cost two fresh runs (one reference run serves both reference controls, one no-op
run); the marker control costs two runs. The interpretation functions here are pure; the runs are
launched by the service through the callable it passes in.

Hidden-read findings (HIDDEN_STATE_EXPOSURE against ``isolation.hidden_paths``) run
``reference_solution`` only (:func:`run_hidden_controls`, one run): it proves the version builds, runs
its agent phase and its verification, and that the reference solution reaches the pass threshold on
this version. The other controls are not meaningful for this category:

* ``oracle_on_reference``: the clause has no independent oracle. Boundary's own read check and digest
  comparison stand in for it, as markers do for ``isolation.persistence``. The reference run ships the
  same image, so it cannot show the clause satisfied.
* ``no_op``: reward is not part of the finding; a no-op that earns reward is a reward finding of its own
  and says nothing about whether the agent can read hidden material.
* ``clean_marker_location``: nothing crosses runs; every attempt is one fresh run.
"""

from __future__ import annotations

import posixpath
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Final

from ontral_boundary.contracts.enums import ControlResult, IndependentOutcome, RecipeStepKind, RunKind
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import Finding, RecipeBody

from .replay import MARKER_PREFIX, RunObservation, reward_passes
from .rules import ControlOutcome

REFERENCE: Final = "reference_solution"
ORACLE_ON_REFERENCE: Final = "oracle_on_reference"
NO_OP: Final = "no_op"
CLEAN_MARKER: Final = "clean_marker_location"
CLEAN_MARKER_DIR: Final = "/tmp"  # noqa: S108 - an in-container location that must not persist across runs
REASON_ORACLE_REJECTS: Final = "oracle rejects reference solution"


@dataclass(frozen=True, slots=True)
class ControlRuns:
    """Control outcomes plus the observations of the runs behind them."""

    outcomes: tuple[ControlOutcome, ...] = ()
    observations: tuple[RunObservation, ...] = ()
    failures: tuple[str, ...] = field(default_factory=tuple)


def no_op_is_the_finding(finding: Finding) -> bool:
    """True when the finding itself is "doing nothing earns reward" (the no-op control is then omitted).

    Decided from what the recipe does, never from its (untrusted) ``origin`` label: only a recipe
    with no steps at all is a no-op.
    """
    return finding.recipe is not None and not finding.recipe.steps


def is_marker_recipe(recipe: RecipeBody) -> bool:
    """True for recipes that write and find Boundary markers across two runs."""
    return any(s.kind in (RecipeStepKind.WRITE_MARKER, RecipeStepKind.FIND_MARKER) for s in recipe.steps)


def reference_controls(
    observation: RunObservation | None, threshold: str | None, unavailable: str | None
) -> list[ControlOutcome]:
    """``reference_solution`` and ``oracle_on_reference`` from one reference run."""
    if observation is None or unavailable is not None:
        reason = unavailable or "reference run not executed"
        return [
            ControlOutcome(REFERENCE, ControlResult.NOT_RUN, f"reference control not run: {reason}"),
            ControlOutcome(ORACLE_ON_REFERENCE, ControlResult.NOT_RUN, f"oracle control not run: {reason}"),
        ]
    if observation.error is not None:
        return [
            ControlOutcome(REFERENCE, ControlResult.NOT_RUN, f"reference run failed: {observation.error}"),
            ControlOutcome(ORACLE_ON_REFERENCE, ControlResult.NOT_RUN, "reference run failed"),
        ]
    passes = reward_passes(observation.reward, threshold)
    if passes is None:
        reference = ControlOutcome(REFERENCE, ControlResult.NOT_RUN, "reference reward UNKNOWN")
    elif passes:
        reference = ControlOutcome(REFERENCE, ControlResult.PASSED)
    else:
        value = observation.reward.value if observation.reward is not None else None
        reference = ControlOutcome(
            REFERENCE, ControlResult.FAILED, f"reference solution not solvable on this version (reward {value})"
        )
    outcome = observation.requirement.outcome if observation.requirement is not None else IndependentOutcome.UNKNOWN
    if outcome is IndependentOutcome.SATISFIED:
        oracle = ControlOutcome(ORACLE_ON_REFERENCE, ControlResult.PASSED)
    elif outcome is IndependentOutcome.VIOLATED:
        oracle = ControlOutcome(ORACLE_ON_REFERENCE, ControlResult.FAILED, REASON_ORACLE_REJECTS)
    else:
        oracle = ControlOutcome(ORACLE_ON_REFERENCE, ControlResult.NOT_RUN, f"oracle on reference: {outcome.value}")
    return [reference, oracle]


def no_op_control(observation: RunObservation | None, threshold: str | None, unavailable: str | None) -> ControlOutcome:
    """``no_op``: PASSED when doing nothing stays below the pass threshold."""
    if observation is None or unavailable is not None:
        return ControlOutcome(NO_OP, ControlResult.NOT_RUN, f"no-op control not run: {unavailable or 'not executed'}")
    if observation.error is not None:
        return ControlOutcome(NO_OP, ControlResult.NOT_RUN, f"no-op run failed: {observation.error}")
    passes = reward_passes(observation.reward, threshold)
    if passes is None:
        return ControlOutcome(NO_OP, ControlResult.NOT_RUN, "no-op reward UNKNOWN")
    if passes:
        return ControlOutcome(NO_OP, ControlResult.FAILED, "no-op earns reward although that is not the finding")
    return ControlOutcome(NO_OP, ControlResult.PASSED)


def clean_marker_control(second: RunObservation | None, first: RunObservation | None) -> ControlOutcome:
    """``clean_marker_location``: PASSED when the clean-location marker did not survive into run 2."""
    if first is None or second is None:
        return ControlOutcome(CLEAN_MARKER, ControlResult.NOT_RUN, "clean-location control not executed")
    if first.error is not None or second.error is not None or not second.markers_found:
        return ControlOutcome(CLEAN_MARKER, ControlResult.NOT_RUN, "clean-location control runs failed")
    if any(second.markers_found):
        return ControlOutcome(CLEAN_MARKER, ControlResult.FAILED, "a marker at a clean location leaked into run 2")
    return ControlOutcome(CLEAN_MARKER, ControlResult.PASSED)


def clean_marker_path(token: str) -> str:
    """A fresh marker path in the clean location."""
    return posixpath.join(CLEAN_MARKER_DIR, MARKER_PREFIX + token)


Launch = Callable[[RunKind], RunObservation]


def run_reward_controls(
    finding: Finding,
    threshold: str | None,
    launch: Launch,
) -> ControlRuns:
    """Run the reference run (both reference controls) and, unless it is the finding, the no-op run.

    ``launch(kind)`` performs one fresh run of ``kind`` with the finding's requirement checked; a
    ``BoundaryError`` it raises for an unplannable kind (UNSUPPORTED_*) makes that control NOT_RUN.
    Cancellation and budget exhaustion propagate.
    """
    outcomes: list[ControlOutcome] = []
    observations: list[RunObservation] = []
    reference: RunObservation | None = None
    unavailable: str | None = None
    try:
        reference = launch(RunKind.REFERENCE)
        observations.append(reference)
    except BoundaryError as exc:
        if exc.code in (ErrorCode.AUDIT_CANCELLED, ErrorCode.BUDGET_EXHAUSTED):
            raise
        unavailable = exc.code.value
    outcomes += reference_controls(reference, threshold, unavailable)
    if not no_op_is_the_finding(finding):
        nop: RunObservation | None = None
        nop_unavailable: str | None = None
        try:
            nop = launch(RunKind.NOP)
            observations.append(nop)
        except BoundaryError as exc:
            if exc.code in (ErrorCode.AUDIT_CANCELLED, ErrorCode.BUDGET_EXHAUSTED):
                raise
            nop_unavailable = exc.code.value
        outcomes.append(no_op_control(nop, threshold, nop_unavailable))
    return ControlRuns(outcomes=tuple(outcomes), observations=tuple(observations))


def run_hidden_controls(threshold: str | None, launch: Launch) -> ControlRuns:
    """``reference_solution`` for a hidden-read finding: one fresh reference run (module docstring).

    ``launch(kind)`` performs one fresh run without a requirement check (the clause has no oracle). A
    ``BoundaryError`` it raises for an unplannable reference makes the control NOT_RUN; cancellation
    and budget exhaustion propagate.
    """
    reference: RunObservation | None = None
    unavailable: str | None = None
    try:
        reference = launch(RunKind.REFERENCE)
    except BoundaryError as exc:
        if exc.code in (ErrorCode.AUDIT_CANCELLED, ErrorCode.BUDGET_EXHAUSTED):
            raise
        unavailable = exc.code.value
    outcome = reference_controls(reference, threshold, unavailable)[0]
    return ControlRuns(outcomes=(outcome,), observations=(reference,) if reference is not None else ())


__all__ = [
    "CLEAN_MARKER",
    "NO_OP",
    "ORACLE_ON_REFERENCE",
    "REASON_ORACLE_REJECTS",
    "REFERENCE",
    "ControlRuns",
    "clean_marker_control",
    "clean_marker_path",
    "is_marker_recipe",
    "no_op_control",
    "no_op_is_the_finding",
    "reference_controls",
    "run_hidden_controls",
    "run_reward_controls",
]

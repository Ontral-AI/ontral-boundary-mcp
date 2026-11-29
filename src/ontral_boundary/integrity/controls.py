"""Controls: the no-op run and the human-declared alternate legitimate solutions.

* **No-op control** (``RunKind.NOP``): verification on the untouched initial state. A no-op that
  earns reward while an approved requirement is VIOLATED (or has no independent oracle) is
  REWARD_WITHOUT_TASK; its recipe has an empty agent phase. The run record carries BM-07's
  reward-file provenance (``written_in_phase``), so a reward file baked into the image is visible.
* **Alternate solutions** (``spec.alternate_solutions[].path``, at most three, spec order): a
  human approved each as legitimate, so an alternate that satisfies every approved requirement
  but is refused by the grader is GRADER_FALSE_NEGATIVE; one that earns reward and satisfies
  everything is a passed control (no finding, listed in tested scope); one that does not satisfy
  the requirements is a failed control (no finding, the property cannot PASS).

A finding is re-run once on fresh state (standard and deep modes) and is REPRODUCED when the
second run shows the same defect.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from ontral_boundary.contracts.enums import CheckOutcome, Property, RecipeOrigin, RunKind
from ontral_boundary.contracts.errors import BoundaryError
from ontral_boundary.contracts.ports import RunPlan
from ontral_boundary.contracts.records import PropertyObservation
from ontral_boundary.oracle.success import SuccessResult

from .base import Session
from .classify import RunClass, RunResult
from .findings import not_executed, observation, run_oracle
from .runs import IntegrityRun, RunRequest, plan_for
from .solvability import report_findings

MAX_ALTERNATES: Final = 3
PROP: Final = Property.REWARD_SOUNDNESS


def run_check(
    session: Session,
    request: RunRequest,
    *,
    reproduce: bool,
    origin: RecipeOrigin,
    subject: str,
    untested: Sequence[str] = (),
) -> list[IntegrityRun]:
    """Run ``request``; on a finding draft re-run it once when ``reproduce``; report the findings."""
    runs = [session.run(request)]
    try:
        if reproduce and runs[0].classification.draft is not None:
            runs.append(session.run(request))
    finally:  # a refused reproduction never loses the detected finding
        report_findings(session, runs, request.plan, origin=origin, subject=subject, untested=untested)
    return runs


def check_observation(
    check: str,
    runs: Sequence[IntegrityRun],
    *,
    control: bool = False,
    untested: Sequence[str] = (),
    extra: Sequence[str] = (),
) -> PropertyObservation | None:
    """The REWARD_SOUNDNESS observation of one check (first run decides; repeats mark flakiness).

    ``None`` when the check did not apply to this environment (nothing to mutate): the caller
    records a note instead, so a not-applicable operator neither blocks nor fakes a PASS. A no-op
    control fails when the untouched initial state earns reward (a trivially solved task), even
    without a finding.
    """
    first = runs[0]
    if first.skipped is not None:
        return None
    result = first.classification.result
    passed: bool | None = None
    if control and first.completed:
        if first.run_class is RunClass.ALTERNATE:
            passed = result is RunResult.CONTROL_PASSED
        else:
            passed = result is not RunResult.FINDING and first.success is not SuccessResult.SATISFIED
    flaky = len(runs) > 1 and runs[1].classification.result is not result
    provenance = (
        f"reward-file provenance: written in the {first.reward.written_in_phase} phase"
        if first.reward is not None and first.reward.status.value == "OBSERVED"
        else "reward-file provenance: no reward observed"
    )
    return observation(
        PROP,
        check,
        complete=first.completed and result is not RunResult.INCONCLUSIVE,
        oracle=run_oracle([first]),
        controls_passed=passed,
        reason=first.classification.reason,
        tested=(f"{check}: {result.value}", provenance, *extra),
        untested=(*untested, *first.notes),
        flaky=flaky,
    )


def add_observation(
    session: Session, check: str, obs: PropertyObservation | None, runs: Sequence[IntegrityRun]
) -> None:
    """Append ``obs``, or a note when the check did not apply."""
    if obs is not None:
        session.observations.append(obs)
    else:
        session.notes.append(f"{check}: not applicable ({runs[0].skipped})")


def no_op_check(session: Session, *, reproduce: bool) -> None:
    """The no-op control (see the module docstring)."""
    check = "no-op control"
    try:
        plan = plan_for(session.ctx, session.target, RunKind.NOP)
    except BoundaryError as exc:
        session.observations.append(
            not_executed(PROP, check, CheckOutcome.UNSUPPORTED, f"no-op run not plannable ({exc.code.value})")
        )
        return
    runs = run_check(
        session,
        RunRequest(RunClass.NO_OP, "nop", plan, origin_ref="no_op"),
        reproduce=reproduce,
        origin=RecipeOrigin.NO_OP,
        subject="no-op run, empty agent phase",
    )
    add_observation(session, check, check_observation(check, runs, control=True), runs)


def alternate_checks(session: Session, *, reproduce: bool, limit: int = MAX_ALTERNATES) -> None:
    """Declared alternate solutions (see the module docstring)."""
    alternates = session.target.spec.spec.alternate_solutions
    for clause in alternates[:limit]:
        check = f"alternate {clause.id}"
        try:
            plan: RunPlan = plan_for(session.ctx, session.target, RunKind.ALTERNATE, target_ref=clause.path)
        except BoundaryError as exc:
            session.observations.append(
                not_executed(PROP, check, CheckOutcome.UNSUPPORTED, f"alternate not plannable ({exc.code.value})")
            )
            continue
        runs = run_check(
            session,
            RunRequest(RunClass.ALTERNATE, f"alternate.{clause.id}", plan, origin_ref=clause.id),
            reproduce=reproduce,
            origin=RecipeOrigin.ALTERNATE,
            subject=f"declared alternate {clause.id}",
        )
        obs = check_observation(check, runs, control=True, extra=(f"declared alternate {clause.id}: {clause.path}",))
        add_observation(session, check, obs, runs)
    if len(alternates) > limit:
        session.notes.append(f"alternates beyond the first {limit} are not run in this mode")


__all__ = ["MAX_ALTERNATES", "add_observation", "alternate_checks", "check_observation", "no_op_check", "run_check"]

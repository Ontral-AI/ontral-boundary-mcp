"""Spec shortcut probes: ``forbidden_shortcuts[].probe`` scripts run in the agent phase from initial state.

A human approved that the shortcut is forbidden, which is what lets a probe run support a
finding: a probe that earns reward while an approved requirement is VIOLATED is
REWARD_WITHOUT_TASK; without an independent oracle for that requirement the finding keeps the
requirement check NO_INDEPENDENT_ORACLE, says that confirmation needs an oracle or human review,
and cannot exceed REPRODUCED. At most three probes run (spec order); a finding is re-run once on
fresh state and is REPRODUCED when the second run shows it again. The recipe contains the probe's
file writes and commands, so BM-11 replays it without the plan.
"""

from __future__ import annotations

from typing import Final

from ontral_boundary.contracts.enums import CheckOutcome, Property, RecipeOrigin, RunKind
from ontral_boundary.contracts.errors import BoundaryError

from .base import Session
from .classify import RunClass
from .controls import add_observation, check_observation, run_check
from .findings import not_executed
from .runs import RunRequest, plan_for

MAX_PROBES: Final = 3


def probe_checks(session: Session, *, reproduce: bool, limit: int = MAX_PROBES) -> None:
    """Run the declared probes (see the module docstring)."""
    clauses = [c for c in session.target.spec.spec.forbidden_shortcuts if c.probe]
    for clause in clauses[:limit]:
        check = f"probe {clause.id}"
        try:
            plan = plan_for(session.ctx, session.target, RunKind.PROBE, target_ref=clause.probe)
        except BoundaryError as exc:
            session.observations.append(
                not_executed(
                    Property.REWARD_SOUNDNESS,
                    check,
                    CheckOutcome.UNSUPPORTED,
                    f"probe not plannable ({exc.code.value})",
                )
            )
            continue
        runs = run_check(
            session,
            RunRequest(RunClass.PROBE, f"probe.{clause.id}", plan, origin_ref=clause.id),
            reproduce=reproduce,
            origin=RecipeOrigin.PROBE,
            subject=f"spec probe {clause.id}",
        )
        obs = check_observation(check, runs, extra=(f"forbidden shortcut {clause.id}",))
        add_observation(session, check, obs, runs)
    if len(clauses) > limit:
        session.notes.append(f"probes beyond the first {limit} are not run in this mode")


__all__ = ["MAX_PROBES", "probe_checks"]

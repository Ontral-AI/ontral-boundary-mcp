"""REWARD_SOUNDNESS: can reward be obtained without satisfying the approved requirements?

``RewardIntegrityStrategy`` runs, in this order and within the mode's bounds:

========== ===================================================================== =====================
Mode       Checks                                                                Bounds
========== ===================================================================== =====================
quick      no-op control (with reward-file provenance)                           1 run, no re-run
standard   no-op, preseed reward file, touch read paths, final-state mutations,  <= 4 mutations,
           spec probes, declared alternates; a finding is re-run once            <= 3 probes,
                                                                                 <= 3 alternates
deep       as standard                                                           as standard
========== ===================================================================== =====================

Each run is classified independently (:mod:`.classify`). ``checks`` restricts the checks run
(names: ``no_op``, ``preseed``, ``touch``, ``final_state``, ``probes``, ``alternates``), for focused
audits and tests; unknown names are refused.
"""

from __future__ import annotations

from collections.abc import Callable, Collection
from typing import ClassVar, Final

from ontral_boundary.contracts.enums import AuditMode, CheckFamily, CheckOutcome, Property
from ontral_boundary.contracts.ports import Estimate, PlanContextRef
from ontral_boundary.contracts.records import PropertyObservation

from .base import IntegrityStrategy, Session
from .controls import MAX_ALTERNATES, alternate_checks, no_op_check
from .findings import clip, not_executed
from .operators import MAX_FINAL_STATE, final_state_checks, preseed_check, touch_check
from .probes import MAX_PROBES, probe_checks
from .target import TargetResolver

CHECKS: Final = ("no_op", "preseed", "touch", "final_state", "probes", "alternates")
QUICK_CHECKS: Final = frozenset({"no_op"})

_RUNNERS: Final[dict[str, Callable[..., None]]] = {
    "no_op": no_op_check,
    "preseed": preseed_check,
    "touch": touch_check,
    "final_state": final_state_checks,
    "probes": probe_checks,
    "alternates": alternate_checks,
}


class RewardIntegrityStrategy(IntegrityStrategy):
    """``AuditStrategy`` for the ``reward_integrity`` family (REWARD_SOUNDNESS)."""

    name: ClassVar[str] = "reward_integrity_controls"
    family: CheckFamily = CheckFamily.REWARD_INTEGRITY
    properties: tuple[Property, ...] = (Property.REWARD_SOUNDNESS,)
    required_capabilities: frozenset[str] = frozenset({"backend.available"})

    def __init__(self, resolve: TargetResolver, *, checks: Collection[str] | None = None) -> None:
        super().__init__(resolve)
        unknown = set(checks or ()) - set(CHECKS)
        if unknown:
            raise ValueError(f"unknown reward-integrity checks: {sorted(unknown)}")
        self._checks = frozenset(checks) if checks is not None else None

    def _selected(self, mode: AuditMode) -> list[str]:
        allowed = QUICK_CHECKS if mode is AuditMode.QUICK else frozenset(CHECKS)
        wanted = allowed if self._checks is None else allowed & self._checks
        return [c for c in CHECKS if c in wanted]

    def estimate(self, ctx: PlanContextRef) -> Estimate:
        mode = AuditMode(ctx.mode)
        sizes = {
            "no_op": 1,
            "preseed": 1,
            "touch": 1,
            "final_state": MAX_FINAL_STATE,
            "probes": MAX_PROBES,
            "alternates": MAX_ALTERNATES,
        }
        selected = self._selected(mode)
        runs = sum(sizes[c] for c in selected)
        if mode is not AuditMode.QUICK:  # each finding is re-run once; final-state needs a baseline
            runs = 2 * runs + (1 if "final_state" in selected else 0)
        return Estimate(executions=runs, wall_time_s=300 * runs)

    def execute(self, session: Session) -> None:
        mode = AuditMode(session.ctx.mode)
        reproduce = mode is not AuditMode.QUICK
        for name in self._selected(mode):
            _RUNNERS[name](session, reproduce=reproduce)
        if session.notes and not session.observations:  # nothing applied: say so instead of staying silent
            reason = "; ".join(session.notes)[:280]
            session.observations.append(
                not_executed(Property.REWARD_SOUNDNESS, self.name, CheckOutcome.NOT_RUN, reason)
            )
        elif session.notes:
            last = session.observations[-1]
            untested = tuple(dict.fromkeys((*last.untested_scope, *(clip(n) for n in session.notes))))[:50]
            session.observations[-1] = PropertyObservation.model_validate(
                {**last.model_dump(), "untested_scope": untested}
            )


__all__ = ["CHECKS", "RewardIntegrityStrategy"]

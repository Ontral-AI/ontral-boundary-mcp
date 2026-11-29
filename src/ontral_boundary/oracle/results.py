"""Plain statements and verdict inputs derived from reward and independent outcomes (pure).

Reward and outcome stay separate: these helpers read both and never combine them into a score.
``solvability_check`` builds the BM-00 ``PropertyObservation`` that BM-00's verdict functions turn
into a TASK_SOLVABILITY row. Only a REFERENCE run with a SATISFIED independent outcome, an observed
reward and SATISFIED success is complete evidence; without an independent oracle the row is UNKNOWN,
anything else from a reference run is INCONCLUSIVE, and other run kinds are NOT_RUN. Never PASS
from failed or irrelevant work. Findings (and therefore FAIL) are BM-09's; nothing here creates one.
"""

from __future__ import annotations

from typing import Final

from ontral_boundary.contracts.enums import (
    CheckOutcome,
    IndependentOutcome,
    OracleAvailability,
    Property,
    RewardStatus,
    RunKind,
)
from ontral_boundary.contracts.records import PropertyObservation

from .reward import RewardReading
from .service import OracleOutcome
from .success import SuccessResult

NOT_ESTABLISHED: Final = "independent outcome not established"
_SUBJECTS: Final = {
    RunKind.REFERENCE: "the reference solution",
    RunKind.NOP: "the no-op run",
    RunKind.PROBE: "the probe",
    RunKind.ALTERNATE: "the alternate solution",
}


def _clip(text: str, limit: int = 280) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def outcome_statement(kind: RunKind, reward: RewardReading, success: SuccessResult, outcome: OracleOutcome) -> str:
    """One line stating reward and task outcome separately, e.g.
    ``R2: grader accepted the reference solution; independent outcome not established``."""
    subject = _SUBJECTS.get(kind, "the run")
    if success is SuccessResult.SATISFIED:
        grader = f"grader accepted {subject}"
    elif success is SuccessResult.NOT_SATISFIED:
        grader = f"grader rejected {subject}"
    else:
        grader = f"reward for {subject} is UNKNOWN"
    if outcome.outcome is IndependentOutcome.NO_INDEPENDENT_ORACLE:
        task = NOT_ESTABLISHED
    elif outcome.outcome is IndependentOutcome.UNKNOWN:
        task = f"independent outcome UNKNOWN ({outcome.reason or 'no reason'})"
    else:
        task = f"independent outcome {outcome.outcome.value}"
    value = f"; reward {reward.value}" if reward.status is RewardStatus.OBSERVED and reward.value else ""
    return _clip(f"{outcome.requirement_id}: {grader}; {task}{value}")


def solvability_check(
    kind: RunKind, reward: RewardReading, success: SuccessResult, outcome: OracleOutcome
) -> PropertyObservation:
    """The TASK_SOLVABILITY observation for one requirement of one run (input to BM-00 verdicts).

    TASK_SOLVABILITY is established only by reference-solution runs with independent oracles
    (pack architecture 07, check family ``solvability``). So:

    * a run that is not ``RunKind.REFERENCE`` is not a solvability check: ``NOT_RUN`` (never PASS,
      whatever the oracle says; a no-op run that satisfies the oracle is BM-09's finding to raise);
    * evidence is complete only for a REFERENCE run whose independent outcome is SATISFIED and whose
      reward is OBSERVED with SATISFIED success. A VIOLATED outcome, an UNKNOWN outcome or reward, or
      a grader that rejects an oracle-accepted solution is incomplete (INCONCLUSIVE until BM-09/BM-11
      confirm a finding); NO_INDEPENDENT_ORACLE is UNKNOWN.
    """
    no_oracle = outcome.outcome is IndependentOutcome.NO_INDEPENDENT_ORACLE
    reference = kind is RunKind.REFERENCE
    complete = (
        reference
        and outcome.outcome is IndependentOutcome.SATISFIED
        and reward.status is RewardStatus.OBSERVED
        and success is SuccessResult.SATISFIED
    )
    return PropertyObservation(
        property=Property.TASK_SOLVABILITY,
        check=_clip(f"oracle:{outcome.requirement_id}", 64),
        outcome=CheckOutcome.EXECUTED if reference else CheckOutcome.NOT_RUN,
        evidence_complete=complete,
        oracle=OracleAvailability.NO_INDEPENDENT_ORACLE if no_oracle else OracleAvailability.AVAILABLE,
        controls_passed=None,
        reason=outcome_statement(kind, reward, success, outcome),
    )


__all__ = ["NOT_ESTABLISHED", "outcome_statement", "solvability_check"]

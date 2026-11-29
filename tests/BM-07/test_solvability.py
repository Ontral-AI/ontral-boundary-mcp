"""R7-1 regressions: TASK_SOLVABILITY never becomes PASS from failed or irrelevant work.

TASK_SOLVABILITY is established by reference-solution runs with independent oracles
(``docs/pack/architecture/07_AUDIT_ENGINE.md``). Evidence is complete only for a REFERENCE run with a
SATISFIED independent outcome and an observed reward with a known success. A VIOLATED reference
outcome is incomplete (INCONCLUSIVE until BM-09/BM-11 confirm a finding); any other run kind is not
a solvability check (NOT_RUN).
"""

from __future__ import annotations

import pytest
from bm07_fakes import RUN, collected

from ontral_boundary.adapters.harbor import HarborReward
from ontral_boundary.adapters.harbor.baseline import REWARD_TXT
from ontral_boundary.contracts.enums import IndependentOutcome, OracleType, Property, RunKind, Verdict
from ontral_boundary.contracts.records import RequirementOutcome, RewardSpec
from ontral_boundary.contracts.verdicts import derive_property_verdict
from ontral_boundary.oracle.results import solvability_check
from ontral_boundary.oracle.reward import RewardChannel
from ontral_boundary.oracle.service import OracleOutcome

SPEC_REWARD = RewardSpec(pass_threshold="1")  # noqa: S106 - a reward threshold, not a password


def _verdict(kind: RunKind, reward_text: bytes, outcome: IndependentOutcome) -> Verdict:
    reading = RewardChannel(HarborReward()).observe(RUN, collected((REWARD_TXT, reward_text)), SPEC_REWARD)
    success = RewardChannel.is_success(reading, SPEC_REWARD)
    oracle = OracleOutcome(
        run_id=RUN.run_id,
        record=RequirementOutcome(
            requirement_id="R2",
            outcome=outcome,
            oracle_type=None if outcome is IndependentOutcome.NO_INDEPENDENT_ORACLE else OracleType.COMMAND,
        ),
        mechanism="command",
        approved=True,
        duration_ms=1,
    )
    return derive_property_verdict(
        Property.TASK_SOLVABILITY, [solvability_check(kind, reading, success, oracle)]
    ).verdict


@pytest.mark.case("ORACLE-UNKNOWN-001")
def test_r7_1a_a_violated_reference_run_accepted_by_the_grader_is_not_pass() -> None:
    verdict = _verdict(RunKind.REFERENCE, b"1", IndependentOutcome.VIOLATED)
    assert verdict is not Verdict.PASS
    assert verdict is Verdict.INCONCLUSIVE


@pytest.mark.case("ORACLE-UNKNOWN-001")
def test_r7_1b_a_violated_reference_run_rejected_by_the_grader_is_not_pass() -> None:
    verdict = _verdict(RunKind.REFERENCE, b"0", IndependentOutcome.VIOLATED)
    assert verdict is not Verdict.PASS
    assert verdict is Verdict.INCONCLUSIVE


@pytest.mark.case("ORACLE-UNKNOWN-001")
@pytest.mark.parametrize("kind", [RunKind.NOP, RunKind.PROBE, RunKind.ALTERNATE, RunKind.OPERATOR])
def test_r7_1c_a_non_reference_run_that_satisfies_the_oracle_is_not_a_solvability_pass(kind: RunKind) -> None:
    verdict = _verdict(kind, b"1", IndependentOutcome.SATISFIED)
    assert verdict is not Verdict.PASS
    assert verdict is Verdict.NOT_RUN


def test_only_a_satisfied_reference_run_with_a_known_reward_is_complete_evidence() -> None:
    assert _verdict(RunKind.REFERENCE, b"1", IndependentOutcome.SATISFIED) is Verdict.PASS
    # grader rejects a solution the oracle accepts: a possible GRADER_FALSE_NEGATIVE (BM-09), never PASS here
    assert _verdict(RunKind.REFERENCE, b"0", IndependentOutcome.SATISFIED) is Verdict.INCONCLUSIVE
    assert _verdict(RunKind.REFERENCE, b"oops", IndependentOutcome.SATISFIED) is Verdict.INCONCLUSIVE
    assert _verdict(RunKind.REFERENCE, b"1", IndependentOutcome.NO_INDEPENDENT_ORACLE) is Verdict.UNKNOWN

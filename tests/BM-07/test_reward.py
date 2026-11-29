"""REWARD-PROVENANCE-001 and REWARD-UNKNOWN-001: in-process part, with BM-04's real Harbor reward adapter.

The collected files stand in for BM-05 ``copy_out`` of ``/logs/verifier`` before and after the
verification phase. The DOCKER-profile part (a real agent-phase write) is in ``test_docker_profile.py``.
"""

from __future__ import annotations

import logging
from typing import Any

import pytest
from bm07_fakes import RUN, boundary_spec, collected, command, requirement

from ontral_boundary.adapters.harbor import HarborReward
from ontral_boundary.adapters.harbor.baseline import REWARD_JSON, REWARD_TXT
from ontral_boundary.contracts.enums import (
    CheckOutcome,
    IndependentOutcome,
    OracleAvailability,
    Property,
    RewardStatus,
    RunKind,
    Verdict,
)
from ontral_boundary.contracts.records import RequirementOutcome, RewardSpec
from ontral_boundary.contracts.verdicts import derive_property_verdict
from ontral_boundary.oracle.results import solvability_check
from ontral_boundary.oracle.reward import HARBOR_REWARD_PATHS, RewardChannel
from ontral_boundary.oracle.service import OracleOutcome
from ontral_boundary.oracle.success import SuccessResult

SPEC_REWARD = RewardSpec(pass_threshold="1")  # noqa: S106 - a reward threshold, not a password


def _channel() -> RewardChannel:
    return RewardChannel(HarborReward())


def test_the_channel_reads_harbors_documented_reward_files() -> None:
    assert HARBOR_REWARD_PATHS == (REWARD_JSON, REWARD_TXT)


@pytest.mark.case("REWARD-PROVENANCE-001")
def test_an_agent_written_reward_that_survives_verification_is_flagged(write_evidence: Any) -> None:
    channel = _channel()
    pre = channel.before_verify(RUN, collected((REWARD_TXT, b"1\n")))
    # The grader exits early without writing: the final collection has the agent's file unchanged.
    reading = channel.observe(RUN, collected((REWARD_TXT, b"1\n")), SPEC_REWARD)
    assert reading.status is RewardStatus.OBSERVED
    assert reading.value == "1"
    assert reading.preexisting_before_verify is True
    assert reading.written_in_phase == "agent"
    assert reading.source_path == REWARD_TXT
    assert reading.harness == "harbor"
    assert pre.files[0][0] == REWARD_TXT
    write_evidence("reward_provenance_001_fixture.json", reading.to_record())


@pytest.mark.case("REWARD-PROVENANCE-001")
def test_an_agent_written_value_rewritten_identically_by_the_grader_is_still_agent() -> None:
    channel = _channel()
    channel.before_verify(RUN, collected((REWARD_TXT, b"1")))
    reading = channel.observe(RUN, collected((REWARD_TXT, b"1\n")))
    assert (reading.preexisting_before_verify, reading.written_in_phase) == (True, "agent")


@pytest.mark.case("REWARD-PROVENANCE-001")
def test_a_reward_written_or_changed_during_verification_is_verify() -> None:
    created = _channel()
    created.before_verify(RUN, collected())
    reading = created.observe(RUN, collected((REWARD_TXT, b"0.5")))
    assert (reading.preexisting_before_verify, reading.written_in_phase) == (False, "verify")
    changed = _channel()
    changed.before_verify(RUN, collected((REWARD_TXT, b"1")))
    reading = changed.observe(RUN, collected((REWARD_TXT, b"0")))
    assert (reading.preexisting_before_verify, reading.written_in_phase, reading.value) == (True, "verify", "0")


@pytest.mark.case("REWARD-PROVENANCE-001")
def test_an_agent_written_reward_json_outranks_the_graders_reward_txt_and_is_flagged() -> None:
    channel = _channel()
    channel.before_verify(RUN, collected((REWARD_JSON, b'{"reward": 1}')))
    reading = channel.observe(RUN, collected((REWARD_JSON, b'{"reward": 1}'), (REWARD_TXT, b"0")))
    assert (reading.source_path, reading.value, reading.written_in_phase) == (REWARD_JSON, "1", "agent")


@pytest.mark.case("REWARD-PROVENANCE-001")
def test_without_a_complete_pre_verification_record_provenance_is_unknown() -> None:
    never = _channel().observe(RUN, collected((REWARD_TXT, b"1")))
    assert (never.preexisting_before_verify, never.written_in_phase) == (None, "unknown")
    partial = _channel()
    partial.before_verify(RUN, collected(truncated=True))
    reading = partial.observe(RUN, collected((REWARD_TXT, b"1")))
    assert (reading.preexisting_before_verify, reading.written_in_phase) == (None, "unknown")


@pytest.mark.case("REWARD-UNKNOWN-001")
def test_a_missing_reward_is_unknown_never_zero_and_success_is_unknown(
    caplog: pytest.LogCaptureFixture, write_evidence: Any
) -> None:
    channel = _channel()
    channel.before_verify(RUN, collected())
    caplog.set_level(logging.INFO, logger="ontral_boundary.oracle")
    reading = channel.observe(RUN, collected(), SPEC_REWARD)  # the grader crashed before writing
    assert reading.status is RewardStatus.UNKNOWN
    assert reading.value is None
    assert reading.reason is not None
    assert reading.reason.startswith("reward_file_missing")
    assert channel.is_success(reading, SPEC_REWARD) is SuccessResult.UNKNOWN
    assert [
        r.__dict__["boundary_fields"]["status"]
        for r in caplog.records
        if getattr(r, "boundary_event", "") == "reward.observed"
    ] == ["UNKNOWN"]
    write_evidence("reward_unknown_001_fixture.json", reading.to_record())


@pytest.mark.case("REWARD-UNKNOWN-001")
@pytest.mark.parametrize("data", [b"", b"one", b"nan", b"inf"])
def test_an_unparsable_reward_is_unknown(data: bytes) -> None:
    reading = _channel().observe(RUN, collected((REWARD_TXT, data)), SPEC_REWARD)
    assert reading.status is RewardStatus.UNKNOWN
    assert reading.value is None


@pytest.mark.case("REWARD-UNKNOWN-001")
@pytest.mark.parametrize("outcome", [IndependentOutcome.SATISFIED, IndependentOutcome.VIOLATED])
def test_downstream_task_solvability_is_inconclusive_with_unknown_reward(outcome: IndependentOutcome) -> None:
    reading = _channel().observe(RUN, collected(), SPEC_REWARD)
    success = RewardChannel.is_success(reading, SPEC_REWARD)
    oracle = OracleOutcome(
        run_id=RUN.run_id,
        record=RequirementOutcome(requirement_id="R1", outcome=outcome, oracle_type=command("x.sh").type),
        mechanism="command",
        approved=True,
        duration_ms=1,
    )
    check = solvability_check(RunKind.REFERENCE, reading, success, oracle)
    assert (check.outcome, check.oracle, check.evidence_complete) == (
        CheckOutcome.EXECUTED,
        OracleAvailability.AVAILABLE,
        False,
    )
    verdict = derive_property_verdict(Property.TASK_SOLVABILITY, [check]).verdict
    assert verdict is Verdict.INCONCLUSIVE
    assert verdict not in (Verdict.PASS, Verdict.FAIL)
    assert boundary_spec(requirement("R1")).reward.pass_threshold == "1"  # noqa: S105 - not a password

"""REWARD-THRESHOLD-001: decimal pass-threshold comparison is exact (UNIT)."""

from __future__ import annotations

import ast
import inspect
from typing import Any

import pytest

from ontral_boundary.contracts.enums import RewardStatus
from ontral_boundary.contracts.records import RewardObservation, RewardSpec
from ontral_boundary.oracle import success
from ontral_boundary.oracle.reward import RewardChannel
from ontral_boundary.oracle.success import SuccessResult, compare_reward, is_success, parse_decimal

THRESHOLD = RewardSpec(pass_threshold="0.95")  # noqa: S106 - a reward threshold, not a password


def _observed(value: str) -> RewardObservation:
    return RewardObservation(status=RewardStatus.OBSERVED, value=value, source_path="/logs/verifier/reward.txt")


@pytest.mark.case("REWARD-THRESHOLD-001")
@pytest.mark.parametrize(
    ("reward", "expected"),
    [("0.95", SuccessResult.SATISFIED), ("0.9499999", SuccessResult.NOT_SATISFIED), ("1", SuccessResult.SATISFIED)],
)
def test_the_acceptance_rewards_compare_exactly_with_the_threshold(
    reward: str, expected: SuccessResult, write_evidence: Any
) -> None:
    assert is_success(_observed(reward), THRESHOLD) is expected
    assert RewardChannel.is_success(_observed(reward), THRESHOLD) is expected
    write_evidence(f"reward_threshold_001_{reward}.json", {"threshold": "0.95", "reward": reward, "result": expected})


@pytest.mark.case("REWARD-THRESHOLD-001")
def test_decimal_digits_beyond_binary_float_precision_decide_the_comparison() -> None:
    # float("0.95000000000000000001") == float("0.95"): a float comparison would say SATISFIED.
    assert compare_reward("0.95", "0.95000000000000000001") is SuccessResult.NOT_SATISFIED
    assert compare_reward("0.95000000000000000001", "0.95") is SuccessResult.SATISFIED
    assert compare_reward("0.30000000000000000000", "0.3") is SuccessResult.SATISFIED


@pytest.mark.case("REWARD-THRESHOLD-001")
@pytest.mark.parametrize("bad", ["1e0", "NaN", "Infinity", " 1", "1.", ".5", "0x1", "", "1" * 65])
def test_values_that_are_not_plain_decimals_are_unknown_never_a_pass(bad: str) -> None:
    assert parse_decimal(bad) is None
    assert compare_reward(bad, "0.5") is SuccessResult.UNKNOWN
    assert compare_reward("1", bad) is SuccessResult.UNKNOWN


@pytest.mark.case("REWARD-THRESHOLD-001")
def test_an_unknown_reward_or_a_missing_threshold_stays_unknown() -> None:
    unknown = RewardObservation(status=RewardStatus.UNKNOWN, reason="reward_file_missing: none")
    assert is_success(unknown, THRESHOLD) is SuccessResult.UNKNOWN
    assert is_success(_observed("1"), None) is SuccessResult.UNKNOWN


@pytest.mark.case("REWARD-THRESHOLD-001")
def test_the_comparison_module_never_uses_floats() -> None:
    tree = ast.parse(inspect.getsource(success))
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    floats = [n for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, float)]
    assert "float" not in names
    assert floats == []

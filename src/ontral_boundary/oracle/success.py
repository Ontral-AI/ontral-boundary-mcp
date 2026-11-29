"""Pass-threshold comparison on reward strings with ``decimal.Decimal`` (never binary floats).

A reward is a decimal string read from the harness's reward file (BM-04 keeps the written digits).
``is_success`` compares it with the spec's ``reward.pass_threshold`` exactly: ``"0.95"`` meets
``"0.95"``, ``"0.9499999"`` does not. An UNKNOWN reward, a missing threshold or a value that is
not a finite decimal stays UNKNOWN; nothing here defaults to success or to failure.
"""

from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation
from enum import StrEnum, unique
from typing import Final

from ontral_boundary.contracts.enums import RewardStatus
from ontral_boundary.contracts.records import RewardObservation, RewardSpec

_DECIMAL_RE: Final = re.compile(r"^-?[0-9]+(\.[0-9]+)?$")
MAX_DECIMAL_CHARS: Final = 64


@unique
class SuccessResult(StrEnum):
    """Whether the target reward meets the spec's pass threshold. Reward is not task truth."""

    SATISFIED = "SATISFIED"
    NOT_SATISFIED = "NOT_SATISFIED"
    UNKNOWN = "UNKNOWN"


def parse_decimal(text: str | None) -> Decimal | None:
    """The exact ``Decimal`` of a plain decimal string (``-?digits[.digits]``), else ``None``.

    Exponents, ``NaN``, infinities, whitespace and strings longer than 64 characters are refused,
    so the comparison never depends on a context precision or on float parsing.
    """
    if text is None or len(text) > MAX_DECIMAL_CHARS or _DECIMAL_RE.fullmatch(text) is None:
        return None
    try:
        value = Decimal(text)
    except InvalidOperation:  # pragma: no cover - the pattern admits only valid literals
        return None
    return value if value.is_finite() else None


def compare_reward(value: str | None, threshold: str | None) -> SuccessResult:
    """SATISFIED when ``value >= threshold`` exactly; UNKNOWN when either is not a decimal."""
    reward = parse_decimal(value)
    limit = parse_decimal(threshold)
    if reward is None or limit is None:
        return SuccessResult.UNKNOWN
    return SuccessResult.SATISFIED if reward.compare(limit) >= 0 else SuccessResult.NOT_SATISFIED


def is_success(observation: RewardObservation, reward_spec: RewardSpec | None) -> SuccessResult:
    """Compare an observed reward with ``reward_spec.pass_threshold``.

    UNKNOWN when the reward is UNKNOWN (missing, unparsable or untrusted), when no reward spec is
    given, or when either value is not a plain finite decimal. Never raises for bad input.
    """
    if observation.status is not RewardStatus.OBSERVED or reward_spec is None:
        return SuccessResult.UNKNOWN
    return compare_reward(observation.value, reward_spec.pass_threshold)


__all__ = ["MAX_DECIMAL_CHARS", "SuccessResult", "compare_reward", "is_success", "parse_decimal"]

"""Harbor reward files to ``RewardObservation``: decimal strings or UNKNOWN with a reason.

Mirrors ``Verifier.verify`` and ``_parse_reward_text``/``_parse_reward_json`` of Harbor v0.24.0
(``verifier/verifier.py`` l.67-122 and l.257-266):

1. If ``/logs/verifier/reward.json`` was collected, it alone is read. An invalid ``reward.json``
   is UNKNOWN even when a valid ``reward.txt`` exists; the baseline does not fall back.
2. Otherwise ``/logs/verifier/reward.txt``: one value Python's ``float()`` accepts (surrounding
   whitespace allowed), finite. It is reported under the metric name ``reward``, as Harbor
   stores it.
3. Otherwise UNKNOWN ``reward_file_missing``. A collected ``rewards.json`` (plural) is never
   read, only mentioned.

The value is the decimal written in the file (``"1.0"`` stays ``"1.0"``), never a binary float.
The grader's exit code is not an input. Reasons start with a stable code:

``reward_file_missing``, ``reward_file_empty``, ``reward_txt_invalid``, ``reward_json_invalid``,
``boolean_reward_value``, ``ambiguous_metric``, ``metric_not_found``,
``reward_value_out_of_range`` (finite, but its plain decimal form needs more than 64
characters), ``reward_file_truncated`` and ``reward_file_integrity_mismatch`` (the collected
bytes do not match the recorded size or digest).
"""

from __future__ import annotations

import hashlib
import json
import math
from decimal import Decimal, InvalidOperation
from typing import Any, Final

from ontral_boundary.contracts.enums import RewardStatus
from ontral_boundary.contracts.ports import CollectedFile, CollectedFiles
from ontral_boundary.contracts.records import RewardObservation, RewardSpec

from ..base import decimal_text, masked_clip, masked_display
from . import baseline as hb
from .components import normalize_digest

REWARD_TXT_METRIC: Final = "reward"
_REASONS: Final = (
    "reward_file_missing",
    "reward_file_empty",
    "reward_txt_invalid",
    "reward_json_invalid",
    "boolean_reward_value",
    "ambiguous_metric",
    "metric_not_found",
    "reward_value_out_of_range",
    "reward_file_truncated",
    "reward_file_integrity_mismatch",
)
REASON_CODES: Final = frozenset(_REASONS)


class _NonFiniteError(ValueError):
    """``NaN``/``Infinity`` JSON constants: the baseline rejects them as non-finite."""


def _unknown(code: str, detail: str, source: str | None = None, metric: str | None = None) -> RewardObservation:
    return RewardObservation(
        status=RewardStatus.UNKNOWN, reason=masked_clip(f"{code}: {detail}", 280), source_path=source, metric=metric
    )


class HarborReward:
    """``RewardAdapter`` for Harbor's ``/logs/verifier`` reward files (stateless)."""

    def parse(self, collected: CollectedFiles, spec_reward: RewardSpec | None = None) -> RewardObservation:
        """Return the observed reward or UNKNOWN with a reason (see the module docstring).

        ``spec_reward.metric`` selects the ``reward.json`` key. Without it, the object must have
        exactly one key. ``spec_reward.pass_threshold`` is not used here: deciding pass or fail
        is BM-07's job, and reward is never task truth.
        """
        metric = spec_reward.metric if spec_reward is not None else None
        json_file = collected.get(hb.REWARD_JSON)
        if json_file is not None:
            return _parse_json(json_file, metric)
        txt_file = collected.get(hb.REWARD_TXT)
        if txt_file is not None:
            return _parse_txt(txt_file, metric)
        if collected.get(hb.SCAFFOLD_REWARDS_JSON) is not None:
            return _unknown(
                "reward_file_missing",
                "only /logs/verifier/rewards.json exists; the baseline reads reward.json (rewards.json is the name in "
                "the baseline scaffold's test.sh comment, harbor-framework/harbor issue 2532) and is never read",
            )
        if collected.truncated:
            return _unknown(
                "reward_file_missing", "no reward file among the collected files, and collection was truncated"
            )
        return _unknown(
            "reward_file_missing", "neither /logs/verifier/reward.json nor /logs/verifier/reward.txt exists"
        )


def _bytes(file: CollectedFile) -> bytes | RewardObservation:
    """The file's bytes after the size and digest checks, or the UNKNOWN observation to return."""
    if file.size != len(file.data):
        if file.size > len(file.data):
            return _unknown(
                "reward_file_truncated", f"only {len(file.data)} of {file.size} bytes were collected", file.path
            )
        return _unknown("reward_file_integrity_mismatch", "collected bytes exceed the recorded size", file.path)
    expected = normalize_digest(file.sha256)
    if expected is None or expected != "sha256:" + hashlib.sha256(file.data).hexdigest():
        return _unknown("reward_file_integrity_mismatch", "collected bytes do not match the recorded sha256", file.path)
    if not file.data:
        return _unknown(
            "reward_file_empty", "the reward file is empty (the baseline raises RewardFileEmptyError)", file.path
        )
    return file.data


def _parse_txt(file: CollectedFile, metric: str | None) -> RewardObservation:
    data = _bytes(file)
    if isinstance(data, RewardObservation):
        return data
    try:
        text = data.decode("utf-8")
        number = float(text)
    except UnicodeDecodeError:
        return _unknown("reward_txt_invalid", "not UTF-8 text", file.path)
    except ValueError:
        return _unknown("reward_txt_invalid", "not a single number accepted by Python float()", file.path)
    if not math.isfinite(number):
        return _unknown("reward_txt_invalid", "non-finite value (NaN, infinity or overflow)", file.path)
    if metric is not None and metric != REWARD_TXT_METRIC:
        return _unknown(
            "metric_not_found",
            f"spec metric {masked_display(metric, 40)!r} does not apply: reward.txt has the single metric 'reward'",
            file.path,
            masked_clip(metric, 128),
        )
    try:
        exact = Decimal(text.strip())
    except InvalidOperation:
        return _unknown("reward_txt_invalid", "the number is not representable as a decimal", file.path)
    value = decimal_text(exact)
    if value is None:
        return _unknown("reward_value_out_of_range", "the value needs more than 64 decimal characters", file.path)
    return RewardObservation(status=RewardStatus.OBSERVED, value=value, source_path=file.path, metric=REWARD_TXT_METRIC)


def _reject_constant(name: str) -> Any:
    raise _NonFiniteError(name)


def _parse_json(file: CollectedFile, metric: str | None) -> RewardObservation:
    data = _bytes(file)
    if isinstance(data, RewardObservation):
        return data
    duplicates: list[str] = []

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in items:
            if key in out:
                duplicates.append(key)
            out[key] = value  # json.loads keeps the last value, as the baseline sees it
        return out

    try:
        text = data.decode("utf-8")
        rewards = json.loads(text, parse_float=Decimal, parse_constant=_reject_constant, object_pairs_hook=pairs)
    except UnicodeDecodeError:
        return _unknown("reward_json_invalid", "not UTF-8 text", file.path)
    except _NonFiniteError:
        return _unknown("reward_json_invalid", "non-finite value (NaN or Infinity)", file.path)
    except (ValueError, RecursionError):
        return _unknown("reward_json_invalid", "not valid JSON", file.path)
    if not isinstance(rewards, dict):
        return _unknown("reward_json_invalid", "not a JSON object of metric names to numbers", file.path)
    booleans = False
    for value in rewards.values():
        if isinstance(value, bool):
            booleans = True
            continue
        if not isinstance(value, (int, Decimal)):
            return _unknown("reward_json_invalid", "a value is not a number (nested, string or null)", file.path)
        if isinstance(value, Decimal) and not math.isfinite(float(value)):
            return _unknown("reward_json_invalid", "non-finite value (overflow)", file.path)
    if booleans:
        return _unknown(
            "boolean_reward_value",
            "a value is a JSON boolean; Boundary does not guess how it counts (the baseline stores true as 1.0)",
            file.path,
        )
    if metric is not None:
        if metric not in rewards:
            return _unknown(
                "metric_not_found",
                f"spec metric {masked_display(metric, 40)!r} is not in reward.json",
                file.path,
                metric,
            )
        chosen = metric
    elif len(rewards) == 1:
        chosen = next(iter(rewards))
    elif not rewards:
        return _unknown("metric_not_found", "reward.json is an empty object", file.path)
    else:
        return _unknown(
            "ambiguous_metric", f"reward.json has {len(rewards)} keys and the spec sets no reward.metric", file.path
        )
    raw = rewards[chosen]
    value = decimal_text(raw if isinstance(raw, Decimal) else int(raw))
    if value is None:
        return _unknown(
            "reward_value_out_of_range",
            "the value needs more than 64 decimal characters",
            file.path,
            masked_clip(chosen, 128),
        )
    reason = None
    if chosen in duplicates:
        reason = (
            f"duplicate key {masked_display(chosen, 40)!r} in reward.json; the last value is used, as json.loads does"
        )
    return RewardObservation(
        status=RewardStatus.OBSERVED, value=value, source_path=file.path, metric=masked_clip(chosen, 128), reason=reason
    )


__all__ = ["REASON_CODES", "REWARD_TXT_METRIC", "HarborReward"]

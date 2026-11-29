"""Reward parsing: ADAPTER-REWARD-001 and ADAPTER-REWARD-002, compared with the baseline golden file."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import Any

import pytest

from ontral_boundary.adapters.harbor import HARBOR_TAG_COMMIT, HarborAdapter, HarborReward
from ontral_boundary.adapters.harbor.reward import REASON_CODES
from ontral_boundary.contracts.enums import RewardStatus
from ontral_boundary.contracts.ports import CollectedFile, CollectedFiles
from ontral_boundary.contracts.records import RewardObservation, RewardSpec

EvidenceWriter = Callable[[str, Any], None]
THRESHOLD = "1"
SCORE = RewardSpec(pass_threshold=THRESHOLD, metric="score")
DELIBERATE = {
    # Variants the baseline accepts but Boundary reports UNKNOWN on purpose (never a guess).
    "json-bool": "boolean_reward_value",
    "json-bool-other-key": "boolean_reward_value",
    "json-two-keys": "ambiguous_metric",
    "json-score-aux": "ambiguous_metric",
    "json-empty-object": "metric_not_found",
    "json-big-int": "reward_value_out_of_range",
    "txt-underflow": "reward_value_out_of_range",
}


def _code(observation: RewardObservation) -> str:
    return (observation.reason or "").split(":", 1)[0]


def _parse(hfx: Any, variant: str, spec: RewardSpec | None = None) -> RewardObservation:
    return HarborReward().parse(hfx.reward_files(variant), spec)


# ---------------------------------------------------------------- ADAPTER-REWARD-001
@pytest.mark.case("ADAPTER-REWARD-001")
@pytest.mark.parametrize(
    ("variant", "spec", "value", "source", "metric"),
    [
        ("txt-1", None, "1", "/logs/verifier/reward.txt", "reward"),
        ("txt-0.5", None, "0.5", "/logs/verifier/reward.txt", "reward"),
        ("txt-1.0-nl", None, "1.0", "/logs/verifier/reward.txt", "reward"),
        ("json-score-aux", SCORE, "0.75", "/logs/verifier/reward.json", "score"),
        ("json-reward-1", None, "1", "/logs/verifier/reward.json", "reward"),
        ("both-json-wins", None, "1", "/logs/verifier/reward.json", "reward"),
    ],
)
def test_reward_files_parse_to_decimal_strings(
    hfx: Any,
    evidence: EvidenceWriter,
    *,
    variant: str,
    spec: RewardSpec | None,
    value: str,
    source: str,
    metric: str,
) -> None:
    observation = _parse(hfx, variant, spec)
    assert observation.status is RewardStatus.OBSERVED
    assert observation.value == value
    assert isinstance(observation.value, str)
    assert observation.source_path == source
    assert observation.metric == metric
    golden = hfx.golden_json("reward_baseline.json")["variants"][variant]
    assert golden["outcome"] == "ok"
    assert golden["selected"] == source.rsplit("/", 1)[1]
    assert float(observation.value) == float(golden["stored"][metric]["repr"])
    assert observation.model_dump(mode="json")["value"] == value, "serialized as a string, never a JSON number"
    evidence(f"reward_001_{variant}", {"observation": observation.model_dump(mode="json"), "baseline": golden})


@pytest.mark.case("ADAPTER-REWARD-001")
def test_adapter_delegates_reward_parsing(hfx: Any) -> None:
    assert HarborAdapter().parse(hfx.reward_files("txt-0.5")).value == "0.5"
    assert (
        HarborReward().parse(hfx.reward_files("txt-1"), RewardSpec(pass_threshold=THRESHOLD, metric="reward")).value
        == "1"
    )


# ---------------------------------------------------------------- ADAPTER-REWARD-002
@pytest.mark.case("ADAPTER-REWARD-002")
@pytest.mark.parametrize(
    ("variant", "reason"),
    [
        ("none", "reward_file_missing"),
        ("txt-nan", "reward_txt_invalid"),
        ("txt-inf", "reward_txt_invalid"),
        ("txt-two-numbers", "reward_txt_invalid"),
        ("txt-empty", "reward_file_empty"),
        ("json-string", "reward_json_invalid"),
        ("json-nan", "reward_json_invalid"),
        ("json-bool", "boolean_reward_value"),
        ("json-nested", "reward_json_invalid"),
        ("json-bare-number", "reward_json_invalid"),
        ("json-two-keys", "ambiguous_metric"),
        ("json-invalid-txt-valid", "reward_json_invalid"),
        ("rewards-plural-only", "reward_file_missing"),
    ],
)
def test_missing_or_malformed_reward_is_unknown_never_zero(
    hfx: Any, evidence: EvidenceWriter, variant: str, reason: str
) -> None:
    observation = _parse(hfx, variant)
    assert observation.status is RewardStatus.UNKNOWN
    assert observation.value is None, "never coerced to a value, in particular never '0'"
    assert _code(observation) == reason, observation.reason
    if variant == "json-invalid-txt-valid":
        assert observation.source_path == "/logs/verifier/reward.json", "no fallback to the valid reward.txt"
    if variant == "rewards-plural-only":
        assert "rewards.json" in (observation.reason or "")
        assert "2532" in (observation.reason or "")
    golden = hfx.golden_json("reward_baseline.json")["variants"][variant]
    if variant not in DELIBERATE:
        assert golden["outcome"] == "error", (variant, golden)
    evidence(f"reward_002_{variant}", {"observation": observation.model_dump(mode="json"), "baseline": golden})


@pytest.mark.case("ADAPTER-REWARD-002")
def test_exit_code_and_other_files_never_decide_reward() -> None:
    stdout = b"all tests passed\nexit code 0\n"
    files = CollectedFiles(
        files=(_file("/logs/verifier/test-stdout.txt", stdout), _file("/logs/agent/exit-code.txt", b"0"))
    )
    observation = HarborReward().parse(files)
    assert observation.status is RewardStatus.UNKNOWN
    assert _code(observation) == "reward_file_missing"
    truncated = CollectedFiles(truncated=True)
    assert _code(HarborReward().parse(truncated)) == "reward_file_missing"


@pytest.mark.case("ADAPTER-REWARD-002")
def test_collected_bytes_must_match_size_and_digest() -> None:
    data = b"1"
    short = CollectedFile(path="/logs/verifier/reward.txt", sha256=_digest(data), size=5, data=data)
    assert _code(HarborReward().parse(CollectedFiles(files=(short,)))) == "reward_file_truncated"
    longer = CollectedFile(path="/logs/verifier/reward.txt", sha256=_digest(data), size=0, data=data)
    assert _code(HarborReward().parse(CollectedFiles(files=(longer,)))) == "reward_file_integrity_mismatch"
    tampered = CollectedFile(path="/logs/verifier/reward.txt", sha256=_digest(b"0"), size=1, data=data)
    assert _code(HarborReward().parse(CollectedFiles(files=(tampered,)))) == "reward_file_integrity_mismatch"
    bare = CollectedFile(path="/logs/verifier/reward.txt", sha256=hashlib.sha256(data).hexdigest(), size=1, data=data)
    assert HarborReward().parse(CollectedFiles(files=(bare,))).value == "1"
    unreadable = CollectedFile(path="/logs/verifier/reward.txt", sha256="md5:abc", size=1, data=data)
    assert _code(HarborReward().parse(CollectedFiles(files=(unreadable,)))) == "reward_file_integrity_mismatch"


@pytest.mark.case("ADAPTER-REWARD-002")
def test_metric_selection_never_guesses(hfx: Any) -> None:
    assert _code(_parse(hfx, "json-score-aux")) == "ambiguous_metric"
    missing = _parse(hfx, "json-reward-1", SCORE)
    assert _code(missing) == "metric_not_found"
    assert missing.value is None
    assert _code(_parse(hfx, "txt-1", SCORE)) == "metric_not_found"
    assert _code(_parse(hfx, "json-empty-object")) == "metric_not_found"
    duplicate = _parse(hfx, "json-duplicate-key")
    assert duplicate.value == "1", "the last value wins, as json.loads does"
    assert "duplicate key" in (duplicate.reason or "")


@pytest.mark.case("ADAPTER-REWARD-001")
@pytest.mark.case("ADAPTER-REWARD-002")
def test_every_variant_agrees_with_the_baseline_golden(hfx: Any, evidence: EvidenceWriter) -> None:
    golden = hfx.golden_json("reward_baseline.json")
    assert golden["provenance"]["harbor_tag_commit"] == HARBOR_TAG_COMMIT
    assert golden["provenance"]["utf8_mode"] is True
    table: dict[str, dict[str, Any]] = {}
    for variant, baseline in golden["variants"].items():
        spec = SCORE if variant == "json-score-aux" else None
        observation = _parse(hfx, variant, spec)
        row = {
            "baseline": baseline["outcome"],
            "boundary": observation.status.value,
            "value": observation.value,
            "reason": _code(observation) or None,
        }
        if baseline["outcome"] == "error":
            assert observation.status is RewardStatus.UNKNOWN, (variant, observation)
        elif observation.status is RewardStatus.OBSERVED:
            stored = baseline["stored"][observation.metric]
            assert float(observation.value or "nan") == float(stored["repr"]), (variant, observation, stored)
        else:
            assert DELIBERATE.get(variant) == _code(observation), (variant, observation)
        if observation.status is RewardStatus.UNKNOWN:
            assert _code(observation) in REASON_CODES
        table[variant] = row
    assert len(table) == len(golden["variants"]) >= 37
    evidence("reward_golden_comparison", table)


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _file(path: str, data: bytes) -> CollectedFile:
    return CollectedFile(path=path, sha256=_digest(data), size=len(data), data=data)

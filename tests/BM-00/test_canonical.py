"""CONTRACT-CANON-001 and CONTRACT-CANON-002: canonical JSON stability and float rejection."""

from __future__ import annotations

import hashlib
import json
import random
import unicodedata
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, event, given, settings
from hypothesis import strategies as st
from pydantic import BaseModel, ConfigDict

from ontral_boundary.contracts.canonical import (
    MAX_SAFE_INTEGER,
    canonical_json,
    digest,
    digest_bytes,
    integrity_digest,
    is_digest,
)

GOLDEN = Path(__file__).resolve().parent / "golden" / "canonical_corpus.json"

# --------------------------------------------------------------------------------------------
# An independent reference encoder (RFC 8785 restricted to Boundary's value space). It shares
# no code with the implementation: escaping is per character and key order uses UTF-16 code
# units computed arithmetically.
# --------------------------------------------------------------------------------------------
_SHORT_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _utf16_units(text: str) -> list[int]:
    units: list[int] = []
    for char in text:
        code = ord(char)
        if code > 0xFFFF:
            code -= 0x10000
            units.extend((0xD800 + (code >> 10), 0xDC00 + (code & 0x3FF)))
        else:
            units.append(code)
    return units


def _ref_string(text: str) -> str:
    out = ['"']
    for char in unicodedata.normalize("NFC", text):
        if char in _SHORT_ESCAPES:
            out.append(_SHORT_ESCAPES[char])
        elif ord(char) < 0x20:
            out.append(f"\\u{ord(char):04x}")
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def reference_encode(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return _ref_string(value)
    if isinstance(value, list):
        return "[" + ",".join(reference_encode(v) for v in value) + "]"
    if isinstance(value, dict):
        items = {unicodedata.normalize("NFC", k): v for k, v in value.items()}
        keys = sorted(items, key=_utf16_units)
        return "{" + ",".join(_ref_string(k) + ":" + reference_encode(items[k]) for k in keys) + "}"
    raise TypeError(type(value).__name__)


# --------------------------------------------------------------------------------------------
# Strategies
# --------------------------------------------------------------------------------------------
_text = st.text(alphabet=st.characters(codec="utf-8"), max_size=16)
_composable = st.text(
    alphabet=st.sampled_from("aeiouAEIOUcCnNsS\u00e9\u00c5\u00f1\u1e69\u0301\u0327\u030a"), max_size=8
)
_keys = _text | _composable
_scalars = (
    st.none()
    | st.booleans()
    | st.integers(min_value=-MAX_SAFE_INTEGER, max_value=MAX_SAFE_INTEGER)
    | _text
    | _composable
)
json_values = st.recursive(
    _scalars,
    lambda children: st.lists(children, max_size=5) | st.dictionaries(_keys, children, max_size=5),
    max_leaves=40,
)


def _has_nfc_key_collision(value: Any) -> bool:
    if isinstance(value, dict):
        normalized = [unicodedata.normalize("NFC", k) for k in value]
        if len(set(normalized)) != len(normalized):
            return True
        return any(_has_nfc_key_collision(v) for v in value.values())
    if isinstance(value, list):
        return any(_has_nfc_key_collision(v) for v in value)
    return False


def _shuffle_keys(value: Any, rnd: random.Random) -> Any:
    if isinstance(value, dict):
        keys = list(value)
        rnd.shuffle(keys)
        return {k: _shuffle_keys(value[k], rnd) for k in keys}
    if isinstance(value, list):
        return [_shuffle_keys(v, rnd) for v in value]
    return value


def _map_strings(value: Any, form: str) -> Any:
    if isinstance(value, str):
        return unicodedata.normalize(form, value)  # type: ignore[arg-type]
    if isinstance(value, dict):
        return {unicodedata.normalize(form, k): _map_strings(v, form) for k, v in value.items()}  # type: ignore[arg-type]
    if isinstance(value, list):
        return [_map_strings(v, form) for v in value]
    return value


_SETTINGS = settings(max_examples=400, deadline=None, suppress_health_check=[HealthCheck.too_slow])


@pytest.mark.case("CONTRACT-CANON-001")
@_SETTINGS
@given(value=json_values, rnd=st.randoms(use_true_random=False))
def test_key_order_does_not_change_bytes(value: Any, rnd: random.Random) -> None:
    if _has_nfc_key_collision(value):
        event("nfc key collision (rejected input)")
        with pytest.raises(ValueError, match="duplicate key"):
            canonical_json(value)
        return
    event("depth>1" if isinstance(value, (dict, list)) and any(isinstance(v, (dict, list)) for v in value) else "flat")
    assert canonical_json(_shuffle_keys(value, rnd)) == canonical_json(value)
    assert digest(_shuffle_keys(value, rnd)) == digest(value)


@pytest.mark.case("CONTRACT-CANON-001")
@_SETTINGS
@given(value=json_values)
def test_nfc_and_nfd_inputs_canonicalize_identically(value: Any) -> None:
    if _has_nfc_key_collision(value):
        with pytest.raises(ValueError, match="duplicate key"):
            canonical_json(value)
        return
    nfd = _map_strings(value, "NFD")
    event("nfd differs from input" if nfd != value else "already decomposed")
    assert canonical_json(nfd) == canonical_json(value) == canonical_json(_map_strings(value, "NFC"))


@pytest.mark.case("CONTRACT-CANON-001")
@_SETTINGS
@given(value=json_values)
def test_matches_independent_reference_encoder_and_round_trips(value: Any) -> None:
    if _has_nfc_key_collision(value):
        return
    out = canonical_json(value)
    assert out == reference_encode(value).encode("utf-8")
    assert canonical_json(json.loads(out)) == out  # idempotent
    assert digest(value) == "sha256:" + hashlib.sha256(out).hexdigest()


@pytest.mark.case("CONTRACT-CANON-001")
def test_golden_corpus_digests_match_on_this_platform(write_evidence: Any) -> None:
    """Every CI job (Linux, macOS, Windows; each Python) compares against the same committed digests."""
    corpus = json.loads(GOLDEN.read_text(encoding="utf-8"))
    assert corpus["canonicalization"] == "boundary-canonical-json-v1"
    assert len(corpus["vectors"]) >= 40
    observed = {}
    for vector in corpus["vectors"]:
        out = canonical_json(vector["input"])
        observed[vector["name"]] = digest_bytes(out)
        assert out.decode("utf-8") == vector["canonical"], vector["name"]
        assert digest_bytes(out) == vector["digest"], vector["name"]
        assert out == reference_encode(vector["input"]).encode("utf-8"), vector["name"]
    write_evidence("canonical_digests_observed.json", observed)


@pytest.mark.case("CONTRACT-CANON-001")
def test_hand_checked_vectors() -> None:
    assert canonical_json({"b": 1, "a": "x"}) == b'{"a":"x","b":1}'
    assert canonical_json({"k": "e\u0301"}) == '{"k":"\u00e9"}'.encode()
    assert canonical_json({"\u00e9": 1}) == canonical_json({"e\u0301": 1})
    assert canonical_json(["\n", "\u001f", '"', "\\", "\u007f"]) == b'["\\n","\\u001f","\\"","\\\\","\x7f"]'
    # UTF-16 ordering (RFC 8785): U+1F600 sorts before U+FB01 although its code point is larger.
    assert canonical_json({"\ufb01": 1, "\U0001f600": 2}) == '{"\U0001f600":2,"\ufb01":1}'.encode()
    assert canonical_json({"a": [], "b": {}, "c": None, "d": True}) == b'{"a":[],"b":{},"c":null,"d":true}'
    assert canonical_json(MAX_SAFE_INTEGER) == b"9007199254740991"
    assert canonical_json(-MAX_SAFE_INTEGER) == b"-9007199254740991"
    assert canonical_json(("a", 1)) == b'["a",1]'


def test_rejects_unsafe_values() -> None:
    with pytest.raises(ValueError, match="safe range"):
        canonical_json({"n": MAX_SAFE_INTEGER + 1})
    with pytest.raises(ValueError, match="duplicate key"):
        canonical_json({"\u00e9": 1, "e\u0301": 2})
    with pytest.raises(ValueError, match="surrogate"):
        canonical_json({"s": "\ud800"})
    with pytest.raises(TypeError, match="not a string"):
        canonical_json({1: "x"})
    with pytest.raises(TypeError, match="unsupported type bytes"):
        canonical_json({"b": b"raw"})
    with pytest.raises(TypeError, match="unsupported type set"):
        canonical_json({"s": {1, 2}})
    deep: Any = []
    for _ in range(100):
        deep = [deep]
    with pytest.raises(ValueError, match="nesting"):
        canonical_json(deep)


def test_digest_helpers() -> None:
    assert is_digest(digest({"a": 1}))
    assert not is_digest("sha256:" + "A" * 64)
    assert not is_digest("sha256:" + "a" * 64 + "\n")
    assert integrity_digest({"x": 1, "integrity": {"content_digest": "ignored"}}) == digest({"x": 1})


# --------------------------------------------------------------------------------------------
# CONTRACT-CANON-002
# --------------------------------------------------------------------------------------------
@pytest.mark.case("CONTRACT-CANON-002")
def test_float_reward_is_rejected_naming_the_field() -> None:
    with pytest.raises(TypeError, match=r"\$\.reward\b") as excinfo:
        canonical_json({"reward": 0.1})
    assert "encode decimals as strings" in str(excinfo.value)
    assert canonical_json({"reward": "0.1"}) == b'{"reward":"0.1"}'


@pytest.mark.case("CONTRACT-CANON-002")
@pytest.mark.parametrize("value", [0.1, 1.0, 0.0, -2.5, float("inf"), float("nan"), 1e300])
def test_every_float_is_rejected_never_rounded(value: float) -> None:
    with pytest.raises(TypeError, match="float"):
        canonical_json({"run": {"rewards": [1, {"reward": value}]}})
    with pytest.raises(TypeError, match=r"\$\.run\.rewards\[1\]\.reward"):
        digest({"run": {"rewards": [1, {"reward": value}]}})


@pytest.mark.case("CONTRACT-CANON-002")
def test_float_inside_a_model_is_rejected() -> None:
    class Observation(BaseModel):
        model_config = ConfigDict(frozen=True)
        reward: float

    with pytest.raises(TypeError, match=r"\$\.reward"):
        canonical_json(Observation(reward=0.1))


@pytest.mark.case("CONTRACT-CANON-002")
def test_decimal_objects_are_not_silently_converted() -> None:
    with pytest.raises(TypeError, match="unsupported type Decimal"):
        canonical_json({"reward": Decimal("0.1")})
    assert canonical_json({"reward": str(Decimal("0.1"))}) == b'{"reward":"0.1"}'

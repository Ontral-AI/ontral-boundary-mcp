"""The oracle exit-code/JSON protocol (ORACLE-PROTOCOL-001, ORACLE-TIMEOUT-001: in-process part).

These tests prove BM-07's mapping of an execution result to an outcome. The DOCKER-profile part
(real oracles in a container) is in ``test_docker_profile.py``.
"""

from __future__ import annotations

import json

import pytest

from ontral_boundary.contracts.canonical import canonical_json
from ontral_boundary.contracts.enums import IndependentOutcome
from ontral_boundary.oracle.protocol import (
    MALFORMED_NOTE,
    MAX_DETAILS_BYTES,
    OVERSIZED_NOTE,
    MalformedJsonError,
    interpret,
    load_bounded_json,
)

S, V, U = IndependentOutcome.SATISFIED, IndependentOutcome.VIOLATED, IndependentOutcome.UNKNOWN
DUPES = b'{"outcome":"VIOLATED","evidence":{"dupes":2}}'


@pytest.mark.case("ORACLE-PROTOCOL-001")
@pytest.mark.parametrize(("code", "expected"), [(0, S), (1, V)])
def test_exit_codes_zero_and_one_map_to_satisfied_and_violated(code: int, expected: IndependentOutcome) -> None:
    result = interpret(exit_code=code, timed_out=False, stdout=b"plain text, not JSON\n")
    assert (result.outcome, result.reason, result.source, result.details) == (
        expected,
        f"exit {code}",
        "exit_code",
        None,
    )


@pytest.mark.case("ORACLE-PROTOCOL-001")
def test_valid_json_wins_over_the_exit_code_and_keeps_its_evidence() -> None:
    result = interpret(exit_code=0, timed_out=False, stdout=b"  " + DUPES + b"\n")
    assert result.outcome is V
    assert result.source == "json"
    assert result.details == canonical_json({"outcome": "VIOLATED", "evidence": {"dupes": 2}})


@pytest.mark.case("ORACLE-PROTOCOL-001")
@pytest.mark.parametrize(
    "stdout",
    [
        b'{"outcome":"VIOLATED"',  # truncated
        b'{"outcome":"VIOLATED","outcome":"SATISFIED"}',  # duplicate key
        b'{"outcome":"PASS"}',  # not an outcome
        b'{"outcome":"NO_INDEPENDENT_ORACLE"}',  # an oracle cannot claim to be absent
        b'{"outcome":"VIOLATED","evidence":[1]}',  # evidence is not an object
        b'{"outcome":"VIOLATED","score":1}',  # unknown key
        b'{"outcome":"VIOLATED","evidence":{"x":NaN}}',  # non-finite constant
        b'{"outcome":"\xff"}',  # invalid UTF-8
        b"{" * 50_000,  # nesting that exhausts the parser
    ],
)
def test_malformed_json_is_ignored_and_the_exit_code_decides(stdout: bytes) -> None:
    result = interpret(exit_code=0, timed_out=False, stdout=stdout)
    assert result.outcome is S
    assert result.reason == f"exit 0; {MALFORMED_NOTE}"
    assert result.details is None


@pytest.mark.case("ORACLE-PROTOCOL-001")
def test_oversized_json_is_truncated_ignored_and_the_reason_says_so() -> None:
    big = json.dumps({"outcome": "SATISFIED", "evidence": {"pad": "x" * MAX_DETAILS_BYTES}}).encode()
    result = interpret(exit_code=1, timed_out=False, stdout=big)
    assert result.outcome is V
    assert result.reason == f"exit 1; {OVERSIZED_NOTE}"
    assert result.details_truncated
    assert result.details is not None
    assert len(result.details) == MAX_DETAILS_BYTES
    capped = interpret(exit_code=1, timed_out=False, stdout=DUPES, stdout_truncated=True)
    assert capped.outcome is V
    assert capped.source == "exit_code"


@pytest.mark.case("ORACLE-TIMEOUT-001")
def test_a_timeout_is_unknown_even_with_a_violated_json_or_exit_code() -> None:
    for stdout, code in ((DUPES, 1), (b"", None), (b"", 0)):
        result = interpret(exit_code=code, timed_out=True, stdout=stdout)
        assert (result.outcome, result.reason) == (U, "timeout")


@pytest.mark.case("ORACLE-TIMEOUT-001")
@pytest.mark.parametrize("code", [2, 3, 126, 127, 137, 255, -9])
def test_a_crashing_oracle_is_unknown_with_its_exit_code_never_violated(code: int) -> None:
    result = interpret(exit_code=code, timed_out=False, stdout=b"Traceback (most recent call last)\n")
    assert (result.outcome, result.reason) == (U, f"exit {code}")


@pytest.mark.case("ORACLE-TIMEOUT-001")
def test_no_exit_code_is_unknown() -> None:
    assert interpret(exit_code=None, timed_out=False, stdout=DUPES).outcome is U


def test_bounded_json_refuses_oversize_input_before_decoding() -> None:
    with pytest.raises(MalformedJsonError):
        load_bounded_json(b"[" + b"1," * 10 + b"1]", 8)

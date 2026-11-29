"""ORACLE-REFOUT-001: reference-output comparison runs inside Boundary without executing anything (FIXTURE).

Fixture: ``fixtures/refout/`` holds the reference ``out.json`` and a collected ``out.json`` that
differs only in key order and whitespace. The exec spy is BM-04's public ``ExecutionSpy`` (blocks
process creation and network I/O) plus the fake sandbox's own call log.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from bm07_fakes import RUN, FakeSandbox, MemorySink, boundary_spec, collected, reference, requirement, sha

from ontral_boundary.adapters.conformance_kit import ExecutionSpy
from ontral_boundary.contracts.canonical import canonical_json
from ontral_boundary.contracts.enums import IndependentOutcome, Phase, SpecStatus
from ontral_boundary.oracle.mechanisms import NormalizationError, normalize
from ontral_boundary.oracle.service import OracleContext, OracleService

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "refout"
OUT = "/app/out.json"
REFERENCE = (FIXTURE / "reference_out.json").read_bytes()
COLLECTED = (FIXTURE / "collected_out.json").read_bytes()
EXPECTED = sha(canonical_json({"reservations": [{"id": 7, "guest": "Ada", "nights": 2}], "status": "ok"}))


def _evaluate(sink: MemorySink, sandbox: FakeSandbox, data: bytes | None, normalization: str = "json_canonical") -> Any:
    from bm07_fakes import status_report

    spec = boundary_spec(requirement("R4", reference(normalization, (OUT, EXPECTED))))
    files = collected((OUT, data)) if data is not None else collected(truncated=True)
    service = OracleService(evidence=sink, sandbox=sandbox, read_output=sink.get)
    ctx = OracleContext(phase=Phase.VERIFY, approval=status_report(SpecStatus.APPROVED, ["R4"]), collected=files)
    [outcome] = service.evaluate(RUN, spec, ["R4"], ctx)
    return outcome


@pytest.mark.case("ORACLE-REFOUT-001")
def test_key_order_differences_are_satisfied_without_any_exec(write_evidence: Any) -> None:
    assert REFERENCE != COLLECTED
    assert sha(normalize(REFERENCE, "json_canonical")) == EXPECTED
    sink = MemorySink()
    sandbox = FakeSandbox(sink, {})
    with ExecutionSpy() as spy:
        outcome = _evaluate(sink, sandbox, COLLECTED)
    assert outcome.outcome is IndependentOutcome.SATISFIED
    assert (outcome.mechanism, outcome.executed) == ("reference_output", False)
    assert spy.calls == []
    assert sandbox.calls == []
    assert outcome.details_digest is not None
    assert outcome.details_digest in sink.objects
    write_evidence(
        "oracle_refout_001.json",
        {"outcome": outcome.to_record(), "exec_spy_calls": spy.calls, "sandbox_calls": len(sandbox.calls)},
    )


@pytest.mark.case("ORACLE-REFOUT-001")
def test_a_byte_change_is_violated_without_any_exec() -> None:
    sink = MemorySink()
    sandbox = FakeSandbox(sink, {})
    changed = COLLECTED.replace(b"Ada", b"Adb")
    with ExecutionSpy() as spy:
        outcome = _evaluate(sink, sandbox, changed)
    assert outcome.outcome is IndependentOutcome.VIOLATED
    assert spy.calls == []
    assert sandbox.calls == []


@pytest.mark.case("ORACLE-REFOUT-001")
def test_the_spy_would_catch_a_subprocess_during_comparison() -> None:
    import subprocess
    import sys

    from ontral_boundary.adapters.conformance_kit import ExecutionAttemptedError

    with ExecutionSpy() as spy, pytest.raises(ExecutionAttemptedError):
        subprocess.run([sys.executable, "-c", "pass"], check=False)
    assert spy.calls
    assert spy.calls[0].startswith("subprocess.Popen")


@pytest.mark.case("ORACLE-REFOUT-001")
def test_missing_or_unnormalizable_outputs_are_unknown_never_satisfied() -> None:
    sink = MemorySink()
    assert _evaluate(sink, FakeSandbox(sink, {}), None).outcome is IndependentOutcome.UNKNOWN
    assert _evaluate(sink, FakeSandbox(sink, {}), b'{"a": 1, "a": 2}').outcome is IndependentOutcome.UNKNOWN
    assert _evaluate(sink, FakeSandbox(sink, {}), b'{"a": 1.5}').outcome is IndependentOutcome.UNKNOWN


@pytest.mark.case("ORACLE-REFOUT-001")
def test_the_declared_normalizations() -> None:
    assert normalize(b"a  \r\nb\t\n\n", "strip_trailing_whitespace") == b"a\nb"
    assert normalize(b"a \n", "none") == b"a \n"
    assert normalize(b'{"b":1,"a":[2]}', "json_canonical") == b'{"a":[2],"b":1}'
    with pytest.raises(NormalizationError):
        normalize(b"not json", "json_canonical")

"""Parsing: syntax and model errors with locations, self-approval keys, size limits and llm_judge.

Cases: SPEC-INVALID-001 (syntax and duplicate-ID parts), SPEC-SELFAPPROVE-001, SPEC-LIMIT-001,
SPEC-LLMJUDGE-001. Large inputs are generated in the test (bounded: 1 MiB and 300 requirements).
"""

from __future__ import annotations

import time
import tomllib
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.enums import SpecStatus
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import BoundarySpec
from ontral_boundary.spec.parse import MAX_REQUIREMENTS, MAX_SPEC_BYTES, location, parse_spec_bytes

LAB_SPEC = (Path(__file__).resolve().parent / "fixtures" / "reservation-lab" / "boundary.spec.toml").read_text("utf-8")
MINIMAL = 'schema_version = "boundary.spec.v1"\n[reward]\npass_threshold = "1"\n'
SELF_APPROVAL_TABLE = '\n[approval]\nby = "maintainer"\n'


def _requirement(index: int, statement: str = "Something checkable holds.") -> str:
    return f'[[requirements]]\nid = "R{index}"\nkind = "success_condition"\nstatement = "{statement}"\n'


def _invalid(text: str) -> BoundaryError:
    with pytest.raises(BoundaryError) as caught:
        parse_spec_bytes(text.encode("utf-8"))
    assert caught.value.code is ErrorCode.INVALID_SPEC
    return caught.value


def test_the_lab_spec_parses() -> None:
    parsed = parse_spec_bytes(LAB_SPEC.encode())
    assert [r.id for r in parsed.spec.requirements] == ["R1", "R3", "R2"]
    assert parsed.spec.forbidden_shortcuts[0].probe == "boundary/probes/strip_idempotency.sh"
    assert parsed.requirement_count == 3


@pytest.mark.case("SPEC-INVALID-001")
def test_toml_syntax_error_names_line_and_column(write_evidence: Any) -> None:
    broken = LAB_SPEC.replace('pass_threshold = "1"', "pass_threshold = = 1")
    error = _invalid(broken)
    line = next(i for i, text in enumerate(broken.splitlines(), start=1) if "pass_threshold" in text)
    assert f"line {line}, column" in error.message
    assert error.fields
    assert error.fields[0].startswith(f"line {line}, column")
    write_evidence("spec_invalid_001_syntax.json", error.to_payload())


@pytest.mark.case("SPEC-INVALID-001")
def test_duplicate_requirement_ids_name_both_locations(write_evidence: Any) -> None:
    text = MINIMAL + _requirement(1) + _requirement(2) + _requirement(1)
    error = _invalid(text)
    assert "requirements[2].id" in error.message
    assert "requirements[0].id" in error.message
    assert error.fields == ("requirements[2].id", "requirements[0].id")
    clause_clash = MINIMAL + _requirement(1) + '[[side_effects]]\nid = "R1"\nstatement = "x"\n'
    assert "side_effects[0].id" in _invalid(clause_clash).message
    write_evidence("spec_invalid_001_duplicates.json", error.to_payload())


@pytest.mark.case("SPEC-INVALID-001")
def test_invalid_values_are_located_and_never_echoed() -> None:
    text = MINIMAL + _requirement(1).replace("success_condition", "victory_condition")
    error = _invalid(text)
    assert "requirements[0].kind" in error.message
    assert "victory_condition" not in error.message
    float_threshold = MINIMAL.replace('"1"', "1.0") + _requirement(1)
    assert "reward.pass_threshold" in _invalid(float_threshold).message, "decimals travel as strings (D-B-01)"


@pytest.mark.case("SPEC-SELFAPPROVE-001")
def test_self_approval_keys_are_unknown_fields(write_evidence: Any) -> None:
    text = "approved = true\n" + LAB_SPEC.replace('id = "R1"\n', 'id = "R1"\ntrusted = true\n', 1) + SELF_APPROVAL_TABLE
    assert tomllib.loads(text)["schema_version"] == "boundary.spec.v1", "the spec itself is intact"
    error = _invalid(text)
    for where in ("approved", "approval", "requirements[0].trusted"):
        assert where in error.fields, error.fields
    assert len(error.fields) == 3, "nothing but the self-approval keys is wrong"
    assert "cannot carry approval state" in error.message
    write_evidence("spec_selfapprove_001_parse.json", error.to_payload())


@pytest.mark.case("SPEC-SELFAPPROVE-001")
def test_self_approving_spec_is_invalid_and_records_nothing(lab: Any, write_evidence: Any) -> None:
    lab.write("boundary.spec.toml", "approved = true\n" + lab.spec_text() + SELF_APPROVAL_TABLE)
    presence = lab.service.presence()
    assert presence.status is SpecStatus.INVALID
    with pytest.raises(BoundaryError) as caught:
        lab.service.load()
    assert caught.value.code is ErrorCode.INVALID_SPEC
    assert lab.approvals_rows() == 0
    assert lab.store.table("specs").count() == 0
    write_evidence(
        "spec_selfapprove_001.json",
        {"presence": presence.model_dump(mode="json"), "error": caught.value.to_payload(), "approval_rows": 0},
    )


@pytest.mark.case("SPEC-LIMIT-001")
def test_300_requirements_are_refused_before_toml_parsing(monkeypatch: pytest.MonkeyPatch, write_evidence: Any) -> None:
    text = MINIMAL + "".join(_requirement(i) for i in range(300))
    assert len(text.encode()) < MAX_SPEC_BYTES, "the count limit fires on its own, not via the size limit"
    parsed_calls: list[int] = []
    original = tomllib.loads

    def spy(source: str) -> dict[str, Any]:
        parsed_calls.append(len(source))
        result: dict[str, Any] = original(source)
        return result

    monkeypatch.setattr(tomllib, "loads", spy)
    started = time.perf_counter()
    with pytest.raises(BoundaryError) as caught:
        parse_spec_bytes(text.encode())
    elapsed_ms = (time.perf_counter() - started) * 1000
    assert caught.value.code is ErrorCode.INPUT_TOO_LARGE
    assert parsed_calls == [], "TOML parsing never started"
    assert str(MAX_REQUIREMENTS) in caught.value.message
    write_evidence(
        "spec_limit_001_requirements.json",
        {
            "requirements": 300,
            "error": caught.value.to_payload(),
            "elapsed_ms": round(elapsed_ms, 3),
            "toml_parse_calls": 0,
        },
    )


@pytest.mark.case("SPEC-LIMIT-001")
def test_one_mib_statement_is_refused_before_parsing(
    lab: Any, monkeypatch: pytest.MonkeyPatch, write_evidence: Any
) -> None:
    big = MINIMAL + _requirement(1, "x" * (1024 * 1024))
    lab.write("boundary.spec.toml", big)
    calls: list[int] = []

    def spy(source: str) -> dict[str, Any]:
        calls.append(len(source))
        return {}

    monkeypatch.setattr(tomllib, "loads", spy)
    started = time.perf_counter()
    with pytest.raises(BoundaryError) as caught:
        lab.service.load()
    elapsed_ms = (time.perf_counter() - started) * 1000
    assert caught.value.code is ErrorCode.INPUT_TOO_LARGE
    assert calls == []
    with pytest.raises(BoundaryError) as direct:
        parse_spec_bytes(big.encode())
    assert direct.value.code is ErrorCode.INPUT_TOO_LARGE
    assert "256 KiB" in direct.value.message
    write_evidence(
        "spec_limit_001_size.json",
        {
            "bytes": len(big.encode()),
            "via_load": caught.value.to_payload(),
            "direct": direct.value.to_payload(),
            "elapsed_ms_via_load": round(elapsed_ms, 3),
            "toml_parse_calls": 0,
        },
    )


@pytest.mark.case("SPEC-LIMIT-001")
def test_inline_requirement_arrays_are_counted_after_one_size_bounded_parse(
    monkeypatch: pytest.MonkeyPatch, write_evidence: Any
) -> None:
    """The documented A3 guarantee: the byte cap precedes parsing; an inline array is counted
    after one tomllib parse of at most 256 KiB and before any per-requirement work."""
    inline = ", ".join(f'{{ id = "R{i}", kind = "invariant", statement = "s" }}' for i in range(300))
    head = 'schema_version = "boundary.spec.v1"\n'
    tail = '[reward]\npass_threshold = "1"\n'
    data = (head + f"requirements = [{inline}]\n" + tail).encode()
    assert len(data) <= MAX_SPEC_BYTES, "the count limit fires on its own, not via the size limit"
    parsed: list[int] = []
    validated: list[int] = []
    original = tomllib.loads

    def spy(source: str) -> dict[str, Any]:
        parsed.append(len(source.encode()))
        result: dict[str, Any] = original(source)
        return result

    def no_model(*_: Any, **__: Any) -> Any:
        validated.append(1)
        raise AssertionError("per-requirement validation must not start")

    monkeypatch.setattr(tomllib, "loads", spy)
    monkeypatch.setattr(BoundarySpec, "model_validate", no_model)
    with pytest.raises(BoundaryError) as caught:
        parse_spec_bytes(data)
    assert caught.value.code is ErrorCode.INPUT_TOO_LARGE
    assert "300 requirements" in caught.value.message
    assert len(parsed) == 1, "exactly one parse"
    assert parsed[0] <= MAX_SPEC_BYTES, "and that parse is bounded by the byte cap"
    assert validated == []
    write_evidence(
        "spec_limit_001_inline.json",
        {"requirements": 300, "bytes": len(data), "toml_parse_calls": 1, "error": caught.value.to_payload()},
    )
    monkeypatch.undo()
    exactly = MINIMAL + "".join(_requirement(i) for i in range(MAX_REQUIREMENTS))
    assert parse_spec_bytes(exactly.encode()).requirement_count == MAX_REQUIREMENTS


@pytest.mark.case("SPEC-LLMJUDGE-001")
def test_llm_judge_oracle_is_rejected_with_a_pointer_to_human_review(write_evidence: Any) -> None:
    text = MINIMAL + _requirement(1) + 'oracle = { type = "llm_judge", model = "any" }\n'
    error = _invalid(text)
    assert "requirements[0].oracle.type" in error.fields
    assert "not independent oracles" in error.message
    assert "human review" in error.message
    assert "NO_INDEPENDENT_ORACLE" in error.message
    for variant in ("LLM_Judge", "model_grader", "gpt-judge"):
        assert "not independent oracles" in _invalid(text.replace("llm_judge", variant)).message
    write_evidence("spec_llmjudge_001.json", error.to_payload())


def test_non_utf8_and_location_helper() -> None:
    assert _invalid("schema_version = '\xff'").code is ErrorCode.INVALID_SPEC
    with pytest.raises(BoundaryError):
        parse_spec_bytes(b"\xff\xfe")
    assert location(("requirements", 2, "oracle")) == "requirements[2].oracle"
    assert location(()) == "(root)"

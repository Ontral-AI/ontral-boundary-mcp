"""CONTRACT-ERROR-001: every error code is defined once with retryability and next action."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel, ConfigDict, ValidationError

from ontral_boundary.contracts.errors import (
    ERROR_CATALOG,
    BoundaryError,
    ErrorCode,
    ErrorInfo,
    invalid_argument_from,
    sanitize_text,
    wrap_exception,
)
from ontral_boundary.contracts.ids import CORRELATION_ID_PATTERN
from ontral_boundary.contracts.records import NextAction

PACK = Path(__file__).resolve().parents[2] / "docs" / "pack" / "contracts"


def _catalog_json() -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = json.loads((PACK / "error_codes.json").read_text(encoding="utf-8"))["errors"]
    return entries


def _catalog_markdown() -> dict[str, tuple[bool, str, str]]:
    text = (PACK / "03_ERROR_MODEL.md").read_text(encoding="utf-8")
    section = text.split("## Error codes", 1)[1].split("## Errors by tool", 1)[0]
    rows = re.findall(r"^\| `([A-Z_]+)` \| (yes|no) \| (.+?) \| (.+?) \|$", section, re.MULTILINE)
    return {code: (flag == "yes", meaning, action) for code, flag, meaning, action in rows}


@pytest.mark.case("CONTRACT-ERROR-001")
def test_exactly_18_codes_each_defined_once(write_evidence: Any) -> None:
    codes = [c.value for c in ErrorCode]
    assert len(codes) == 18
    assert len(set(codes)) == 18
    assert set(ERROR_CATALOG) == set(ErrorCode)
    for code, spec in ERROR_CATALOG.items():
        assert spec.code is code
        assert isinstance(spec.retryable, bool)
        assert spec.meaning.strip()
        assert spec.next_action.strip()
        assert "{detail}" in spec.message_template
    write_evidence(
        "error_catalog.json",
        {c.value: {"retryable": s.retryable, "template": s.message_template} for c, s in ERROR_CATALOG.items()},
    )


@pytest.mark.case("CONTRACT-ERROR-001")
def test_catalog_matches_the_pack_error_documents() -> None:
    entries = _catalog_json()
    json_codes = [e["code"] for e in entries]
    assert len(json_codes) == len(set(json_codes)), "error_codes.json defines a code twice"
    assert json_codes == [c.value for c in ErrorCode]
    for entry in entries:
        spec = ERROR_CATALOG[ErrorCode(entry["code"])]
        assert spec.retryable is entry["retryable"], entry["code"]
        assert spec.meaning == entry["meaning"], entry["code"]
        assert spec.next_action == entry["next_action"], entry["code"]
    markdown = _catalog_markdown()
    assert list(markdown) == json_codes
    for code, (retryable, meaning, action) in markdown.items():
        spec = ERROR_CATALOG[ErrorCode(code)]
        assert (spec.retryable, spec.meaning, spec.next_action) == (retryable, meaning, action), code


@pytest.mark.case("CONTRACT-ERROR-001")
@pytest.mark.parametrize("code", list(ErrorCode), ids=lambda c: c.value)
def test_every_code_produces_a_schema_valid_payload(code: ErrorCode) -> None:
    action = NextAction(tool="boundary_inspect", arguments={"path": "."}, why="start again")
    err = BoundaryError(code, "something specific", next_actions=[action])
    info = err.to_info()
    assert info.code is code
    assert info.retryable is ERROR_CATALOG[code].retryable
    assert 0 < len(info.message) <= 500
    payload = err.to_payload()
    assert set(payload) == {"error"}
    assert ErrorInfo.model_validate(payload["error"]) == info
    if code is ErrorCode.INTERNAL_ERROR:
        assert info.correlation_id is not None
        assert re.fullmatch(CORRELATION_ID_PATTERN[1:-1], info.correlation_id)
        assert info.correlation_id in info.message
        assert "something specific" not in info.message
    else:
        assert "something specific" in info.message


def _raise_deep(secret: str) -> None:
    def inner() -> None:
        raise RuntimeError(f"connect failed for token={secret} reading /home/alice/.aws/credentials")

    inner()


@pytest.mark.case("CONTRACT-ERROR-001")
def test_unknown_exceptions_wrap_as_internal_error_without_leaking() -> None:
    secret = "sk-test-0123456789abcdef"  # noqa: S105 - fake value; the test proves it never leaks
    try:
        _raise_deep(secret)
    except RuntimeError as exc:
        wrapped = wrap_exception(exc)
    else:  # pragma: no cover - _raise_deep always raises
        pytest.fail("expected RuntimeError")
    assert wrapped.code is ErrorCode.INTERNAL_ERROR
    assert isinstance(wrapped.__cause__, RuntimeError)  # kept for the local log only
    text = json.dumps(wrapped.to_payload())
    for leaked in (secret, "Traceback", "RuntimeError", ".aws", "/home/alice", 'File "', "line "):
        assert leaked not in text
    assert wrapped.correlation_id is not None
    assert wrapped.correlation_id in text
    again = wrap_exception(wrapped)
    assert again is wrapped


@pytest.mark.case("CONTRACT-ERROR-001")
def test_boundary_errors_pass_through_unchanged() -> None:
    original = BoundaryError(ErrorCode.NOT_FOUND, "no audit with that ID")
    assert wrap_exception(original) is original
    assert original.correlation_id is None
    assert not original.retryable
    assert BoundaryError(ErrorCode.CONFLICT, "x").retryable


def test_messages_are_bounded_and_control_characters_removed() -> None:
    err = BoundaryError(ErrorCode.INVALID_SPEC, "bad\x00\x1b[31m spec " + "x" * 2000)
    assert len(err.to_info().message) <= 500
    assert "\x00" not in err.message
    assert "\x1b" not in err.message
    assert sanitize_text("a\tb\nc") == "a\tb\nc"


def test_invalid_argument_lists_unknown_fields_and_never_echoes_values() -> None:
    class Req(BaseModel):
        model_config = ConfigDict(extra="forbid")
        environment_id: str
        wait_s: int

    with pytest.raises(ValidationError) as excinfo:
        Req.model_validate(
            {"environment_id": "env_x", "wait_s": "SECRET-VALUE", "approved_roots": ["/"], "network": "allow"}
        )
    err = invalid_argument_from(excinfo.value)
    info = err.to_info()
    assert info.code is ErrorCode.INVALID_ARGUMENT
    assert "approved_roots" in info.message
    assert "network" in info.message
    assert "wait_s" in info.message
    assert "SECRET-VALUE" not in info.message
    assert set(info.fields) == {"approved_roots", "network", "wait_s"}


def test_error_info_rejects_unknown_codes() -> None:
    with pytest.raises(ValidationError):
        ErrorInfo.model_validate({"code": "SOMETHING_ELSE", "message": "x", "retryable": False})

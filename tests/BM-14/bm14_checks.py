"""Assertions shared by the BM-14 tests: output-schema validation, content blocks, size measures."""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Any, Final

import mcp_types as types
from jsonschema import Draft202012Validator

from ontral_boundary.contracts.fakes import FAKE_AUDIT_ID, FAKE_ENVIRONMENT_ID, FAKE_FINDING_ID, FAKE_SPEC_ID

REPO: Final = Path(__file__).resolve().parents[2]
SCHEMAS: Final = REPO / "schemas" / "tools"
TEXT_LIMIT: Final = 4000
STRUCTURED_LIMIT: Final = 24 * 1024

ENV_ID: Final = FAKE_ENVIRONMENT_ID
SPEC_ID: Final = FAKE_SPEC_ID
AUDIT_ID: Final = FAKE_AUDIT_ID
FINDING_ID: Final = FAKE_FINDING_ID
UNKNOWN_AUDIT_ID: Final = "aud_" + "0" * 25 + "9"


@cache
def _validator(tool: str) -> Draft202012Validator:
    schema = json.loads((SCHEMAS / f"{tool}.output.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def schema_errors(tool: str, structured: Any) -> list[str]:
    """Every violation of the frozen output schema (empty when valid)."""
    return [error.message for error in _validator(tool).iter_errors(structured)]


def texts(result: types.CallToolResult) -> list[str]:
    return [block.text for block in result.content if isinstance(block, types.TextContent)]


def links(result: types.CallToolResult) -> list[str]:
    return [block.uri for block in result.content if isinstance(block, types.ResourceLink)]


def structured(result: types.CallToolResult) -> dict[str, Any]:
    data = result.structured_content
    assert isinstance(data, dict), "every Boundary tool result carries structured content"
    return data


def json_size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def error_of(result: types.CallToolResult) -> dict[str, Any]:
    """The ``error`` object of an ``isError`` result (asserts the result is a typed error)."""
    assert result.is_error, f"expected an error result, got {result.structured_content}"
    data = structured(result)
    assert set(data) == {"error"}, data
    error: dict[str, Any] = data["error"]
    assert {"code", "message", "retryable", "next_actions"} <= set(error)
    assert len(texts(result)) == 1
    assert "\n" not in texts(result)[0]
    return error


def check_bounded(tool: str, result: types.CallToolResult) -> dict[str, Any]:
    """A successful result: schema-valid structured content, one text summary within limits."""
    assert not result.is_error, result.structured_content
    data = structured(result)
    assert schema_errors(tool, data) == []
    blocks = texts(result)
    assert len(blocks) == 1, "exactly one text summary"
    assert len(blocks[0]) <= TEXT_LIMIT
    assert json_size(data) <= STRUCTURED_LIMIT
    assert "Traceback" not in blocks[0]
    return data


def transcript(result: types.CallToolResult | types.InputRequiredResult) -> dict[str, Any]:
    """A JSON-ready record of a result for evidence files."""
    dumped: dict[str, Any] = result.model_dump(by_alias=True, mode="json", exclude_none=True)
    return dumped


__all__ = [
    "AUDIT_ID",
    "ENV_ID",
    "FINDING_ID",
    "SPEC_ID",
    "STRUCTURED_LIMIT",
    "TEXT_LIMIT",
    "UNKNOWN_AUDIT_ID",
    "check_bounded",
    "error_of",
    "json_size",
    "links",
    "schema_errors",
    "structured",
    "texts",
    "transcript",
]

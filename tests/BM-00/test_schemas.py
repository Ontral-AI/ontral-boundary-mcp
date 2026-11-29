"""CONTRACT-SCHEMA-001: every public schema is valid 2020-12 and matches the pydantic source."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, FormatChecker

from ontral_boundary.contracts.engine import TOOL_MODELS
from ontral_boundary.contracts.records import SCHEMA_BASE_URI
from ontral_boundary.contracts.schemagen import PUBLIC_SCHEMAS, generate_all

REPO = Path(__file__).resolve().parents[2]
SCHEMAS = REPO / "schemas"
EXAMPLES = Path(__file__).resolve().parent / "examples"

VERSIONED = {
    "boundary_spec.schema.json": "boundary.spec.v1",
    "boundary_witness.schema.json": "boundary.witness.v1",
    "evidence_packet.schema.json": "boundary.evidence.v1",
    "boundary_diff.schema.json": "boundary.diff.v1",
    "environment_manifest.schema.json": "boundary.manifest.v1",
    "execution_receipt.schema.json": "boundary.receipt.v1",
    "reproduction_recipe.schema.json": "boundary.recipe.v1",
    "benchmark_label.schema.json": "boundary.label.v1",
    "user_config.schema.json": "boundary.config.v1",
    "deep_consent.schema.json": "boundary.deep_consent.v1",
}


def _schema_files() -> list[Path]:
    return sorted(SCHEMAS.rglob("*.schema.json"))


def _load(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def _schema_for_example(example: Path) -> Path:
    rel = example.relative_to(EXAMPLES)
    if rel.parts[0] == "records":
        return SCHEMAS / f"{example.name.split('.')[0]}.schema.json"
    tool, direction = example.name.split(".")[:2]
    return SCHEMAS / "tools" / f"{tool}.{direction}.schema.json"


@pytest.mark.case("CONTRACT-SCHEMA-001")
def test_regenerated_schemas_are_byte_identical_to_committed(write_evidence: Any) -> None:
    generated = generate_all()
    committed = {p.relative_to(SCHEMAS).as_posix(): p.read_bytes() for p in _schema_files()}
    assert set(generated) == set(committed)
    mismatched = [name for name, text in generated.items() if committed[name] != text.encode("utf-8")]
    assert mismatched == []
    write_evidence("schema_files.json", sorted(generated))


@pytest.mark.case("CONTRACT-SCHEMA-001")
@pytest.mark.parametrize("path", _schema_files(), ids=lambda p: p.relative_to(SCHEMAS).as_posix())
def test_each_schema_is_valid_2020_12_with_id_and_lf_endings(path: Path) -> None:
    raw = path.read_bytes()
    assert b"\r\n" not in raw
    assert raw.endswith(b"\n")
    schema = _load(path)
    Draft202012Validator.check_schema(schema)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["$id"] == SCHEMA_BASE_URI + path.relative_to(SCHEMAS).as_posix()


@pytest.mark.case("CONTRACT-SCHEMA-001")
def test_public_schema_inventory_and_versions() -> None:
    assert set(PUBLIC_SCHEMAS) == {p.name for p in SCHEMAS.glob("*.schema.json")}
    assert len(PUBLIC_SCHEMAS) == 11
    assert len(list((SCHEMAS / "tools").glob("*.schema.json"))) == 24
    for name, version in VERSIONED.items():
        assert _load(SCHEMAS / name)["properties"]["schema_version"]["const"] == version, name
        assert "schema_version" in _load(SCHEMAS / name)["required"], name
    ids = [_load(p)["$id"] for p in _schema_files()]
    assert len(ids) == len(set(ids))


@pytest.mark.case("CONTRACT-SCHEMA-001")
def test_statement_schemas_forbid_the_word_safe() -> None:
    packet = _load(SCHEMAS / "evidence_packet.schema.json")
    statement = packet["$defs"]["PacketOverall"]["properties"]["statement"]
    validator = Draft202012Validator(statement)
    assert not validator.is_valid("The environment is safe.")
    assert not validator.is_valid("SAFE")
    assert validator.is_valid("Under BoundarySpec spec_x: 9 properties passed; untested: harness.")
    assert validator.is_valid("unsafe-looking names are not the forbidden word")


def _walk(node: Any) -> Iterator[Any]:
    yield node
    if isinstance(node, dict):
        for value in node.values():
            yield from _walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from _walk(value)


@pytest.mark.case("CONTRACT-SCHEMA-001")
def test_no_float_typed_fields_in_public_formats() -> None:
    for path in _schema_files():
        for node in _walk(_load(path)):
            if isinstance(node, dict):
                assert node.get("type") != "number", f"{path.name}: decimals must be strings"
                assert "number" not in (node.get("type") or []), f"{path.name}: decimals must be strings"


def _examples() -> list[Path]:
    return sorted(EXAMPLES.rglob("*.json"))


@pytest.mark.case("CONTRACT-SCHEMA-001")
@pytest.mark.parametrize("example", _examples(), ids=lambda p: p.relative_to(EXAMPLES).as_posix())
def test_examples_validate_against_their_schema(example: Path) -> None:
    schema = _load(_schema_for_example(example))
    instance = json.loads(example.read_text(encoding="utf-8"))
    errors = sorted(Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(instance), key=str)
    assert [e.message for e in errors] == []


@pytest.mark.case("CONTRACT-SCHEMA-001")
def test_every_record_schema_has_an_example() -> None:
    covered = {_schema_for_example(e).relative_to(SCHEMAS).as_posix() for e in _examples()}
    missing = sorted(set(PUBLIC_SCHEMAS) - covered)
    assert missing == []


@pytest.mark.case("CONTRACT-SCHEMA-001")
def test_tool_schema_inventory_matches_the_tool_catalog() -> None:
    catalog = json.loads((REPO / "docs" / "pack" / "mcp" / "tools.json").read_text(encoding="utf-8"))
    names = sorted(t["name"] for t in catalog["tools"])
    assert names == sorted(TOOL_MODELS)
    assert len(names) == 12
    files = sorted(p.name for p in (SCHEMAS / "tools").glob("*.schema.json"))
    assert files == sorted(f"{n}.{d}.schema.json" for n in names for d in ("input", "output"))
    covered = {_schema_for_example(e).relative_to(SCHEMAS).as_posix() for e in _examples()}
    assert {f"tools/{f}" for f in files} <= covered, "every tool schema needs at least one example"
    error_examples = [e for e in _examples() if "error" in json.loads(e.read_text(encoding="utf-8"))]
    assert error_examples, "at least one example must exercise the error branch"


def _strings_and_arrays(node: Any, path: str = "$") -> Iterator[tuple[str, dict[str, Any]]]:
    if isinstance(node, dict):
        if node.get("type") in ("string", "array"):
            yield path, node
        for key, value in node.items():
            yield from _strings_and_arrays(value, f"{path}.{key}")
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _strings_and_arrays(value, f"{path}[{index}]")


@pytest.mark.case("CONTRACT-SCHEMA-001")
@pytest.mark.parametrize("tool", sorted(TOOL_MODELS))
def test_tool_input_schemas_are_plain_bounded_objects(tool: str) -> None:
    schema = _load(SCHEMAS / "tools" / f"{tool}.input.schema.json")
    assert schema["type"] == "object"
    assert schema["additionalProperties"] is False
    for combinator in ("anyOf", "oneOf", "allOf", "not", "if"):
        assert combinator not in schema, f"root-level {combinator} rejected by some hosts"
    assert "$ref" not in json.dumps(schema)
    assert "$defs" not in schema
    for path, node in _strings_and_arrays(schema):
        if node["type"] == "string" and "enum" not in node and "const" not in node:
            assert "maxLength" in node, f"{tool} {path}: unbounded string"
        if node["type"] == "array":
            assert "maxItems" in node, f"{tool} {path}: unbounded array"


@pytest.mark.case("CONTRACT-SCHEMA-001")
@pytest.mark.parametrize("tool", sorted(TOOL_MODELS))
def test_tool_output_schemas_admit_success_or_error(tool: str) -> None:
    schema = _load(SCHEMAS / "tools" / f"{tool}.output.schema.json")
    assert schema["additionalProperties"] is False
    assert "required" not in schema
    success, error = schema["anyOf"]
    assert error == {"required": ["error"]}
    assert set(success["required"]) <= set(schema["properties"])
    assert success["required"], "the success branch must require its fields"
    assert schema["properties"]["error"]["required"] == ["code", "message", "retryable"]
    assert "$ref" not in json.dumps(schema)


@pytest.mark.case("CONTRACT-SCHEMA-001")
@pytest.mark.parametrize(
    ("schema_name", "example", "mutation"),
    [
        ("finding.schema.json", "records/finding.json", {"observed_reward": 1.0}),
        ("finding.schema.json", "records/finding.json", {"authority": "admin"}),
        ("finding.schema.json", "records/finding.json", {"evidence_level": "SAFE"}),
        ("execution_receipt.schema.json", "records/execution_receipt.json", {"schema_version": "boundary.receipt.v2"}),
        ("boundary_spec.schema.json", "records/boundary_spec.json", {"approved": True}),
    ],
)
def test_schemas_reject_invalid_documents(schema_name: str, example: str, mutation: dict[str, Any]) -> None:
    instance = {**json.loads((EXAMPLES / example).read_text(encoding="utf-8")), **mutation}
    assert not Draft202012Validator(_load(SCHEMAS / schema_name)).is_valid(instance)

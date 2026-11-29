"""Generate Boundary's public JSON Schemas (2020-12) from the pydantic contracts.

The pydantic models are the single source; ``schemas/`` holds the generated, committed
output and ``tools/check_schema_drift.py`` fails CI when the two differ. Generation is
deterministic: keys are sorted, the text ends with one newline and uses ``\\n`` line endings.

* Record schemas (``schemas/*.schema.json``) keep nested models under ``$defs``.
* Tool input schemas are plain objects with every ``$ref`` inlined and no root-level
  combinators, because some MCP hosts reject them.
* Tool output schemas list every property once and admit either the success fields or an
  ``error`` object: ``anyOf: [{required: success fields}, {required: ["error"]}]``.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping
from typing import Any, Final, Literal

from pydantic import BaseModel
from pydantic.json_schema import GenerateJsonSchema, JsonSchemaValue
from pydantic_core import core_schema

from ._base import OMIT_SERIALIZER_NAME
from .consent import DeepConsentRecord
from .engine import TOOL_MODELS
from .errors import ErrorInfo
from .records import (
    SCHEMA_BASE_URI,
    BenchmarkLabel,
    BoundaryDiff,
    BoundarySpec,
    EnvironmentManifest,
    EvidencePacket,
    ExecutionReceipt,
    Finding,
    ReproductionRecipe,
    UserConfig,
    Witness,
)

JSON_SCHEMA_DIALECT: Final = "https://json-schema.org/draft/2020-12/schema"
Mode = Literal["validation", "serialization"]

PUBLIC_SCHEMAS: Final[Mapping[str, type[BaseModel]]] = {
    "boundary_spec.schema.json": BoundarySpec,
    "environment_manifest.schema.json": EnvironmentManifest,
    "finding.schema.json": Finding,
    "boundary_witness.schema.json": Witness,
    "evidence_packet.schema.json": EvidencePacket,
    "boundary_diff.schema.json": BoundaryDiff,
    "execution_receipt.schema.json": ExecutionReceipt,
    "reproduction_recipe.schema.json": ReproductionRecipe,
    "benchmark_label.schema.json": BenchmarkLabel,
    "user_config.schema.json": UserConfig,
    "deep_consent.schema.json": DeepConsentRecord,
}


class BoundaryJsonSchema(GenerateJsonSchema):
    """Schema generator with two Boundary conventions.

    * Validation-mode schemas (records, tool inputs) accept ``null`` for an optional field,
      exactly as the models do. Serialization-mode schemas (tool outputs) describe what
      Boundary writes: an optional field whose value is ``None`` is omitted, never ``null``.
    * Property titles are dropped; model titles and docstring descriptions remain. A
      ``default: null`` annotation is never emitted (see :func:`render`).
    """

    def default_schema(self, schema: core_schema.WithDefaultSchema) -> JsonSchemaValue:
        inner = schema["schema"]
        if (
            self.mode == "serialization"
            and "default" in schema
            and schema["default"] is None
            and inner["type"] == "nullable"
        ):
            return self.generate_inner(inner["schema"])
        return super().default_schema(schema)

    def field_title_should_be_set(self, schema: Any) -> bool:
        return False

    def ser_schema(
        self, schema: core_schema.SerSchema | core_schema.IncExSeqSerSchema | core_schema.IncExDictSerSchema
    ) -> JsonSchemaValue | None:
        # FrozenModel's wrap serializer only drops absent optionals; its output has the model's
        # own shape, so describe the model rather than the serializer's ``Any`` return type.
        function = schema.get("function")
        if schema.get("type") == "function-wrap" and getattr(function, "__name__", "") == OMIT_SERIALIZER_NAME:
            return None
        return super().ser_schema(schema)


def _raw_schema(model: type[BaseModel], mode: Mode) -> dict[str, Any]:
    return model.model_json_schema(by_alias=True, mode=mode, schema_generator=BoundaryJsonSchema)


def inline_refs(schema: dict[str, Any]) -> dict[str, Any]:
    """Replace every local ``$ref`` with its ``$defs`` target and drop ``$defs``.

    Raises ``ValueError`` on a recursive reference (the contracts define none).
    """
    defs: dict[str, Any] = schema.get("$defs", {})

    def resolve(node: Any, stack: tuple[str, ...]) -> Any:
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str) and ref.startswith("#/$defs/"):
                name = ref[len("#/$defs/") :]
                if name in stack:
                    raise ValueError(f"recursive schema reference to {name}")
                target = resolve(copy.deepcopy(defs[name]), (*stack, name))
                siblings = {k: resolve(v, stack) for k, v in node.items() if k != "$ref"}
                return {**target, **siblings}
            return {k: resolve(v, stack) for k, v in node.items() if k != "$defs"}
        if isinstance(node, list):
            return [resolve(item, stack) for item in node]
        return node

    result = resolve(schema, ())
    assert isinstance(result, dict)  # noqa: S101 - resolve preserves the root type
    return result


def _with_header(schema: dict[str, Any], schema_id: str, title: str | None = None) -> dict[str, Any]:
    out = {"$schema": JSON_SCHEMA_DIALECT, "$id": schema_id, **schema}
    if title is not None:
        out["title"] = title
    return out


def record_schema(file_name: str) -> dict[str, Any]:
    """Schema for one public record file name (a key of :data:`PUBLIC_SCHEMAS`)."""
    return _with_header(_raw_schema(PUBLIC_SCHEMAS[file_name], "validation"), SCHEMA_BASE_URI + file_name)


def tool_input_schema(tool: str, model: type[BaseModel]) -> dict[str, Any]:
    """Plain-object input schema with inlined references (no root ``anyOf``/``oneOf``)."""
    schema = inline_refs(_raw_schema(model, "validation"))
    for combinator in ("anyOf", "oneOf", "allOf"):
        if combinator in schema:
            raise ValueError(f"{tool} input schema must not use a root-level {combinator}")
    return _with_header(schema, f"{SCHEMA_BASE_URI}tools/{tool}.input.schema.json", f"{tool} input")


def tool_output_schema(tool: str, model: type[BaseModel], error_model: type[BaseModel]) -> dict[str, Any]:
    """Output schema admitting the success shape of ``model`` or ``{"error": ...}``."""
    schema = inline_refs(_raw_schema(model, "serialization"))
    required = schema.pop("required", [])
    schema["properties"]["error"] = inline_refs(_raw_schema(error_model, "serialization"))
    schema["anyOf"] = [{"required": required}, {"required": ["error"]}]
    return _with_header(schema, f"{SCHEMA_BASE_URI}tools/{tool}.output.schema.json", f"{tool} output")


def _strip_null_defaults(node: Any) -> Any:
    if isinstance(node, dict):
        return {k: _strip_null_defaults(v) for k, v in node.items() if not (k == "default" and v is None)}
    if isinstance(node, list):
        return [_strip_null_defaults(v) for v in node]
    return node


def render(schema: Mapping[str, Any]) -> str:
    """Deterministic text form of a schema: sorted keys, 2-space indent, trailing newline."""
    return json.dumps(_strip_null_defaults(schema), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


ToolRegistry = Mapping[str, tuple[type[BaseModel], type[BaseModel]]]


def generate_all(
    *,
    public: Mapping[str, type[BaseModel]] | None = None,
    tools: ToolRegistry | None = None,
    error_model: type[BaseModel] | None = None,
) -> dict[str, str]:
    """Return ``{relative path under schemas/: text}`` for every generated schema.

    ``public``, ``tools`` and ``error_model`` default to the contract registries; tests pass
    modified registries to prove that drift is detected.
    """
    if error_model is None:
        error_model = ErrorInfo
    if tools is None:
        tools = TOOL_MODELS
    registry = PUBLIC_SCHEMAS if public is None else public
    out: dict[str, str] = {}
    for name, model in registry.items():
        out[name] = render(_with_header(_raw_schema(model, "validation"), SCHEMA_BASE_URI + name))
    for tool, (request_model, result_model) in tools.items():
        out[f"tools/{tool}.input.schema.json"] = render(tool_input_schema(tool, request_model))
        out[f"tools/{tool}.output.schema.json"] = render(tool_output_schema(tool, result_model, error_model))
    return dict(sorted(out.items()))


__all__ = [
    "JSON_SCHEMA_DIALECT",
    "PUBLIC_SCHEMAS",
    "BoundaryJsonSchema",
    "generate_all",
    "inline_refs",
    "record_schema",
    "render",
    "tool_input_schema",
    "tool_output_schema",
]

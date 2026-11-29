"""The tool catalog: the verbatim descriptions joined with BM-00's frozen tool schemas.

The input and output schemas advertised in ``tools/list`` are the committed files
``schemas/tools/<tool>.{input,output}.schema.json`` (BM-00 generates them from the pydantic
contracts and ``tools/check_schema_drift.py`` keeps them in sync). They are loaded as files and
advertised unchanged; nothing here derives a schema from type hints. In a wheel the files ship as
``ontral_boundary/_schemas/tools/``; in a source checkout they are read from ``<repo>/schemas/tools``.
A missing or malformed file makes :func:`load_tool_catalog` raise, so a server never starts with a
partial catalog.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Any, Final

import mcp_types as types
from pydantic import BaseModel

from ontral_boundary.contracts.engine import TOOL_MODELS
from ontral_boundary.contracts.records import SCHEMA_BASE_URI

from .descriptions import TOOLS, ToolText

MAX_SCHEMA_BYTES: Final = 1_048_576
_SCHEMA_KINDS: Final = ("input", "output")


class CatalogError(RuntimeError):
    """The frozen schemas could not be found or do not match the catalog."""


@dataclass(frozen=True, slots=True)
class ToolEntry:
    """One advertised tool: catalog text, frozen schemas (as JSON text) and its contract models."""

    text: ToolText
    input_schema_json: str
    output_schema_json: str
    input_model: type[BaseModel]
    result_model: type[BaseModel]

    @property
    def name(self) -> str:
        return self.text.name

    def input_schema(self) -> dict[str, Any]:
        """A fresh copy of the frozen input schema (callers may not mutate shared state)."""
        data: dict[str, Any] = json.loads(self.input_schema_json)
        return data

    def output_schema(self) -> dict[str, Any]:
        """A fresh copy of the frozen output schema."""
        data: dict[str, Any] = json.loads(self.output_schema_json)
        return data

    def to_mcp_tool(self) -> types.Tool:
        """The ``tools/list`` entry: catalog name, title, description and annotations, frozen schemas."""
        return types.Tool(
            name=self.text.name,
            title=self.text.title,
            description=self.text.description,
            input_schema=self.input_schema(),
            output_schema=self.output_schema(),
            annotations=types.ToolAnnotations(
                read_only_hint=self.text.read_only,
                destructive_hint=self.text.destructive,
                idempotent_hint=self.text.idempotent,
                open_world_hint=self.text.open_world,
            ),
        )


class ToolCatalog:
    """The 12 tools in frozen order. Immutable after construction; safe to share between servers."""

    def __init__(self, entries: tuple[ToolEntry, ...]) -> None:
        names = tuple(entry.name for entry in entries)
        if names != tuple(text.name for text in TOOLS):
            raise CatalogError("the tool catalog must list exactly the 12 catalogued tools in their frozen order")
        self._entries = entries
        self._by_name = {entry.name: entry for entry in entries}

    @property
    def entries(self) -> tuple[ToolEntry, ...]:
        return self._entries

    def get(self, name: str) -> ToolEntry | None:
        """The entry for ``name``, or ``None`` for a tool Boundary does not offer."""
        return self._by_name.get(name)

    def mcp_tools(self) -> list[types.Tool]:
        """Fresh ``Tool`` objects in frozen order (deterministic; identical for every caller)."""
        return [entry.to_mcp_tool() for entry in self._entries]

    def input_schema(self, name: str) -> dict[str, Any] | None:
        """The input schema for ``name`` (used by the SDK's HTTP header validation), or ``None``."""
        entry = self._by_name.get(name)
        return None if entry is None else entry.input_schema()


def _candidate_dirs() -> tuple[Traversable, ...]:
    packaged = resources.files("ontral_boundary").joinpath("_schemas", "tools")
    source_tree = Path(__file__).resolve().parents[3] / "schemas" / "tools"
    return (packaged, source_tree)


def schema_directory() -> Traversable:
    """The directory holding the frozen tool schemas (wheel location first, then the source tree).

    Raises ``CatalogError`` when neither location has the files.
    """
    probe = f"{TOOLS[0].name}.input.schema.json"
    for candidate in _candidate_dirs():
        if candidate.is_dir() and candidate.joinpath(probe).is_file():
            return candidate
    raise CatalogError("the frozen tool schemas (schemas/tools) were not found next to the installed package")


def _read_schema(directory: Traversable, tool: str, kind: str) -> str:
    file_name = f"{tool}.{kind}.schema.json"
    entry = directory.joinpath(file_name)
    if not entry.is_file():
        raise CatalogError(f"frozen schema {file_name} is missing")
    raw = entry.read_bytes()
    if len(raw) > MAX_SCHEMA_BYTES:
        raise CatalogError(f"frozen schema {file_name} exceeds {MAX_SCHEMA_BYTES} bytes")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise CatalogError(f"frozen schema {file_name} is not valid UTF-8 JSON") from exc
    if not isinstance(data, dict) or data.get("type") != "object":
        raise CatalogError(f"frozen schema {file_name} must be a JSON object schema with type object")
    expected_id = f"{SCHEMA_BASE_URI}tools/{file_name}"
    if data.get("$id") != expected_id:
        raise CatalogError(f"frozen schema {file_name} has an unexpected $id")
    if kind == "input" and data.get("additionalProperties") is not False:
        raise CatalogError(f"frozen schema {file_name} must forbid unknown arguments")
    return json.dumps(copy.deepcopy(data), ensure_ascii=False, separators=(",", ":"))


def load_tool_catalog(directory: Traversable | None = None) -> ToolCatalog:
    """Load the frozen schemas for every catalogued tool and pair them with the contract models.

    ``directory`` overrides the schema location (tests). Raises ``CatalogError`` for a missing,
    oversized or malformed schema, an unexpected ``$id`` or a tool without contract models.
    """
    where = schema_directory() if directory is None else directory
    entries: list[ToolEntry] = []
    for text in TOOLS:
        models = TOOL_MODELS.get(text.name)
        if models is None:
            raise CatalogError(f"no contract models for {text.name}")
        input_json, output_json = (_read_schema(where, text.name, kind) for kind in _SCHEMA_KINDS)
        entries.append(ToolEntry(text, input_json, output_json, models[0], models[1]))
    return ToolCatalog(tuple(entries))


__all__ = [
    "MAX_SCHEMA_BYTES",
    "CatalogError",
    "ToolCatalog",
    "ToolEntry",
    "load_tool_catalog",
    "schema_directory",
]

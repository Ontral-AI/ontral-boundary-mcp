"""The public MCP surface of a release, and the 1.x compatibility rule that compares two of them.

``tool_surface.json`` (next to this file) freezes the 1.0.0 surface: the 12 tools with their
top-level input properties (required flag and JSON types) and output properties (JSON types), the
resource templates, the static resources and the 4 prompts with their arguments.

Rule for the 1.x line (semantic versioning, BM-18 ARCHITECTURE "Schemas"): a 1.x release may add
tools, optional inputs, output fields, resource templates, resources, prompts and optional prompt
arguments. Everything else listed by :func:`breaking_changes` needs 2.0.

Run ``python tests/BM-18/bm18_surface.py --freeze --version X.Y.Z`` only at a major release; it
starts the server from the current environment with scratch directories and rewrites the file.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final

import anyio
from mcp import Client
from mcp.client.stdio import StdioServerParameters, stdio_client

SURFACE_PATH: Final = Path(__file__).with_name("tool_surface.json")
SURFACE_SCHEMA: Final = "boundary.tool-surface.v1"
SERVER_CODE: Final = "from ontral_boundary.cli.main import serve_stdio_main; serve_stdio_main()"
LISTING_TIMEOUT_S: Final = 120


def json_types(schema: Mapping[str, Any]) -> list[str]:
    """The JSON types a property schema admits (``type``, ``anyOf``/``oneOf`` members, ``$ref`` names)."""
    found: set[str] = set()
    kind = schema.get("type")
    if isinstance(kind, str):
        found.add(kind)
    elif isinstance(kind, list):
        found.update(str(k) for k in kind)
    ref = schema.get("$ref")
    if isinstance(ref, str):
        found.add("ref:" + ref.rsplit("/", 1)[-1])
    for key in ("anyOf", "oneOf"):
        members = schema.get(key)
        if isinstance(members, list):
            for member in members:
                if isinstance(member, Mapping):
                    found.update(json_types(member))
    if "enum" in schema and not found:
        found.add("enum")
    if "const" in schema and not found:
        found.add("const")
    return sorted(found) or ["any"]


def tool_entry(input_schema: Mapping[str, Any], output_schema: Mapping[str, Any] | None) -> dict[str, Any]:
    """One tool's frozen shape from its advertised input and output schemas."""
    required = set(input_schema.get("required", []) or [])
    props = input_schema.get("properties", {}) or {}
    out_props = (output_schema or {}).get("properties", {}) or {}
    return {
        "input": {
            name: {"required": name in required, "types": json_types(schema)} for name, schema in sorted(props.items())
        },
        "output": {name: json_types(schema) for name, schema in sorted(out_props.items())},
    }


def surface_from_listing(
    version: str,
    tools: Sequence[Mapping[str, Any]],
    templates: Sequence[str],
    resources: Sequence[str],
    prompts: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Normalise listings (``name``/``inputSchema``/``outputSchema`` tools, prompt ``arguments``)."""
    return {
        "schema": SURFACE_SCHEMA,
        "version": version,
        "tools": {str(t["name"]): tool_entry(t["inputSchema"], t.get("outputSchema")) for t in tools},
        "tool_order": [str(t["name"]) for t in tools],
        "resource_templates": sorted(templates),
        "resources": sorted(resources),
        "prompts": {
            str(p["name"]): {str(a["name"]): bool(a.get("required", False)) for a in p.get("arguments") or []}
            for p in prompts
        },
    }


def breaking_changes(frozen: Mapping[str, Any], current: Mapping[str, Any]) -> list[str]:
    """Every change from ``frozen`` to ``current`` that a 1.x release may not make (empty when compatible)."""
    problems: list[str] = []
    cur_tools: Mapping[str, Any] = current.get("tools", {})
    for name, old in frozen.get("tools", {}).items():
        new = cur_tools.get(name)
        if new is None:
            problems.append(f"tool removed or renamed: {name}")
            continue
        for prop, spec in old["input"].items():
            now = new["input"].get(prop)
            if now is None:
                problems.append(f"{name}: input field removed: {prop}")
                continue
            if now["required"] and not spec["required"]:
                problems.append(f"{name}: optional input became required: {prop}")
            lost = sorted(set(spec["types"]) - set(now["types"]))
            if lost:
                problems.append(f"{name}: input field {prop} no longer accepts {lost}")
        for prop, now in new["input"].items():
            if prop not in old["input"] and now["required"]:
                problems.append(f"{name}: new required input: {prop}")
        for prop, types in old["output"].items():
            now_types = new["output"].get(prop)
            if now_types is None:
                problems.append(f"{name}: output field removed: {prop}")
            elif set(now_types) - set(types):
                problems.append(f"{name}: output field {prop} may now be {sorted(set(now_types) - set(types))}")
    problems.extend(
        f"resource template removed: {t}"
        for t in frozen.get("resource_templates", [])
        if t not in current.get("resource_templates", [])
    )
    problems.extend(
        f"resource removed: {uri}" for uri in frozen.get("resources", []) if uri not in current.get("resources", [])
    )
    cur_prompts: Mapping[str, Any] = current.get("prompts", {})
    for name, args in frozen.get("prompts", {}).items():
        now_args = cur_prompts.get(name)
        if now_args is None:
            problems.append(f"prompt removed or renamed: {name}")
            continue
        for arg, required in args.items():
            if arg not in now_args:
                problems.append(f"prompt {name}: argument removed: {arg}")
            elif now_args[arg] and not required:
                problems.append(f"prompt {name}: optional argument became required: {arg}")
        for arg, required in now_args.items():
            if arg not in args and required:
                problems.append(f"prompt {name}: new required argument: {arg}")
    return problems


def additions(frozen: Mapping[str, Any], current: Mapping[str, Any]) -> list[str]:
    """Allowed (minor) additions, reported so a changelog entry can name them."""
    found: list[str] = []
    for name, new in current.get("tools", {}).items():
        old = frozen.get("tools", {}).get(name)
        if old is None:
            found.append(f"tool added: {name}")
            continue
        found += [f"{name}: optional input added: {p}" for p in new["input"] if p not in old["input"]]
        found += [f"{name}: output field added: {p}" for p in new["output"] if p not in old["output"]]
    found += [
        f"resource template added: {t}"
        for t in current.get("resource_templates", [])
        if t not in frozen.get("resource_templates", [])
    ]
    found += [f"prompt added: {p}" for p in current.get("prompts", {}) if p not in frozen.get("prompts", {})]
    return found


def load_frozen(path: Path = SURFACE_PATH) -> dict[str, Any]:
    """The committed surface file."""
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


async def _listing(server: StdioServerParameters, errlog_path: Path) -> dict[str, Any]:
    with errlog_path.open("w", encoding="utf-8") as errlog, anyio.fail_after(LISTING_TIMEOUT_S):
        async with Client(stdio_client(server, errlog=errlog)) as client:
            tools = await client.list_tools()
            templates = await client.list_resource_templates()
            resources = await client.list_resources()
            prompts = await client.list_prompts()
            info = client.server_info
            return {
                "protocol_version": client.protocol_version,
                "server_version": info.version if info else "",
                "tools": [t.model_dump(by_alias=True, mode="json") for t in tools.tools],
                "templates": [t.uri_template for t in templates.resource_templates],
                "resources": [str(r.uri) for r in resources.resources],
                "prompts": [p.model_dump(by_alias=True, mode="json") for p in prompts.prompts],
            }


def live_listing(scratch: Path) -> dict[str, Any]:
    """List the running server's surface over stdio (server from this interpreter, scratch dirs only)."""
    for sub in ("root", "state", "cfg"):
        (scratch / sub).mkdir(parents=True, exist_ok=True)
    flags = [
        "--root",
        str(scratch / "root"),
        "--state-dir",
        str(scratch / "state"),
        "--config-dir",
        str(scratch / "cfg"),
    ]
    params = StdioServerParameters(
        command=sys.executable, args=["-I", "-c", SERVER_CODE, *flags], cwd=str(scratch), env=None
    )
    result: dict[str, Any] = {}

    async def run() -> None:
        result.update(await _listing(params, scratch / "server-stderr.log"))

    anyio.run(run)
    return result


def live_surface(scratch: Path) -> dict[str, Any]:
    """The current surface in frozen-file form."""
    got = live_listing(scratch)
    return surface_from_listing(got["server_version"], got["tools"], got["templates"], got["resources"], got["prompts"])


def main(argv: list[str] | None = None) -> int:
    """``--freeze --version V`` rewrites tool_surface.json; ``--check`` prints breaking changes."""
    parser = argparse.ArgumentParser(description="Freeze or check the MCP tool surface.")
    parser.add_argument("--freeze", action="store_true")
    parser.add_argument("--version", default=None)
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="bm18-surface-") as tmp:
        current = live_surface(Path(tmp))
    if args.freeze:
        if not args.version:
            parser.error("--freeze needs --version")
        current["version"] = args.version
        SURFACE_PATH.write_text(json.dumps(current, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        sys.stdout.write(f"froze {len(current['tools'])} tools at {args.version}\n")
        return 0
    problems = breaking_changes(load_frozen(), current)
    sys.stdout.write("\n".join(problems or ["no breaking changes"]) + "\n")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())

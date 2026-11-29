"""Catalog fidelity: tools/list, descriptions, templates, prompts and discovery.

Cases: MCP-TOOLS-LIST-001, MCP-DESC-001, MCP-DISCOVER-001 (and the schema half of MCP-TOOL-001 in
``test_audit.py``). The frozen schemas are BM-00's ``schemas/tools/*.json``; the catalog text is the
pack's ``docs/pack/mcp/*.json``. Both are read from the repository, never regenerated.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

import anyio
import pytest
from bm14_harness import Harness

from ontral_boundary.mcp_server import descriptions
from ontral_boundary.mcp_server.catalog import CatalogError, load_tool_catalog

REPO = Path(__file__).resolve().parents[2]
PACK = REPO / "docs" / "pack" / "mcp"
SCHEMAS = REPO / "schemas" / "tools"


def canonical(value: Any) -> str:
    """Normalization for the byte-for-byte comparison: sorted keys, no insignificant whitespace."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def frozen(name: str, kind: str) -> Any:
    return json.loads((SCHEMAS / f"{name}.{kind}.schema.json").read_text(encoding="utf-8"))


def pack(name: str) -> Any:
    return json.loads((PACK / name).read_text(encoding="utf-8"))


def expected_tools() -> list[dict[str, Any]]:
    """The tools/list entries the catalog and frozen schemas require, in frozen order."""
    return [
        {
            "name": tool["name"],
            "title": tool["title"],
            "description": tool["description"],
            "annotations": tool["annotations"],
            "inputSchema": frozen(tool["name"], "input"),
            "outputSchema": frozen(tool["name"], "output"),
        }
        for tool in pack("tools.json")["tools"]
    ]


def live_entry(tool: Any) -> dict[str, Any]:
    dumped = tool.model_dump(by_alias=True, mode="json", exclude_none=True)
    return {
        key: dumped.get(key) for key in ("name", "title", "description", "annotations", "inputSchema", "outputSchema")
    }


# --------------------------------------------------------------------------------------------
# Literals versus the pack
# --------------------------------------------------------------------------------------------
def test_catalog_literals_match_the_pack() -> None:
    tools = pack("tools.json")
    assert tools["protocolVersion"] == descriptions.PROTOCOL_VERSION
    assert [t["name"] for t in tools["tools"]] == list(descriptions.TOOL_ORDER)
    for text, entry in zip(descriptions.TOOLS, tools["tools"], strict=True):
        assert (text.name, text.title, text.description) == (entry["name"], entry["title"], entry["description"])
        hints = entry["annotations"]
        assert (text.read_only, text.destructive, text.idempotent, text.open_world) == (
            hints["readOnlyHint"],
            hints["destructiveHint"],
            hints["idempotentHint"],
            hints["openWorldHint"],
        )
    templates = pack("resources.json")["resourceTemplates"]
    assert len(templates) == len(descriptions.RESOURCE_TEMPLATES) == 12
    for template, entry in zip(descriptions.RESOURCE_TEMPLATES, templates, strict=True):
        extra = entry["x-boundary"]
        assert (template.uri_template, template.name, template.mime_type, template.description) == (
            entry["uriTemplate"],
            entry["name"],
            entry["mimeType"],
            entry["description"],
        )
        assert (template.mutability, template.ttl_ms, template.cache_scope, template.pagination) == (
            extra["mutability"],
            extra["ttlMs"],
            extra["cacheScope"],
            extra["pagination"],
        )
    prompts = pack("prompts.json")["prompts"]
    assert len(prompts) == len(descriptions.PROMPTS) == 4
    for prompt, entry in zip(descriptions.PROMPTS, prompts, strict=True):
        assert (prompt.name, prompt.title, prompt.description) == (entry["name"], entry["title"], entry["description"])
        assert [(a.name, a.required, a.description) for a in prompt.arguments] == [
            (a["name"], a["required"], a["description"]) for a in entry["arguments"]
        ]
    interface = (REPO / "docs" / "pack" / "architecture" / "05_MCP_INTERFACE.md").read_text(encoding="utf-8")
    assert f"> {descriptions.INSTRUCTIONS}" in interface
    assert len(descriptions.INSTRUCTIONS) < 1500


def test_catalog_loads_the_frozen_files_unchanged() -> None:
    catalog = load_tool_catalog()
    assert [e.name for e in catalog.entries] == list(descriptions.TOOL_ORDER)
    for entry in catalog.entries:
        assert canonical(entry.input_schema()) == canonical(frozen(entry.name, "input"))
        assert canonical(entry.output_schema()) == canonical(frozen(entry.name, "output"))
    assert catalog.input_schema("nope") is None


def test_catalog_refuses_missing_or_tampered_schemas(tmp_path: Path) -> None:
    for path in SCHEMAS.glob("*.json"):
        (tmp_path / path.name).write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
    load_tool_catalog(tmp_path)  # control: a complete copy loads
    victim = tmp_path / "boundary_get.input.schema.json"
    data = json.loads(victim.read_text(encoding="utf-8"))
    data["additionalProperties"] = True
    victim.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(CatalogError, match="unknown arguments"):
        load_tool_catalog(tmp_path)
    victim.unlink()
    with pytest.raises(CatalogError, match="missing"):
        load_tool_catalog(tmp_path)


# --------------------------------------------------------------------------------------------
# MCP-TOOLS-LIST-001
# --------------------------------------------------------------------------------------------
@pytest.mark.case("MCP-TOOLS-LIST-001")
def test_tools_list_is_deterministic_and_matches_the_catalog(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    harnesses: list[Harness] = [make_harness(transport, principal=principal) for principal in ("alice", "bob", "alice")]

    async def run() -> list[list[dict[str, Any]]]:
        listings = []
        for harness in harnesses:
            async with harness.client() as client:
                listing = await client.list_tools()
                again = await client.list_tools()
                assert canonical([live_entry(t) for t in again.tools]) == canonical(
                    [live_entry(t) for t in listing.tools]
                )
                listings.append([live_entry(t) for t in listing.tools])
        return listings

    listings = anyio.run(run)
    serialized = [canonical(listing) for listing in listings]
    assert len(set(serialized)) == 1, "tools/list differs between server instances or principals"
    assert canonical(listings[0]) == canonical(expected_tools())
    assert [t["name"] for t in listings[0]] == list(descriptions.TOOL_ORDER)
    assert all(not h.calls() for h in harnesses), "tools/list must not call the engine"
    write_evidence(
        f"tools_list_{transport}.json", {"instances": 3, "principals": ["alice", "bob", "alice"], "tools": listings[0]}
    )


# --------------------------------------------------------------------------------------------
# MCP-DESC-001
# --------------------------------------------------------------------------------------------
PRIOR_ARTIFACT: dict[str, str] = {
    "boundary_inspect": r"USE FIRST",
    "boundary_spec_draft": r"from an inspected environment",
    "boundary_spec_validate": r"against the inspected environment",
    "boundary_spec_approve": r"of a validated BoundarySpec",
    "boundary_audit": r"of an inspected environment|USE after boundary_inspect",
    "boundary_status": r"by audit_id",
    "boundary_cancel": r"a running audit or confirmation",
    "boundary_confirm": r"suspected finding|witness file",
    "boundary_diff": r"previous environment version \(environment_id, audit_id or evidence packet\)",
    "boundary_evidence": r"for a finished audit",
    "boundary_verify": r"evidence packet or witness",
    "boundary_get": r"by its ID",
}
CRITERIA: dict[str, str] = {
    "when_to_use": r"\bUSE\b",
    "when_not_to_use": r"\bDO NOT\b|\bNEVER\b",
    "side_effects_or_read_only": r"Side effects:|Read-only\.",
    "cost_class": r"\bCost: (cheap|moderate|quick=low)",
}


def lint_description(name: str, text: str) -> dict[str, bool]:
    report = {criterion: bool(re.search(pattern, text)) for criterion, pattern in CRITERIA.items()}
    report["prior_artifacts"] = bool(re.search(PRIOR_ARTIFACT[name], text))
    return report


def first_sentence(text: str) -> str:
    return re.split(r"(?<=[.:])\s", text, maxsplit=1)[0]


@pytest.mark.case("MCP-DESC-001")
def test_descriptions_guide_tool_selection(write_evidence: Any) -> None:
    report = {tool.name: lint_description(tool.name, tool.description) for tool in descriptions.TOOLS}
    firsts = [first_sentence(tool.description) for tool in descriptions.TOOLS]
    write_evidence("description_lint.json", {"criteria": report, "first_sentences": firsts})
    failures = {
        name: [c for c, ok in checks.items() if not ok] for name, checks in report.items() if not all(checks.values())
    }
    assert not failures, f"descriptions missing criteria: {failures}"
    assert len(set(firsts)) == len(firsts), "two descriptions share a first sentence"
    assert all("safe" not in tool.description.lower().split() for tool in descriptions.TOOLS)


@pytest.mark.case("MCP-DESC-001")
def test_descriptions_received_by_a_client_pass_the_lint(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    harness = make_harness(transport)

    async def run() -> list[Any]:
        async with harness.client() as client:
            return list((await client.list_tools()).tools)

    received = {tool.name: tool.description or "" for tool in anyio.run(run)}
    report = {name: lint_description(name, text) for name, text in received.items()}
    write_evidence(f"description_lint_{transport}.json", report)
    assert list(received) == list(descriptions.TOOL_ORDER)
    assert all(all(checks.values()) for checks in report.values()), report
    firsts = [first_sentence(text) for text in received.values()]
    assert len(set(firsts)) == len(firsts)


@pytest.mark.case("MCP-DESC-001")
def test_description_lint_fails_for_a_description_missing_criteria() -> None:
    # Control for the lint itself: a vague description must not pass.
    vague = lint_description("boundary_get", "Gets things from Boundary.")
    assert not all(vague.values())
    assert first_sentence("Read one. Then more.") == "Read one."


# --------------------------------------------------------------------------------------------
# MCP-DISCOVER-001
# --------------------------------------------------------------------------------------------
@pytest.mark.case("MCP-DISCOVER-001")
def test_discovery_advertises_current_protocol_support_honestly(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    started = time.perf_counter()
    harness = make_harness(transport)

    async def run() -> tuple[dict[str, Any], float, str]:
        async with harness.client() as client:
            elapsed = time.perf_counter() - started
            discovered = await client.session.discover()
            return (
                discovered.model_dump(by_alias=True, mode="json", exclude_none=True),
                elapsed,
                client.protocol_version,
            )

    result, elapsed, negotiated = anyio.run(run)
    write_evidence(
        f"discover_{transport}.json",
        {"discover": result, "negotiated": negotiated, "seconds_to_first_discover": round(elapsed, 3)},
    )
    assert negotiated == "2026-07-28"
    assert "2026-07-28" in result["supportedVersions"]
    caps = result["capabilities"]
    assert set(caps) >= {"tools", "resources", "prompts"}
    assert caps["tools"].get("listChanged") is False
    assert caps["prompts"].get("listChanged") is False
    assert caps["resources"].get("subscribe") is False
    assert caps["resources"].get("listChanged") is False
    assert "extensions" not in caps, "no extension (no Tasks) may be claimed"
    for absent in ("logging", "completions", "experimental"):
        assert absent not in caps
    assert "tasks" not in json.dumps(caps).lower()
    instructions = result["instructions"]
    assert len(instructions) < 1500
    assert "scoped statements" in instructions
    assert "Only the user can approve a spec" in instructions
    assert "untrusted" in instructions

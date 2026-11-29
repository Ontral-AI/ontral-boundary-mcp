"""REL-SURFACE-001: the 1.0.0 tool surface is frozen; 1.x changes are additive only."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest
from bm18_surface import additions, breaking_changes, live_surface, load_frozen

EXPECTED_TOOLS = 12
EXPECTED_PROMPTS = 4


@pytest.fixture(scope="module")
def current(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """The surface the server advertises now, listed over stdio with scratch directories."""
    return live_surface(tmp_path_factory.mktemp("surface"))


@pytest.mark.case("REL-SURFACE-001")
def test_frozen_file_is_the_1_0_0_baseline() -> None:
    frozen = load_frozen()
    assert frozen["schema"] == "boundary.tool-surface.v1"
    assert frozen["version"] == "1.0.0"
    assert len(frozen["tools"]) == EXPECTED_TOOLS
    assert len(frozen["prompts"]) == EXPECTED_PROMPTS
    assert sorted(frozen["tool_order"]) == sorted(frozen["tools"])
    assert all(t.startswith("boundary://") for t in frozen["resource_templates"])


@pytest.mark.case("REL-SURFACE-001")
def test_live_surface_has_no_breaking_change_against_the_frozen_baseline(current: dict[str, Any]) -> None:
    problems = breaking_changes(load_frozen(), current)
    assert problems == [], "breaking surface changes need 2.0:\n" + "\n".join(problems)
    assert len(current["tools"]) >= EXPECTED_TOOLS


@pytest.mark.case("REL-SURFACE-001")
def test_renaming_a_tool_fails_and_names_the_removed_tool(current: dict[str, Any]) -> None:
    renamed = copy.deepcopy(current)
    renamed["tools"]["boundary_examine"] = renamed["tools"].pop("boundary_inspect")
    problems = breaking_changes(load_frozen(), renamed)
    assert "tool removed or renamed: boundary_inspect" in problems


@pytest.mark.case("REL-SURFACE-001")
def test_adding_an_optional_input_field_passes(current: dict[str, Any]) -> None:
    widened = copy.deepcopy(current)
    widened["tools"]["boundary_audit"]["input"]["note"] = {"required": False, "types": ["null", "string"]}
    assert breaking_changes(load_frozen(), widened) == []
    assert "boundary_audit: optional input added: note" in additions(load_frozen(), widened)


@pytest.mark.case("REL-SURFACE-001")
@pytest.mark.parametrize(
    ("mutate", "expected"),
    [
        (
            lambda s: s["tools"]["boundary_audit"]["input"].update(note={"required": True, "types": ["string"]}),
            "boundary_audit: new required input: note",
        ),
        (
            lambda s: s["tools"]["boundary_audit"]["input"]["mode"].update(required=True),
            "boundary_audit: optional input became required: mode",
        ),
        (
            lambda s: s["tools"]["boundary_status"]["output"].pop("findings"),
            "boundary_status: output field removed: findings",
        ),
        (
            lambda s: s["tools"]["boundary_inspect"]["input"].pop("max_items"),
            "boundary_inspect: input field removed: max_items",
        ),
        (
            lambda s: s["prompts"].pop("audit_environment"),
            "prompt removed or renamed: audit_environment",
        ),
        (
            lambda s: s["resource_templates"].remove("boundary://diff/{diff_id}"),
            "resource template removed: boundary://diff/{diff_id}",
        ),
    ],
)
def test_other_breaking_changes_fail(current: dict[str, Any], mutate: Any, expected: str) -> None:
    changed = copy.deepcopy(current)
    mutate(changed)
    assert expected in breaking_changes(load_frozen(), changed)


def test_surface_file_is_committed_next_to_the_helper() -> None:
    assert (Path(__file__).parent / "tool_surface.json").is_file()

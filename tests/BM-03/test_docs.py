"""``docs/BOUNDARY_SPEC.md`` stays truthful: its full example is the pack's spec and parses under BM-03."""

from __future__ import annotations

import re
from pathlib import Path

from ontral_boundary.spec.parse import parse_spec_bytes

REPO = Path(__file__).resolve().parents[2]
DOC = REPO / "docs" / "BOUNDARY_SPEC.md"
PACK_EXAMPLE = REPO / "docs" / "pack" / "examples" / "example_boundary_spec.toml"


def _example() -> str:
    blocks = re.findall(r"```toml\n(.*?)```", DOC.read_text(encoding="utf-8"), flags=re.DOTALL)
    assert len(blocks) == 1, "the reference has exactly one full example"
    return str(blocks[0])


def test_the_documented_example_is_the_pack_example() -> None:
    assert _example() == PACK_EXAMPLE.read_text(encoding="utf-8")


def test_the_documented_example_parses() -> None:
    spec = parse_spec_bytes(_example().encode("utf-8")).spec
    assert [r.id for r in spec.requirements] == ["R1", "R3", "R2"]
    assert all(r.oracle is not None for r in spec.requirements)
    assert [s.id for s in spec.forbidden_shortcuts] == ["F1"]
    assert [a.id for a in spec.alternate_solutions] == ["A1"]


def test_documented_limits_match_the_code() -> None:
    from ontral_boundary.spec.parse import MAX_REQUIREMENTS, MAX_SPEC_BYTES

    text = DOC.read_text(encoding="utf-8")
    assert MAX_SPEC_BYTES == 256 * 1024
    assert "256 KiB" in text
    assert f"{MAX_REQUIREMENTS} requirements" in text

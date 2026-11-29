"""REL-DOCS-002: documentation claims only integrations with recorded results; it never says "safe"."""

from __future__ import annotations

from pathlib import Path

import pytest
from bm18_docs import REPO, claim_problems, compat_table_problems, doc_paths, load_records, passing_hosts

COMPAT = REPO / "docs" / "CLIENT_COMPATIBILITY.md"


@pytest.mark.case("REL-DOCS-002")
def test_docs_claim_only_recorded_hosts_and_transports() -> None:
    problems = claim_problems(doc_paths(), load_records())
    assert problems == [], "\n".join(problems)


@pytest.mark.case("REL-DOCS-002")
def test_compatibility_table_matches_the_recorded_results() -> None:
    problems = compat_table_problems(COMPAT.read_text(encoding="utf-8"), load_records())
    assert problems == [], "\n".join(problems)


@pytest.mark.case("REL-DOCS-002")
@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("Boundary works with Cursor (see CLIENT_COMPATIBILITY.md).", "claims Cursor works without a recorded PASS"),
        ("Tested with Claude Desktop 1.2 over stdio.", "claims Claude Desktop works without a recorded PASS"),
        ("Streamable HTTP is supported for teams.", "transport claim before REMOTE_MODE_READY"),
        ("Boundary makes your environment safe to train on.", "says 'safe' without negation"),
        ("Boundary works with Claude Code.", "Claude Code claim does not link the recorded result"),
    ],
)
def test_an_unrecorded_claim_fails(tmp_path: Path, line: str, expected: str) -> None:
    doc = tmp_path / "QUICKSTART.md"
    doc.write_text(f"# Quickstart\n\n{line}\n", encoding="utf-8")
    problems = claim_problems([doc], load_records())
    assert any(expected in p for p in problems), problems
    control = tmp_path / "control.md"
    control.write_text("# Quickstart\n\nCursor: NOT TESTED.\n", encoding="utf-8")
    assert claim_problems([control], load_records()) == []


@pytest.mark.case("REL-DOCS-002")
def test_a_host_config_line_needs_a_recorded_pass(tmp_path: Path) -> None:
    doc = tmp_path / "setup.md"
    doc.write_text("```bash\ncodex mcp add boundary -- uvx ontral-boundary-mcp\n```\n", encoding="utf-8")
    problems = claim_problems([doc], [r for r in load_records() if r["host"] != "Codex CLI"])
    assert any("Codex CLI configuration" in p for p in problems), problems


SYNTHETIC = {
    "_file": "SYNTH.json",
    "host": "Example Host",
    "host_version": "1.2.3",
    "transport": "stdio",
    "protocol_revision": "2026-07-28",
    "date": "2026-11-28",
    "result": "PASS",
    "columns": {"tools": "12/12"},
}
HEADER = (
    "| Host | Host version | Transport | Protocol revision negotiated | Tools | Structured results | Resources "
    "| Prompts | Elicitation approval | Tasks | Tested on | Evidence |\n|" + " --- |" * 12 + "\n"
)


def _row(version: str) -> str:
    return (
        f"| Example Host | {version} | stdio | 2026-07-28 | 12/12 | yes | yes | yes | yes | no | 2026-11-28 "
        "| [record](../tests/compat/results/SYNTH.json) |\n"
    )


@pytest.mark.case("REL-DOCS-002")
def test_a_row_that_disagrees_with_its_record_fails() -> None:
    assert compat_table_problems(HEADER + _row("1.2.3"), [SYNTHETIC]) == []  # control
    problems = compat_table_problems(HEADER + _row("99.99.99"), [SYNTHETIC])
    assert any("host version" in p for p in problems), problems


@pytest.mark.case("REL-DOCS-002")
def test_a_recorded_result_without_a_row_fails() -> None:
    problems = compat_table_problems(HEADER, [SYNTHETIC])
    assert any("has no row" in p for p in problems), problems


def test_passing_hosts_come_only_from_records() -> None:
    assert passing_hosts([{"host": "X", "result": "FAIL"}, {"host": "Y", "result": "PASS"}]) == {"Y"}

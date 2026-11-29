"""REL-DOCS-001: every documented ``boundary`` command exists and its help text matches the CLI reference."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest
from bm18_docs import REPO, command_problems, doc_paths, help_text, resolve

CLI_REFERENCE = REPO / "docs" / "pack" / "contracts" / "cli.json"
# The one documented divergence between the pack's CLI reference and the shipped parser:
# `--http` is hidden from `boundary mcp serve --help` until REMOTE_MODE_READY (BM-15/BM-16, OCR-BM16-4).
HIDDEN_UNTIL_REMOTE_READY = {("mcp serve", "--http")}


@pytest.mark.case("REL-DOCS-001")
def test_every_documented_invocation_exists() -> None:
    count, problems = command_problems(doc_paths())
    assert problems == [], "\n".join(problems)
    assert count >= 15, f"only {count} documented invocations found; the extractor or the docs changed"


@pytest.mark.case("REL-DOCS-001")
def test_an_injected_fake_command_fails(tmp_path: Path) -> None:
    copy = tmp_path / "README.md"
    shutil.copyfile(REPO / "README.md", copy)
    with copy.open("a", encoding="utf-8") as handle:
        handle.write("\n```bash\nboundary frobnicate examples/reservation-lab\n```\n")
    _, problems = command_problems([copy], repo=tmp_path)
    assert any("unknown command 'frobnicate'" in p for p in problems), problems
    _, clean = command_problems([REPO / "README.md"])
    assert clean == []  # control: the same file without the injected line passes


@pytest.mark.case("REL-DOCS-001")
def test_an_injected_fake_option_fails(tmp_path: Path) -> None:
    doc = tmp_path / "doc.md"
    doc.write_text("Run `boundary audit examples/reservation-lab --turbo`.\n", encoding="utf-8")
    _, problems = command_problems([doc], repo=tmp_path)
    assert any("option --turbo" in p for p in problems), problems


@pytest.mark.case("REL-DOCS-001")
def test_help_text_matches_the_cli_reference() -> None:
    reference = json.loads(CLI_REFERENCE.read_text(encoding="utf-8"))["commands"]
    problems: list[str] = []
    for entry in reference:
        path = entry["command"].split()
        _, _, error = resolve(path)
        if error:
            problems.append(f"{entry['command']}: {error}")
            continue
        code, text = help_text(path)
        if code != 0:
            problems.append(f"{entry['command']}: --help exited {code}")
            continue
        problems.extend(
            f"{entry['command']}: synopsis option {option} missing from --help"
            for option in sorted(set(re.findall(r"--[a-z][a-z-]*", entry["synopsis"])))
            if option not in text and (entry["command"], option) not in HIDDEN_UNTIL_REMOTE_READY
        )
    assert problems == [], "\n".join(problems)
    assert len(reference) == 18


@pytest.mark.case("REL-DOCS-001")
def test_the_hidden_http_flag_is_still_hidden() -> None:
    """If `--http` becomes visible, the exception above must be removed (and REMOTE_MODE_READY cited)."""
    _, text = help_text(["mcp", "serve"])
    assert "--http" not in text

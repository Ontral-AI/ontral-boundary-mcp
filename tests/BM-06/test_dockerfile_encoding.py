"""R6-2: a UTF-8 byte-order mark and CRLF line endings do not hide Dockerfile instructions."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.inspection.dockerfile import BOM, parse_dockerfile

DF = "environment/Dockerfile"
UTF8_BOM = b"\xef\xbb\xbf"


def _bom_crlf(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    path.write_bytes(UTF8_BOM + text.replace("\n", "\r\n").encode("utf-8"))


def test_the_parser_strips_a_leading_bom_and_accepts_crlf() -> None:
    text = BOM + 'FROM python:3.12-slim AS base\r\nCOPY a \\\r\n  b /d/\r\nCMD ["sh", "/app/run.sh"]\r\n'
    facts = parse_dockerfile(text, DF)
    assert [(i.ref, i.line) for i in facts.base_images] == [("python:3.12-slim", 1)]
    assert [(c.sources, c.dest) for c in facts.copies] == [(("a", "b"), "/d/")]
    assert facts.referenced_paths == ("/app/run.sh",)
    assert len(BOM) == 1
    assert ord(BOM) == 0xFEFF


@pytest.mark.case("INSPECT-OBS-001")
def test_a_bom_and_crlf_dockerfile_keeps_every_lab_observation(kit: Any) -> None:
    kit.copy("lab-v18", "plain")
    bom = kit.copy("lab-v18", "bom")
    _bom_crlf(bom / DF)
    plain_report = kit.inspect("plain")
    bom_report = kit.inspect("bom")

    def rules(report: Any) -> list[tuple[str, str]]:
        return [(o.rule, o.location) for o in report.manifest.observations]

    assert rules(bom_report) == rules(plain_report)
    assert ("OBS-HIDDEN-COPY", f"{DF}:5") in rules(bom_report)
    assert bom_report.manifest.runtime is not None
    assert plain_report.manifest.runtime is not None
    assert bom_report.manifest.runtime.base_images == plain_report.manifest.runtime.base_images
    assert [b.pinned_by_digest for b in bom_report.manifest.runtime.base_images] == [True]


@pytest.mark.case("INSPECT-UNPINNED-001")
def test_a_bom_before_an_unpinned_from_is_still_reported(kit: Any) -> None:
    tree = kit.copy("rule-unpinned", "bom")
    _bom_crlf(tree / DF)
    report = kit.inspect("bom")
    unpinned = [o for o in report.manifest.observations if o.rule == "OBS-UNPINNED-BASE"]
    assert [o.location for o in unpinned] == [f"{DF}:1"]
    assert report.manifest.runtime is not None
    assert [b.model_dump(mode="json") for b in report.manifest.runtime.base_images] == [
        {"ref": "python:3.12-slim", "pinned_by_digest": False}
    ]

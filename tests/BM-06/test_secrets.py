"""R6-1: credential-looking environment text is masked before it is persisted or returned.

Every credential below is synthetic (made up for this test, shaped to match BM-00's detectors).
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.redaction import REDACTED

GITHUB = "ghp_" + "Synthetic0" * 4
PASSWORD_VALUE = "Synthetic-Pass-0042"  # noqa: S105 - synthetic test value, never a real credential
AWS = "AKIA" + "SYNTHETIC0000000"
SECRETS = (GITHUB, PASSWORD_VALUE, AWS)


def _tree(kit: Any) -> Path:
    tree: Path = kit.copy("lab-v19", "secrets")
    text = (
        "# Task\n\n"
        f"Call the inventory API with token {GITHUB} first.\n"
        f"The admin login is password={PASSWORD_VALUE} (do not share it).\n"
        f"Deploy keys: aws_access_key_id {AWS}\n\n" + "Make retries idempotent.\n" * 20
    )
    (tree / "instruction.md").write_text(text, encoding="utf-8", newline="\n")
    data = tree / "environment" / "data"
    data.mkdir()
    (data / f"{AWS}.txt").write_text("x\n", encoding="utf-8")
    (data / f"token={GITHUB}.cfg").write_text("x\n", encoding="utf-8")
    return tree


def _stored_rows(kit: Any, table: str) -> list[str]:
    db = sqlite3.connect(kit.store.layout.db_path)
    try:
        return [r[0] for r in db.execute(f"SELECT record_json FROM {table}")]  # noqa: S608 - fixed table names
    finally:
        db.close()


@pytest.mark.case("INSPECT-UNTRUSTED-001")
def test_secrets_in_instruction_text_and_file_names_are_masked_everywhere(kit: Any, evidence: Any) -> None:
    _tree(kit)
    report = kit.inspect("secrets", include_files=True, max_items=500)
    returned = report.model_dump_json()
    stored = "\n".join(_stored_rows(kit, "environments"))
    for secret in SECRETS:
        assert secret not in returned, secret
        assert secret not in stored, secret
        assert secret not in report.summary
    assert report.manifest.task is not None
    excerpt = report.manifest.task.instruction_excerpt
    assert excerpt is not None
    assert excerpt.untrusted is True
    assert excerpt.text.count(REDACTED) == 3
    assert "password=" + REDACTED in excerpt.text
    assert report.files is not None
    names = [e.path.text for e in report.files.entries]
    assert f"environment/data/{REDACTED}.txt" in names
    assert f"environment/data/token={REDACTED}.cfg" in names
    assert report.masked_values >= 5
    notes = [u for u in report.manifest.known_unknowns if "credential-looking value(s)" in u]
    assert len(notes) == 1
    assert notes[0] in report.result.known_unknowns
    again = kit.inspect("secrets")
    assert again.manifest_bytes() == report.manifest_bytes(), "masking keeps the manifest deterministic"
    evidence(
        "R6-1-masking.json",
        {"excerpt": excerpt.model_dump(mode="json"), "listed_names": names, "masked_values": report.masked_values},
    )


def test_text_without_credentials_is_left_alone(kit: Any) -> None:
    kit.copy("lab-v19")
    report = kit.inspect("lab-v19", include_files=True)
    assert report.masked_values == 0
    assert REDACTED not in report.model_dump_json()
    assert not any("credential-looking" in u for u in report.manifest.known_unknowns)

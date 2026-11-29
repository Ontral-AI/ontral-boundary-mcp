"""Phase D S5: credential-shaped file paths: stored identity stays exact, display surfaces are masked.

Every credential is synthetic (a GitHub-token-shaped and an AWS-key-ID-shaped file name). BM-06
returns, persists and logs nothing that carries them raw; the BM-02 identity and stat-cache rows
keep the exact names on purpose (identity must find the file; R6-9 is BM-02's), and the
environment ID is computed from those exact names, unchanged.

Errors raised through ``inspect`` that come from BM-01 or BM-04 (an unknown path, a directory no
adapter recognises) are masked as a whole before they leave BM-06.
"""

from __future__ import annotations

import logging
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

GITHUB = "ghp_" + "Synthetic0" * 4
AWS = "AKIA" + "SYNTHETIC0000000"
SECRETS = (GITHUB, AWS)


def _rows(kit: Any, table: str) -> list[str]:
    db = sqlite3.connect(kit.store.layout.db_path)
    try:
        return [" ".join(str(c) for c in row) for row in db.execute(f"SELECT * FROM {table}")]  # noqa: S608
    finally:
        db.close()


def _plant(kit: Any) -> Path:
    tree: Path = kit.copy("lab-v18", "lab")
    (tree / "environment" / "app").mkdir(parents=True, exist_ok=True)
    (tree / "environment" / "app" / f"{AWS}.txt").write_text("x\n", encoding="utf-8")
    (tree / "environment" / GITHUB).mkdir()
    (tree / "environment" / GITHUB / "data.txt").write_text("y\n", encoding="utf-8")
    (tree / "tests" / f"{GITHUB}.json").write_text("{}\n", encoding="utf-8")
    return tree


def test_credential_shaped_names_never_leave_bm06_raw(kit: Any, caplog: pytest.LogCaptureFixture) -> None:
    _plant(kit)
    with caplog.at_level(logging.DEBUG, logger="ontral_boundary.inspection"):
        first = kit.inspect("lab", include_files=True, max_items=500)
        second = kit.inspect("lab", include_files=True, max_items=500)
    assert first.files is not None
    assert first.files.total >= 3, "precondition: the planted files are listed"
    assert second.stats.cache_hits > 0, "precondition: the second inspection is served from the stat cache"
    surfaces = {
        "result": first.result.model_dump_json(),
        "report (manifest, listing, Dockerfile facts, stats)": first.model_dump_json(),
        "summary": first.summary,
        "manifest bytes": first.manifest_bytes().decode("utf-8"),
        "stat-cache inspection": second.model_dump_json(),
        "stored manifest rows": "\n".join(_rows(kit, "environments")),
        "BM-06 log records": "\n".join(
            r.getMessage() for r in caplog.records if r.name.startswith("ontral_boundary.inspection")
        ),
    }
    for name, text in surfaces.items():
        for secret in SECRETS:
            assert secret not in text, f"{name}: {secret[:6]}..."
    assert first.result.environment_id == second.result.environment_id


def test_stored_identity_keeps_the_exact_names(kit: Any) -> None:
    """Internal identity is unchanged: BM-02's rows hold the exact path (never masked)."""
    _plant(kit)
    report = kit.inspect("lab")
    stat_cache = "\n".join(_rows(kit, "stat_cache"))
    for rel in (f"environment/app/{AWS}.txt", f"environment/{GITHUB}/data.txt", f"tests/{GITHUB}.json"):
        assert rel in stat_cache, rel
    assert report.result.environment_id.startswith("env_")


def test_errors_raised_through_inspect_are_masked(kit: Any) -> None:
    _plant(kit)
    not_a_task = kit.copy("lab-v19", f"nt-{AWS}")
    (not_a_task / "task.toml").unlink()
    with pytest.raises(BoundaryError) as unknown_dir:
        kit.inspect(f"nt-{AWS}")
    assert unknown_dir.value.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
    with pytest.raises(BoundaryError) as missing:
        kit.inspect(f"lab/environment/{GITHUB}/missing")
    assert missing.value.code is ErrorCode.NOT_FOUND
    for error in (unknown_dir.value, missing.value):
        for secret in SECRETS:
            assert secret not in error.message
            assert secret not in error.detail
        assert "[REDACTED]" in error.message, "the error still says where, masked"
    with pytest.raises(BoundaryError) as plain:
        kit.inspect("lab/environment/no-such-dir")
    assert "lab/environment/no-such-dir" in plain.value.message, "control: an ordinary path is shown as is"

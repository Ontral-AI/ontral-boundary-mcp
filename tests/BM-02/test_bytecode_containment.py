"""Phase D S6: every Python child the BM-02 tests launch keeps its bytecode where the parent does.

``python -I`` ignores ``PYTHONPYCACHEPREFIX``, so an isolated child without ``-X pycache_prefix``
writes stdlib ``.pyc`` files into the shared interpreter outside the project (Phase C finding,
P4 section 7). The BM-02 children (``run_helper``, the STORE-CONCUR-001 writers and the
STORE-CRASH-001 owner) are all built from ``conftest.python_child_args``.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

SUITE = Path(__file__).resolve().parent
# Any attribute access ending in "executable" (the interpreter path, its _base_ variant, via __import__).
# Assembled so that this line does not match itself.
LAUNCH_PATTERN = re.compile(r"\.\w*" + "executable" + r"\b")


def _child_settings(kit: Any) -> dict[str, Any]:
    done = kit.run_helper("bytecode.py", timeout=60)
    assert done.returncode == 0, done.stderr[-2000:]
    settings: dict[str, Any] = json.loads(done.stdout)
    assert settings["isolated"] is True, "the child really runs isolated (-I)"
    return settings


def test_an_isolated_child_reports_the_parents_pycache_prefix(kit: Any) -> None:
    child = _child_settings(kit)
    assert child["pycache_prefix"] == sys.pycache_prefix
    assert child["dont_write_bytecode"] == sys.dont_write_bytecode


def test_the_prefix_is_derived_from_the_parent_not_hard_coded(
    kit: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With a different parent prefix (and bytecode writing off) the child follows the parent."""
    prefix = str(tmp_path / "pycache-elsewhere")
    monkeypatch.setattr(sys, "pycache_prefix", prefix)
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    child = _child_settings(kit)
    assert child["pycache_prefix"] == prefix
    assert child["dont_write_bytecode"] is True


def test_no_bm02_test_starts_python_except_through_the_helper() -> None:
    offenders = []
    for path in sorted(SUITE.rglob("*.py")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if LAUNCH_PATTERN.search(line) and not (path.name == "conftest.py" and "args = [" in line):
                offenders.append(f"{path.relative_to(SUITE).as_posix()}:{number}")
    assert offenders == [], f"start Python children through python_child_args(): {offenders}"

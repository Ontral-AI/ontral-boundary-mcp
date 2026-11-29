"""Fixture trees are untrusted data: pytest never collects or imports anything under them.

This holds for ``pytest tests/BM-04`` and for the whole repository suite run from the repository
root (``pytest tests``), because ``tests/BM-04/conftest.py`` sets ``collect_ignore``. The check
runs inside the same session as everything else, so it sees exactly what that session collected
and imported.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

FIXTURES = (Path(__file__).parent / "fixtures").resolve()
FORBIDDEN_NAMES = ("conftest.py", "pytest.ini", "tox.ini", "setup.cfg")
FORBIDDEN_PATTERNS = ("test_*.py", "*_test.py")


def _under_fixtures(path: str | Path | None) -> bool:
    if not path:
        return False
    try:
        return Path(path).resolve().is_relative_to(FIXTURES)
    except (OSError, ValueError):
        return False


def test_no_collected_item_lies_under_the_fixtures(request: pytest.FixtureRequest) -> None:
    items = request.session.items
    assert items, "the session collected something"
    offending = [item.nodeid for item in items if _under_fixtures(getattr(item, "path", None))]
    assert offending == [], offending


def test_no_imported_module_comes_from_the_fixtures() -> None:
    offending = [
        name for name, module in list(sys.modules.items()) if _under_fixtures(getattr(module, "__file__", None))
    ]
    assert offending == [], offending


def test_no_fixture_file_is_one_pytest_would_load(hfx: Any) -> None:
    found = [p for name in FORBIDDEN_NAMES for p in FIXTURES.rglob(name)]
    found += [p for pattern in FORBIDDEN_PATTERNS for p in FIXTURES.rglob(pattern)]
    assert found == [], found
    for pyproject in FIXTURES.rglob("pyproject.toml"):
        assert "[tool.pytest" not in pyproject.read_text(encoding="utf-8"), pyproject


CANARY = (
    "import os, pathlib\n"
    "pathlib.Path(os.environ['BM04_CANARY_DIR'], __name__.replace('/', '_') + '.imported').write_text('x')\n"
)


def test_collect_ignore_holds_for_the_whole_suite_from_the_repository_root(tmp_path: Path) -> None:
    """Plant importable canaries under fixtures/ and collect the whole suite from the root.

    The canaries write a marker when imported. They are a ``conftest.py``, a ``test_*.py`` and a
    ``*_test.py`` file. None may be imported or collected. Passing a fixture path explicitly
    would import them, because pytest's ``collect_ignore`` does not apply to explicit arguments;
    ``PROVENANCE.md`` says never to do that.
    """
    repo = Path(__file__).resolve().parents[2]
    canary_dir = FIXTURES / "zz-collect-canary"
    markers = tmp_path / "markers"
    markers.mkdir()
    canary_dir.mkdir()
    try:
        (canary_dir / "conftest.py").write_text(CANARY, encoding="utf-8")
        (canary_dir / "test_canary_b2.py").write_text(
            CANARY + "def test_canary() -> None:\n    pass\n", encoding="utf-8"
        )
        (canary_dir / "canary_b2_test.py").write_text(
            CANARY + "def test_canary() -> None:\n    pass\n", encoding="utf-8"
        )
        run = subprocess.run(
            [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", "tests"],
            cwd=repo,
            env={**os.environ, "BM04_CANARY_DIR": str(markers)},
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        imported_by_root_run = sorted(m.name for m in markers.iterdir())
        control = subprocess.run(  # positive control: an explicit path does import the canaries
            [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", str(canary_dir)],
            cwd=repo,
            env={**os.environ, "BM04_CANARY_DIR": str(markers)},
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
    finally:
        shutil.rmtree(canary_dir)
    assert run.returncode == 0, run.stdout[-3000:] + run.stderr[-3000:]
    assert "tests/BM-04/test_collection_guard.py" in run.stdout, "the whole suite was collected"
    assert "zz-collect-canary" not in run.stdout
    assert imported_by_root_run == [], "no canary was imported by the root run"
    assert list(markers.iterdir()), ("the canaries do fire when named explicitly", control.stdout[-2000:])

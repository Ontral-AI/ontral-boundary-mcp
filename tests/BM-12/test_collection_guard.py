"""Fixture trees are untrusted data: pytest never collects or imports anything under them.

``tests/BM-12/conftest.py`` sets ``collect_ignore`` and ``collect_ignore_glob`` for ``fixtures/``.
The in-session checks see exactly what this session collected and imported. The canary test plants
importable files (a ``conftest.py``, a ``test_*.py`` and a ``*_test.py``) below ``fixtures/`` and
collects from the repository root and from ``tests/BM-12``: neither may import them. A positive
control names the canary directory explicitly, which does import them, so the markers prove the
canaries would have fired. The collecting children inherit ``os.environ`` (``PYTHONPYCACHEPREFIX``
included) and are not isolated, so their bytecode stays beneath ROOT.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

FIXTURES = (Path(__file__).parent / "fixtures").resolve()
FORBIDDEN_NAMES = ("conftest.py", "pytest.ini", "tox.ini", "setup.cfg", "pyproject.toml", "__init__.py")
FORBIDDEN_PATTERNS = ("test_*.py", "*_test.py", "*.py")
CANARY = (
    "import os, pathlib\n"
    "pathlib.Path(os.environ['BM12_CANARY_DIR'], __name__.replace('/', '_') + '.imported').write_text('x')\n"
)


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
    offending = [n for n, m in list(sys.modules.items()) if _under_fixtures(getattr(m, "__file__", None))]
    assert offending == [], offending


def test_the_fixtures_hold_no_python_or_pytest_configuration() -> None:
    found = [p for name in FORBIDDEN_NAMES for p in FIXTURES.rglob(name)]
    found += [p for pattern in FORBIDDEN_PATTERNS for p in FIXTURES.rglob(pattern)]
    assert found == [], found


def _collect(repo: Path, target: str, markers: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", target],
        cwd=repo,
        env={**os.environ, "BM12_CANARY_DIR": str(markers)},
        capture_output=True,
        text=True,
        timeout=280,
        check=False,
    )


def test_collect_ignore_holds_from_the_repository_root_and_the_module_directory(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[2]
    canary_dir = FIXTURES / "zz-collect-canary"
    markers = tmp_path / "markers"
    markers.mkdir()
    canary_dir.mkdir()
    try:
        (canary_dir / "conftest.py").write_text(CANARY, encoding="utf-8")
        body = CANARY + "def test_canary() -> None:\n    pass\n"
        (canary_dir / "test_canary_b2.py").write_text(body, encoding="utf-8")
        (canary_dir / "canary_b2_test.py").write_text(body, encoding="utf-8")
        from_root = _collect(repo, "tests", markers)
        from_module = _collect(repo, "tests/BM-12", markers)
        imported_by_runs = sorted(m.name for m in markers.iterdir())
        control = _collect(repo, str(canary_dir), markers)  # an explicit path does import them
    finally:
        shutil.rmtree(canary_dir)
    for run in (from_root, from_module):
        assert run.returncode == 0, run.stdout[-3000:] + run.stderr[-3000:]
        assert "tests/BM-12/test_collection_guard.py" in run.stdout.replace("\\", "/")
        assert "zz-collect-canary" not in run.stdout
    assert "tests/BM-06/" in from_root.stdout.replace("\\", "/"), "the root run collected the whole suite"
    assert imported_by_runs == [], "no canary was imported by either run"
    assert list(markers.iterdir()), ("the canaries do fire when named explicitly", control.stdout[-2000:])

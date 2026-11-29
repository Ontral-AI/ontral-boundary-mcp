"""pytest never collects or imports the Harbor test files under ``examples/`` and ``benchmarks/``.

The lab and the benchmark environments contain Harbor ``tests/test_*.py`` files, which are
untrusted environment code. ``pyproject.toml`` sets ``testpaths = ["tests"]``, so a run from the
repository root never looks there. This module proves it: inside this session, and with planted
canaries that write a marker if imported, collected from the root with no arguments and with
``tests`` and ``tests/BM-17``. A positive control, on a copy of the canary under ``tmp_path``, shows
the canaries do fire when named explicitly. No path under ``examples/`` or ``benchmarks/`` is ever
passed to pytest.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from bm17_support import EXAMPLES, REPO

UNTRUSTED = (EXAMPLES.resolve(), (REPO / "benchmarks").resolve())
CANARY = (
    "import os, pathlib\n"
    "pathlib.Path(os.environ['BM17_CANARY_DIR'], __name__.replace('/', '_').replace('.', '_') + '.imported')"
    ".write_text('x')\n"
)


def _untrusted(path: str | Path | None) -> bool:
    if not path:
        return False
    try:
        resolved = Path(path).resolve()
    except (OSError, ValueError):
        return False
    return any(resolved.is_relative_to(root) for root in UNTRUSTED)


def test_no_collected_item_or_imported_module_comes_from_examples_or_benchmarks(request: pytest.FixtureRequest) -> None:
    items = request.session.items
    assert items, "the session collected something"
    assert [item.nodeid for item in items if _untrusted(getattr(item, "path", None))] == []
    assert [name for name, module in list(sys.modules.items()) if _untrusted(getattr(module, "__file__", None))] == []


def _collect(args: list[str], markers: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", *args],
        cwd=REPO,
        env={**os.environ, "BM17_CANARY_DIR": str(markers)},
        capture_output=True,
        text=True,
        timeout=280,
        check=False,
    )


def test_planted_canaries_are_never_collected_from_the_root(tmp_path: Path) -> None:
    markers = tmp_path / "markers"
    markers.mkdir()
    planted = [EXAMPLES / "zz-collect-canary-b3", REPO / "benchmarks" / "zz-collect-canary-b3"]
    try:
        for root in planted:
            (root / "tests").mkdir(parents=True)
            (root / "conftest.py").write_text(CANARY, encoding="utf-8")
            (root / "tests" / "test_canary_b3.py").write_text(
                CANARY + "def test_canary() -> None:\n    pass\n", "utf-8"
            )
            (root / "tests" / "canary_b3_test.py").write_text(
                CANARY + "def test_canary() -> None:\n    pass\n", "utf-8"
            )
        runs = {
            name: _collect(args, markers)
            for name, args in {"root": [], "tests": ["tests"], "bm17": ["tests/BM-17"]}.items()
        }
        imported = sorted(m.name for m in markers.iterdir())
        # Positive control on a copy outside the repository: nothing under examples/ is named explicitly.
        control_root = tmp_path / "control-canary"
        shutil.copytree(planted[0], control_root)
        control = _collect([str(control_root / "tests")], markers)
    finally:
        for root in planted:
            shutil.rmtree(root, ignore_errors=True)
    for name, run in runs.items():
        assert run.returncode == 0, (name, run.stdout[-2000:], run.stderr[-2000:])
        assert "tests/BM-17/test_collection_guard.py" in run.stdout, name
        assert "zz-collect-canary-b3" not in run.stdout, name
        assert "examples/" not in run.stdout, name
        assert "benchmarks/" not in run.stdout, name
    assert "tests/BM-04/" in runs["root"].stdout, "the root run collected the whole suite"
    assert imported == [], "no canary was imported by any run"
    assert list(markers.iterdir()), ("the canaries fire when named explicitly", control.stdout[-1500:])
    assert not any(root.exists() for root in planted)

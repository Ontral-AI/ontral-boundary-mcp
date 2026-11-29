"""The BM-03 fixtures are data: pytest never imports or collects anything under ``tests/BM-03/fixtures``.

Canaries that write a marker file when imported are planted under the fixtures for the duration
of the test: a ``conftest.py``, a ``test_*.py`` and a ``*_test.py``. Collecting the suite from the
repository root, and the BM-03 suite on its own, must import none of them. A positive control
proves the canaries do work: collecting the canary directory by explicit path imports them
(``collect_ignore`` does not apply to explicit arguments, so never pass a fixture path).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures"
REPO = Path(__file__).resolve().parents[2]
CANARY = (
    "import os\nimport pathlib\n\n"
    "pathlib.Path(os.environ['BM03_CANARY_DIR'], __name__.replace('/', '_') + '.imported').write_text('x')\n"
)
FORBIDDEN = ("conftest.py", "test_*.py", "*_test.py")


def _collect(target: str, markers: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", target],
        cwd=REPO,
        env={**os.environ, "BM03_CANARY_DIR": str(markers)},
        capture_output=True,
        text=True,
        timeout=240,
        check=False,
    )


def test_no_committed_fixture_file_is_one_pytest_would_load() -> None:
    found = [p for pattern in FORBIDDEN for p in FIXTURES.rglob(pattern)]
    assert found == [], found


def test_collection_from_the_root_and_the_suite_imports_no_fixture(tmp_path: Path) -> None:
    canaries = FIXTURES / "zz-collect-canary"
    markers = tmp_path / "markers"
    markers.mkdir()
    canaries.mkdir()
    try:
        (canaries / "conftest.py").write_text(CANARY, encoding="utf-8")
        body = CANARY + "\n\ndef test_canary() -> None:\n    pass\n"
        (canaries / "test_canary_b1.py").write_text(body, encoding="utf-8")
        (canaries / "canary_b1_test.py").write_text(body, encoding="utf-8")
        suite = _collect("tests/BM-03", markers)
        assert suite.returncode == 0, suite.stdout[-2000:] + suite.stderr[-2000:]
        assert sorted(m.name for m in markers.iterdir()) == []
        assert "zz-collect-canary" not in suite.stdout
        assert "test_parse.py" in suite.stdout, "positive control: the suite itself is collected"
        whole = _collect("tests", markers)
        assert whole.returncode == 0, whole.stdout[-2000:] + whole.stderr[-2000:]
        assert sorted(m.name for m in markers.iterdir()) == []
        assert "zz-collect-canary" not in whole.stdout
        _collect(str(canaries.relative_to(REPO)), markers)
        assert sorted(m.name for m in markers.iterdir()), "positive control: an explicit path imports the canaries"
    finally:
        shutil.rmtree(canaries, ignore_errors=True)
    assert not canaries.exists()

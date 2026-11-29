"""Phase D S6: every Python child the BM-00 tests start keeps its bytecode where the parent does.

The children (schema-drift and prompt tools, the evidence-profile pytest run, the ownership tool,
the fake and import probes, the toolchain copy check and the M3 timing child) all start from
``bm00_children.child_python``. The M3 timing child's code, CPU-time bounds and pinning are
unchanged; only its argv gained the parent's ``-X pycache_prefix``.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from bm00_children import child_python

SUITE = Path(__file__).resolve().parent
# Any attribute access ending in "executable" (the interpreter path, its _base_ variant, via __import__).
# Assembled so that this line does not match itself.
LAUNCH_PATTERN = re.compile(r"\.\w*" + "executable" + r"\b")
PROBE = (
    "import json, sys\n"
    "print(json.dumps({'pycache_prefix': sys.pycache_prefix, 'dont_write_bytecode': sys.dont_write_bytecode,"
    " 'isolated': bool(sys.flags.isolated)}))"
)


def _child(*flags: str) -> dict[str, Any]:
    done = subprocess.run([*child_python(*flags), "-c", PROBE], capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    settings: dict[str, Any] = json.loads(done.stdout)
    return settings


@pytest.mark.parametrize("flags", [("-I",), ()], ids=["isolated", "inherits-environment"])
def test_a_child_reports_the_parents_pycache_prefix(flags: tuple[str, ...]) -> None:
    child = _child(*flags)
    assert child["isolated"] is ("-I" in flags)
    assert child["pycache_prefix"] == sys.pycache_prefix
    assert child["dont_write_bytecode"] == sys.dont_write_bytecode


def test_the_prefix_follows_the_parent_and_is_not_hard_coded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    prefix = str(tmp_path / "pycache-elsewhere")
    monkeypatch.setattr(sys, "pycache_prefix", prefix)
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    child = _child("-I")
    assert child["pycache_prefix"] == prefix
    assert child["dont_write_bytecode"] is True


def test_no_bm00_test_starts_python_except_through_child_python() -> None:
    offenders = [
        f"{path.name}:{number}"
        for path in sorted(SUITE.glob("*.py"))
        if path.name != "bm00_children.py"
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
        if LAUNCH_PATTERN.search(line)
    ]
    assert offenders == [], f"start Python children through child_python(): {offenders}"

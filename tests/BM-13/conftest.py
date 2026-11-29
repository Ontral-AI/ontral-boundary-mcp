"""BM-13 test configuration: makes the ``bm13_*`` helper modules importable under ``--import-mode=importlib``."""

from __future__ import annotations

import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from bm13_lab import Lab  # noqa: E402 - after the path insert above


@pytest.fixture
def lab(tmp_path: Path) -> Iterator[Lab]:
    """A fresh lab: approved root, store and key home below ``tmp_path``; closed afterwards."""
    kit = Lab(tmp_path)
    try:
        yield kit
    finally:
        kit.close()

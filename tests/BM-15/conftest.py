"""BM-15 unit and fixture tests: helper imports and the ``layout`` fixture (no Docker, no network)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:  # bm15_* helpers under --import-mode=importlib
    sys.path.insert(0, str(HERE))

from bm15_env import Layout, make_layout  # noqa: E402


@pytest.fixture
def layout(tmp_path: Path) -> Layout:
    """Sibling root/state/config directories with Reservation Lab v18 copied into the root as ``lab``."""
    return make_layout(tmp_path)

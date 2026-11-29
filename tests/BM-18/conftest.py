"""BM-18 tests: make the ``bm18_*`` helpers importable under ``--import-mode=importlib``."""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:  # bm18_* helpers under --import-mode=importlib
    sys.path.insert(0, str(HERE))

"""Shared fixtures for the BM-17 tests.

Everything under ``examples/`` and ``benchmarks/`` is untrusted environment code. These tests read
it as text (``tomllib``, ``json``, ``yaml.safe_load``, ``ast.parse``) or through BM-04's static
adapter, BM-06's inspection and BM-03's validation; nothing there is imported or built. Two
exceptions to "never executed", both Boundary-owned scripts run from copies under ``tmp_path``:
the lab's own R3 oracle (``test_oracle_r3.py``, OCR-BM09-5), a byte copy run as a subprocess
(``python -I``, a temporary working directory, a 60 s timeout, an environment of
``BOUNDARY_RUN_ID`` only) against synthetic SQLite files; and the ``ambiguous-no-oracle`` grader
(``test_no_oracle_grader.py``, BM17C2), a copy with its ``/app/`` and ``/logs/verifier`` roots moved
under ``tmp_path``, run by bash (60 s timeout) on synthetic notes. Neither opens a socket.
``tests/BM-17/`` itself holds no fixture files; modified copies are made under ``tmp_path``.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from bm17_support import EvidenceWriter  # noqa: E402 - needs the path set above


@pytest.fixture
def evidence(evidence_dir: Path | None) -> EvidenceWriter:
    """Write ``data`` as JSON to ``<evidence-dir>/BM-17/<name>.json`` when an evidence dir is set."""

    def write(name: str, data: Any) -> None:
        if evidence_dir is None:
            return
        out = evidence_dir / "BM-17" / f"{name}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(data, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8", newline="\n")

    return write

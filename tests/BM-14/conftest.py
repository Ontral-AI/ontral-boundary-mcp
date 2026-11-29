"""Shared fixtures for BM-14: scenario harnesses over in-process and stdio transports, evidence files.

Every acceptance case is a FIXTURE case: it runs against BM-00's ``FakeEngine`` (or a test double
built on it), never a real engine, Docker or MCP host. ``transport`` parametrizes a test over the
in-process JSON-RPC transport (``memory``) and a real stdio subprocess (``stdio``).
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from bm14_harness import TRANSPORTS, Harness  # noqa: E402

EvidenceWriter = Callable[[str, Any], None]
HarnessFactory = Callable[..., Harness]


@pytest.fixture
def write_evidence(evidence_dir: Path | None) -> EvidenceWriter:
    """Write a JSON (or text) artifact under ``--evidence-dir``/BM-14; a no-op without it."""

    def _write(name: str, data: Any) -> None:
        if evidence_dir is None:
            return
        target = evidence_dir / "BM-14" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        text = data if isinstance(data, str) else json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True)
        target.write_text(text + ("" if text.endswith("\n") else "\n"), encoding="utf-8", newline="\n")

    return _write


@pytest.fixture(params=TRANSPORTS)
def transport(request: pytest.FixtureRequest) -> str:
    """``memory`` (in-process JSON-RPC) and ``stdio`` (real subprocess)."""
    value: str = request.param
    return value


@pytest.fixture
def make_harness(tmp_path: Path) -> HarnessFactory:
    """``make_harness(transport, **scenario)`` builds a harness in a fresh directory under ``tmp_path``."""
    counter = {"n": 0}

    def _make(transport: str, **scenario: Any) -> Harness:
        counter["n"] += 1
        return Harness(tmp_path / f"h{counter['n']}", transport, scenario)

    return _make

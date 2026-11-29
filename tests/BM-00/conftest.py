"""Shared fixtures for BM-00 contract tests."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

BM00_DIR = Path(__file__).resolve().parent
if str(BM00_DIR) not in sys.path:  # for ``bm00_children`` under --import-mode=importlib (as BM-14 does)
    sys.path.insert(0, str(BM00_DIR))
REPO_ROOT = BM00_DIR.parents[1]
GOLDEN_DIR = BM00_DIR / "golden"
EXAMPLES_DIR = BM00_DIR / "examples"
SCHEMAS_DIR = REPO_ROOT / "schemas"
PACK_DIR = REPO_ROOT / "docs" / "pack"

EvidenceWriter = Callable[[str, Any], None]


@pytest.fixture
def write_evidence(evidence_dir: Path | None) -> EvidenceWriter:
    """Write a JSON (or text) artifact under ``--evidence-dir``; a no-op when it is not set."""

    def _write(name: str, data: Any) -> None:
        if evidence_dir is None:
            return
        target = evidence_dir / name
        target.parent.mkdir(parents=True, exist_ok=True)
        text = data if isinstance(data, str) else json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False)
        target.write_text(text + ("" if text.endswith("\n") else "\n"), encoding="utf-8", newline="\n")

    return _write


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT

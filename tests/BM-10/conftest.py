"""Shared BM-10 fixtures: helper import path, the DOCKER guard and an evidence writer.

* ``bm10_*`` helpers are imported from this directory (``--import-mode=importlib``).
* DOCKER-marked BM-10 tests are skipped at collection *and* setup unless BM-05's authorization
  guard (``tests/BM-05/bm05_guard.py``: ``BOUNDARY_BM05_DOCKER_AUTHORIZED=1`` plus a resolved,
  non-shell docker executable) allows them, exactly as ``tests/BM-08/conftest.py`` does. No new
  authorization switch is introduced.
"""

from __future__ import annotations

import importlib
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
BM05 = HERE.parent / "BM-05"
if str(BM05) not in sys.path:  # BM-05's DOCKER guard and engine helpers (read, never edited)
    sys.path.append(str(BM05))

docker_authorisation: Callable[[], str | None] = importlib.import_module("bm05_guard").docker_authorisation

EvidenceWriter = Callable[[str, Any], None]


def _is_bm10_docker_item(item: pytest.Item) -> bool:
    return item.get_closest_marker("docker") is not None and Path(str(item.path)).resolve().is_relative_to(HERE)


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Skip every docker-marked BM-10 test first among its marks unless BM-05's guard authorizes it."""
    docker_items = [item for item in items if _is_bm10_docker_item(item)]
    reason = docker_authorisation() if docker_items else None
    if reason is None:
        return
    for item in docker_items:
        item.add_marker(pytest.mark.skip(reason=reason), append=False)


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item: pytest.Item) -> None:
    if _is_bm10_docker_item(item):
        reason = docker_authorisation()
        if reason is not None:
            pytest.skip(reason)


@pytest.fixture
def write_evidence(evidence_dir: Path | None) -> EvidenceWriter:
    """Write a JSON evidence file under ``<evidence-dir>/BM-10/`` (no-op without ``--evidence-dir``)."""

    def write(name: str, data: Any) -> None:
        if evidence_dir is None:
            return
        target = evidence_dir / "BM-10" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(data, indent=2, sort_keys=True, default=str, ensure_ascii=True)
        target.write_text(text + "\n", encoding="utf-8", newline="\n")

    return write

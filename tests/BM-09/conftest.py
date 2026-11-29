"""BM-09 test configuration: helper imports, evidence writer and the DOCKER authorization guard.

Docker-marked BM-09 tests run only when BM-05's guard authorizes them
(``BOUNDARY_BM05_DOCKER_AUTHORIZED=1`` and a resolved non-shell docker executable), exactly as
BM-08 applies it; otherwise they are skipped with BM-05's NOT_RUN reason. No new switch exists.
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
if str(HERE) not in sys.path:  # bm09_* helpers under --import-mode=importlib
    sys.path.insert(0, str(HERE))
BM05 = HERE.parent / "BM-05"
if str(BM05) not in sys.path:  # BM-05's DOCKER authorization guard (read, never edited)
    sys.path.append(str(BM05))

docker_authorisation: Callable[[], str | None] = importlib.import_module("bm05_guard").docker_authorisation

EvidenceWriter = Callable[[str, Any], None]


def _is_bm09_docker_item(item: pytest.Item) -> bool:
    return item.get_closest_marker("docker") is not None and Path(str(item.path)).resolve().is_relative_to(HERE)


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Skip every docker-marked BM-09 test first among its marks unless BM-05's guard authorizes it."""
    docker_items = [item for item in items if _is_bm09_docker_item(item)]
    reason = docker_authorisation() if docker_items else None
    if reason is None:
        return
    for item in docker_items:
        item.add_marker(pytest.mark.skip(reason=reason), append=False)


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item: pytest.Item) -> None:
    if _is_bm09_docker_item(item):
        reason = docker_authorisation()
        if reason is not None:
            pytest.skip(reason)


@pytest.fixture
def write_evidence(evidence_dir: Path | None) -> EvidenceWriter:
    """Write a named evidence artifact under ``<evidence-dir>/BM-09/`` (no-op without the option)."""

    def _write(name: str, data: Any) -> None:
        if evidence_dir is None:
            return
        target = evidence_dir / "BM-09" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        text = data if isinstance(data, str) else json.dumps(data, indent=2, sort_keys=True, default=str)
        target.write_text(text + ("" if text.endswith("\n") else "\n"), encoding="utf-8", newline="\n")

    return _write

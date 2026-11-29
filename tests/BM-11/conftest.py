"""BM-11 test configuration: helper imports and the BM-05 DOCKER authorization guard.

* ``bm11_*`` helper modules next to the tests are importable under ``--import-mode=importlib``.
* DOCKER-marked BM-11 tests are skipped at collection *and* setup unless BM-05's authorization
  guard (``tests/BM-05/bm05_guard.py``: ``BOUNDARY_BM05_DOCKER_AUTHORIZED=1`` plus a resolved,
  non-shell docker executable) allows them, exactly as ``tests/BM-08/conftest.py`` does, so no new
  authorization switch exists and the hosted Linux DOCKER job (which sets that switch) runs them.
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
if str(HERE) not in sys.path:  # bm11_* helpers under --import-mode=importlib
    sys.path.insert(0, str(HERE))
BM05 = HERE.parent / "BM-05"
if str(BM05) not in sys.path:  # the BM-05 DOCKER authorization guard (read, never edited)
    sys.path.append(str(BM05))

docker_authorisation: Callable[[], str | None] = importlib.import_module("bm05_guard").docker_authorisation

EvidenceWriter = Callable[[str, Any], None]


def _is_bm11_docker_item(item: pytest.Item) -> bool:
    return item.get_closest_marker("docker") is not None and Path(str(item.path)).resolve().is_relative_to(HERE)


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Skip every docker-marked BM-11 test first among its marks unless BM-05's guard authorizes it."""
    docker_items = [item for item in items if _is_bm11_docker_item(item)]
    reason = docker_authorisation() if docker_items else None
    if reason is None:
        return
    for item in docker_items:
        item.add_marker(pytest.mark.skip(reason=reason), append=False)


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item: pytest.Item) -> None:
    """Re-check the guard at setup, so a docker test never runs without authorization."""
    if _is_bm11_docker_item(item):
        reason = docker_authorisation()
        if reason is not None:
            pytest.skip(reason)


@pytest.fixture
def write_evidence(evidence_dir: Path | None, tmp_path: Path) -> EvidenceWriter:
    """Write a JSON (or text) evidence artifact under ``--evidence-dir`` (and always under ``tmp_path``)."""

    def write(name: str, data: Any) -> None:
        text = data if isinstance(data, str) else json.dumps(data, indent=2, sort_keys=True, default=str)
        targets = [tmp_path / "evidence"]
        if evidence_dir is not None:
            targets.append(evidence_dir)
        for target in targets:
            target.mkdir(parents=True, exist_ok=True)
            (target / f"BM-11_{name}").write_text(text, encoding="utf-8", newline="\n")

    return write

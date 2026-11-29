"""System tests: helper imports, the BM-05 DOCKER authorization guard and shared DOCKER audits.

Docker-marked tests here run only when BM-05's guard authorizes them
(``BOUNDARY_BM05_DOCKER_AUTHORIZED=1`` and a resolved non-shell docker executable), exactly as BM-08
and BM-09 apply it; otherwise they are skipped with BM-05's NOT_RUN reason. No new switch exists.

The flagship standard audits are expensive (the standard budget is 40 executions), so each lab
version is audited once per session (:func:`lab_audits`) and DEMO-001, AUDIT-REWARD-001, DEMO-002 and
the BM-17 lab cases assert on those same runs.
"""

from __future__ import annotations

import importlib
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
for helper_dir in (HERE, HERE.parent / "BM-15"):
    if str(helper_dir) not in sys.path:  # bm15_* helpers under --import-mode=importlib
        sys.path.insert(0, str(helper_dir))
BM05 = HERE.parent / "BM-05"
if str(BM05) not in sys.path:  # BM-05's DOCKER authorization guard (read, never edited)
    sys.path.append(str(BM05))

docker_authorisation: Callable[[], str | None] = importlib.import_module("bm05_guard").docker_authorisation


def _is_system_docker_item(item: pytest.Item) -> bool:
    return item.get_closest_marker("docker") is not None and Path(str(item.path)).resolve().is_relative_to(HERE)


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Skip every docker-marked system test first among its marks unless BM-05's guard authorizes it."""
    docker_items = [item for item in items if _is_system_docker_item(item)]
    reason = docker_authorisation() if docker_items else None
    if reason is None:
        return
    for item in docker_items:
        item.add_marker(pytest.mark.skip(reason=reason), append=False)


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item: pytest.Item) -> None:
    if _is_system_docker_item(item):
        reason = docker_authorisation()
        if reason is not None:
            pytest.skip(reason)


@pytest.fixture(scope="session")
def lab_audits(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Any]:
    """The shared DOCKER lab audits (built lazily: only a test that asks for a version runs it)."""
    from bm15_system import LabAudits

    audits = LabAudits(tmp_path_factory.mktemp("bm15-lab"))
    try:
        yield audits
    finally:
        audits.close()

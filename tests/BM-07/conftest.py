"""Shared fixtures for BM-07. No test here starts ``docker`` unless the owner authorised it.

* Unit and fixture tests use the in-process fakes of :mod:`bm07_fakes` and BM-04's real
  ``HarborReward``. A fake proves only BM-07's side of the seam.
* DOCKER-profile tests carry ``@pytest.mark.docker`` and the BM-05-style owner guard
  (:func:`bm07_guard.docker_authorisation`), applied before any fixture is set up: at collection
  it puts a ``skip`` mark first on every docker-marked BM-07 item, and ``pytest_runtest_setup``
  (``tryfirst``) checks again. Without ``BOUNDARY_BM07_DOCKER_AUTHORIZED=1`` they are NOT_RUN.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:  # for ``bm07_*`` helpers under --import-mode=importlib
    sys.path.insert(0, str(HERE))

from bm07_guard import docker_authorisation  # noqa: E402

collect_ignore = ["fixtures"]

EvidenceWriter = Callable[[str, Any], None]


def _is_bm07_docker_item(item: pytest.Item) -> bool:
    return item.get_closest_marker("docker") is not None and Path(str(item.path)).resolve().is_relative_to(HERE)


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Mark every docker-marked BM-07 test skipped, first among its marks, unless authorised."""
    docker_items = [item for item in items if _is_bm07_docker_item(item)]
    reason = docker_authorisation() if docker_items else None
    if reason is None:
        return
    for item in docker_items:
        item.add_marker(pytest.mark.skip(reason=reason), append=False)


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item: pytest.Item) -> None:
    """The same guard again, before pytest's own setup can run a single fixture."""
    if _is_bm07_docker_item(item):
        reason = docker_authorisation()
        if reason is not None:
            pytest.skip(reason)


@pytest.fixture
def write_evidence(evidence_dir: Path | None) -> EvidenceWriter:
    """Write a JSON (or text) artifact under ``--evidence-dir``/BM-07; a no-op without it."""

    def _write(name: str, data: Any) -> None:
        if evidence_dir is None:
            return
        target = evidence_dir / "BM-07" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        text = data if isinstance(data, str) else json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True)
        target.write_text(text + ("" if text.endswith("\n") else "\n"), encoding="utf-8", newline="\n")

    return _write

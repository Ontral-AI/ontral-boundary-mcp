"""Shared fixtures for BM-05. No test here ever starts the real ``docker``, ``docker compose`` or ``wsl``.

* Unit tests use an in-process recorded fake (:mod:`bm05_fakes`) or the fake CLI script
  ``fakes/fake_docker.py``, started through the backend's executable seam as
  ``[python, -I, -X pycache_prefix=<parent>, fake_docker.py, ...]``. A fake proves command
  construction and process handling only, never isolation, cleanup, limits or reachability.
* ``tests/BM-05/fakes`` is Boundary-owned test helper code and is never collected.
* DOCKER-profile tests carry ``@pytest.mark.docker`` and an explicit owner-authorisation guard,
  :func:`docker_authorisation`, applied **before any fixture is set up**: at collection it puts a
  ``skip`` mark first on every docker-marked BM-05 item, and :func:`pytest_runtest_setup`
  (``tryfirst``) checks again before pytest's own setup runs fixtures. Without
  ``BOUNDARY_BM05_DOCKER_AUTHORIZED=1`` the reason is ``NOT_RUN: Docker execution not authorised
  (Phase E)`` and nothing is resolved or started. With it, the backend's own resolution (absolute
  paths only, no shell or script types) must find a docker executable, or the test is NOT_RUN too.
  In Phase E all of them are NOT_RUN.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:  # for ``bm05_children``/``bm05_fakes`` under --import-mode=importlib (as BM-14 does)
    sys.path.insert(0, str(HERE))

from bm05_children import fake_executable  # noqa: E402
from bm05_guard import docker_authorisation  # noqa: E402

from ontral_boundary.execution.docker_cli import DockerCli, sanitized_environment  # noqa: E402

collect_ignore = ["fakes"]


def _is_bm05_docker_item(item: pytest.Item) -> bool:
    return item.get_closest_marker("docker") is not None and Path(str(item.path)).resolve().is_relative_to(HERE)


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Mark every docker-marked BM-05 test skipped, first among its marks, unless authorised."""
    docker_items = [item for item in items if _is_bm05_docker_item(item)]
    reason = docker_authorisation() if docker_items else None
    if reason is None:
        return
    for item in docker_items:
        item.add_marker(pytest.mark.skip(reason=reason), append=False)


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item: pytest.Item) -> None:
    """The same guard again, before pytest's own setup can run a single fixture."""
    if item.get_closest_marker("docker") is not None:
        reason = docker_authorisation()
        if reason is not None:
            pytest.skip(reason)


EvidenceWriter = Callable[[str, Any], None]


@pytest.fixture
def fake_cli(tmp_path: Path) -> DockerCli:
    executable = fake_executable()
    environment = sanitized_environment(os.environ, docker_config_dir=tmp_path / "docker-config", executable=executable)
    return DockerCli(executable, environment, cwd=tmp_path)


@pytest.fixture
def write_evidence(evidence_dir: Path | None) -> EvidenceWriter:
    """Write a JSON (or text) artifact under ``--evidence-dir``/BM-05; a no-op without it."""

    def _write(name: str, data: Any) -> None:
        if evidence_dir is None:
            return
        target = evidence_dir / "BM-05" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        text = data if isinstance(data, str) else json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True)
        target.write_text(text + ("" if text.endswith("\n") else "\n"), encoding="utf-8", newline="\n")

    return _write


class ExecutionEvents:
    """Events captured from the ``ontral_boundary.execution`` logger."""

    def __init__(self, caplog: pytest.LogCaptureFixture) -> None:
        self._caplog = caplog

    def named(self, event: str) -> list[dict[str, Any]]:
        return [
            dict(getattr(r, "boundary_fields", {}))
            for r in self._caplog.records
            if r.name == "ontral_boundary.execution" and getattr(r, "boundary_event", "") == event
        ]

    @property
    def lines(self) -> list[str]:
        return [r.getMessage() for r in self._caplog.records]


@pytest.fixture
def events(caplog: pytest.LogCaptureFixture) -> ExecutionEvents:
    caplog.set_level(logging.DEBUG)
    return ExecutionEvents(caplog)

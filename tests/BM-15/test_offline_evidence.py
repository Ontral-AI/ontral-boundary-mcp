"""CLI-OFFLINE-001's build check can fail: it is exercised here through BM-05's fake docker CLI.

The DOCKER test (``tests/system/test_offline.py``) judges every build of the offline audit with
``bm15_offline.build_offline_problems``. This test runs the same offline quick audit of Reservation
Lab through BM-05's real ``DockerBackend`` over its in-process fake docker CLI (read, never edited) and
shows that the check

* passes on what BM-05 really does offline (compose builds whose override sets ``build.network:
  none`` and ``exec.build`` events with ``offline=True``), with at least one build phase checked;
* fails when the override BM-05 hands to Compose loses ``build.network: none`` (the review's
  mutation, kept as a negative test).

It proves the check, not Docker's behaviour, so it binds no acceptance case.
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path
from typing import Any

import pytest
from bm15_env import Layout, approve_all
from bm15_offline import build_offline_problems, recording

from ontral_boundary.app.compose import compose
from ontral_boundary.contracts.engine import AuditRequest, InspectRequest
from ontral_boundary.contracts.enums import TERMINAL_AUDIT_STATUSES, AuditMode, AuditStatus

BM05 = Path(__file__).resolve().parents[1] / "BM-05"
if str(BM05) not in sys.path:
    sys.path.append(str(BM05))


def _factory(config: Any, sink: Any) -> Any:
    fakes = importlib.import_module("bm05_fakes")
    from ontral_boundary.execution.run import DockerBackend

    return DockerBackend(config, cli=fakes.backend_cli(), resolution=fakes.recorded_resolution(), sink=sink)


def _offline_audit(layout: Layout) -> tuple[list[dict[str, Any]], list[str]]:
    composition = compose(layout.settings(docker_search_path=None, offline=True), backend_factory=_factory)
    engine, ctx = composition.engine, composition.context()
    try:
        inspected = engine.inspect(InspectRequest(path=str(layout.env_dir())), ctx)
        assert inspected.spec.spec_id is not None
        approve_all(engine, ctx, inspected.spec.spec_id)
        with recording() as record:
            handle = engine.audit_start(
                AuditRequest(environment_id=inspected.environment_id, mode=AuditMode.QUICK, offline=True, wait_s=0),
                ctx,
            )
            result = engine.audit_wait(handle.audit_id, 100, ctx)
            while result.status not in TERMINAL_AUDIT_STATUSES:
                result = engine.audit_wait(handle.audit_id, 100, ctx)
        assert result.status is AuditStatus.COMPLETED, result.status
        assert result.profile is not None
        assert result.profile.offline is True
        with engine.sessions.open() as store:
            receipts = list(store.receipts.query(audit_id=handle.audit_id))
    finally:
        engine.close()
    return build_offline_problems(receipts, record)


def test_the_offline_build_check_passes_on_what_bm05_does_offline(layout: Layout) -> None:
    checked, problems = _offline_audit(layout)
    assert checked, "at least one build phase was checked"
    assert all(entry["argv"][:1] == ["compose"] for entry in checked), "Reservation Lab builds through compose"
    assert problems == []


def test_the_offline_build_check_fails_when_the_override_allows_the_network(
    layout: Layout, monkeypatch: pytest.MonkeyPatch
) -> None:
    import ontral_boundary.execution.run as run_module

    original = run_module.render_override  # type: ignore[attr-defined]

    def networked(project: Any, **kwargs: Any) -> str:
        text: str = original(project, **{**kwargs, "offline": False})  # the override loses build.network: none
        return text

    monkeypatch.setattr(run_module, "render_override", networked)
    checked, problems = _offline_audit(layout)
    assert checked
    assert any("builds with network None" in problem for problem in problems), problems

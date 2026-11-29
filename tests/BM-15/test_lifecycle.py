"""Process lifecycle: no command or API object outlives an audit it owns (review round 1, BLOCKING 2).

* ``boundary audit --no-wait`` does not exist: the audit runs on the CLI process's threads, so the
  flag is a usage error (exit 2) and starts nothing.
* ``Engine.close()`` (every CLI command's session close, and ``Boundary.close``/``__exit__``) cancels
  each owned audit that is still running, waits until it is terminal, and only then removes that
  audit's snapshot.

The running audit comes from BM-05's real ``DockerBackend`` over BM-05's in-process fake docker CLI
(read, never edited), slowed to a cancel-aware delay per docker call so that the audit is still
running when the engine closes. No Docker, no network.
"""

from __future__ import annotations

import importlib
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from bm15_env import Layout, approve_all, no_docker_on_path, run_inproc

from ontral_boundary.app.compose import compose
from ontral_boundary.contracts.engine import AuditRequest, CancelToken, InspectRequest
from ontral_boundary.contracts.enums import TERMINAL_AUDIT_STATUSES, AuditMode, AuditStatus

BM05 = Path(__file__).resolve().parents[1] / "BM-05"
if str(BM05) not in sys.path:
    sys.path.append(str(BM05))
DELAY_S = 0.15


class _SlowCli:
    """BM-05's fake docker CLI with a cancel-aware delay before every call."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def run(self, args: Any, *, timeout_s: float, cancel: CancelToken | None = None, **kw: Any) -> Any:
        if cancel is not None:
            cancel.wait(DELAY_S)
        else:
            time.sleep(DELAY_S)
        return self._inner.run(args, timeout_s=timeout_s, cancel=cancel, **kw)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def _slow_backend(config: Any, sink: Any, backend_class: Any = None) -> Any:
    fakes = importlib.import_module("bm05_fakes")
    from ontral_boundary.execution.run import DockerBackend

    real = backend_class or DockerBackend
    return real(config, cli=_SlowCli(fakes.backend_cli()), resolution=fakes.recorded_resolution(), sink=sink)


def _status(composition: Any, audit_id: str) -> AuditStatus:
    with composition.engine.sessions.open() as store:
        status: AuditStatus = store.audits.get(audit_id).status
    return status


def _watch_releases(composition: Any) -> list[tuple[str, AuditStatus | None]]:
    """Record, for every snapshot release, its cache key and that audit's stored status at that moment."""
    workspaces = composition.engine.workspaces
    seen: list[tuple[str, AuditStatus | None]] = []
    original = workspaces._release

    def release(workspace: Any) -> None:
        name = workspace.snapshot.path.name  # bm15snap_<pid>_<random>_<audit id>
        owners = [a for a in list(composition.engine._owned) if name.endswith("_" + a)]
        seen.append((name, _status(composition, owners[0]) if owners else None))
        original(workspace)

    workspaces._release = release
    return seen


def _running_audit(layout: Layout, composition: Any) -> str:
    engine, ctx = composition.engine, composition.context()
    inspected = engine.inspect(InspectRequest(path=str(layout.env_dir())), ctx)
    assert inspected.spec.spec_id is not None
    approve_all(engine, ctx, inspected.spec.spec_id)
    handle = engine.audit_start(
        AuditRequest(environment_id=inspected.environment_id, mode=AuditMode.STANDARD, wait_s=0), ctx
    )
    deadline = time.monotonic() + 120
    snapshots = composition.state_dir / "tmp"
    while time.monotonic() < deadline:
        status = _status(composition, handle.audit_id)
        assert status not in TERMINAL_AUDIT_STATUSES, f"the slowed audit ended before close(): {status}"
        if status is AuditStatus.RUNNING and list(snapshots.glob("bm15snap_*")):
            return str(handle.audit_id)
        time.sleep(0.2)
    raise AssertionError("the audit never reached RUNNING with a snapshot")


def test_audit_no_wait_is_a_usage_error_and_starts_nothing(layout: Layout) -> None:
    with no_docker_on_path(layout):
        done = run_inproc(["audit", str(layout.env_dir()), "--no-wait", "--json", *layout.flags()])
    assert done.code == 2, (done.code, done.stdout[-2000:])
    assert not layout.state.exists(), "nothing was composed, so no audit was started"


@pytest.mark.timeout(600)
def test_engine_close_cancels_a_running_audit_before_removing_its_snapshot(layout: Layout) -> None:
    composition = compose(layout.settings(docker_search_path=None), backend_factory=_slow_backend)
    releases = _watch_releases(composition)
    audit_id = _running_audit(layout, composition)
    composition.engine.close(timeout_s=1.0)
    final = _status(composition, audit_id)
    assert final in TERMINAL_AUDIT_STATUSES, f"close() left the audit {final.value} with no owner"
    assert final is AuditStatus.CANCELLED, final
    assert releases, "the audit's snapshot was released"
    early = [(name, s) for name, s in releases if s is not None and s not in TERMINAL_AUDIT_STATUSES]
    assert early == [], f"a snapshot was removed while its audit was still running: {early}"
    assert list((composition.state_dir / "tmp").glob("bm15snap_*")) == []


@pytest.mark.timeout(600)
def test_api_audit_without_wait_then_exit_cancels_and_waits(layout: Layout, monkeypatch: pytest.MonkeyPatch) -> None:
    import ontral_boundary.execution.run as run_module
    from ontral_boundary.api import Boundary

    real = run_module.DockerBackend
    monkeypatch.setattr(run_module, "DockerBackend", lambda config, sink: _slow_backend(config, sink, real))
    with Boundary(root=str(layout.root), state_dir=str(layout.state), config=str(layout.config)) as boundary:
        engine = boundary.engine
        ctx = boundary._ctx()
        inspected = engine.inspect(InspectRequest(path=str(layout.env_dir())), ctx)
        assert inspected.spec.spec_id is not None
        approve_all(engine, ctx, inspected.spec.spec_id)
        started = boundary.audit(str(layout.env_dir()), mode="standard", wait=False)
        assert started.status not in TERMINAL_AUDIT_STATUSES
        audit_id = started.audit_id
        deadline = time.monotonic() + 120
        while not list((layout.state / "tmp").glob("bm15snap_*")) and time.monotonic() < deadline:
            time.sleep(0.2)
        assert boundary.status(audit_id).status not in TERMINAL_AUDIT_STATUSES, "still running at __exit__"
    probe = compose(layout.settings(), run_recovery=False)
    try:
        assert _status(probe, audit_id) is AuditStatus.CANCELLED, "__exit__ cancelled it and waited until terminal"
    finally:
        probe.engine.close()
    assert list((layout.state / "tmp").glob("bm15snap_*")) == []


def test_snapshot_names_are_unique_per_process_and_call() -> None:
    import os

    from ontral_boundary.app.wiring import SNAPSHOT_PREFIX, snapshot_run_id

    first, second = snapshot_run_id("aud_" + "A" * 26), snapshot_run_id("aud_" + "A" * 26)
    assert first != second, "two snapshots of one audit key never share a directory"
    assert first.startswith(f"{SNAPSHOT_PREFIX}{os.getpid()}_")
    assert len(first) <= 64, "BM-01's run_id limit"
    assert snapshot_run_id("confirm1").endswith("_confirm1")


def test_two_engines_on_one_state_dir_keep_each_others_snapshots(layout: Layout) -> None:
    """An MCP server and a CLI command both building ``confirm1`` never remove each other's snapshot."""
    first = compose(layout.settings())
    second = compose(layout.settings())
    try:
        ctx = first.context()
        environment_id = first.engine.inspect(InspectRequest(path=str(layout.env_dir())), ctx).environment_id
        # A direct call names a run key, so it needs a principal context (BM15C8: none fails closed).
        with first.engine.locations.local_scope("operator", ctx.principal):
            mine = first.engine.workspaces.workspace(environment_id, "confirm1").snapshot.path
        with second.engine.locations.local_scope("operator", ctx.principal):
            theirs = second.engine.workspaces.workspace(environment_id, "confirm1").snapshot.path
        assert mine != theirs
        second.engine.close()
        assert mine.is_dir(), "the other engine's close left this snapshot intact"
        assert any(mine.rglob("*"))
    finally:
        first.engine.close()
        second.engine.close()
    assert not mine.exists()


def test_stale_snapshots_of_dead_processes_are_swept_but_fresh_ones_stay(tmp_path: Path) -> None:
    import os

    from ontral_boundary.app.wiring import STALE_SNAPSHOT_S, sweep_stale_snapshots

    old, fresh = tmp_path / "bm15snap_1_aaaaaaaa_old", tmp_path / "bm15snap_2_bbbbbbbb_new"
    for directory in (old, fresh):
        directory.mkdir()
        (directory / "f").write_text("x", encoding="utf-8")
    past = time.time() - STALE_SNAPSHOT_S - 60
    os.utime(old, (past, past))
    assert sweep_stale_snapshots(tmp_path) == 1
    assert not old.exists()
    assert fresh.exists()

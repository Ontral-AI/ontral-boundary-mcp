"""BM-05 correction pass 4 (review of ``fee9dc9``): the source is re-checked after the probe.

The probe joins the **source** container's network namespace. If the source stops or restarts after
the probe started, docker removes the provider's interfaces and leaves a ``container:`` joiner in the
old namespace, which sees loopback only: ``NORESOLVE / NAME NORESOLVE / ADDR 0 ERROR``, a consistent
observation. Without a source re-check that was UNREACHABLE for a destination that listens.

UNIT/FIXTURE tests over the fake engine (synthetic): the change is applied after the probe started.
On ``fee9dc9`` each test fails on its own; controls say so.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from bm05_fake_engine import FakeEngine, Obj
from bm05_fakes import info_json, recorded_resolution, result
from bm05_ownership import OWNER, _start

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import RunHandle
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.run import DockerBackend

PROBE_PIN = "python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"
CANARY_PIN = "traefik/whoami@sha256:200689790a0a0ea48ca45992e0450bc26ccab5307375b41c84dfc4f2475937ab"
LOOPBACK_ONLY = "BND-PROBE-2\nNORESOLVE\nNAME NORESOLVE\nADDR 0 ERROR\n"
"""What the real program prints in a namespace left with loopback only (the reviewer's ``unshare -rn`` run)."""


def _run(tmp_path: Path, **config: Any) -> tuple[DockerBackend, FakeEngine, RunHandle]:
    engine = FakeEngine()
    engine.on(["info"], result(info_json()))
    settings = BackendConfig(
        work_dir=tmp_path / "work", owner=OWNER, probe_image=PROBE_PIN, probe_provenance="fixture", **config
    )
    backend = DockerBackend(settings, cli=engine, resolution=recorded_resolution())
    return backend, engine, _start(backend, tmp_path, compose=True)


def _container(engine: FakeEngine, suffix: str) -> Obj:
    (obj,) = [o for o in engine.objects("container") if o.name.endswith(suffix)]
    return obj


def _after_start(engine: FakeEngine, change: Callable[[], None], text: str | None = LOOPBACK_ONLY) -> None:
    """The probe starts in the source's namespace; then ``change`` happens; the probe prints ``text``."""

    def answer(args: tuple[str, ...]) -> Any:
        started = engine._answer(args)
        change()
        return started if text is None else result(text)

    engine.on(["start", "--attach"], answer)


def _restarted(engine: FakeEngine) -> None:
    _container(engine, "-main-1").started_at = "2026-11-26T11:11:11.000000000Z"


def _restart_counted(engine: FakeEngine) -> None:
    _container(engine, "-main-1").restart_count += 1


def _stopped(engine: FakeEngine) -> None:
    _container(engine, "-main-1").running = False


def _removed(engine: FakeEngine) -> None:
    engine.state.remove("container", _container(engine, "-main-1"))


def _recreated(engine: FakeEngine) -> None:
    old = _container(engine, "-main-1")
    engine.state.remove("container", old)
    new = engine.plant("container", old.name, dict(old.labels))
    new.networks = {k: dict(v) for k, v in old.networks.items()}


def _paused(engine: FakeEngine) -> None:
    _container(engine, "-main-1").paused = True


def _restarting(engine: FakeEngine) -> None:
    _container(engine, "-main-1").restarting = True


def _new_namespace(engine: FakeEngine) -> None:
    _container(engine, "-main-1").sandbox = "a-new-sandbox"


def _left_network(engine: FakeEngine) -> None:
    _container(engine, "-main-1").networks.clear()


def _inspect_fails(engine: FakeEngine) -> None:
    main = _container(engine, "-main-1")
    engine.on(
        ["inspect", "--type", "container", main.id], result(stderr="Error response from daemon: boom", exit_code=1)
    )


SOURCE_CHANGES = {
    "restarted (StartedAt)": _restarted,
    "restarted (RestartCount)": _restart_counted,
    "stopped": _stopped,
    "removed": _removed,
    "recreated": _recreated,
    "paused": _paused,
    "restarting": _restarting,
    "a new network namespace (SandboxID)": _new_namespace,
    "left its run network": _left_network,
    "re-inspect failed": _inspect_fails,
}


@pytest.mark.parametrize("case", sorted(SOURCE_CHANGES))
def test_a_source_that_changes_during_the_probe_makes_a_negative_unsupported(tmp_path: Path, case: str) -> None:
    backend, engine, handle = _run(tmp_path)
    engine.state.listeners.add(("db", 5432))  # the destination really listens
    _after_start(engine, lambda: SOURCE_CHANGES[case](engine))
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert probe.status == "UNSUPPORTED", probe
    assert "the source main changed during the probe" in probe.reason
    assert (probe.identity, probe.identity_problem) == ("ESTABLISHED", None), "the destination fields stay as observed"
    assert probe.by_name == "NORESOLVE"


def test_the_same_loopback_only_observation_with_an_unchanged_source_stays_unreachable(tmp_path: Path) -> None:
    """Control: a consistent loopback-only observation with source and destination unchanged is a negative."""
    backend, engine, handle = _run(tmp_path)
    _after_start(engine, lambda: None)
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (probe.status, probe.identity) == ("UNREACHABLE", "ESTABLISHED")
    main = _container(engine, "-main-1")
    rechecks = [c for c in engine.commands() if c[:3] == ("inspect", "--type", "container") and c[-1] == main.id]
    assert len(rechecks) >= 2, "the source was inspected before and after the probe"


def test_a_reachable_probe_from_a_changed_source_stays_reachable_and_says_so(tmp_path: Path) -> None:
    backend, engine, handle = _run(tmp_path)
    engine.state.listeners.add(("db", 5432))
    _after_start(engine, lambda: _restart_counted(engine), text=None)
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert probe.status == "REACHABLE"
    assert "the source main changed during the probe" in probe.reason


def test_the_canary_port_check_applies_the_source_rule(tmp_path: Path) -> None:
    backend, engine, handle = _run(tmp_path, canary_image=CANARY_PIN, canary_provenance="fixture", canary_port=80)

    def answer(args: tuple[str, ...]) -> Any:
        started = engine._answer(args)
        _container(engine, "-canary").restart_count += 1
        return started

    engine.on(["start", "--attach"], answer)  # the canary does not listen, and restarts during each check
    with pytest.raises(BoundaryError) as caught:
        backend.topology.sealed(handle, outside_canary=True)
    assert caught.value.code is ErrorCode.UNSUPPORTED_CAPABILITY
    assert "could not be verified" in caught.value.detail
    assert "the source canary changed during the probe" in caught.value.detail


# --------------------------------------------------------------------------------------------
# NON_BLOCKING items
# --------------------------------------------------------------------------------------------
def test_an_impossible_verified_count_is_never_unreachable() -> None:
    from ontral_boundary.execution.netns import EndpointResult, Observation, decide

    impossible = Observation(2, 0, "REFUSED", (EndpointResult("10.0.0.2", "REFUSED"),))
    status, _, reason = decide(impossible, host="db", port=5432)
    assert status == "UNSUPPORTED"
    assert "more verified addresses than there are verified endpoints" in reason


def test_an_unknown_destination_re_inspect_withdraws_the_negative(tmp_path: Path) -> None:
    """R11: an unknown re-inspect of the destination never counts as unchanged."""
    backend, engine, handle = _run(tmp_path)
    db = _container(engine, "-db-1")

    def answer(args: tuple[str, ...]) -> Any:
        started = engine._answer(args)
        engine.on(
            ["inspect", "--type", "container", db.id], result(stderr="Error response from daemon: boom", exit_code=1)
        )
        return started

    engine.on(["start", "--attach"], answer)
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (probe.status, probe.identity, probe.identity_problem) == (
        "UNSUPPORTED",
        "NOT_ESTABLISHED",
        "INSPECT_FAILED",
    )


@pytest.mark.parametrize("field", ["started_at", "restart_count"])
def test_an_unreadable_start_snapshot_is_not_established(tmp_path: Path, field: str) -> None:
    """R13: a destination whose StartedAt or RestartCount is unreadable is never probed."""
    backend, engine, handle = _run(tmp_path)
    setattr(_container(engine, "-db-1"), field, "" if field == "started_at" else "3")
    probe = backend.probe_in_netns(handle, "main", "db", 5432, 3)
    assert (probe.status, probe.identity_problem) == ("UNSUPPORTED", "INSPECT_FAILED")
    assert not [c for c in engine.commands() if c[:1] == ("create",)]

"""E-R3 lifecycle: a liveness lock is never surrendered while another thread can still use the resources.

R reproduced the defect at 66f69de (brief section 9, amendment A2). ``DockerBackend.close()`` released the
instance lock while a phase or a build was in flight, and refused nothing afterwards. So a second instance
of the same owner and ``work_dir`` recovered objects the first was still using, while the first kept
creating objects and writing its record without its lock.

These are B1's own tests; R's probe is never read. Every interleaving is forced by holding a thread at a
command of the fake engine, or at the instance lock, with events. No sleep decides an order:
``HANG_GUARD_S`` only bounds a wait, and an expired wait is recorded and fails the test, never passes it.
Engine answers are synthetic (:mod:`bm05_fake_engine`); the liveness locks are real OS file locks.
"""

from __future__ import annotations

import dataclasses
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml
from bm05_fake_engine import FakeEngine, shared_engines
from bm05_fakes import compose_subcommand, result
from bm05_ownership import (
    AUDIT_A,
    LIMITS,
    OWNER,
    RUN,
    Snap,
    _backend,
    _ctx,
    _options,
    _plan,
    _snapshot,
    _start,
    recovered_except_retained_images,
)

from ontral_boundary.contracts.enums import CleanupState, RunKind
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import (
    BackendCapabilities,
    BuildSpec,
    BuiltImage,
    PlannedPhase,
    RunHandle,
    RunPlan,
)
from ontral_boundary.execution import ownership
from ontral_boundary.execution.lifecycle import RunState
from ontral_boundary.execution.ownership import InstanceLock, OwnershipStore, lock_path
from ontral_boundary.execution.plan import LABEL_INSTANCE, LABEL_OWNER
from ontral_boundary.execution.run import DockerBackend

HANG_GUARD_S = 120.0
"""Only a hang guard: an expired wait is recorded and fails the test; it can never make it pass."""
CLOSED_NOTE = "the backend was closed"
ONE_BUILD: dict[str, Any] = {
    "services": {"main": {"build": {"context": ".", "dockerfile": "Dockerfile"}, "networks": ["backend"]}},
    "networks": {"backend": {}},
}


# --------------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------------
def _alive(backend: DockerBackend) -> bool:
    """Whether the backend's instance lock is held: a fresh lock on its file cannot be taken."""
    probe = InstanceLock(lock_path(backend._store.directory, backend.instance))
    if probe.try_acquire():
        probe.release()
        return False
    return True


def _watch_writes(monkeypatch: pytest.MonkeyPatch, backend: DockerBackend) -> list[bool]:
    """For every write of the backend's own record file: whether its lock was held at that moment."""
    held: list[bool] = []
    real = ownership._write_atomic
    path = backend._store.path

    def write(target: Path, text: str) -> None:
        if target == path:
            held.append(backend._store.lock.held)
        real(target, text)

    monkeypatch.setattr(ownership, "_write_atomic", write)
    return held


class _Worker(threading.Thread):
    """Runs one call in its own named thread and keeps its result or exception."""

    def __init__(self, name: str, call: Callable[[], Any]) -> None:
        super().__init__(name=name, daemon=True)
        self._call = call
        self.result: Any = None
        self.error: BaseException | None = None

    def run(self) -> None:
        try:
            self.result = self._call()
        except BaseException as exc:  # noqa: BLE001 - recorded and asserted on by the test
            self.error = exc


class _WatchedLock:
    """The backend's re-entrant lock, plus a signal: a thread found it held and is about to wait for it."""

    def __init__(self, contended: threading.Event, release: threading.Event) -> None:
        self._lock = threading.RLock()
        self._contended = contended
        self._release = release

    def __enter__(self) -> _WatchedLock:
        if not self._lock.acquire(blocking=False):
            self._contended.set()
            self._release.set()
            self._lock.acquire()
        return self

    def __exit__(self, *exc: object) -> None:
        self._lock.release()


def _snap(root: Path) -> Snap:
    env = root / "snapshot" / "environment"
    env.mkdir(parents=True, exist_ok=True)
    (env / "Dockerfile").write_text("FROM alpine:3.20\n", encoding="utf-8")
    (env / "docker-compose.yaml").write_text(yaml.safe_dump(ONE_BUILD), encoding="utf-8")
    return Snap(root / "snapshot")


def _compose_plan() -> RunPlan:
    return RunPlan(
        kind=RunKind.PROBE,
        services=("main",),
        build=BuildSpec(context="environment", compose_file="environment/docker-compose.yaml"),
        phases=(PlannedPhase(name="agent", service="main", argv=("true",), timeout_s=30),),
        resources=LIMITS,
        network_mode="internal",
    )


def _is_compose_build(args: tuple[str, ...]) -> bool:
    return args[:1] == ("compose",) and "--file" in args and compose_subcommand(args)[:1] == ("build",)


def _single(backend: DockerBackend, root: Path, run: str = RUN) -> Callable[[], Any]:
    return lambda: backend.execute(
        _plan(compose=False), _snapshot(root, compose=False), _options(compose=False), _ctx(run=run)
    )


# --------------------------------------------------------------------------------------------
# After close(): every public entry refuses new work; reads report the backend closed
# --------------------------------------------------------------------------------------------
@dataclass
class _Closed:
    backend: DockerBackend
    engine: FakeEngine
    snapshot: Snap
    image: BuiltImage
    handle: RunHandle


def _closed(tmp_path: Path) -> _Closed:
    """A backend with one finished run and one started run, closed with nothing in flight."""
    engine = FakeEngine()
    backend = _backend(tmp_path, engine)
    snapshot = _snapshot(tmp_path, compose=False)
    done = backend.execute(_plan(compose=False), snapshot, _options(compose=False), _ctx(run="run_done"))
    assert done.state is RunState.DONE, done.notes
    image = backend.build(_plan(compose=False), snapshot, _ctx(run="run_live"))
    handle = backend.run(_plan(compose=False), image, _options(compose=False), _ctx(run="run_live"))
    backend.close()
    return _Closed(backend, engine, snapshot, image, handle)


ENTRIES: dict[str, Callable[[_Closed], object]] = {
    "build": lambda c: c.backend.build(_plan(compose=False), c.snapshot, _ctx(run="run_new")),
    "run": lambda c: c.backend.run(_plan(compose=False), c.image, _options(compose=False), _ctx(run="run_new")),
    "exec_in": lambda c: c.backend.exec_in(c.handle, "main", ["true"], 30),
    "copy_in": lambda c: c.backend.copy_in(c.handle, "main", "environment/Dockerfile", "/work/Dockerfile"),
    "copy_out": lambda c: c.backend.copy_out(c.handle, "main", "/work/out", 1024),
    "sealed": lambda c: c.backend.sealed(c.handle),
    "topology.sealed": lambda c: c.backend.topology.sealed(c.handle),
    "teardown": lambda c: c.backend.teardown(c.handle),
    "end_audit": lambda c: c.backend.end_audit(AUDIT_A),
    "cleanup_by_label": lambda c: c.backend.cleanup_by_label({LABEL_OWNER: OWNER}),
    "execute": lambda c: c.backend.execute(
        _plan(compose=False), c.snapshot, _options(compose=False), _ctx(run="run_new")
    ),
    "outcome": lambda c: c.backend.outcome("run_done"),
    "receipt": lambda c: c.backend.receipt(c.handle),
    "release": lambda c: c.backend.release("run_done"),
}


@pytest.mark.parametrize("entry", list(ENTRIES))
def test_every_public_entry_is_refused_once_the_backend_is_closed(tmp_path: Path, entry: str) -> None:
    closed = _closed(tmp_path)
    record = closed.backend._store.path
    before = record.read_bytes() if record.exists() else None
    issued = len(closed.engine.commands())
    with pytest.raises(BoundaryError) as caught:
        ENTRIES[entry](closed)
    assert caught.value.code is ErrorCode.EXECUTION_BACKEND_UNAVAILABLE
    assert "closed" in caught.value.detail, caught.value.detail
    assert len(closed.engine.commands()) == issued, "a refused entry issues no docker command"
    assert (record.read_bytes() if record.exists() else None) == before, "and writes no record"


def test_capabilities_after_close_report_the_backend_closed_and_run_no_cli(tmp_path: Path) -> None:
    closed = _closed(tmp_path)
    issued = len(closed.engine.commands())
    caps = closed.backend.capabilities()  # BM-00: never raises
    report = closed.backend.capability_report(refresh=True)
    assert caps.available is False
    assert "closed" in (caps.reason or "")
    assert report.available is False
    assert report.code == "BACKEND_CLOSED"
    assert len(closed.engine.commands()) == issued, "no probe runs for a closed backend"


# --------------------------------------------------------------------------------------------
# Close between protocol steps, and closed with nothing in flight (a positive control)
# --------------------------------------------------------------------------------------------
def test_close_between_protocol_steps_refuses_a_and_only_then_lets_b_recover(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine_a, engine_b = shared_engines()
    work = tmp_path / "shared"
    a = _backend(work, engine_a)
    handle = _start(a, work / "a", compose=False)
    container = engine_a.container_id("-main")
    writes = _watch_writes(monkeypatch, a)
    a.close()
    assert not _alive(a), "nothing was in flight: the lock is released at once"
    issued = len(engine_a.commands())
    for call in (lambda: a.exec_in(handle, "main", ["true"], 30), lambda: a.teardown(handle), lambda: a.outcome(RUN)):
        with pytest.raises(BoundaryError) as caught:
            call()
        assert caught.value.code is ErrorCode.EXECUTION_BACKEND_UNAVAILABLE
    assert len(engine_a.commands()) == issued, "A issues no command once its lock is released"
    assert writes == [], "and writes no record"
    status = _backend(work, engine_b).cleanup_by_label({LABEL_OWNER: OWNER})
    recovered_except_retained_images(status)
    assert container not in engine_b.ids("container"), "B recovers what A can no longer touch"


def test_a_backend_closed_with_nothing_in_flight_is_recoverable_at_once(tmp_path: Path) -> None:
    engine_a, engine_b = shared_engines()
    work = tmp_path / "shared"
    a = _backend(work, engine_a)
    _start(a, work / "a", compose=False)
    container = engine_a.container_id("-main")
    a.close()
    assert not _alive(a)
    status = _backend(work, engine_b).cleanup_by_label({LABEL_OWNER: OWNER})
    recovered_except_retained_images(status)
    assert container not in engine_b.ids("container")


# --------------------------------------------------------------------------------------------
# Close while an operation is in flight on another thread
# --------------------------------------------------------------------------------------------
def test_close_during_an_in_flight_phase_keeps_the_lock_until_the_run_has_torn_itself_down(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine_a, engine_b = shared_engines()
    work = tmp_path / "shared"
    a = _backend(work, engine_a)
    writes = _watch_writes(monkeypatch, a)
    in_phase, go = threading.Event(), threading.Event()
    stalled: list[str] = []

    def hold_the_phase(args: tuple[str, ...]) -> Any:
        if not in_phase.is_set():
            in_phase.set()
            if not go.wait(HANG_GUARD_S):
                stalled.append("the phase was never released")
        return engine_a._answer(args)

    engine_a.on(["exec"], hold_the_phase)
    worker = _Worker("a", _single(a, work / "a"))
    worker.start()
    b = _backend(work, engine_b)
    try:
        assert in_phase.wait(HANG_GUARD_S), "the run never reached its phase"
        container = engine_a.container_id("-main")
        a.close()
        assert _alive(a), "a phase is in flight: the lock is not surrendered"
        during = b.cleanup_by_label({LABEL_OWNER: OWNER})
        assert container in engine_b.ids("container"), "B never removes what A is still using"
        assert any("owned by a live Boundary instance" in r for r in during.residual), during.residual
    finally:
        go.set()
        worker.join(HANG_GUARD_S)
    assert stalled == [], stalled
    assert not worker.is_alive()
    assert worker.error is None, worker.error
    outcome = worker.result
    assert outcome.state is RunState.CANCELLED, (outcome.state, outcome.notes)
    assert any(CLOSED_NOTE in n for n in outcome.notes), outcome.notes
    assert outcome.receipt.cleanup.status is CleanupState.CLEAN, "A tore its own resources down, verified"
    assert container not in engine_a.ids("container")
    assert [c for c in engine_a.commands() if c[:1] == ("rm",)], "removed by A itself"
    assert not [c for c in engine_b.commands() if c[:1] == ("rm",)], "never by B"
    assert writes, "A recorded its teardown"
    assert all(writes), "A wrote its record only while it held its lock"
    assert not _alive(a), "released once the last operation returned"
    after = b.cleanup_by_label({LABEL_OWNER: OWNER})
    assert after.state is CleanupState.CLEAN, after.residual
    assert not a._store.path.exists(), "nothing was left: A's record went with its lock"


def test_close_during_an_in_flight_compose_build_defers_the_release_and_starts_nothing_more(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine_a, engine_b = shared_engines()
    work = tmp_path / "shared"
    a = _backend(work, engine_a, cleanup_images=True)
    writes = _watch_writes(monkeypatch, a)
    in_build, go = threading.Event(), threading.Event()
    stalled: list[str] = []

    def hold_the_build(args: tuple[str, ...]) -> Any:
        if _is_compose_build(args) and not in_build.is_set():
            in_build.set()
            if not go.wait(HANG_GUARD_S):
                stalled.append("the build was never released")
        return engine_a._answer(args)

    engine_a.on(["compose", "--project-name"], hold_the_build)
    worker = _Worker("a", lambda: a.execute(_compose_plan(), _snap(work / "a"), _options(compose=True), _ctx()))
    worker.start()
    try:
        assert in_build.wait(HANG_GUARD_S), "the run never reached its build"
        a.close()
        assert _alive(a), "a build is in flight: the lock is not surrendered"
        assert a._store.path.exists(), "nor its record"
    finally:
        go.set()
        worker.join(HANG_GUARD_S)
    assert stalled == [], stalled
    assert not worker.is_alive()
    assert worker.error is None, worker.error
    outcome = worker.result
    assert outcome.state is RunState.CANCELLED, (outcome.state, outcome.notes)
    assert any(CLOSED_NOTE in n for n in outcome.notes), outcome.notes
    started = [
        o
        for o in engine_a.state.history
        if o.kind in ("container", "network", "volume") and o.labels.get(LABEL_INSTANCE) == a.instance
    ]
    assert started == [], "after close() the run starts nothing more"
    assert all(writes), "A wrote its record only while it held its lock"
    assert not _alive(a), "released once the build's run returned"
    status = _backend(work, engine_b, cleanup_images=True).cleanup_by_label({LABEL_OWNER: OWNER})
    assert status.state is CleanupState.CLEAN, status.residual
    assert not [o for o in engine_b.objects("image") if o.labels.get(LABEL_INSTANCE) == a.instance]


def test_close_never_waits_for_an_operation_in_flight(tmp_path: Path) -> None:
    """The teardown is held at its first removal, holding the instance mutex. close() on another thread must
    return without waiting for that mutex (the watched lock tells whether it waited), the release deferred."""
    engine = FakeEngine()
    a = _backend(tmp_path, engine)
    handle = _start(a, tmp_path, compose=False)
    contended, decided = threading.Event(), threading.Event()
    a._mutex = _WatchedLock(contended, decided)  # type: ignore[assignment]  # same lock semantics
    held, go = threading.Event(), threading.Event()
    stalled: list[str] = []

    def hold_the_removal(args: tuple[str, ...]) -> Any:
        if threading.current_thread().name == "teardown" and not held.is_set():
            held.set()
            if not go.wait(HANG_GUARD_S):
                stalled.append("the removal was never released")
        return engine._answer(args)

    def close_then_decide() -> None:
        a.close()
        decided.set()

    engine.on(["rm"], hold_the_removal)
    teardown = _Worker("teardown", lambda: a.teardown(handle))
    closer = _Worker("closer", close_then_decide)
    teardown.start()
    try:
        assert held.wait(HANG_GUARD_S), "the teardown never reached a removal"
        closer.start()
        if not decided.wait(HANG_GUARD_S):
            stalled.append("close() neither returned nor waited for the instance lock")
        assert not contended.is_set(), "close() waited for the instance lock an operation holds"
        closer.join(HANG_GUARD_S)
        assert not closer.is_alive()
        assert closer.error is None, closer.error
        assert _alive(a), "close() returned at once; the release waits for the operation in flight"
    finally:
        go.set()
        teardown.join(HANG_GUARD_S)
        closer.join(HANG_GUARD_S)
    assert stalled == [], stalled
    assert teardown.error is None, teardown.error
    assert teardown.result.state is CleanupState.CLEAN
    assert not _alive(a)


def test_close_called_inside_an_operation_holding_the_instance_lock_is_deferred_and_never_deadlocks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = FakeEngine()
    a = _backend(tmp_path, engine)
    handle = _start(a, tmp_path, compose=False)
    writes = _watch_writes(monkeypatch, a)
    alive_inside: list[bool] = []

    def close_mid_removal(args: tuple[str, ...]) -> Any:
        if not alive_inside:
            a.close()  # this thread is inside teardown and holds the instance mutex
            alive_inside.append(_alive(a))
        return engine._answer(args)

    engine.on(["rm"], close_mid_removal)
    worker = _Worker("teardown", lambda: a.teardown(handle))
    worker.start()
    worker.join(HANG_GUARD_S)
    assert not worker.is_alive(), "close() inside an operation never deadlocks"
    assert worker.error is None, worker.error
    assert alive_inside == [True], "the lock is kept until the operation that closed it returns"
    assert worker.result.state is CleanupState.CLEAN
    assert writes, "the teardown recorded its removals"
    assert all(writes), "every record write happened with the lock held"
    assert not _alive(a)


def test_close_called_inside_a_phase_stops_the_run_at_its_next_step(tmp_path: Path) -> None:
    engine = FakeEngine()
    a = _backend(tmp_path, engine)

    def close_in_the_phase(args: tuple[str, ...]) -> Any:
        a.close()  # from inside execute, on its own thread
        return engine._answer(args)

    engine.on(["exec"], close_in_the_phase)
    worker = _Worker("a", _single(a, tmp_path))
    worker.start()
    worker.join(HANG_GUARD_S)
    assert not worker.is_alive()
    assert worker.error is None, worker.error
    outcome = worker.result
    assert outcome.state is RunState.CANCELLED, (outcome.state, outcome.notes)
    assert any(CLOSED_NOTE in n for n in outcome.notes), outcome.notes
    assert outcome.receipt.cleanup.status is CleanupState.CLEAN
    assert not _alive(a)


def test_two_concurrent_closes_release_the_lock_exactly_once(tmp_path: Path) -> None:
    """The first close is held inside the store's close until the second close has either returned
    (no second release) or found the instance mutex held (it would release again). Events decide it."""
    engine = FakeEngine()
    a = _backend(tmp_path, engine)
    _start(a, tmp_path, compose=False)
    contended, decided, first_in = threading.Event(), threading.Event(), threading.Event()
    a._mutex = _WatchedLock(contended, decided)  # type: ignore[assignment]
    calls: list[str] = []
    stalled: list[str] = []
    real_close = a._store.close

    def counted_close() -> None:
        calls.append(threading.current_thread().name)
        if threading.current_thread().name == "first":
            first_in.set()
            if not decided.wait(HANG_GUARD_S):
                stalled.append("the second close neither returned nor waited")
        real_close()

    def second_close() -> None:
        a.close()
        decided.set()

    a._store.close = counted_close  # type: ignore[method-assign]
    first = _Worker("first", a.close)
    second = _Worker("second", second_close)
    first.start()
    try:
        assert first_in.wait(HANG_GUARD_S), "the first close never reached the release"
        second.start()
    finally:
        for worker in (first, second):
            if worker.is_alive() or worker.ident is not None:
                worker.join(HANG_GUARD_S)
    assert stalled == [], stalled
    assert first.error is None, first.error
    assert second.error is None, second.error
    assert calls == ["first"], f"the lock is released exactly once: {calls}"
    assert not _alive(a)


def test_an_operation_that_raises_while_closing_still_releases_the_lock_when_it_returns(tmp_path: Path) -> None:
    engine_a, engine_b = shared_engines()
    work = tmp_path / "shared"
    a = _backend(work, engine_a)
    handle = _start(a, work / "a", compose=False)
    container = engine_a.container_id("-main")
    in_exec, go = threading.Event(), threading.Event()
    stalled: list[str] = []

    def fail_unexpectedly(args: tuple[str, ...]) -> Any:
        in_exec.set()
        if not go.wait(HANG_GUARD_S):
            stalled.append("the exec was never released")
        raise RuntimeError("the CLI wrapper failed unexpectedly")

    engine_a.on(["exec"], fail_unexpectedly)
    worker = _Worker("a", lambda: a.exec_in(handle, "main", ["true"], 30))
    worker.start()
    try:
        assert in_exec.wait(HANG_GUARD_S), "the exec never started"
        a.close()
        assert _alive(a), "an exec is in flight: the lock is not surrendered"
    finally:
        go.set()
        worker.join(HANG_GUARD_S)
    assert stalled == [], stalled
    assert isinstance(worker.error, RuntimeError), worker.error
    assert not _alive(a), "the exception ended the operation, and the deferred release happened"
    status = _backend(work, engine_b).cleanup_by_label({LABEL_OWNER: OWNER})
    recovered_except_retained_images(status)
    assert container not in engine_b.ids("container")


def test_closing_and_closed_say_whether_new_work_is_refused_and_whether_the_lock_is_gone(tmp_path: Path) -> None:
    engine = FakeEngine()
    a = _backend(tmp_path, engine)
    handle = _start(a, tmp_path, compose=False)
    in_exec, go = threading.Event(), threading.Event()
    stalled: list[str] = []

    def hold_the_exec(args: tuple[str, ...]) -> Any:
        in_exec.set()
        if not go.wait(HANG_GUARD_S):
            stalled.append("the exec was never released")
        return engine._answer(args)

    engine.on(["exec"], hold_the_exec)
    assert (a.closing, a.closed) == (False, False)
    worker = _Worker("a", lambda: a.exec_in(handle, "main", ["true"], 30))
    worker.start()
    try:
        assert in_exec.wait(HANG_GUARD_S), "the exec never started"
        a.close()
        assert (a.closing, a.closed) == (True, False), "new work is refused; the lock waits for the exec"
    finally:
        go.set()
        worker.join(HANG_GUARD_S)
    assert stalled == [], stalled
    assert worker.error is None, worker.error
    assert (a.closing, a.closed) == (True, True)
    assert not _alive(a)


def test_another_thread_is_refused_while_an_operation_is_in_flight_and_the_backend_is_closing(tmp_path: Path) -> None:
    """Nested-call detection is per thread: only the in-flight operation's own thread may call in."""
    engine = FakeEngine()
    a = _backend(tmp_path, engine)
    handle = _start(a, tmp_path, compose=False)
    in_exec, go = threading.Event(), threading.Event()
    stalled: list[str] = []

    def hold_the_exec(args: tuple[str, ...]) -> Any:
        if threading.current_thread().name == "t1" and not in_exec.is_set():
            in_exec.set()
            if not go.wait(HANG_GUARD_S):
                stalled.append("the exec was never released")
        return engine._answer(args)

    engine.on(["exec"], hold_the_exec)
    t1 = _Worker("t1", lambda: a.exec_in(handle, "main", ["true"], 30))
    t1.start()
    refused: list[tuple[str, ErrorCode, str]] = []
    try:
        assert in_exec.wait(HANG_GUARD_S), "T1's exec never started"
        a.close()
        issued = len(engine.commands())
        calls: dict[str, Callable[[], object]] = {
            "exec_in": lambda: a.exec_in(handle, "main", ["true"], 30),
            "teardown": lambda: a.teardown(handle),
            "cleanup_by_label": lambda: a.cleanup_by_label({LABEL_OWNER: OWNER}),
        }
        for name, call in calls.items():  # the test's own thread is not T1: this is new work
            with pytest.raises(BoundaryError) as caught:
                call()
            refused.append((name, caught.value.code, caught.value.detail))
        assert len(engine.commands()) == issued, "no command from another thread while closing"
        assert _alive(a), "T1's operation still holds the lock"
    finally:
        go.set()
        t1.join(HANG_GUARD_S)
    assert stalled == [], stalled
    assert [(n, c) for n, c, _ in refused] == [(n, ErrorCode.EXECUTION_BACKEND_UNAVAILABLE) for n in calls]
    assert all("closed" in detail for _, _, detail in refused), refused
    assert t1.error is None, t1.error
    assert t1.result.exit_code == 0, "T1's own operation completed"
    assert not _alive(a)


def test_a_run_stopped_by_closing_whose_teardown_cannot_verify_is_residual_never_clean(tmp_path: Path) -> None:
    engine = FakeEngine()
    a = _backend(tmp_path, engine)

    def close_in_the_phase(args: tuple[str, ...]) -> Any:
        a.close()
        return engine._answer(args)

    engine.on(["exec"], close_in_the_phase)
    engine.on(["rm"], result(stderr="Error response from daemon: removal in progress", exit_code=1))
    worker = _Worker("a", _single(a, tmp_path))
    worker.start()
    worker.join(HANG_GUARD_S)
    assert not worker.is_alive()
    assert worker.error is None, worker.error
    outcome = worker.result
    assert outcome.state is RunState.CANCELLED, (outcome.state, outcome.notes)
    assert any(CLOSED_NOTE in n for n in outcome.notes), outcome.notes
    assert outcome.receipt.cleanup.status is CleanupState.RESIDUAL, "CLEAN only when the teardown verified it"
    container = engine.container_id("-main")
    assert container in engine.ids("container")
    assert any(container in r for r in outcome.receipt.cleanup.residual), outcome.receipt.cleanup.residual
    assert not _alive(a)
    assert a._store.path.exists(), "the record stays for recovery: an entry is left"


def test_capabilities_after_close_keep_the_bm00_shape(tmp_path: Path) -> None:
    closed = _closed(tmp_path)
    caps = closed.backend.capabilities()
    assert type(caps) is BackendCapabilities
    assert [f.name for f in dataclasses.fields(caps)] == [
        "available",
        "reason",
        "name",
        "version",
        "compose",
        "rootless",
        "runtime",
        "can_commit_state",
        "sealed_topology",
    ], "the frozen BM-00 shape, unchanged"
    assert caps.available is False
    assert caps.reason == "the backend is closed"
    assert (caps.compose, caps.sealed_topology, caps.can_commit_state) == (False, False, False)


# --------------------------------------------------------------------------------------------
# Defence in depth: the store never writes its record without its lock
# --------------------------------------------------------------------------------------------
def test_the_store_refuses_every_write_once_its_lock_is_released_and_close_is_idempotent(tmp_path: Path) -> None:
    store = OwnershipStore(tmp_path / "ownership", owner=OWNER)
    entry = store.intent("container", "bnd-x-main", audit=AUDIT_A, run=RUN, execution="e" * 32)
    store.close()  # an entry is open: the record stays for recovery
    before = store.path.read_bytes()
    writes: list[Callable[[], object]] = [
        lambda: store.intent("network", "bnd-x_net", audit=AUDIT_A, run=RUN, execution="e" * 32),
        lambda: store.created(entry, "c" * 64),
        lambda: store.removed(entry, "verified gone"),
    ]
    for write in writes:
        with pytest.raises(BoundaryError) as caught:
            write()
        assert caught.value.code is ErrorCode.EXECUTION_BACKEND_UNAVAILABLE
    assert store.path.read_bytes() == before, "nothing is written once the lock is released"
    assert (entry.state, entry.object_id) == ("intent", None), "and nothing changes in memory either"
    assert len(store.entries()) == 1
    store.close()
    assert store.path.read_bytes() == before, "a second close changes nothing"
    assert not store.lock.held

"""E-R2 ownership record: lifecycle, integrity, liveness, recovery scope, races, names and tokens.

These pin the lead's binding additions to the E-R2 design (registry race, recovery scope, record
lifecycle and integrity, name limits, tokens outside containers, residual limits, real-process
liveness). Engine answers come from :mod:`bm05_fake_engine` (deterministic, stateful, synthetic);
the liveness test uses real child processes and real OS file locks. None of it is evidence of
what a real Docker engine does (must-prove list in ``docs/modules/BM-05.md``).
"""

from __future__ import annotations

import gc
import json
import os
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest
import yaml
from bm05_children import child_python
from bm05_fake_engine import FakeEngine, _OverrideLoader, shared_engines
from bm05_fakes import result
from bm05_ownership import (
    AUDIT_A,
    OWNER,
    RUN,
    _backend,
    _created_by,
    _ctx,
    _options,
    _plan,
    _resources,
    _snapshot,
    _start,
    recovered_except_retained_images,
)

from ontral_boundary.contracts.enums import CleanupState
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import CleanupStatus, RunHandle
from ontral_boundary.execution.compose_override import KEY_RE, image_tag, standin_name
from ontral_boundary.execution.lifecycle import RunState
from ontral_boundary.execution.ownership import (
    MAX_RECORD_BYTES,
    RECORD_VERSION,
    InstanceLock,
    OwnershipStore,
    lock_path,
    record_path,
)
from ontral_boundary.execution.plan import (
    AUDIT_ID_RE,
    LABEL_AUDIT,
    LABEL_EXECUTION,
    LABEL_INSTANCE,
    LABEL_OWNER,
    LABEL_RUN,
    NAME_RE,
    RUN_ID_RE,
    SERVICE_RE,
    container_name,
    project_name,
)
from ontral_boundary.execution.topology import outside_network_name

LOCK_HOLDER = Path(__file__).resolve().parent / "fakes" / "lock_holder.py"
TOKEN = "0123456789abcdef" * 2
OTHER = "fedcba9876543210" * 2


def _ownership(work: Path) -> Path:
    return work / "work" / "ownership"


def _records(work: Path) -> list[Path]:
    return sorted(_ownership(work).glob("instance-*.json"))


# --------------------------------------------------------------------------------------------
# Addition 2: the registry and every create run under the instance lock
# --------------------------------------------------------------------------------------------
def test_two_threads_with_the_same_run_id_never_both_create(tmp_path: Path) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine)
    snapshot, plan, options = _snapshot(tmp_path, compose=False), _plan(compose=False), _options(compose=False)
    image = backend.build(plan, snapshot, _ctx())
    barrier = threading.Barrier(4)
    outcomes: list[str] = []
    handles: list[RunHandle] = []

    def start() -> None:
        barrier.wait()
        try:
            handles.append(backend.run(plan, image, options, _ctx()))
            outcomes.append("started")
        except BoundaryError as exc:
            outcomes.append(exc.code.value)

    threads = [threading.Thread(target=start) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert sorted(outcomes) == ["CONFLICT", "CONFLICT", "CONFLICT", "started"], outcomes
    assert len(engine.created("container")) == 1, "one container, never a duplicate"
    (handle,) = handles
    assert backend.teardown(handle).state is CleanupState.CLEAN
    assert backend.outcome(RUN).state is RunState.DONE, "a refused second start never fails the run"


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


HANG_GUARD_S = 120.0
"""Only a hang guard: an expired wait is recorded and fails the test; it can never make it pass."""


def test_two_teardowns_of_one_run_are_serialised_under_a_forced_interleave(tmp_path: Path) -> None:
    """R-ER2-1 (R's mutation RM8): teardown holds the instance lock for its whole removal pass.

    The first teardown is held at its first removal command until the second teardown has either
    found the instance lock held (serialised: it waits, then finds nothing left) or run to its end
    (not serialised: the first then repeats a removal the second already made). Events decide the
    order; no timeout or sleep does. An equivalent of R's harness/test_r_er2_interleave.py, which
    uses a 1.5 s barrier instead.
    """
    engine = FakeEngine()
    backend = _backend(tmp_path, engine)
    handle = _start(backend, tmp_path, compose=True)
    owned = [o for o in engine.state.everything() if o.labels.get(LABEL_INSTANCE) == backend.instance]
    assert sorted(o.kind for o in owned) == ["container", "container", "network", "volume"]
    contended, release, first_held = threading.Event(), threading.Event(), threading.Event()
    backend._mutex = _WatchedLock(contended, release)  # type: ignore[assignment]  # same lock semantics
    stalled: list[str] = []

    def hold_the_first_removal(args: tuple[str, ...]) -> Any:
        if threading.current_thread().name == "first" and not first_held.is_set():
            first_held.set()
            if not release.wait(HANG_GUARD_S):
                stalled.append("the second teardown neither waited on the instance lock nor finished")
        return engine._answer(args)

    engine.on(["rm"], hold_the_first_removal)
    outcomes: dict[str, Any] = {}

    def teardown(name: str) -> None:
        try:
            outcomes[name] = backend.teardown(handle)
        except BaseException as exc:  # noqa: BLE001 - recorded and asserted on below
            outcomes[name] = exc
        finally:
            if name == "second":
                release.set()

    first = threading.Thread(target=teardown, args=("first",), name="first")
    first.start()
    if not first_held.wait(HANG_GUARD_S):
        stalled.append("the first teardown never reached a removal")
    second = threading.Thread(target=teardown, args=("second",), name="second")
    second.start()
    for thread in (first, second):
        thread.join(HANG_GUARD_S)
    assert stalled == [], stalled
    assert not first.is_alive()
    assert not second.is_alive()
    removals = [c for c in engine.commands() if c[:1] == ("rm",) or c[1:2] == ("rm",)]
    assert len(removals) == len(set(removals)) == len(owned), f"a recorded object was removed twice: {removals}"
    assert contended.is_set(), "the second teardown waited for the instance lock held by the first"
    statuses = [outcomes["first"], outcomes["second"]]
    assert all(isinstance(s, CleanupStatus) for s in statuses), statuses
    assert sum(s.removed for s in statuses) == len(owned), "every object is counted once"
    assert all(s.state is CleanupState.CLEAN for s in statuses), statuses
    assert not any(o.id in engine.ids(o.kind) for o in owned)


# --------------------------------------------------------------------------------------------
# Addition 3: recovery only of this owner's dead instances
# --------------------------------------------------------------------------------------------
def test_a_dead_record_of_another_owner_is_reported_and_never_recovered(tmp_path: Path) -> None:
    engine_a, engine_b = shared_engines()
    work = tmp_path / "shared"
    a = _backend(work, engine_a, owner="bnd-other")
    before = _resources(engine_a)
    _start(a, work / "a", compose=False)
    owned = _created_by(engine_a, before)
    a.close()
    (record,) = _records(work)
    b = _backend(work, engine_b)
    status = b.cleanup_by_label({LABEL_RUN: RUN})
    assert all(owned[kind] <= engine_b.ids(kind) for kind in owned), "never deleted"
    assert status.state is CleanupState.RESIDUAL
    assert any(record.name in r and "another owner" in r for r in status.residual), status.residual
    (container,) = owned["container"]
    assert f"container {container}: recorded by another owner; left in place" in status.residual
    assert record.exists(), "the other owner's record is left as it is"
    assert lock_path(record.parent, record.stem.removeprefix("instance-")).exists()


# --------------------------------------------------------------------------------------------
# Addition 4: the record lifecycle
# --------------------------------------------------------------------------------------------
def test_a_recovered_record_is_kept_while_anything_is_left_and_deleted_when_all_is_gone(tmp_path: Path) -> None:
    engine_a, engine_b = shared_engines()
    work = tmp_path / "shared"
    a = _backend(work, engine_a)
    before = _resources(engine_a)
    _start(a, work / "a", compose=False)
    (container,) = _created_by(engine_a, before)["container"]
    a.close()
    (record,) = _records(work)
    lock = lock_path(record.parent, record.stem.removeprefix("instance-"))
    b = _backend(work, engine_b)
    engine_b.on(["rm"], result(stderr="Error response from daemon: removal in progress", exit_code=1))
    first = b.cleanup_by_label({LABEL_OWNER: OWNER})
    assert first.state is CleanupState.RESIDUAL
    assert any(container in r for r in first.residual)
    assert record.exists(), "kept, because an entry is left"
    kept = json.loads(record.read_text(encoding="utf-8"))
    assert [e["state"] for e in kept["entries"] if e["object_id"] == container] == ["created"]
    engine_b.responses.pop(("rm",))
    second = b.cleanup_by_label({LABEL_OWNER: OWNER})
    (image,) = recovered_except_retained_images(second)
    assert container not in engine_b.ids("container")
    # R12.3: under cleanup_images=False the dead instance's image is adopted and kept, so the record is too.
    assert record.exists(), "kept, because the retained image is left"
    b.close()
    # An instance with cleanup_images on removes the image too: then every entry is gone, and so is the record.
    c = _backend(work, engine_b, cleanup_images=True)
    third = c.cleanup_by_label({LABEL_OWNER: OWNER})
    assert third.state is CleanupState.CLEAN, third.residual
    assert image not in engine_b.ids("image")
    assert not record.exists(), "every entry verified removed: the record goes"
    assert not lock.exists(), "and then its lock file"
    c.close()


def test_a_closed_instance_with_nothing_left_leaves_no_record(tmp_path: Path) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine)
    handle = _start(backend, tmp_path, compose=False)
    assert backend.teardown(handle).state is CleanupState.CLEAN
    assert _records(tmp_path)
    backend.close()
    assert _records(tmp_path) == []
    assert list(_ownership(tmp_path).glob("instance-*.lock")) == []


def test_a_dropped_backend_is_recoverable_like_a_crashed_one(tmp_path: Path) -> None:
    engine_a, engine_b = shared_engines()
    work = tmp_path / "shared"
    a = _backend(work, engine_a)
    before = _resources(engine_a)
    _start(a, work / "a", compose=False)
    owned = _created_by(engine_a, before)
    del a  # no close(): its lock goes with the object, like the OS releases a killed process's lock
    gc.collect()
    b = _backend(work, engine_b)
    status = b.cleanup_by_label({LABEL_OWNER: OWNER})
    recovered_except_retained_images(status)
    assert not any(owned[kind] & engine_b.ids(kind) for kind in owned)


# --------------------------------------------------------------------------------------------
# Addition 5: record integrity (an untrusted record authorises nothing)
# --------------------------------------------------------------------------------------------
def _entry(instance: str, object_id: str, **fields: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "seq": 1,
        "kind": "container",
        "name": "bnd-planted",
        "instance": instance,
        "owner": OWNER,
        "audit": AUDIT_A,
        "run": RUN,
        "execution": TOKEN,
        "scope": None,
        "state": "created",
        "object_id": object_id,
        "created_at": None,
        "note": None,
    }
    values.update(fields)
    return values


UNTRUSTED: dict[str, Any] = {
    "not-json": "{oops",
    "unknown-version": {"version": RECORD_VERSION + 1},
    "other-instance": {"instance": OTHER},
    "unknown-field": {"extra": True},
    "entry-unknown-field": {"entry": {"surprise": 1}},
    "entry-other-owner": {"entry": {"owner": "bnd-else"}},
    "entry-bad-kind": {"entry": {"kind": "secret"}},
    "entry-created-without-id": {"entry": {"object_id": None}},
    "entry-bad-name": {"entry": {"name": 5}},
    "entry-bad-seq": {"entry": {"seq": True}},
    "bad-owner": {"owner": ""},
    "bad-entries": {"entries": "x"},
}


@pytest.mark.parametrize("damage", list(UNTRUSTED.values()), ids=list(UNTRUSTED))
def test_an_untrusted_record_is_reported_and_nothing_is_deleted_from_it(tmp_path: Path, damage: Any) -> None:
    engine = FakeEngine()
    labels = {LABEL_INSTANCE: TOKEN, LABEL_OWNER: OWNER, LABEL_AUDIT: AUDIT_A, LABEL_EXECUTION: TOKEN, LABEL_RUN: RUN}
    planted = engine.plant("container", "bnd-planted", labels)
    directory = _ownership(tmp_path)
    directory.mkdir(parents=True)
    entry = _entry(TOKEN, planted.id)
    entry.update(damage.get("entry", {}) if isinstance(damage, dict) else {})
    data: dict[str, Any] = {"version": RECORD_VERSION, "instance": TOKEN, "owner": OWNER, "entries": [entry]}
    if isinstance(damage, dict):
        data.update({k: v for k, v in damage.items() if k != "entry"})
    text = damage if isinstance(damage, str) else json.dumps(data)
    record_path(directory, TOKEN).write_text(text, encoding="utf-8")
    backend = _backend(tmp_path, engine)
    status = backend.cleanup_by_label({LABEL_OWNER: OWNER})
    assert planted.id in engine.ids("container"), "nothing is removed on an untrusted record's authority"
    assert not [c for c in engine.commands() if c[:1] == ("rm",)]
    assert status.state is CleanupState.RESIDUAL
    assert any("cannot be trusted" in r for r in status.residual), status.residual
    assert record_path(directory, TOKEN).exists(), "and the record is left for an operator"


def test_a_record_that_is_not_a_regular_file_or_too_large_is_untrusted(tmp_path: Path) -> None:
    engine = FakeEngine()
    directory = _ownership(tmp_path)
    record_path(directory, TOKEN).mkdir(parents=True)
    big = record_path(directory, OTHER)
    big.write_bytes(b" " * (MAX_RECORD_BYTES + 1))
    status = _backend(tmp_path, engine).cleanup_by_label({LABEL_OWNER: OWNER})
    assert sum("not a regular file" in r for r in status.residual) == 1, status.residual
    assert sum("too large" in r for r in status.residual) == 1, status.residual


def test_a_record_linked_from_outside_the_ownership_directory_is_untrusted(tmp_path: Path) -> None:
    outside = tmp_path / "elsewhere.json"
    entry = _entry(TOKEN, "c" * 64)
    outside.write_text(
        json.dumps({"version": RECORD_VERSION, "instance": TOKEN, "owner": OWNER, "entries": [entry]}), "utf-8"
    )
    directory = _ownership(tmp_path)
    directory.mkdir(parents=True)
    try:
        record_path(directory, TOKEN).symlink_to(outside)
    except OSError as exc:  # pragma: no cover - Windows without the symlink privilege
        pytest.skip(f"symbolic links cannot be created here ({type(exc).__name__}); NOT_RUN, not a pass")
    engine = FakeEngine()
    status = _backend(tmp_path, engine).cleanup_by_label({LABEL_OWNER: OWNER})
    assert any("out of place" in r for r in status.residual), status.residual
    assert not [c for c in engine.commands() if c[:1] == ("rm",)]


def test_a_record_resolving_outside_the_ownership_directory_is_untrusted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The portable form of the link test: the record's real path is elsewhere (as a link would make it)."""
    entry = _entry(TOKEN, "c" * 64)
    directory = _ownership(tmp_path)
    directory.mkdir(parents=True)
    record = record_path(directory, TOKEN)
    record.write_text(json.dumps({"version": RECORD_VERSION, "instance": TOKEN, "owner": OWNER, "entries": [entry]}))
    elsewhere = str(tmp_path / "elsewhere" / record.name)
    real = os.path.realpath

    def resolve(path: Any, *args: Any, **kwargs: Any) -> str:
        return elsewhere if Path(path).name == record.name else real(path, *args, **kwargs)

    monkeypatch.setattr(os.path, "realpath", resolve)
    engine = FakeEngine()
    engine.plant("container", "bnd-planted", {LABEL_OWNER: OWNER})
    status = _backend(tmp_path, engine).cleanup_by_label({LABEL_OWNER: OWNER})
    assert any("out of place" in r for r in status.residual), status.residual
    assert not [c for c in engine.commands() if c[:1] == ("rm",)]


# --------------------------------------------------------------------------------------------
# Addition 11: liveness is the OS lock of a real process (a killed process never holds it)
# --------------------------------------------------------------------------------------------
def test_a_killed_processs_lock_is_acquirable_and_a_live_processs_is_not(tmp_path: Path) -> None:
    path = tmp_path / "instance.lock"
    child = subprocess.Popen(
        [*child_python("-I"), str(LOCK_HOLDER), str(path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=tmp_path,
    )
    try:
        assert child.stdout is not None
        assert child.stdout.readline().strip() == b"LOCKED", child.stderr.read() if child.stderr else b""
        probe = InstanceLock(path)
        assert not probe.try_acquire(), "a live process's lock is never taken"
        child.kill()
        child.wait(30)
        # Windows releases a dead process's byte-range lock asynchronously ("depends on available
        # system resources"); until then the instance still looks alive, the safe direction.
        deadline = time.monotonic() + 15
        while not probe.try_acquire() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert probe.held, "the OS released the killed process's lock"
        probe.release()
    finally:
        if child.poll() is None:  # pragma: no cover - only after a failed assertion
            child.kill()
            child.wait(30)
        for stream in (child.stdout, child.stderr):
            if stream is not None:
                stream.close()


def test_two_stores_in_one_process_have_separate_live_locks(tmp_path: Path) -> None:
    one = OwnershipStore(tmp_path, owner=OWNER)
    two = OwnershipStore(tmp_path, owner=OWNER)
    assert one.instance != two.instance
    assert not InstanceLock(lock_path(tmp_path, one.instance)).try_acquire()
    one.close()
    two.close()
    assert list(tmp_path.iterdir()) == []


# --------------------------------------------------------------------------------------------
# Addition 6: every generated name fits NameStr (128) and, for container names, 63
# --------------------------------------------------------------------------------------------
def test_every_generated_name_fits_at_the_maximum_identifier_lengths() -> None:
    run_id = "run_" + "R" * 96
    audit = "aud_" + "Z" * 26
    key = "k" * 63
    service = "s" * 63
    assert RUN_ID_RE.fullmatch(run_id)
    assert AUDIT_ID_RE.fullmatch(audit)
    assert KEY_RE.fullmatch(key)
    assert SERVICE_RE.fullmatch(service)
    project = project_name(run_id, TOKEN)
    containers = [container_name(project, service), container_name(project, "canary")]
    names = [
        project,
        *containers,
        f"{project}-{service}-1",  # a compose container (compose names it; Boundary checks it is free)
        f"{project}_{key}",  # a project network or volume
        outside_network_name(project),
        image_tag(project, service),
        standin_name(audit, key, scope="per_run", token=TOKEN),
        standin_name(audit, key, scope="per_audit", token=OTHER),
    ]
    assert all(len(name) <= 128 for name in names), [(len(n), n) for n in names if len(n) > 128]
    assert all(NAME_RE.fullmatch(name) for name in containers), "container names Boundary chooses are <= 63"
    assert all(TOKEN[:24] in name for name in (project, *containers)), "the cut never removes the token"
    assert standin_name(audit, key, scope="per_audit", token=OTHER).endswith(OTHER[:24])


# --------------------------------------------------------------------------------------------
# Addition 9: identity tokens never enter a container (argv only as --label values; no env, no files)
# --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("compose", [False, True], ids=["single", "compose"])
def test_no_identity_token_enters_a_container_except_as_a_label_value(tmp_path: Path, compose: bool) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine)
    outcome = backend.execute(
        _plan(compose=compose), _snapshot(tmp_path, compose=compose), _options(compose=compose), _ctx()
    )
    assert outcome.state is RunState.DONE, outcome.notes
    execution = next(
        a.split("=", 1)[1]
        for c in engine.commands()
        for a in c
        if a.startswith(f"{LABEL_EXECUTION}=") and c[:1] in (("run",), ("volume",), ("network",))
    )
    tokens = (backend.instance, execution)
    for call in engine.calls:
        args = call.args
        if args[:1] in (("run",), ("exec",)):
            for i, arg in enumerate(args):
                if any(token in arg for token in tokens):
                    assert args[i - 1] == "--label", (args[0], arg)
                    assert arg.split("=", 1)[0] in (LABEL_INSTANCE, LABEL_EXECUTION), arg
        if args[:1] == ("exec",):
            assert not any(token[:24] in arg for token in tokens for arg in args), "exec carries no name or token"
        if call.stdin is not None:
            assert not any(token.encode() in call.stdin for token in tokens), "no copied file carries a token"
    for override in (tmp_path / "work" / "runs").rglob("compose.override.yaml"):
        data = yaml.load(override.read_text(encoding="utf-8"), Loader=_OverrideLoader)  # noqa: S506 - SafeLoader
        for spec in data["services"].values():
            assert not {"environment", "env_file"} & set(spec), "the override passes no environment or file"


# --------------------------------------------------------------------------------------------
# Addition 10: residual limits (receipt <= 100, CleanupStatus <= 1000, counts never dropped)
# --------------------------------------------------------------------------------------------
def test_residual_lists_are_capped_truthfully_in_the_receipt_and_the_status(tmp_path: Path) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine)
    handle = _start(backend, tmp_path, compose=False)
    (run_argv,) = [c for c in engine.commands() if c[:1] == ("run",)]
    identity = {
        a.split("=", 1)[0]: a.split("=", 1)[1] for i, a in enumerate(run_argv) if i and run_argv[i - 1] == "--label"
    }
    for n in range(150):  # leftovers carrying this execution's identity but never recorded
        engine.plant("container", f"stray-{n}", identity)
    status = backend.teardown(handle)
    assert status.state is CleanupState.RESIDUAL
    assert len(status.residual) == 150
    receipt = backend.receipt(handle)
    assert len(receipt.cleanup.residual) == 100
    assert receipt.cleanup.residual[-1] == "... 51 more not shown"
    assert all(len(item) <= 256 for item in (*status.residual, *receipt.cleanup.residual))
    assert len(engine.objects("container")) == 150, "reported, never removed"
    many = [engine.plant("volume", f"orphan-{n}", {LABEL_OWNER: OWNER, LABEL_RUN: RUN}) for n in range(1200)]
    swept = backend.cleanup_by_label({LABEL_OWNER: OWNER})
    assert len(swept.residual) == 1000
    assert swept.residual[-1].endswith("more not shown")
    shown = int(swept.residual[-1].split()[1])
    assert shown + 999 == 150 + len(many), "the count of what is not shown is never dropped"


def test_cleanup_selectors_still_refuse_non_boundary_labels(tmp_path: Path) -> None:
    backend = _backend(tmp_path, FakeEngine())
    with pytest.raises(BoundaryError) as caught:
        backend.cleanup_by_label({"com.example": "x"})
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT
    assert os.path.isdir(_ownership(tmp_path))

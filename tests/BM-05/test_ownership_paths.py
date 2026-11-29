"""E-R2 failure paths: unverifiable creations, unconfirmed IDs, recovery of intents, ledger edges.

Every creation Boundary cannot verify is refused or left as an open intent, and an intent is later
resolved only by its token-bearing name with this execution's exact identity. Engine answers are
synthetic (:mod:`bm05_fake_engine`); none of this is evidence about a real engine.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from bm05_fake_engine import FakeEngine, shared_engines
from bm05_fakes import RecordedCli, result
from bm05_ownership import (
    AUDIT_A,
    OWNER,
    RETAINED_IMAGE,
    RUN,
    _backend,
    _ctx,
    _options,
    _plan,
    _snapshot,
    _start,
)

from ontral_boundary.contracts.enums import CleanupState
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.execution.cleanup import Ledger, discover, remove_verified
from ontral_boundary.execution.docker_cli import CliStartError
from ontral_boundary.execution.lifecycle import RunState
from ontral_boundary.execution.ownership import (
    RECORD_VERSION,
    ForeignRecord,
    OwnershipStore,
    foreign_records,
    lock_path,
    record_path,
)
from ontral_boundary.execution.plan import LABEL_AUDIT, LABEL_EXECUTION, LABEL_INSTANCE, LABEL_OWNER, LABEL_RUN

CID = "c" * 64
DEAD = "d" * 32


def _labelled(store: OwnershipStore, execution: str = "e" * 32) -> dict[str, str]:
    return {LABEL_INSTANCE: store.instance, LABEL_OWNER: OWNER, LABEL_AUDIT: AUDIT_A, LABEL_EXECUTION: execution}


def _inspect(obj: dict[str, Any]) -> Any:
    return result(json.dumps([obj]))


# --------------------------------------------------------------------------------------------
# Creations that cannot be verified
# --------------------------------------------------------------------------------------------
def test_a_started_container_that_cannot_be_verified_fails_the_run_and_is_never_trusted(tmp_path: Path) -> None:
    engine = FakeEngine().on(["run"], result("f" * 64 + "\n"))  # an ID the engine never shows
    backend = _backend(tmp_path, engine)
    outcome = backend.execute(_plan(compose=False), _snapshot(tmp_path, compose=False), _options(compose=False), _ctx())
    assert outcome.state is RunState.FAILED
    assert any("could not be verified" in note for note in outcome.notes), outcome.notes
    assert not [c for c in engine.commands() if c[:1] == ("exec",)], "nothing runs in an unverified container"
    assert outcome.receipt.cleanup.status is CleanupState.CLEAN, "its intent resolved: verified absent by name"


def test_a_name_whose_freedom_is_unknown_is_never_created(tmp_path: Path) -> None:
    engine = FakeEngine().on(["inspect", "--type", "container"], result(timed_out=True))
    backend = _backend(tmp_path, engine)
    outcome = backend.execute(_plan(compose=False), _snapshot(tmp_path, compose=False), _options(compose=False), _ctx())
    assert outcome.state is RunState.FAILED
    assert not [c for c in engine.commands() if c[:1] == ("run",)]
    assert any("is free is unknown" in note for note in outcome.notes), outcome.notes


def test_an_unconfirmed_compose_container_is_found_by_its_name_and_removed(tmp_path: Path) -> None:
    engine = FakeEngine()

    def ps(args: tuple[str, ...]) -> Any:
        return result() if "ps" in args else engine._answer(args)

    engine.on(["compose", "--project-name"], ps)
    backend = _backend(tmp_path, engine)
    outcome = backend.execute(_plan(compose=True), _snapshot(tmp_path, compose=True), _options(compose=True), _ctx())
    assert outcome.state is RunState.FAILED
    assert any("no verified container" in note for note in outcome.notes), outcome.notes
    assert engine.created("container", "-main-1"), "compose did create it"
    assert outcome.receipt.cleanup.status is CleanupState.CLEAN, outcome.receipt.cleanup.residual
    assert not [o for o in engine.objects("container") if o.labels.get(LABEL_INSTANCE) == backend.instance]


def test_a_stand_in_that_cannot_be_created_fails_the_run(tmp_path: Path) -> None:
    engine = FakeEngine().on(["volume", "create"], result(stderr="Error response from daemon", exit_code=1))
    backend = _backend(tmp_path, engine)
    outcome = backend.execute(_plan(compose=True), _snapshot(tmp_path, compose=True), _options(compose=True), _ctx())
    assert outcome.state is RunState.FAILED
    assert any("could not be created as Boundary's own" in note for note in outcome.notes), outcome.notes
    assert outcome.receipt.cleanup.status is CleanupState.CLEAN


def test_a_vanished_per_audit_stand_in_is_recreated_not_assumed(tmp_path: Path) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine)
    snapshot = _snapshot(tmp_path, compose=True)
    first = backend.execute(_plan(compose=True), snapshot, _options(compose=True), _ctx(), standin_scope="per_audit")
    (standin,) = [o for o in engine.objects("volume") if o.name.startswith("bnd-ext-")]
    engine.state.remove("volume", standin)
    second = backend.execute(
        _plan(compose=True), snapshot, _options(compose=True), _ctx(run="run_shared_2"), standin_scope="per_audit"
    )
    assert (first.state, second.state) == (RunState.DONE, RunState.DONE), second.notes
    assert len([c for c in engine.commands() if c[:2] == ("volume", "create")]) == 2
    assert backend.end_audit(AUDIT_A).state is CleanupState.CLEAN
    assert not [o for o in engine.objects("volume") if o.name.startswith("bnd-ext-")]


def test_a_sealed_network_that_cannot_be_created_fails_the_run(tmp_path: Path) -> None:
    engine = FakeEngine().on(["network", "create"], result(stderr="Error response from daemon", exit_code=1))
    engine.on(["image", "inspect"], result("sha256:" + "e" * 64))
    canary = "registry.invalid/boundary-canary@sha256:" + "c" * 64  # synthetic: never pulled or run
    backend = _backend(tmp_path, engine, canary_image=canary, canary_provenance="synthetic test pin")
    handle = _start(backend, tmp_path, compose=True)
    with pytest.raises(BoundaryError) as caught:
        backend.topology.sealed(handle, outside_canary=True)
    assert caught.value.code is ErrorCode.EXECUTION_BACKEND_UNAVAILABLE
    assert backend.teardown(handle).state is CleanupState.CLEAN


def test_an_image_not_verified_as_built_here_is_never_recorded_or_removed(tmp_path: Path) -> None:
    engine = FakeEngine()
    real = engine._answer

    def strip_labels(args: tuple[str, ...]) -> Any:
        answer = real(args)
        data = json.loads(answer.stdout_text())
        for obj in data:
            obj["Config"]["Labels"] = {"com.example": "theirs"}
        return result(json.dumps(data))

    engine.on(["inspect", "--type", "image"], strip_labels)
    backend = _backend(tmp_path, engine, cleanup_images=True)
    outcome = backend.execute(_plan(compose=False), _snapshot(tmp_path, compose=False), _options(compose=False), _ctx())
    assert any("not verified as built by this instance" in note for note in outcome.notes), outcome.notes
    images = engine.ids("image")
    backend.end_audit(AUDIT_A)
    assert engine.ids("image") == images, "an unrecorded image is never removed"
    assert not [c for c in engine.commands() if c[:2] == ("image", "rm")]


def test_an_image_built_twice_is_recorded_once(tmp_path: Path) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine, cleanup_images=True)
    snapshot = _snapshot(tmp_path, compose=False)
    for run in ("run_a", "run_b"):
        backend._images.clear()  # force a second real build of the same content
        assert (
            backend.execute(_plan(compose=False), snapshot, _options(compose=False), _ctx(run=run)).state
            is RunState.DONE
        )
    status = backend.end_audit(AUDIT_A)
    assert status.state is CleanupState.CLEAN, status.residual
    assert len([c for c in engine.commands() if c[:2] == ("image", "rm")]) == len(engine.created("image"))


# --------------------------------------------------------------------------------------------
# Recovery of a dead instance's intents
# --------------------------------------------------------------------------------------------
def test_a_dead_instances_intents_are_resolved_by_name_or_closed_as_never_created(tmp_path: Path) -> None:
    engine_a, engine_b = shared_engines()

    def created_but_failed(args: tuple[str, ...]) -> Any:
        engine_a._answer(args)  # the engine creates it; the CLI reports a failure
        return result(stderr="error during connect: the connection was reset", exit_code=1)

    engine_a.on(["run"], created_but_failed)
    work = tmp_path / "shared"
    a = _backend(work, engine_a)
    with pytest.raises(BoundaryError):
        _start(a, work, compose=False)  # no teardown follows: the instance "crashes" next
    (container,) = engine_a.objects("container")
    a._store.intent("volume", "bnd-never-made", audit=AUDIT_A, run=RUN, execution="e" * 32)  # crash before create
    survivor = engine_a.plant("container", "survivor", {LABEL_OWNER: OWNER})
    instance = a.instance
    a.close()
    b = _backend(work, engine_b)
    status = b.cleanup_by_label({LABEL_OWNER: OWNER})
    assert container.id not in engine_b.ids("container"), "the unconfirmed container is found by name and removed"
    assert survivor.id in engine_b.ids("container")
    *retained, unrecorded = status.residual
    assert unrecorded == (
        f"container {survivor.id}: not recorded by this instance or a dead instance of its owner; left in place"
    )
    # R12.3: the dead instance's image, retained under cleanup_images=False, is listed by full ID; the dead
    # record is kept holding only that image (everything else is recovered), so later sweeps report it too.
    assert len(retained) == 1, status.residual
    assert RETAINED_IMAGE.fullmatch(retained[0]), retained
    assert status.removed == 1
    (kept,) = (work / "work" / "ownership").glob(f"instance-{instance}.json")
    open_entries = [e for e in json.loads(kept.read_text(encoding="utf-8"))["entries"] if e["state"] != "removed"]
    assert [(e["kind"], e["state"]) for e in open_entries] == [("image", "created")], open_entries


def test_a_hand_written_dead_record_with_a_never_created_intent_is_closed(tmp_path: Path) -> None:
    directory = tmp_path / "work" / "ownership"
    directory.mkdir(parents=True)
    entry = {
        "seq": 1,
        "kind": "container",
        "name": "bnd-never-made",
        "instance": DEAD,
        "owner": OWNER,
        "audit": AUDIT_A,
        "run": RUN,
        "execution": "e" * 32,
        "scope": None,
        "state": "intent",
        "object_id": None,
        "created_at": None,
        "note": None,
    }
    record_path(directory, DEAD).write_text(
        json.dumps({"version": RECORD_VERSION, "instance": DEAD, "owner": OWNER, "entries": [entry]}), "utf-8"
    )
    status = _backend(tmp_path, FakeEngine()).cleanup_by_label({LABEL_RUN: RUN})
    assert status.state is CleanupState.CLEAN, status.residual
    assert not record_path(directory, DEAD).exists()
    assert not lock_path(directory, DEAD).exists()


# --------------------------------------------------------------------------------------------
# Ledger and record edges
# --------------------------------------------------------------------------------------------
def test_confirm_records_only_an_object_with_the_exact_identity_and_name(tmp_path: Path) -> None:
    store = OwnershipStore(tmp_path / "own", owner=OWNER)
    ledger = Ledger(store, 5)
    labels = _labelled(store)
    cases = {
        "absent": result("[]", "Error: No such object", exit_code=1),
        "other-labels": _inspect({"Id": CID, "Name": "/bnd-x", "Config": {"Labels": {"com.example": "x"}}}),
        "no-id": _inspect({"Name": "/bnd-x", "Config": {"Labels": labels}}),
        "other-name": _inspect({"Id": CID, "Name": "/bnd-y", "Config": {"Labels": labels}}),
    }
    for answer in cases.values():
        entry = store.intent("container", "bnd-x", audit=AUDIT_A, run=RUN, execution="e" * 32)
        assert not ledger.confirm(RecordedCli().on(["inspect"], answer), entry, CID)
        assert entry.state == "intent"
    good = store.intent("container", "bnd-x", audit=AUDIT_A, run=RUN, execution="e" * 32)
    cli = RecordedCli().on(["inspect"], _inspect({"Id": CID, "Name": "/bnd-x", "Config": {"Labels": labels}}))
    assert ledger.confirm(cli, good, CID)
    assert (good.state, good.object_id) == ("created", CID)
    store.close()


def test_a_failing_cli_never_counts_as_removed_or_listed(tmp_path: Path) -> None:
    store = OwnershipStore(tmp_path / "own", owner=OWNER)
    entry = store.intent("container", "bnd-x", audit=AUDIT_A, run=RUN, execution="e" * 32)
    store.created(entry, CID)
    present = _inspect({"Id": CID, "Name": "/bnd-x", "Config": {"Labels": _labelled(store)}})
    broken = RecordedCli().on(["inspect"], present).on(["rm"], CliStartError("the CLI could not start"))
    outcome = remove_verified(broken, entry, 5)
    assert (outcome.outcome, outcome.reason) == ("left", "the removal could not run (EXECUTION_BACKEND_UNAVAILABLE)")
    found, failures = discover(RecordedCli().on(["ps"], CliStartError("x")), {LABEL_RUN: RUN}, ["container"], 5)
    assert found == []
    assert failures == ["containers: the label listing could not run (EXECUTION_BACKEND_UNAVAILABLE)"]
    intent = store.intent("container", "bnd-x", audit=AUDIT_A, run=RUN, execution="e" * 32)
    nameless = RecordedCli().on(["inspect"], _inspect({"Name": "/bnd-x", "Config": {"Labels": _labelled(store)}}))
    unread = remove_verified(nameless, intent, 5)
    assert (unread.outcome, unread.reason) == ("left", "the object's identity could not be read")
    store.close()


def test_an_intent_resolved_during_removal_records_its_identity_first(tmp_path: Path) -> None:
    store = OwnershipStore(tmp_path / "own", owner=OWNER)
    entry = store.intent("container", "bnd-x", audit=AUDIT_A, run=RUN, execution="e" * 32)
    present = _inspect({"Id": CID, "Name": "/bnd-x", "Config": {"Labels": _labelled(store)}})
    gone = result("[]", "Error: No such object", exit_code=1)
    answers = iter([present, present, gone])
    cli = RecordedCli().on(["inspect"], lambda a: next(answers)).on(["rm"], result(CID))
    removed, residual = Ledger(store, 5).remove(cli, [entry])
    assert (removed, residual) == (1, [])
    assert (entry.state, entry.object_id) == ("removed", CID)
    store.close()
    assert not store.path.exists()


def test_record_helpers_are_inert_without_a_held_lock(tmp_path: Path) -> None:
    assert list(foreign_records(tmp_path / "missing", own_instance=DEAD, owner=OWNER)) == []
    record = ForeignRecord(DEAD, tmp_path / "x.json", "alive")
    record.persist()
    record.finish()
    assert not (tmp_path / "x.json").exists()
    store = OwnershipStore(tmp_path / "own", owner=OWNER)
    assert store.lock.try_acquire(), "taking a lock this object already holds is a no-op"
    store.close()

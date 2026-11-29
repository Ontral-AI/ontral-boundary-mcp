"""E-R2: a Boundary execution never deletes, modifies or adopts another execution's or audit's Docker resource.

Every scenario runs on :mod:`bm05_fake_engine`, a deterministic stateful fake engine shared by two
or more backends (two simulated Boundary processes). It proves control flow and command construction
only; real isolation is engine-only (must-prove list in ``docs/modules/BM-05.md``).

Scenario numbers are the E-R2 authorisation's section 5.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

import pytest
import yaml
from bm05_fake_engine import FakeEngine, shared_engines
from bm05_fakes import result
from bm05_ownership import (
    AUDIT_A,
    AUDIT_B,
    COMPOSE,
    OWNER,
    RETAINED_IMAGE,
    RUN,
    _alive,
    _backend,
    _created_by,
    _ctx,
    _options,
    _plan,
    _real_volume,
    _resources,
    _snapshot,
    _start,
)

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import CleanupState, ReceiptStatus
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.execution import ownership as ownership_module
from ontral_boundary.execution import plan as plan_module
from ontral_boundary.execution.compose_override import analyse
from ontral_boundary.execution.lifecycle import RunState
from ontral_boundary.execution.plan import LABEL_AUDIT, LABEL_INSTANCE, LABEL_OWNER, LABEL_RUN, boundary_labels
from ontral_boundary.execution.run import DockerBackend


# --------------------------------------------------------------------------------------------
# 1, 2, 6: colliding caller run IDs across processes and audits
# --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("compose", [False, True], ids=["single", "compose"])
@pytest.mark.parametrize("audit_b", [AUDIT_A, AUDIT_B], ids=["same-audit", "other-audit"])
def test_two_processes_with_the_same_run_id_never_touch_each_others_resources(
    tmp_path: Path, compose: bool, audit_b: str
) -> None:
    """Scenarios 1 and 2: process B runs to the end with A's run ID; A's resources survive, then A cleans up."""
    engine_a, engine_b = shared_engines()
    _real_volume(engine_a)
    a = _backend(tmp_path / "a", engine_a)
    b = _backend(tmp_path / "b", engine_b)
    before = _resources(engine_a)
    handle_a = _start(a, tmp_path / "a", compose=compose)
    owned_a = _created_by(engine_a, before)
    assert owned_a["container"], "A started its container(s)"

    outcome_b = b.execute(
        _plan(compose=compose), _snapshot(tmp_path / "b", compose=compose), _options(compose=compose), _ctx(audit_b)
    )

    assert _alive(engine_a, owned_a), "B's run and teardown left every resource of A in place"
    assert outcome_b.receipt.cleanup.status is CleanupState.CLEAN, outcome_b.notes
    status_a = a.teardown(handle_a)
    assert status_a.state is CleanupState.CLEAN, status_a.residual
    assert not any(owned_a[kind] & engine_a.ids(kind) for kind in owned_a), "A's own resources are removed"
    assert any(v.name == "reservation-lab-data" for v in engine_a.objects("volume")), "the real volume is never touched"


def test_a_cancelled_run_never_tears_down_the_other_active_run(tmp_path: Path) -> None:
    """Scenario 6: B (same run ID) is cancelled mid-phase; A stays active and completes."""
    engine_a, engine_b = shared_engines()
    a = _backend(tmp_path / "a", engine_a)
    b = _backend(tmp_path / "b", engine_b)
    before = _resources(engine_a)
    handle_a = _start(a, tmp_path / "a", compose=False)
    owned_a = _created_by(engine_a, before)
    cancel = CancelToken()

    def cancel_now(args: tuple[str, ...]) -> Any:
        cancel.cancel("scenario 6")
        return result(cancelled=True, argv=args)

    engine_b.on(["exec"], cancel_now)
    outcome_b = b.execute(
        _plan(compose=False), _snapshot(tmp_path / "b", compose=False), _options(compose=False), _ctx(cancel=cancel)
    )
    assert outcome_b.state is RunState.CANCELLED
    assert _alive(engine_a, owned_a), "A's container survives B's cancellation"
    assert a.exec_in(handle_a, "main", ("true",), 10).exit_code == 0, "A's run is still usable"
    assert a.teardown(handle_a).state is CleanupState.CLEAN


# --------------------------------------------------------------------------------------------
# 3, 4, 5: forged labels, replaced objects, reused names
# --------------------------------------------------------------------------------------------
def test_a_resource_with_matching_run_labels_but_another_owner_is_left_in_place(tmp_path: Path) -> None:
    """Scenario 3."""
    engine = FakeEngine()
    planted = engine.plant("container", "planted", {LABEL_RUN: RUN, LABEL_AUDIT: AUDIT_A, LABEL_OWNER: "someone-else"})
    backend = _backend(tmp_path, engine)
    outcome = backend.execute(_plan(compose=False), _snapshot(tmp_path, compose=False), _options(compose=False), _ctx())
    assert outcome.state is RunState.DONE, outcome.notes
    assert planted.id in engine.ids("container")
    assert outcome.receipt.cleanup.status is CleanupState.CLEAN, "the run's own resources are gone"


def test_a_replaced_object_with_the_same_name_and_labels_is_never_deleted(tmp_path: Path) -> None:
    """Scenario 4: the recorded container vanished and an impostor took its name and every label."""
    engine = FakeEngine()
    backend = _backend(tmp_path, engine)
    before = _resources(engine)
    handle = _start(backend, tmp_path, compose=False)
    (original_id,) = _created_by(engine, before)["container"]
    original = engine.state.objects["container"][original_id]
    engine.state.remove("container", original)
    impostor = engine.plant("container", original.name, dict(original.labels))
    status = backend.teardown(handle)
    assert impostor.id in engine.ids("container"), "an object with an unexpected ID is never deleted"
    assert status.removed == 0
    assert status.state is CleanupState.RESIDUAL, "the impostor claims this execution's identity: reported"
    assert status.residual == (
        f"container {impostor.id}: carries this execution's labels but no record entry; left in place",
    )
    assert not [c for c in engine.commands() if c[:1] == ("rm",)], "nothing is removed by name or by label"


def test_a_name_reused_after_its_object_disappeared_is_refused_not_adopted(tmp_path: Path) -> None:
    """Scenario 5: a per-audit stand-in vanished; a lookalike volume (same name and labels) is never adopted."""
    engine = FakeEngine()
    _real_volume(engine)
    backend = _backend(tmp_path, engine)
    before = _resources(engine)
    first = _start(backend, tmp_path, compose=True, scope="per_audit", run="run_first_1")
    standins = {v for v in _created_by(engine, before)["volume"] if v.startswith("bnd-ext-")}
    assert len(standins) == 1
    (name,) = standins
    backend.teardown(first)
    original = engine.state.objects["volume"][name]
    engine.state.remove("volume", original)
    lookalike = engine.plant("volume", name, dict(original.labels))
    with pytest.raises(BoundaryError) as caught:
        _start(backend, tmp_path / "second", compose=True, scope="per_audit", run="run_second_1")
    assert caught.value.code is ErrorCode.CONFLICT
    assert engine.state.objects["volume"][name] is lookalike, "left untouched"


# --------------------------------------------------------------------------------------------
# 7, 8: retries after partial failure, and orphan sweeps meeting foreign resources
# --------------------------------------------------------------------------------------------
def test_cleanup_is_retried_after_a_partial_failure_and_then_clean(tmp_path: Path) -> None:
    """Scenario 7: the first removal fails; the residual is listed truthfully; a retry removes it."""
    engine = FakeEngine()
    backend = _backend(tmp_path, engine)
    before = _resources(engine)
    handle = _start(backend, tmp_path, compose=False)
    (container,) = _created_by(engine, before)["container"]
    engine.on(["rm"], result(stderr="Error response from daemon: removal in progress", exit_code=1))
    first = backend.teardown(handle)
    assert first.state is CleanupState.RESIDUAL
    assert any(container in r for r in first.residual)
    assert container in engine.ids("container")
    engine.responses.pop(("rm",))
    retry = backend.cleanup_by_label({LABEL_RUN: RUN})
    assert retry.state is CleanupState.CLEAN, retry.residual
    assert container not in engine.ids("container")


def test_an_orphan_sweep_reports_a_foreign_resource_and_never_removes_it(tmp_path: Path) -> None:
    """Scenario 8: the selector matches a resource no record of this or any dead instance holds."""
    engine = FakeEngine()
    labels = {LABEL_RUN: RUN, LABEL_AUDIT: AUDIT_A, LABEL_OWNER: OWNER}
    foreign = [engine.plant(kind, f"foreign-{kind}", dict(labels)) for kind in ("container", "network", "volume")]
    backend = _backend(tmp_path, engine)
    status = backend.cleanup_by_label({LABEL_OWNER: OWNER})
    assert all(obj.id in engine.ids(obj.kind) for obj in foreign), "left in place"
    assert status.state is CleanupState.RESIDUAL
    assert all(any(obj.id in r or obj.name in r for r in status.residual) for obj in foreign)
    assert status.removed == 0


# --------------------------------------------------------------------------------------------
# 9: stand-in naming inputs
# --------------------------------------------------------------------------------------------
def test_per_audit_and_per_run_stand_ins_never_share_a_name_or_a_teardown(tmp_path: Path) -> None:
    """Scenario 9: same audit, same key, same run ID, two instances and both scopes."""
    engine_a, engine_b = shared_engines()
    _real_volume(engine_a)
    a = _backend(tmp_path / "a", engine_a)
    b = _backend(tmp_path / "b", engine_b)
    before = _resources(engine_a)
    handle_a = _start(a, tmp_path / "a", compose=True, scope="per_audit")
    standin_a = {v for v in _created_by(engine_a, before)["volume"] if v.startswith("bnd-ext-")}
    mid = _resources(engine_a)
    handle_b = _start(b, tmp_path / "b", compose=True, scope="per_run")
    standin_b = {v for v in _created_by(engine_a, mid)["volume"] if v.startswith("bnd-ext-")}
    assert len(standin_a) == len(standin_b) == 1
    assert standin_a != standin_b
    b.teardown(handle_b)
    b.end_audit(AUDIT_A)
    assert standin_a <= engine_a.ids("volume"), "B never removes A's per-audit stand-in"
    assert not standin_b & engine_a.ids("volume"), "B's per-run stand-in is removed with B's run"
    a.teardown(handle_a)
    assert standin_a <= engine_a.ids("volume"), "a per-audit stand-in outlives its run"
    assert a.end_audit(AUDIT_A).state is CleanupState.CLEAN
    assert not standin_a & engine_a.ids("volume"), "and goes at the end of its own audit"


# --------------------------------------------------------------------------------------------
# 10: concurrency
# --------------------------------------------------------------------------------------------
def test_two_workers_driving_the_same_lifecycle_never_double_delete_or_adopt(tmp_path: Path) -> None:
    """Scenario 10: two backends run the same run ID concurrently; two threads tear one run down at once."""
    engine_a, engine_b = shared_engines()
    _real_volume(engine_a)
    a = _backend(tmp_path / "a", engine_a)
    b = _backend(tmp_path / "b", engine_b)
    outcomes: dict[str, Any] = {}

    def drive(name: str, backend: DockerBackend) -> None:
        root = tmp_path / name
        outcomes[name] = backend.execute(
            _plan(compose=True), _snapshot(root, compose=True), _options(compose=True), _ctx()
        )

    threads = [threading.Thread(target=drive, args=(n, x)) for n, x in (("a", a), ("b", b))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    states = {name: (o.state, o.receipt.cleanup.status) for name, o in outcomes.items()}
    assert set(states) == {"a", "b"}
    assert all(cleanup is CleanupState.CLEAN for _, cleanup in states.values()), outcomes
    assert all(state is RunState.DONE for state, _ in states.values()), {k: v.notes for k, v in outcomes.items()}
    leftovers = [o for o in engine_a.state.everything() if o.labels.get(LABEL_OWNER) == OWNER and o.kind != "image"]
    assert [o.name for o in leftovers] == [], "each removed exactly its own"

    one = _backend(tmp_path / "one", FakeEngine())
    handle = _start(one, tmp_path / "one", compose=False)
    statuses: list[Any] = []
    workers = [threading.Thread(target=lambda: statuses.append(one.teardown(handle))) for _ in range(2)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(60)
    assert [s.state for s in statuses] == [CleanupState.CLEAN, CleanupState.CLEAN]
    assert sum(s.removed for s in statuses) == 1, "removed once"


# --------------------------------------------------------------------------------------------
# Positive control, crash and recovery, a live record, partial creation
# --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("compose", [False, True], ids=["single", "compose"])
def test_positive_control_own_resources_are_removed_and_clean_is_reported(tmp_path: Path, compose: bool) -> None:
    engine = FakeEngine()
    _real_volume(engine)
    backend = _backend(tmp_path, engine, cleanup_images=True)
    before = {kind: engine.ids(kind) for kind in ("container", "network", "volume", "image")}
    outcome = backend.execute(
        _plan(compose=compose), _snapshot(tmp_path, compose=compose), _options(compose=compose), _ctx()
    )
    assert outcome.state is RunState.DONE, outcome.notes
    assert outcome.receipt.cleanup.status is CleanupState.CLEAN
    assert {k: engine.ids(k) for k in ("container", "network", "volume")} == {
        k: before[k] for k in ("container", "network", "volume")
    }
    assert backend.end_audit(AUDIT_A).state is CleanupState.CLEAN
    assert engine.ids("image") == before["image"], "images built for the audit go at audit end when configured"


def test_a_dead_instance_is_recovered_by_record_and_foreign_resources_stay(tmp_path: Path) -> None:
    """Crash and recovery: A's instance dies with resources up; B's sweep removes exactly A's recorded ones."""
    engine_a, engine_b = shared_engines()
    work = tmp_path / "shared"
    a = _backend(work, engine_a)
    before = _resources(engine_a)
    _start(a, work / "a", compose=False)
    owned_a = _created_by(engine_a, before)
    foreign = engine_a.plant("container", "foreign", {LABEL_OWNER: OWNER, LABEL_AUDIT: AUDIT_A, LABEL_RUN: RUN})
    a.close()  # the instance is gone without teardown: its lock is released, its record stays
    b = _backend(work, engine_b)
    status = b.cleanup_by_label({LABEL_OWNER: OWNER})
    assert not any(owned_a[kind] & engine_b.ids(kind) for kind in owned_a), "A's recorded resources are removed"
    assert foreign.id in engine_b.ids("container"), "the unrecorded lookalike is left in place"
    assert status.state is CleanupState.RESIDUAL
    assert status.removed == sum(len(v) for v in owned_a.values())


def test_a_live_instance_record_is_never_recovered(tmp_path: Path) -> None:
    engine_a, engine_b = shared_engines()
    work = tmp_path / "shared"
    a = _backend(work, engine_a)
    before = _resources(engine_a)
    handle = _start(a, work / "a", compose=False)
    owned_a = _created_by(engine_a, before)
    b = _backend(work, engine_b)
    status = b.cleanup_by_label({LABEL_OWNER: OWNER})
    assert _alive(engine_a, owned_a), "A is alive: B never touches its resources"
    assert status.state is CleanupState.RESIDUAL
    assert status.removed == 0
    (container,) = owned_a["container"]
    assert f"container {container}: owned by a live Boundary instance; left in place" in status.residual
    assert a.teardown(handle).state is CleanupState.CLEAN


def test_partial_creation_then_retry_removes_what_was_created(tmp_path: Path) -> None:
    """The engine creates the container but the CLI reports failure; the retry finds and removes it by identity."""
    engine = FakeEngine()

    def created_but_failed(args: tuple[str, ...]) -> Any:
        engine.responses.pop(("run",))
        engine.run(list(args), timeout_s=10)  # the engine really creates it
        return result(stderr="error during connect: the connection was reset", exit_code=1, argv=args)

    engine.on(["run"], created_but_failed)
    backend = _backend(tmp_path, engine)
    outcome = backend.execute(_plan(compose=False), _snapshot(tmp_path, compose=False), _options(compose=False), _ctx())
    assert outcome.state is RunState.FAILED
    assert engine.ids("container") == set(), "the container the engine created is removed"
    assert outcome.receipt.cleanup.status is CleanupState.CLEAN, outcome.receipt.cleanup.residual


# --------------------------------------------------------------------------------------------
# ER1-A2 and ER1-A3
# --------------------------------------------------------------------------------------------
def test_er1_a2_a_label_value_cannot_spoof_the_exact_pair_check(tmp_path: Path) -> None:
    """With an engine whose label filter is unreliable, a comma inside a value must not forge a pair."""
    engine = FakeEngine()
    spoof = engine.plant("container", "spoof", {"com.example": f"x,{LABEL_RUN}={RUN},{LABEL_OWNER}={OWNER}"})
    everything = "".join(f"{o.id}\n" for o in engine.objects("container"))

    def unfiltered(args: tuple[str, ...]) -> Any:
        return result(everything if args[0] == "ps" else "", argv=args)

    for prefix in (["ps"], ["network", "ls"], ["volume", "ls"]):
        engine.on(prefix, unfiltered)
    old_format = "".join(
        f"{o.id}\t{','.join(f'{k}={v}' for k, v in o.labels.items())}\n" for o in engine.objects("container")
    )
    engine.on(["ps", "--all", "--no-trunc"], result(old_format))
    backend = _backend(tmp_path, engine)
    backend.cleanup_by_label({LABEL_RUN: RUN, LABEL_OWNER: OWNER})
    assert spoof.id in engine.ids("container")


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("services.main.labels", {"ontral.boundary.owner": "victim"}),
        ("services.main.labels", ["ontral.boundary.run=run_x"]),
        ("services.main.build", {"context": ".", "labels": {"ontral.boundary.audit": AUDIT_B}}),
        ("networks.backend", {"labels": {"ontral.boundary.instance": "i"}}),
        ("volumes.cache", {"labels": ["ontral.boundary.execution=e"]}),
    ],
)
def test_er1_a3_environment_declared_boundary_labels_are_refused(tmp_path: Path, path: str, value: Any) -> None:
    document: dict[str, Any] = json.loads(json.dumps(COMPOSE))
    document["services"]["main"]["build"] = {"context": "."}
    document.setdefault("volumes", {})["cache"] = {}
    node = document
    keys = path.split(".")
    for key in keys[:-1]:
        node = node.setdefault(key, {})
    node[keys[-1]] = value
    root = _snapshot(tmp_path, compose=False).path
    (root / "environment" / "docker-compose.yaml").write_text(yaml.safe_dump(document), encoding="utf-8")
    with pytest.raises(BoundaryError) as caught:
        analyse(root, "environment/docker-compose.yaml", ("main",))
    assert caught.value.code is ErrorCode.UNSUPPORTED_CAPABILITY
    assert "ontral.boundary" in caught.value.detail


@pytest.mark.parametrize("key", ["ontral.boundary.execution", "ontral.boundary.instance"])
def test_the_identity_labels_are_reserved(key: str) -> None:
    assert key in plan_module.RESERVED_LABELS
    with pytest.raises(BoundaryError) as caught:
        boundary_labels(audit_id=AUDIT_A, run_id=RUN, owner=OWNER, extra={key: "forged"})
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT


def test_receipt_and_handle_keep_the_caller_run_id(tmp_path: Path) -> None:
    """The caller's run ID keeps its contract meaning; the project name is internal and carries a token."""
    engine = FakeEngine()
    backend = _backend(tmp_path, engine)
    handle = _start(backend, tmp_path, compose=False)
    other = _backend(tmp_path / "other", FakeEngine())
    other_handle = _start(other, tmp_path / "other", compose=False)
    assert handle.run_id == other_handle.run_id == RUN
    assert handle.project != other_handle.project, "names never coincide across executions sharing a run ID"
    backend.teardown(handle)
    assert backend.receipt(handle).run_id == RUN
    assert backend.receipt(handle).status is ReceiptStatus.DONE


def test_a_recovery_reports_only_the_dead_instances_retained_image_on_every_later_sweep(tmp_path: Path) -> None:
    """EXEC-ORPHAN-001 (R12.3): with cleanup_images off (the default) a run never records its image, so a recovery
    used to report CLEAN while the dead owner's image remained. The recovering instance must adopt exactly the
    dead instance's image (its owner and instance labels) into the dead record, list it by full ID, remove
    nothing, exclude the live owner's own image and unrelated images, and report it again after a restart."""
    engine_a, engine_b = shared_engines()
    work = tmp_path / "shared"
    a = _backend(work, engine_a)
    assert a.config.cleanup_images is False
    images_before = engine_a.ids("image")
    _start(a, work / "a", compose=False)
    dead_images = engine_a.ids("image") - images_before
    assert len(dead_images) == 1, "the dead instance's run built one image"
    (dead_image,) = dead_images
    assert dead_image.startswith("sha256:")
    assert len(dead_image) == 71, "a full image ID"
    unrelated = engine_a.plant("image", "unrelated", {LABEL_OWNER: "someone-else"})
    a.close()  # the instance is gone without teardown: its lock is released, its record stays

    b = _backend(work, engine_b)
    live_before = engine_b.ids("image")
    _start(b, work / "b", compose=False, run="run_live_1")  # the live owner builds an image of its own
    (live_image,) = engine_b.ids("image") - live_before
    first = b.cleanup_by_label({LABEL_OWNER: OWNER, LABEL_AUDIT: AUDIT_A})

    assert recovered_except_retained_images_or_busy(first) == [dead_image], first.residual
    assert not any(live_image in line for line in first.residual), "the live owner's image is excluded"
    assert not any(unrelated.id in line for line in first.residual), "an unrelated image is excluded"
    assert {dead_image, live_image, unrelated.id} <= engine_b.ids("image"), "nothing is removed"
    b.close()

    restarted = _backend(work, engine_b)  # a later instance, after a restart
    second = restarted.cleanup_by_label({LABEL_OWNER: OWNER, LABEL_AUDIT: AUDIT_A})
    assert dead_image in " ".join(second.residual), "the dead record keeps the image: reported again"
    assert {dead_image, unrelated.id} <= engine_b.ids("image"), "still nothing removed"
    assert second.state is CleanupState.RESIDUAL


def recovered_except_retained_images_or_busy(status: Any) -> list[str]:
    """The retained-image IDs listed, allowing the live instance's own in-use lines (its run is active)."""
    lines = [line for line in status.residual if "in use by an active run of this instance" not in line]
    assert status.state is CleanupState.RESIDUAL
    ids = []
    for line in lines:
        match = RETAINED_IMAGE.fullmatch(line)
        assert match, status.residual
        ids.append(match.group(1))
    return sorted(ids)


# --------------------------------------------------------------------------------------------
# R12.4: a failed listing/inspect keeps the dead record; malformed labels never break it.
_TRANSIENT = result(stderr="Error response from daemon: i/o timeout", exit_code=1)


def _dead_instance_with_an_image(work: Path) -> tuple[FakeEngine, FakeEngine, str, Path]:
    engine_a, engine_b = shared_engines()
    a = _backend(work, engine_a)
    assert a.config.cleanup_images is False
    before = engine_a.ids("image")
    _start(a, work / "a", compose=False)
    (dead_image,) = engine_a.ids("image") - before
    a.close()
    (record,) = sorted((work / "work" / "ownership").glob("instance-*.json"))
    return engine_a, engine_b, dead_image, record


def _retained_ids(status: Any) -> list[str]:
    return sorted(m.group(1) for line in status.residual if (m := RETAINED_IMAGE.fullmatch(line)))


@pytest.mark.parametrize("failing", [("image", "ls"), ("inspect", "--type", "image")], ids=["listing", "inspect"])
def test_a_failed_retained_image_check_keeps_the_dead_record_so_a_later_sweep_reports_the_image(
    tmp_path: Path, failing: tuple[str, ...]
) -> None:
    work = tmp_path / "shared"
    _, engine_b, dead_image, record = _dead_instance_with_an_image(work)
    b = _backend(work, engine_b)
    live_before = engine_b.ids("image")
    _start(b, work / "b", compose=False, run="run_live_1")
    (live_image,) = engine_b.ids("image") - live_before
    selector = {LABEL_OWNER: OWNER, LABEL_AUDIT: AUDIT_A}

    engine_b.on(list(failing), _TRANSIENT)
    first = b.cleanup_by_label(selector)
    assert first.state is CleanupState.RESIDUAL
    assert record.exists(), "the unresolved check keeps the dead record"
    assert any("the record is kept so the next sweep retries" in line for line in first.residual), first.residual
    engine_b.responses.pop(failing)

    for _ in range(2):  # a restarted instance, then a second sweep by another; b stays alive (its lock held)
        restarted = _backend(work, engine_b)
        again = restarted.cleanup_by_label(selector)
        restarted.close()
        assert _retained_ids(again) == [dead_image], again.residual
        assert not any(live_image in line for line in again.residual), "the live owner's image is excluded"
        assert again.state is CleanupState.RESIDUAL
        assert record.exists()
    assert {dead_image, live_image} <= engine_b.ids("image"), "nothing is removed"
    b.close()


@pytest.mark.parametrize("bad_audit", ["", "a" * 300], ids=["empty-audit", "oversized-audit"])
def test_an_image_with_malformed_labels_is_reported_and_leaves_the_dead_record_usable(
    tmp_path: Path, bad_audit: str
) -> None:
    work = tmp_path / "shared"
    engine_a, engine_b, dead_image, record = _dead_instance_with_an_image(work)
    instance = record.stem.removeprefix("instance-")
    labels = {LABEL_OWNER: OWNER, LABEL_INSTANCE: instance, LABEL_AUDIT: bad_audit}
    malformed = engine_a.plant("image", "malformed", labels)
    containers = engine_b.ids("container")
    assert containers, "the dead run left its container"
    b = _backend(work, engine_b)
    engine_b.on(["rm"], result(stderr="Error response from daemon: removal in progress", exit_code=1))
    first = b.cleanup_by_label({LABEL_OWNER: OWNER})
    assert any(line.startswith(f"image {malformed.id}: its labels fail") for line in first.residual), first.residual
    assert _retained_ids(first) == [dead_image]
    engine_b.responses.pop(("rm",))
    b.close()

    restarted = _backend(work, engine_b)
    second = restarted.cleanup_by_label({LABEL_OWNER: OWNER})
    restarted.close()
    assert not any("cannot be trusted" in line for line in second.residual), "the record still loads"
    assert not containers & engine_b.ids("container"), "the record's other leftovers are still recovered"
    assert _retained_ids(second) == [dead_image]
    assert any(line.startswith(f"image {malformed.id}: its labels fail") for line in second.residual)
    assert {dead_image, malformed.id} <= engine_b.ids("image"), "nothing is removed"
    kept = json.loads(record.read_text(encoding="utf-8"))
    assert all(e["object_id"] != malformed.id for e in kept["entries"]), "the malformed image is never persisted"


def test_an_image_past_the_record_cap_is_reported_and_the_dead_record_stays_readable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R12.5: adopting an image must not push the dead record past the loader's entry cap (the record would
    become untrusted and its other leftovers unrecoverable). The image is reported by full ID instead, the
    record is kept unchanged and readable, and a second sweep after a restart reports the image again."""
    work = tmp_path / "shared"
    _, engine_b, dead_image, record = _dead_instance_with_an_image(work)
    at_cap = len(json.loads(record.read_text(encoding="utf-8"))["entries"])
    monkeypatch.setattr(ownership_module, "MAX_ENTRIES", at_cap)  # the record is exactly at the loader's cap
    cannot_add = f"image {dead_image}: cannot be added to dead instance "

    b = _backend(work, engine_b)
    first = b.cleanup_by_label({LABEL_OWNER: OWNER})
    b.close()
    assert any(line.startswith(cannot_add) for line in first.residual), first.residual
    assert first.state is CleanupState.RESIDUAL
    kept = json.loads(record.read_text(encoding="utf-8"))
    assert len(kept["entries"]) == at_cap, "nothing is added past the cap"
    assert all(e["object_id"] != dead_image for e in kept["entries"])

    restarted = _backend(work, engine_b)  # the record must reload: it was never written past the cap
    second = restarted.cleanup_by_label({LABEL_OWNER: OWNER})
    restarted.close()
    assert not any("cannot be trusted" in line for line in second.residual), second.residual
    assert any(line.startswith(cannot_add) for line in second.residual), "reported again by full ID"
    assert second.state is CleanupState.RESIDUAL
    assert record.exists()
    assert dead_image in engine_b.ids("image"), "nothing is removed"

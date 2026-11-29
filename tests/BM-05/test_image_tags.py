"""E-R3 N1: image-tag ownership. Every tag Boundary creates is recorded, and removed only by its name, verified.

Compose builds tag each build service ``<project>-<service>:boundary``, and the project name carries the
execution token. Content-identical builds in one instance and audit share one image ID under several of
those tags. 66f69de recorded such an image by its ID only and never its tags, so a plain ``image rm <ID>``
was refused and the image leaked as RESIDUAL (N1). And an owned image whose only tag was someone else's
was removed by ID together with that foreign tag.

Engine answers come from :mod:`bm05_fake_engine`. Its image and tag semantics are assumptions, listed as
must-prove items 28 to 31 in ``docs/modules/BM-05.md``; none of this is evidence about a real engine.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import threading
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml
from bm05_fake_engine import FakeEngine, Obj, shared_engines
from bm05_fakes import compose_subcommand, result
from bm05_ownership import AUDIT_A, LIMITS, OWNER, RUN, Snap, _backend, _ctx, _options, _plan, _snapshot

from ontral_boundary.contracts.enums import CleanupState, RunKind
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import BuildSpec, CleanupStatus, PlannedPhase, RunPlan
from ontral_boundary.execution.cleanup import remove_verified
from ontral_boundary.execution.compose_override import image_tag
from ontral_boundary.execution.lifecycle import RunState
from ontral_boundary.execution.ownership import Entry, UntrustedRecordError, parse_record, record_path
from ontral_boundary.execution.plan import LABEL_AUDIT, LABEL_INSTANCE, LABEL_OWNER
from ontral_boundary.execution.receipts import RunOutcome
from ontral_boundary.execution.run import DockerBackend

FAKES = Path(__file__).resolve().parent / "fakes"
V1_RECORD = FAKES / "record_v1_66f69de.json"
V1_RECORD_SHA256 = "a09b42dc12badd4d287c1a6642a4f521ee642e231ffe0eabaa16f449d318d87d"
"""The literal record the 66f69de code wrote (``_ops/logs/BM-05/B1/E-R3/fixture/gen_v1_record.py``)."""
V1_ENGINE = FAKES / "record_v1_66f69de_engine.json"
V1_ENGINE_SHA256 = "81213a51a20a999df34738a55916e6796baf08b30deed2af16722254121cdd51"
"""The fake engine's objects when that record was written (the same generator run)."""
ER2_OWNERSHIP = FAKES / "er2_ownership_66f69de.py.txt"
ER2_OWNERSHIP_SHA256 = "e75098a8e36407e90f81f30e2fe85413a9edf3bd5c9d16db155490debb324dbb"
"""``git show 66f69de:src/ontral_boundary/execution/ownership.py``, byte for byte (the E-R2 parser)."""
FOREIGN = "theirs/app:1"
INSTANCE = "0123456789abcdef" * 2
IDENTITY = {LABEL_INSTANCE: INSTANCE, LABEL_OWNER: OWNER, LABEL_AUDIT: AUDIT_A}
HANG_GUARD_S = 120.0
"""Only a hang guard: an expired wait is recorded and fails the test; it can never make it pass."""

_BUILD = {"context": ".", "dockerfile": "Dockerfile"}
ONE_BUILD: dict[str, Any] = {
    "services": {"main": {"build": dict(_BUILD), "networks": ["backend"]}},
    "networks": {"backend": {}},
}
TWO_BUILDS: dict[str, Any] = {
    "services": {
        "main": {"build": dict(_BUILD), "networks": ["backend"]},
        "worker": {"build": dict(_BUILD), "networks": ["backend"]},
    },
    "networks": {"backend": {}},
}


class _Crash(BaseException):
    """The Boundary process dies at this point (the backend's ``except Exception`` never catches it)."""


def _snap(root: Path, document: dict[str, Any]) -> Snap:
    env = root / "snapshot" / "environment"
    env.mkdir(parents=True, exist_ok=True)
    (env / "Dockerfile").write_text("FROM alpine:3.20\n", encoding="utf-8")
    (env / "docker-compose.yaml").write_text(yaml.safe_dump(document), encoding="utf-8")
    return Snap(root / "snapshot")


def _compose_plan(document: dict[str, Any]) -> RunPlan:
    return RunPlan(
        kind=RunKind.PROBE,
        services=tuple(document["services"]),
        build=BuildSpec(context="environment", compose_file="environment/docker-compose.yaml"),
        phases=(PlannedPhase(name="agent", service="main", argv=("true",), timeout_s=30),),
        resources=LIMITS,
        network_mode="internal",
    )


def _execute(backend: DockerBackend, root: Path, document: dict[str, Any], run: str = RUN) -> RunOutcome:
    outcome = backend.execute(_compose_plan(document), _snap(root, document), _options(compose=True), _ctx(run=run))
    assert outcome.state is RunState.DONE, outcome.notes
    assert outcome.receipt.cleanup.status is CleanupState.CLEAN, outcome.receipt.cleanup.residual
    return outcome


def _ours(engine: FakeEngine, backend: DockerBackend) -> list[Obj]:
    return [o for o in engine.objects("image") if o.labels.get(LABEL_INSTANCE) == backend.instance]


def _image_removals(engine: FakeEngine) -> list[tuple[str, ...]]:
    return [c for c in engine.commands() if c[:2] == ("image", "rm") or c[:1] == ("rmi",)]


def _never_forced(engine: FakeEngine) -> None:
    for argv in _image_removals(engine):
        assert not {"--force", "-f"} & set(argv), f"an image or tag removal is never forced: {argv}"


def _record(backend: DockerBackend) -> dict[str, Any]:
    path = record_path(backend.config.work_dir / "ownership", backend.instance)
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def _tag_entries(data: dict[str, Any]) -> list[dict[str, Any]]:
    return [e for e in data["entries"] if e["kind"] == "tag"]


def _is_compose_build(args: tuple[str, ...]) -> bool:
    return args[:1] == ("compose",) and "--file" in args and compose_subcommand(args)[:1] == ("build",)


def _tag_entry(tag: str, image_id: str | None) -> Entry:
    return Entry(
        seq=1,
        kind="tag",
        name=tag,
        instance=INSTANCE,
        owner=OWNER,
        audit=AUDIT_A,
        run=None,
        execution=None,
        scope="per_audit",
        state="created" if image_id else "intent",
        object_id=image_id,
    )


def _image_entry(image_id: str) -> Entry:
    return Entry(
        seq=1,
        kind="image",
        name=image_id,
        instance=INSTANCE,
        owner=OWNER,
        audit=AUDIT_A,
        run=None,
        execution=None,
        scope="per_audit",
        state="created",
        object_id=image_id,
    )


# --------------------------------------------------------------------------------------------
# Owned tags: one image with several, and full CLEAN
# --------------------------------------------------------------------------------------------
def test_one_image_with_two_owned_tags_is_removed_by_its_tags_and_reported_clean(tmp_path: Path) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine, cleanup_images=True)
    _execute(backend, tmp_path, TWO_BUILDS)
    (image,) = _ours(engine, backend)
    tags = list(image.tags)
    assert len(tags) == 2, "two identical builds in one run share one image ID under two owned tags"
    status = backend.end_audit(AUDIT_A)
    assert status.state is CleanupState.CLEAN, status.residual
    assert image.id not in engine.ids("image")
    assert all(engine.state.find("image", tag) is None for tag in tags)
    named = [c[-1] for c in _image_removals(engine)]
    assert sorted(t for t in named if t in tags) == sorted(tags), "each owned tag is removed by its name"
    assert set(named) <= {*tags, image.id}, "nothing but the owned tags and the recorded image is ever named"
    _never_forced(engine)


def test_two_runs_whose_builds_share_one_image_id_end_clean_at_audit_end(tmp_path: Path) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine, cleanup_images=True)
    for run in ("run_tags_1", "run_tags_2"):
        _execute(backend, tmp_path, ONE_BUILD, run=run)
    (image,) = _ours(engine, backend)
    tags = list(image.tags)
    assert len(tags) == 2, "each run tags the same image ID with its own token-bearing tag"
    status = backend.end_audit(AUDIT_A)
    assert status.state is CleanupState.CLEAN, status.residual
    assert image.id not in engine.ids("image")
    assert all(engine.state.find("image", tag) is None for tag in tags)
    _never_forced(engine)


def test_fully_owned_images_are_removed_and_every_foreign_image_and_tag_is_untouched(tmp_path: Path) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine, cleanup_images=True)
    theirs = engine.plant("image", "theirs", {"com.example": "theirs"}, tags=[FOREIGN, "theirs/app:latest"])
    other = {LABEL_AUDIT: AUDIT_A, LABEL_OWNER: OWNER, LABEL_INSTANCE: "f" * 32}  # another instance, same audit
    lookalike = engine.plant("image", "lookalike", other, tags=["bnd-another-main:boundary"])
    single = backend.execute(_plan(compose=False), _snapshot(tmp_path, compose=False), _options(compose=False), _ctx())
    assert single.state is RunState.DONE, single.notes
    _execute(backend, tmp_path / "compose", TWO_BUILDS, run="run_tags_2")
    ours = _ours(engine, backend)
    assert len(ours) == 2, "the single-container image (untagged) and the compose image (two tags)"
    status = backend.end_audit(AUDIT_A)
    assert not any(o.id in engine.ids("image") for o in ours), "every fully owned image is removed"
    assert theirs.id in engine.ids("image")
    assert theirs.tags == [FOREIGN, "theirs/app:latest"]
    assert lookalike.id in engine.ids("image")
    assert lookalike.tags == ["bnd-another-main:boundary"]
    assert status.residual == (f"image {lookalike.id}: not recorded by this instance; left in place",)
    assert status.state is CleanupState.RESIDUAL, "listed (it carries this audit and owner), never removed"
    named = {c[-1] for c in _image_removals(engine)}
    assert not named & {theirs.id, lookalike.id, *theirs.tags, *lookalike.tags}
    _never_forced(engine)


# --------------------------------------------------------------------------------------------
# Foreign tags: never removed, and they keep the image residual
# --------------------------------------------------------------------------------------------
def test_a_foreign_tag_on_an_owned_image_is_never_removed_and_keeps_the_image_residual(tmp_path: Path) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine, cleanup_images=True)
    _execute(backend, tmp_path, TWO_BUILDS)
    (image,) = _ours(engine, backend)
    owned = list(image.tags)
    engine.state.tag(image, FOREIGN)  # someone else tags Boundary's image
    status = backend.end_audit(AUDIT_A)
    assert status.state is CleanupState.RESIDUAL
    assert engine.state.find("image", FOREIGN) is image, "the foreign tag still names the image"
    assert image.id in engine.ids("image"), "an image another reference still holds is never removed"
    assert all(engine.state.find("image", tag) is None for tag in owned), "the owned tags are removed by name"
    (line,) = status.residual
    assert line.startswith(f"image {image.id}: still referenced by {FOREIGN}"), line
    assert line.endswith("left in place"), line
    assert all(FOREIGN not in arg for c in engine.commands() for arg in c), "a foreign tag is never named"
    _never_forced(engine)


def test_an_owned_image_whose_only_tag_is_foreign_is_never_removed(tmp_path: Path) -> None:
    """66f69de's ``image rm <ID>`` removes such an image together with its one tag (docker's semantics, assumed)."""
    engine = FakeEngine()
    backend = _backend(tmp_path, engine, cleanup_images=True)
    outcome = backend.execute(_plan(compose=False), _snapshot(tmp_path, compose=False), _options(compose=False), _ctx())
    assert outcome.state is RunState.DONE, outcome.notes
    (image,) = _ours(engine, backend)
    assert image.tags == [], "a single-container build is untagged"
    engine.state.tag(image, FOREIGN)
    status = backend.end_audit(AUDIT_A)
    assert image.id in engine.ids("image")
    assert engine.state.find("image", FOREIGN) is image
    assert not _image_removals(engine), "nothing is removed: the only reference left is foreign"
    assert status.state is CleanupState.RESIDUAL
    assert any(r.startswith(f"image {image.id}: still referenced by {FOREIGN}") for r in status.residual)


# --------------------------------------------------------------------------------------------
# Reassignment, concurrency, partial failure
# --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("identity", ["foreign", "same"], ids=["to-a-foreign-image", "to-an-image-with-our-labels"])
def test_a_tag_reassigned_after_it_was_recorded_is_left_in_place(tmp_path: Path, identity: str) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine, cleanup_images=True)
    _execute(backend, tmp_path, ONE_BUILD)
    (image,) = _ours(engine, backend)
    (tag,) = image.tags
    labels = dict(image.labels) if identity == "same" else {"com.example": "theirs"}
    other = engine.plant("image", "another-build", labels)
    engine.state.tag(other, tag)  # the tag now resolves to another image
    status = backend.end_audit(AUDIT_A)
    assert engine.state.find("image", tag) is other, "a reassigned tag is never removed"
    assert other.id in engine.ids("image")
    assert ("image", "rm", tag) not in engine.commands()
    assert other.id not in {c[-1] for c in _image_removals(engine)}
    assert status.state is CleanupState.RESIDUAL
    assert any(r.startswith(f"tag {tag}:") and "reassigned" in r for r in status.residual), status.residual
    assert image.id not in engine.ids("image"), "the recorded image, no longer referenced, still goes by its ID"
    _never_forced(engine)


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


def test_two_audit_end_cleanups_are_serialised_and_never_remove_a_tag_twice(tmp_path: Path) -> None:
    """The first cleanup is held at its first image removal until the second has either found the instance
    lock held (serialised) or returned (not serialised). Events decide the order; no sleep does."""
    engine = FakeEngine()
    backend = _backend(tmp_path, engine, cleanup_images=True)
    _execute(backend, tmp_path, TWO_BUILDS)
    (image,) = _ours(engine, backend)
    tags = list(image.tags)
    contended, release, first_held = threading.Event(), threading.Event(), threading.Event()
    backend._mutex = _WatchedLock(contended, release)  # type: ignore[assignment]  # same lock semantics
    stalled: list[str] = []

    def hold_the_first_removal(args: tuple[str, ...]) -> Any:
        if threading.current_thread().name == "first" and not first_held.is_set():
            first_held.set()
            if not release.wait(HANG_GUARD_S):
                stalled.append("the second cleanup neither waited on the instance lock nor finished")
        return engine._answer(args)

    engine.on(["image", "rm"], hold_the_first_removal)
    outcomes: dict[str, Any] = {}

    def cleanup(name: str) -> None:
        try:
            outcomes[name] = backend.end_audit(AUDIT_A)
        except BaseException as exc:  # noqa: BLE001 - recorded and asserted on below
            outcomes[name] = exc
        finally:
            if name == "second":
                release.set()

    first = threading.Thread(target=cleanup, args=("first",), name="first")
    first.start()
    if not first_held.wait(HANG_GUARD_S):
        stalled.append("the first cleanup never reached an image removal")
    second = threading.Thread(target=cleanup, args=("second",), name="second")
    second.start()
    for thread in (first, second):
        thread.join(HANG_GUARD_S)
    assert stalled == [], stalled
    assert not first.is_alive()
    assert not second.is_alive()
    removals = _image_removals(engine)
    assert len(removals) == len(set(removals)), f"a tag or image was removed twice: {removals}"
    assert set(tags) <= {c[-1] for c in removals}
    assert contended.is_set(), "the second cleanup waited for the instance lock held by the first"
    statuses = [outcomes["first"], outcomes["second"]]
    assert all(isinstance(s, CleanupStatus) for s in statuses), statuses
    assert all(s.state is CleanupState.CLEAN for s in statuses), statuses
    assert image.id not in engine.ids("image")


def test_a_failed_tag_removal_keeps_tag_and_image_residual_and_a_retry_ends_clean(tmp_path: Path) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine, cleanup_images=True)
    _execute(backend, tmp_path, TWO_BUILDS)
    (image,) = _ours(engine, backend)
    tags = list(image.tags)
    failing = {tags[0]}

    def flaky(args: tuple[str, ...]) -> Any:
        if args[-1] in failing:
            failing.discard(args[-1])
            return result(stderr="Error response from daemon: i/o timeout", exit_code=1)
        return engine._answer(args)

    engine.on(["image", "rm"], flaky)
    first = backend.end_audit(AUDIT_A)
    assert first.state is CleanupState.RESIDUAL
    assert engine.state.find("image", tags[0]) is image, "the tag whose removal failed is still there"
    assert image.id in engine.ids("image"), "the image is kept while a reference remains"
    assert any(r.startswith(f"tag {tags[0]}:") for r in first.residual), first.residual
    assert any(r.startswith(f"image {image.id}: still referenced by {tags[0]}") for r in first.residual)
    second = backend.end_audit(AUDIT_A)
    assert second.state is CleanupState.CLEAN, second.residual
    assert image.id not in engine.ids("image")
    assert all(engine.state.find("image", tag) is None for tag in tags)
    _never_forced(engine)


# --------------------------------------------------------------------------------------------
# Intents, crashes and recovery
# --------------------------------------------------------------------------------------------
def test_every_tag_intent_is_on_disk_before_the_compose_build_runs(tmp_path: Path) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine, cleanup_images=True)
    seen: list[dict[str, Any]] = []

    def build(args: tuple[str, ...]) -> Any:
        if _is_compose_build(args):
            seen.append(_record(backend))  # what is durable when the build starts
        return engine._answer(args)

    engine.on(["compose", "--project-name"], build)
    _execute(backend, tmp_path, TWO_BUILDS)
    project = backend._runs[RUN].project
    expected = sorted(image_tag(project, service) for service in ("main", "worker"))
    (before,) = seen
    assert sorted((e["name"], e["state"]) for e in _tag_entries(before)) == [(t, "intent") for t in expected]
    assert all(e["scope"] == "per_audit" and e["object_id"] is None for e in _tag_entries(before))
    (image,) = _ours(engine, backend)
    after = sorted((e["name"], e["state"], e["object_id"]) for e in _tag_entries(_record(backend)))
    assert after == [(t, "created", image.id) for t in expected], "confirmed with the image each tag resolved to"


def test_a_tag_that_cannot_be_confirmed_after_the_build_stays_an_open_intent(tmp_path: Path) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine, cleanup_images=True)
    moved: list[tuple[Obj, str]] = []

    def build_then_move_the_tag(args: tuple[str, ...]) -> Any:
        answer = engine._answer(args)
        if _is_compose_build(args):  # between the build and its confirmation, the tag moves to a foreign image
            tag = image_tag(args[args.index("--project-name") + 1], "main")
            theirs = engine.plant("image", "theirs", {"com.example": "theirs"})
            engine.state.tag(theirs, tag)
            moved.append((theirs, tag))
        return answer

    engine.on(["compose", "--project-name"], build_then_move_the_tag)
    outcome = backend.execute(_compose_plan(ONE_BUILD), _snap(tmp_path, ONE_BUILD), _options(compose=True), _ctx())
    ((theirs, tag),) = moved
    assert any(f"tag {tag}" in n and "stays an open intent" in n for n in outcome.notes), outcome.notes
    assert [(e["name"], e["state"]) for e in _tag_entries(_record(backend))] == [(tag, "intent")]
    status = backend.end_audit(AUDIT_A)
    assert engine.state.find("image", tag) is theirs, "never removed: it is not this instance's"
    assert not _image_removals(engine)
    assert status.state is CleanupState.RESIDUAL
    assert any(r.startswith(f"tag {tag}:") and "left in place" in r for r in status.residual), status.residual


def test_a_crash_after_the_tags_were_created_is_recovered_by_name_and_exact_identity(tmp_path: Path) -> None:
    engine_a, engine_b = shared_engines()
    work = tmp_path / "shared"
    a = _backend(work, engine_a, cleanup_images=True)

    def build_then_die(args: tuple[str, ...]) -> Any:
        if _is_compose_build(args):
            engine_a._answer(args)  # the engine builds and tags
            raise _Crash
        return engine_a._answer(args)

    engine_a.on(["compose", "--project-name"], build_then_die)
    with pytest.raises(_Crash):
        a.build(_compose_plan(TWO_BUILDS), _snap(work / "a", TWO_BUILDS), _ctx())
    (image,) = [o for o in engine_b.objects("image") if o.labels.get(LABEL_INSTANCE) == a.instance]
    tags = list(image.tags)
    assert len(tags) == 2
    a.close()  # the process is gone: its lock is released, its record stays
    b = _backend(work, engine_b, cleanup_images=True)
    status = b.cleanup_by_label({LABEL_OWNER: OWNER})
    assert status.state is CleanupState.CLEAN, status.residual
    assert all(engine_b.state.find("image", tag) is None for tag in tags), "each intent resolved by its tag name"
    assert image.id not in engine_b.ids("image"), "its last owned tag gone, the unused image goes too (assumed)"
    assert {c[-1] for c in _image_removals(engine_b)} == set(tags), "removed by tag name, never by image ID alone"
    _never_forced(engine_b)


@pytest.mark.parametrize("found", ["absent", "foreign"], ids=["never-built", "a-foreign-image-holds-the-name"])
def test_a_dead_instances_unconfirmed_tag_is_resolved_only_by_its_name_and_exact_identity(
    tmp_path: Path, found: str
) -> None:
    engine_a, engine_b = shared_engines()
    work = tmp_path / "shared"
    a = _backend(work, engine_a, cleanup_images=True)
    planted: list[tuple[Obj, str]] = []

    def die_before_the_build(args: tuple[str, ...]) -> Any:
        if _is_compose_build(args):
            if found == "foreign":
                tag = image_tag(args[args.index("--project-name") + 1], "main")
                theirs = engine_a.plant("image", "theirs", {"com.example": "theirs"})
                engine_a.state.tag(theirs, tag)
                planted.append((theirs, tag))
            raise _Crash
        return engine_a._answer(args)

    engine_a.on(["compose", "--project-name"], die_before_the_build)
    with pytest.raises(_Crash):
        a.build(_compose_plan(ONE_BUILD), _snap(work / "a", ONE_BUILD), _ctx())
    a.close()
    record = record_path(work / "work" / "ownership", a.instance)
    b = _backend(work, engine_b, cleanup_images=True)
    status = b.cleanup_by_label({LABEL_OWNER: OWNER})
    assert not _image_removals(engine_b), "nothing here is verifiably the dead instance's own tag"
    if found == "absent":
        assert status.state is CleanupState.CLEAN, status.residual
        assert not record.exists(), "its only intent was verified never created: the record goes"
        return
    ((theirs, tag),) = planted
    assert engine_b.state.find("image", tag) is theirs, "a tag that is not this instance's is left in place"
    assert status.state is CleanupState.RESIDUAL
    assert any(r.startswith(f"tag {tag}:") and "left in place" in r for r in status.residual), status.residual
    assert record.exists(), "kept: an intent is left"


def test_a_tag_entry_never_vouches_for_an_unrecorded_image_with_the_same_id(tmp_path: Path) -> None:
    """A crash after the tag was confirmed and before its image was recorded, and a foreign tag joins the image.

    The dead record holds the tag, with the image ID it resolved to, and no image entry. Recovery removes the
    owned tag by name. It must still report the image, which no record holds, instead of counting the tag
    entry's image ID as the image's own record (which would end CLEAN with the image left).
    """
    engine_a, engine_b = shared_engines()
    work = tmp_path / "shared"
    a = _backend(work, engine_a, cleanup_images=True)

    def crash_at_the_image_record(args: tuple[str, ...]) -> Any:
        answer = engine_a._answer(args)
        if args[-1].startswith("sha256:"):  # the inspect by image ID that precedes the image's record
            engine_a.state.tag(engine_a.state.objects["image"][args[-1]], FOREIGN)
            raise _Crash
        return answer

    engine_a.on(["inspect", "--type", "image"], crash_at_the_image_record)
    with pytest.raises(_Crash):
        a.build(_compose_plan(ONE_BUILD), _snap(work / "a", ONE_BUILD), _ctx())
    (image,) = [o for o in engine_b.objects("image") if o.labels.get(LABEL_INSTANCE) == a.instance]
    (tag,) = [t for t in image.tags if t != FOREIGN]
    a.close()
    b = _backend(work, engine_b, cleanup_images=True)
    status = b.cleanup_by_label({LABEL_OWNER: OWNER})
    assert engine_b.state.find("image", tag) is None, "the dead instance's recorded tag is removed by its name"
    assert engine_b.state.find("image", FOREIGN) is image
    assert image.id in engine_b.ids("image")
    assert status.state is CleanupState.RESIDUAL, "never CLEAN while an unrecorded image with this owner remains"
    assert any(r.startswith(f"image {image.id}:") for r in status.residual), status.residual
    _never_forced(engine_b)


# --------------------------------------------------------------------------------------------
# Stale entries, a missing image, unknown inspect results
# --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("gone", ["tag", "image"], ids=["tag-removed-elsewhere", "image-removed-elsewhere"])
def test_a_stale_tag_or_a_missing_image_is_verified_gone_and_closed(tmp_path: Path, gone: str) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine, cleanup_images=True)
    _execute(backend, tmp_path, ONE_BUILD)
    (image,) = _ours(engine, backend)
    (tag,) = image.tags
    if gone == "tag":
        engine.state.untag(tag)
    else:
        engine.state.remove("image", image)  # with its tag
    status = backend.end_audit(AUDIT_A)
    assert status.state is CleanupState.CLEAN, status.residual
    assert [(e["name"], e["state"], e["note"]) for e in _tag_entries(_record(backend))] == [
        (tag, "removed", "verified gone")
    ]
    assert ("image", "rm", tag) not in engine.commands(), "a tag already gone is verified, never removed again"
    expected = [("image", "rm", image.id)] if gone == "tag" else []
    assert _image_removals(engine) == expected, "an untagged image of ours goes by its recorded ID"


UNKNOWN: dict[str, Any] = {
    "timeout": result(timed_out=True),
    "daemon-error": result(stderr="Error response from daemon: connection refused", exit_code=1),
    "not-json": result("{oops"),
    "no-such-with-output": result("[{}]", "Error: No such image", exit_code=1),
    "two-objects": result(json.dumps([{}, {}])),
}


@pytest.mark.parametrize("answer", list(UNKNOWN.values()), ids=list(UNKNOWN))
@pytest.mark.parametrize("target", ["tag", "image"])
def test_an_unknown_inspect_of_a_tag_or_its_image_is_residual_never_clean(
    tmp_path: Path, target: str, answer: Any
) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine, cleanup_images=True)
    _execute(backend, tmp_path, ONE_BUILD)
    (image,) = _ours(engine, backend)
    (tag,) = image.tags
    ref = tag if target == "tag" else image.id

    def unknown(args: tuple[str, ...]) -> Any:
        return answer if args[-1] == ref else engine._answer(args)

    engine.on(["inspect", "--type", "image"], unknown)
    status = backend.end_audit(AUDIT_A)
    assert status.state is CleanupState.RESIDUAL
    line = f"tag {tag}:" if target == "tag" else f"image {image.id}:"
    assert any(r.startswith(line) and "not verified" in r for r in status.residual), status.residual
    if target == "tag":
        assert not _image_removals(engine), "an unverified tag is never removed, and it keeps its image"
        assert engine.state.find("image", tag) is image


@pytest.mark.parametrize("after", ["still-present", "unknown"])
@pytest.mark.parametrize("target", ["image", "tag"])
def test_a_removal_that_is_not_verified_afterwards_is_residual_never_clean(
    tmp_path: Path, target: str, after: str
) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine, cleanup_images=True)
    if target == "image":
        outcome = backend.execute(
            _plan(compose=False), _snapshot(tmp_path, compose=False), _options(compose=False), _ctx()
        )
        assert outcome.state is RunState.DONE, outcome.notes
    else:
        _execute(backend, tmp_path, ONE_BUILD)
    (image,) = _ours(engine, backend)
    ref = image.id if target == "image" else image.tags[0]
    removed: list[str] = []

    def claims_success(args: tuple[str, ...]) -> Any:
        removed.append(args[-1])
        return result(f"Deleted: {args[-1]}")  # docker says it is gone; nothing was removed

    def unknown_after(args: tuple[str, ...]) -> Any:
        return result(timed_out=True) if removed and args[-1] == ref else engine._answer(args)

    engine.on(["image", "rm"], claims_success)
    if after == "unknown":
        engine.on(["inspect", "--type", "image"], unknown_after)
    status = backend.end_audit(AUDIT_A)
    assert removed == [ref]
    assert status.state is CleanupState.RESIDUAL
    reason = "still present after its removal" if after == "still-present" else "its removal is not verified"
    assert any(r.startswith(f"{target} {ref}:") and reason in r for r in status.residual), status.residual


# --------------------------------------------------------------------------------------------
# The guards themselves (each pinned by its own trace)
# --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("case", ["recorded", "reassigned", "foreign-labels", "gone"])
def test_a_tag_is_removed_by_name_only_while_it_resolves_to_its_recorded_image(case: str) -> None:
    engine = FakeEngine()
    tag = "bnd-x-main:boundary"
    recorded = engine.plant("image", "recorded", IDENTITY, tags=[tag, "bnd-y-main:boundary"])
    if case == "reassigned":  # to another image with exactly the same identity: only the ID tells them apart
        engine.state.tag(engine.plant("image", "other", IDENTITY), tag)
    elif case == "foreign-labels":
        recorded.labels = {"com.example": "theirs"}
    elif case == "gone":
        engine.state.untag(tag)
    outcome = remove_verified(engine, _tag_entry(tag, recorded.id), 30)
    calls = engine.commands()
    inspect = ("inspect", "--type", "image", tag)
    if case == "recorded":
        assert outcome.outcome == "removed", outcome
        assert calls == [inspect, ("image", "rm", tag), inspect]
        assert tag not in recorded.tags
        assert recorded.id in engine.ids("image"), "another reference holds the image: only the tag goes"
    elif case == "gone":
        assert (outcome.outcome, outcome.reason) == ("gone", "verified gone")
        assert calls == [inspect]
    else:
        assert outcome.outcome == "left", outcome
        assert calls == [inspect], "inspected by its name, never removed"
        assert ("reassigned" in outcome.reason) is (case == "reassigned"), outcome.reason
        assert engine.state.find("image", tag) is not None


@pytest.mark.parametrize("refs", ["none", "null", "tag", "digest", "unreadable"])
def test_an_image_is_removed_by_id_only_when_no_reference_remains(refs: str) -> None:
    engine = FakeEngine()
    image = engine.plant("image", "built", IDENTITY)
    if refs == "tag":
        engine.state.tag(image, FOREIGN)
    elif refs == "digest":
        image.digests.append("theirs/app@sha256:" + "a" * 64)
    elif refs in ("null", "unreadable"):

        def rewrite_references(args: tuple[str, ...]) -> Any:
            answer = engine._answer(args)
            if answer.exit_code != 0:
                return answer  # a not-found stays exactly as the engine said it
            data = json.loads(answer.stdout_text())
            for obj in data:
                if refs == "null":  # JSON null is Go's nil slice: no references
                    obj["RepoTags"] = obj["RepoDigests"] = None
                else:
                    obj.pop("RepoTags", None)
            return result(json.dumps(data))

        engine.on(["inspect", "--type", "image"], rewrite_references)
    outcome = remove_verified(engine, _image_entry(image.id), 30)
    removals = _image_removals(engine)
    if refs in ("none", "null"):
        assert outcome.outcome == "removed", outcome
        assert removals == [("image", "rm", image.id)]
        return
    assert outcome.outcome == "left", outcome
    assert removals == [], "a referenced image is never removed by ID"
    assert image.id in engine.ids("image")
    expected = {
        "tag": f"still referenced by {FOREIGN}",
        "digest": "still referenced by theirs/app@sha256:",
        "unreadable": "its references cannot be read",
    }[refs]
    assert expected in outcome.reason, outcome.reason


def test_no_image_or_tag_removal_is_ever_forced(tmp_path: Path) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine, cleanup_images=True)
    single = backend.execute(_plan(compose=False), _snapshot(tmp_path, compose=False), _options(compose=False), _ctx())
    assert single.state is RunState.DONE, single.notes
    _execute(backend, tmp_path / "compose", TWO_BUILDS, run="run_force_2")
    (tagged,) = [o for o in _ours(engine, backend) if o.tags]
    engine.state.tag(tagged, FOREIGN)  # owned tags go by name; the foreign one keeps the image
    backend.end_audit(AUDIT_A)
    removals = _image_removals(engine)
    assert [c for c in removals if c[-1].startswith("sha256:")], "an untagged image is removed by its ID"
    assert [c for c in removals if not c[-1].startswith("sha256:")], "owned tags are removed by name"
    assert all(len(c) == 3 for c in removals), f"exactly 'image rm <one reference>': {removals}"
    _never_forced(engine)


# --------------------------------------------------------------------------------------------
# cleanup_images off, names already in use, a second build
# --------------------------------------------------------------------------------------------
def test_without_cleanup_images_no_tag_or_image_is_recorded_removed_or_listed(tmp_path: Path) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine)
    outcome = _execute(backend, tmp_path, TWO_BUILDS)
    assert outcome.receipt.cleanup.residual == ()
    (image,) = _ours(engine, backend)
    tags = list(image.tags)
    assert len(tags) == 2
    assert not [e for e in _record(backend)["entries"] if e["kind"] in ("image", "tag")]
    status = backend.end_audit(AUDIT_A)
    assert status.state is CleanupState.CLEAN, status.residual
    assert image.id in engine.ids("image")
    assert image.tags == tags, "images and tags stay unless cleanup_images is configured"
    assert not any(c[:2] in (("image", "rm"), ("image", "ls")) for c in engine.commands())
    backend.close()
    assert not record_path(backend.config.work_dir / "ownership", backend.instance).exists(), "never kept forever"


def test_a_tag_name_already_in_use_is_never_adopted_or_moved(tmp_path: Path) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine, cleanup_images=True)
    plan, ctx = _compose_plan(ONE_BUILD), _ctx()
    run = backend._state(ctx, plan, None)  # registered first, so its token-bearing project name is known
    tag = image_tag(run.project, "main")
    theirs = engine.plant("image", "theirs", {"com.example": "theirs"}, tags=[tag])
    with pytest.raises(BoundaryError) as caught:
        backend.build(plan, _snap(tmp_path, ONE_BUILD), ctx)
    assert caught.value.code is ErrorCode.CONFLICT
    assert not [c for c in engine.commands() if _is_compose_build(c)], "nothing is built over it"
    assert engine.state.find("image", tag) is theirs
    assert theirs.tags == [tag]


def test_a_second_build_of_one_run_reuses_its_own_tag_claim(tmp_path: Path) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine, cleanup_images=True)
    plan, snap, ctx = _compose_plan(ONE_BUILD), _snap(tmp_path, ONE_BUILD), _ctx()
    first = backend.build(plan, snap, ctx)
    second = backend.build(plan, snap, ctx)
    assert first.images == second.images
    assert len(_tag_entries(_record(backend))) == 1, "one record entry per tag, however often it is built"
    handle = backend.run(plan, second, _options(compose=True), ctx)
    assert backend.teardown(handle).state is CleanupState.CLEAN
    assert backend.end_audit(AUDIT_A).state is CleanupState.CLEAN


# --------------------------------------------------------------------------------------------
# The record version: 66f69de's version-1 records, and version 2
# --------------------------------------------------------------------------------------------
def _plant_v1_engine(engine: FakeEngine) -> list[Obj]:
    data = V1_ENGINE.read_bytes()
    assert hashlib.sha256(data).hexdigest() == V1_ENGINE_SHA256
    planted = []
    for raw in json.loads(data)["objects"]:
        name = f"v1-fixture:{raw['id'][7:19]}" if raw["kind"] == "image" else raw["name"]  # images: by ID or tag
        obj = Obj(
            raw["kind"], raw["id"], name, dict(raw["labels"]), raw["created"], image=raw["image"], tags=raw["tags"]
        )
        engine.state.objects[obj.kind][obj.id] = obj
        engine.state.history.append(obj)
        planted.append(obj)
    return planted


def test_a_v1_record_written_by_66f69de_is_recovered_with_v1_semantics(tmp_path: Path) -> None:
    data = V1_RECORD.read_bytes()
    assert hashlib.sha256(data).hexdigest() == V1_RECORD_SHA256, "the literal 66f69de record, unchanged"
    record = json.loads(data)
    assert record["version"] == 1
    assert not [e for e in record["entries"] if e["kind"] == "tag"], "version 1 never recorded a tag (N1)"
    engine = FakeEngine()
    planted = {o.id: o for o in _plant_v1_engine(engine)}
    open_entries = [e for e in record["entries"] if e["state"] != "removed"]
    images = [planted[e["object_id"]] for e in open_entries if e["kind"] == "image"]
    (tagged,) = [i for i in images if i.tags]
    (untagged,) = [i for i in images if not i.tags]
    (tag,) = tagged.tags
    directory = tmp_path / "work" / "ownership"
    directory.mkdir(parents=True)
    path = record_path(directory, record["instance"])
    path.write_bytes(data)
    b = _backend(tmp_path, engine, cleanup_images=True)
    status = b.cleanup_by_label({LABEL_OWNER: OWNER})
    for entry in open_entries:
        if entry["object_id"] != tagged.id:
            assert entry["object_id"] not in engine.ids(entry["kind"]), f"recovered: {entry['kind']} {entry['name']}"
    assert untagged.id not in engine.ids("image"), "an untagged recorded image goes by its ID, as in version 1"
    assert tagged.id in engine.ids("image"), "the compose image still carries a tag 66f69de never recorded"
    assert engine.state.find("image", tag) is tagged, "a tag no record holds is never removed"
    assert engine.state.find("volume", "reservation-lab-data") is not None, "the environment's own volume stays"
    (line,) = status.residual
    assert line.startswith(f"image {tagged.id}: still referenced by {tag}"), line
    assert status.state is CleanupState.RESIDUAL
    assert not [c for c in engine.commands() if tag in c], "the unrecorded tag is never named in a command"
    _never_forced(engine)
    kept = json.loads(path.read_bytes())
    assert kept["version"] == 1, "a version-1 record is rewritten as version 1 (the migration rule)"
    assert [e["state"] for e in kept["entries"] if e["object_id"] == tagged.id] == ["created"]


def _er2_ownership() -> ModuleType:
    """66f69de's ownership module, loaded beside this package so that its ``from .plan import`` resolves."""
    source = ER2_OWNERSHIP.read_bytes()
    assert hashlib.sha256(source).hexdigest() == ER2_OWNERSHIP_SHA256, "the vendored 66f69de blob, unchanged"
    name = "ontral_boundary.execution._ownership_66f69de"
    spec = importlib.util.spec_from_loader(name, loader=None)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    module.__package__ = "ontral_boundary.execution"
    sys.modules[name] = module  # dataclasses resolve annotations through sys.modules
    try:
        exec(compile(source, str(ER2_OWNERSHIP), "exec"), module.__dict__)  # noqa: S102 - the pinned 66f69de blob
    finally:
        sys.modules.pop(name, None)
    return module


def test_the_66f69de_parser_refuses_a_version_2_record_so_it_never_acts_on_one(tmp_path: Path) -> None:
    engine = FakeEngine()
    backend = _backend(tmp_path, engine, cleanup_images=True)
    _execute(backend, tmp_path, ONE_BUILD)
    directory = backend.config.work_dir / "ownership"
    text = record_path(directory, backend.instance).read_text(encoding="utf-8")
    data = json.loads(text)
    assert data["version"] == 2
    assert _tag_entries(data), "the record holds a tag entry"
    er2 = _er2_ownership()
    assert er2.RECORD_VERSION == 1
    with pytest.raises(er2.UntrustedRecordError, match="unknown version"):
        er2.parse_record(text, expected_instance=backend.instance)
    claimed_v1 = json.dumps({**data, "version": 1})
    with pytest.raises(er2.UntrustedRecordError, match="unknown kind"):
        er2.parse_record(claimed_v1, expected_instance=backend.instance)
    backend.close()  # dead, with open entries: the record stays
    found = [(f.instance, f.status) for f in er2.foreign_records(directory, own_instance="0" * 32, owner=OWNER)]
    assert found == [(backend.instance, "untrusted")], "66f69de recovers nothing on its authority"


REFUSED_VERSIONS: dict[str, Any] = {
    "zero": 0,
    "three": 3,
    "true": True,  # True == 1 in Python: 66f69de's ``!= RECORD_VERSION`` accepted it
    "one-float": 1.0,  # likewise
    "text": "2",
    "two-float": 2.0,
    "none": None,
}


def test_the_parser_reads_version_1_and_version_2_records() -> None:
    text = V1_RECORD.read_text(encoding="utf-8")
    base = json.loads(text)
    v1 = parse_record(text, expected_instance=base["instance"])
    assert v1.version == 1
    assert len(v1.entries) == len(base["entries"])
    tag = {**base["entries"][0], "kind": "tag", "name": "bnd-x-main:boundary", "seq": 99}
    v2_text = json.dumps({**base, "version": 2, "entries": [*base["entries"], tag]})
    v2 = parse_record(v2_text, expected_instance=base["instance"])
    assert v2.version == 2
    assert v2.entries[-1].kind == "tag"


@pytest.mark.parametrize("version", list(REFUSED_VERSIONS.values()), ids=list(REFUSED_VERSIONS))
def test_any_other_record_version_is_untrusted(version: Any) -> None:
    base = json.loads(V1_RECORD.read_text(encoding="utf-8"))
    with pytest.raises(UntrustedRecordError, match="unknown version"):
        parse_record(json.dumps({**base, "version": version}), expected_instance=base["instance"])


def test_a_version_1_record_can_never_hold_a_tag_entry() -> None:
    base = json.loads(V1_RECORD.read_text(encoding="utf-8"))
    tag = {**base["entries"][0], "kind": "tag", "name": "bnd-x-main:boundary", "seq": 99}
    with pytest.raises(UntrustedRecordError):
        parse_record(json.dumps({**base, "entries": [*base["entries"], tag]}), expected_instance=base["instance"])

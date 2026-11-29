"""Build inputs, offline base-image analysis, image IDs, and verified removal (recorded fakes only)."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from bm05_fakes import RecordedCli, result

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.execution.build import (
    BuildInputs,
    base_images,
    build_argv,
    build_inputs,
    inspect_argv,
    read_dockerfile,
    read_image_id,
)
from ontral_boundary.execution.cleanup import (
    Removal,
    cap,
    check_selector,
    discover,
    entry_matches,
    exact_match,
    identity,
    mismatch,
    observe,
    remove_verified,
    resolve_intent,
)
from ontral_boundary.execution.docker_cli import CliResult, CliStartError
from ontral_boundary.execution.ownership import Entry, Kind
from ontral_boundary.execution.plan import LABEL_AUDIT, LABEL_EXECUTION, LABEL_INSTANCE, LABEL_OWNER, LABEL_RUN

AUDIT = "aud_01JCDE3FGHJKMNPQRSTVWXYZ01"
RUN = "run_sweep_1"
CID = "c" * 64
INSTANCE = "a" * 32
EXECUTION = "e" * 32


def _root(tmp_path: Path) -> Path:
    root = tmp_path / "snapshot"
    (root / "environment").mkdir(parents=True)
    (root / "environment" / "Dockerfile").write_text("FROM alpine:3.20\n", encoding="utf-8")
    (root / "outside.txt").write_text("x", encoding="utf-8")
    return root


# --------------------------------------------------------------------------------------------
# Build inputs and image IDs
# --------------------------------------------------------------------------------------------
def test_build_inputs_resolve_inside_the_snapshot(tmp_path: Path) -> None:
    root = _root(tmp_path)
    inputs = build_inputs(root, "environment", "environment/Dockerfile")
    assert inputs.context == (root / "environment").resolve()
    assert inputs.dockerfile == (root / "environment" / "Dockerfile").resolve()
    assert read_dockerfile(inputs) == "FROM alpine:3.20\n"
    assert build_inputs(root, "environment", None).dockerfile is None


@pytest.mark.parametrize(
    ("context", "dockerfile", "code"),
    [
        ("../elsewhere", None, ErrorCode.SCOPE_VIOLATION),
        ("environment", "../Dockerfile", ErrorCode.SCOPE_VIOLATION),
        ("missing", None, ErrorCode.INVALID_ARGUMENT),
        ("environment", "environment", ErrorCode.INVALID_ARGUMENT),
        ("outside.txt", None, ErrorCode.INVALID_ARGUMENT),
    ],
)
def test_build_inputs_outside_or_malformed_are_refused(
    tmp_path: Path, context: str, dockerfile: str | None, code: ErrorCode
) -> None:
    root = _root(tmp_path)
    (tmp_path / "elsewhere").mkdir()
    with pytest.raises(BoundaryError) as caught:
        build_inputs(root, context, dockerfile)
    assert caught.value.code is code


def test_unreadable_or_oversized_dockerfiles_are_unknown(tmp_path: Path) -> None:
    root = _root(tmp_path)
    assert read_dockerfile(BuildInputs(root, None)) is None, "no Dockerfile in the context"
    big = root / "big"
    big.write_text("#" * (1024 * 1024 + 1), encoding="utf-8")
    assert read_dockerfile(BuildInputs(root, big)) is None


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("FROM alpine:3.20\n", ("alpine:3.20",)),
        ("# c\nFROM --platform=linux/amd64 python:3.12 AS build\nFROM build\nFROM scratch\n", ("python:3.12",)),
        ("from a AS x\nFROM b\nFROM a\nFROM x\n", ("a", "b")),
        ("FROM \\\n  alpine@sha256:" + "a" * 64 + "\n", ("alpine@sha256:" + "a" * 64,)),
        ("RUN echo FROM nothing\n", ()),
        ("ARG V=1\nFROM python:${V}\n", None),
        ("FROM\n", None),
        ("FROM a b c d\n", None),
        ("FROM -bad\n", None),
    ],
)
def test_base_images_are_named_only_when_static(text: str, expected: tuple[str, ...] | None) -> None:
    assert base_images(text) == expected


def test_build_and_inspect_vectors(tmp_path: Path) -> None:
    inputs = BuildInputs(tmp_path / "ctx", tmp_path / "ctx" / "Dockerfile")
    labels = {LABEL_AUDIT: AUDIT, LABEL_OWNER: "bnd-test"}
    online = build_argv(inputs=inputs, labels=labels, iidfile=tmp_path / "iid", offline=False)
    offline = build_argv(inputs=inputs, labels=labels, iidfile=tmp_path / "iid", offline=True)
    assert online[:3] == ["build", "--iidfile", str(tmp_path / "iid")]
    assert "--network" not in online
    assert offline[offline.index("--network") + 1] == "none"
    assert online[-1] == str(inputs.context)
    assert online[-3:-1] == ["--file", str(inputs.dockerfile)]
    assert f"{LABEL_AUDIT}={AUDIT}" in online
    assert inspect_argv("alpine:3.20") == ["image", "inspect", "--format", "{{.Id}}", "alpine:3.20"]
    with pytest.raises(BoundaryError):
        inspect_argv("--format=x")


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        ("sha256:" + "a" * 64, "sha256:" + "a" * 64),
        ("sha256:" + "a" * 64 + "\n", "sha256:" + "a" * 64),
        ("sha256:short", None),
        ("", None),
        ("sha256:" + "A" * 64, None),
    ],
)
def test_image_ids_are_taken_only_from_well_formed_iidfiles(tmp_path: Path, content: str, expected: str | None) -> None:
    path = tmp_path / "iid"
    path.write_text(content, encoding="ascii")
    assert read_image_id(path) == expected
    assert read_image_id(tmp_path / "absent") is None
    path.write_bytes(b"\xff\xfe")
    assert read_image_id(path) is None


# --------------------------------------------------------------------------------------------
# Verified removal (E-R2): only a definitive not-found is absence; only the recorded ID is removed
# --------------------------------------------------------------------------------------------
IDENTITY = {LABEL_INSTANCE: INSTANCE, LABEL_OWNER: "bnd-test", LABEL_AUDIT: AUDIT, LABEL_EXECUTION: EXECUTION}
NOT_FOUND = result("[]", f"Error: No such object: {CID}", exit_code=1)


def _entry(**fields: Any) -> Entry:
    values: dict[str, Any] = {
        "seq": 1,
        "kind": "container",
        "name": "bnd-sweep-eeee-main",
        "instance": INSTANCE,
        "owner": "bnd-test",
        "audit": AUDIT,
        "run": RUN,
        "execution": EXECUTION,
        "scope": None,
        "state": "created",
        "object_id": CID,
    }
    values.update(fields)
    return Entry(**values)


def _present(labels: dict[str, str] | None = None, ident: str = CID) -> CliResult:
    return result(json.dumps([{"Id": ident, "Name": "/bnd-sweep-eeee-main", "Config": {"Labels": labels or IDENTITY}}]))


def _inspects(*answers: CliResult | BaseException) -> Callable[[tuple[str, ...]], CliResult]:
    queue: Iterator[CliResult | BaseException] = iter(answers)

    def answer(args: tuple[str, ...]) -> CliResult:
        item = next(queue)
        if isinstance(item, BaseException):
            raise item
        return item

    return answer


def _cli(*inspects: CliResult | BaseException, rm: CliResult | None = None) -> RecordedCli:
    return RecordedCli().on(["inspect"], _inspects(*inspects)).on(["rm"], rm or result(CID))


UNKNOWN = {
    "timeout": result(timed_out=True),
    "cancelled": result(cancelled=True),
    "daemon-error": result(stderr="Error response from daemon: i/o timeout", exit_code=1),
    "not-found-text-but-output": result("[{}]", "Error: No such object", exit_code=1),
    "other-exit": result(stderr="Error: No such object", exit_code=2),
    "not-json": result("{oops"),
    "not-one-object": result("[]"),
    "two-objects": result(json.dumps([{"Id": CID}, {"Id": CID}])),
}


@pytest.mark.parametrize("answer", list(UNKNOWN.values()), ids=list(UNKNOWN))
def test_only_a_definitive_not_found_is_verified_absence(answer: CliResult) -> None:
    assert observe(_cli(answer), "container", CID, 5).state == "unknown"
    assert observe(_cli(NOT_FOUND), "container", CID, 5).state == "absent"
    error = CliStartError("the CLI could not start")
    assert observe(_cli(error), "container", CID, 5).state == "unknown"


@pytest.mark.parametrize("stage", ["before", "after"])
@pytest.mark.parametrize("answer", [UNKNOWN["timeout"], UNKNOWN["daemon-error"]], ids=["timeout", "daemon-error"])
def test_an_unverified_inspect_leaves_the_entry_as_residual_never_clean(answer: CliResult, stage: str) -> None:
    cli = _cli(answer) if stage == "before" else _cli(_present(), answer)
    outcome = remove_verified(cli, _entry(), 5)
    assert outcome.outcome == "left"
    assert "not verified" in outcome.reason
    removals = [c for c in cli.commands() if c[:1] == ("rm",)]
    assert removals == ([] if stage == "before" else [("rm", "--force", "--volumes", CID)])


def test_a_verified_removal_inspects_removes_by_id_and_re_inspects() -> None:
    cli = _cli(_present(), NOT_FOUND)
    outcome = remove_verified(cli, _entry(), 5)
    assert (outcome.outcome, outcome.object_id) == ("removed", CID)
    assert cli.commands() == [
        ("inspect", "--type", "container", CID),
        ("rm", "--force", "--volumes", CID),
        ("inspect", "--type", "container", CID),
    ]
    assert remove_verified(_cli(NOT_FOUND), _entry(), 5).outcome == "gone"
    still = remove_verified(_cli(_present(), _present()), _entry(), 5)
    assert (still.outcome, still.reason) == ("left", "still present after its removal")


@pytest.mark.parametrize(
    ("observed", "why"),
    [
        (_present(ident="d" * 64), "replaced"),
        (_present({**IDENTITY, LABEL_EXECUTION: "f" * 32}), "execution"),
        (_present({**IDENTITY, LABEL_INSTANCE: "b" * 32}), "instance"),
        (_present({k: v for k, v in IDENTITY.items() if k != LABEL_OWNER}), "owner"),
        (
            _present({f"{LABEL_EXECUTION}x": EXECUTION, **{k: v for k, v in IDENTITY.items() if k != LABEL_EXECUTION}}),
            "execution",
        ),
    ],
    ids=["other-id", "other-execution", "other-instance", "no-owner", "lookalike-key"],
)
def test_an_object_without_this_entrys_exact_identity_is_never_removed(observed: CliResult, why: str) -> None:
    cli = _cli(observed)
    outcome = remove_verified(cli, _entry(), 5)
    assert outcome.outcome == "left"
    assert why in outcome.reason
    assert "left in place" in outcome.reason
    assert not [c for c in cli.commands() if c[:1] == ("rm",)]


GUARDED: dict[Kind, tuple[dict[str, str], str]] = {
    "container": ({"Id": CID, "Name": "/bnd-sweep-eeee-main"}, "Config"),
    "network": ({"Id": "a" * 64, "Name": "bnd-sweep-eeee_backend"}, "Labels"),
    "volume": ({"Name": "bnd-v", "CreatedAt": "2026-11-14T00:00:01Z"}, "Labels"),
}


def _guarded(kind: Kind, labels: dict[str, str]) -> tuple[Entry, dict[str, Any]]:
    shape, where = GUARDED[kind]
    obj: dict[str, Any] = {**shape, **({"Config": {"Labels": labels}} if where == "Config" else {"Labels": labels})}
    name = str(shape["Name"]).removeprefix("/")
    object_id = name if kind == "volume" else str(shape["Id"])
    entry = _entry(kind=kind, name=name, object_id=object_id, created_at=shape.get("CreatedAt"))
    return entry, obj


@pytest.mark.parametrize("kind", list(GUARDED))
def test_er1_a2_identity_keeps_a_comma_bearing_value_as_one_value_and_forges_no_pair(kind: Kind) -> None:
    """R-ER2-2 (R's mutation RM3): the label guard's own trace, not an outcome other guards also give.

    A value that spells Boundary's identity pairs after a comma stays one opaque value: identity()
    returns the exact pairs, exact_match() and mismatch() reject it, and a genuine reserved label is
    never overridden by a forged pair that comes before it. Where labels are the only guard (an intent:
    resolve_intent() and Ledger.confirm()), the object is not this execution's.
    """
    forged = "x," + ",".join(f"{key}={value}" for key, value in IDENTITY.items())
    spoofed = {"com.example": forged}
    entry, obj = _guarded(kind, spoofed)
    _, pairs, _ = identity(kind, obj)
    assert pairs == spoofed, "exactly the engine's pairs, never re-parsed from text"
    assert not exact_match(pairs, {LABEL_INSTANCE: INSTANCE})
    assert mismatch(entry, obj) == "the object does not carry this execution's identity (instance)"

    shadowed = {"com.example": forged, **IDENTITY, LABEL_INSTANCE: "b" * 32}
    entry, obj = _guarded(kind, shadowed)
    assert identity(kind, obj)[1][LABEL_INSTANCE] == "b" * 32, "the genuine label wins; a forged pair never does"
    assert mismatch(entry, obj) == "the object does not carry this execution's identity (instance)"

    intent = dataclasses.replace(entry, state="intent", object_id=None, created_at=None)
    _, obj = _guarded(kind, spoofed)
    cli = RecordedCli().on(["inspect"], result(json.dumps([obj])))
    left = resolve_intent(cli, intent, 5)
    assert isinstance(left, Removal)
    assert left.outcome == "left"
    assert "not this execution's" in left.reason
    assert not [c for c in cli.commands() if c[1:2] == ("rm",) or c[:1] == ("rm",)]


def test_a_volume_is_verified_by_name_and_creation_time() -> None:
    entry = _entry(kind="volume", name="bnd-v", object_id="bnd-v", created_at="2026-11-14T00:00:01Z")
    labels = dict(IDENTITY.items())
    same = result(json.dumps([{"Name": "bnd-v", "Labels": labels, "CreatedAt": "2026-11-14T00:00:01Z"}]))
    other = result(json.dumps([{"Name": "bnd-v", "Labels": labels, "CreatedAt": "2026-11-14T09:09:09Z"}]))
    replaced = RecordedCli().on(["inspect"], other)
    outcome = remove_verified(replaced, entry, 5)
    assert outcome.outcome == "left"
    assert "different creation time" in outcome.reason
    assert not [c for c in replaced.commands() if c[:2] == ("volume", "rm")]
    gone = RecordedCli().on(["inspect"], _inspects(same, NOT_FOUND)).on(["volume", "rm"], result("bnd-v"))
    assert remove_verified(gone, entry, 5).outcome == "removed"
    assert ("volume", "rm", "bnd-v") in gone.commands()


def test_an_intent_entry_is_resolved_by_its_name_and_exact_identity() -> None:
    intent = _entry(state="intent", object_id=None)
    assert remove_verified(_cli(NOT_FOUND), intent, 5).outcome == "gone", "never created: verified absent"
    foreign = _cli(_present({"com.example": "theirs"}))
    left = remove_verified(foreign, intent, 5)
    assert left.outcome == "left"
    assert "not this execution's" in left.reason
    assert not [c for c in foreign.commands() if c[:1] == ("rm",)]
    unknown = remove_verified(_cli(UNKNOWN["timeout"]), intent, 5)
    assert unknown.outcome == "left"
    assert "unconfirmed" in unknown.reason
    own = _cli(_present(), _present(), NOT_FOUND)
    removed = remove_verified(own, intent, 5)
    assert (removed.outcome, removed.object_id) == ("removed", CID)
    assert own.commands()[0] == ("inspect", "--type", "container", intent.name), "found by its token-bearing name"
    assert ("rm", "--force", "--volumes", CID) in own.commands(), "then removed by the ID it showed"


def test_discovery_lists_candidates_by_exact_label_filters_and_never_removes() -> None:
    cli = RecordedCli().on(["ps"], result(f"{CID}\n{CID}\n")).on(["network", "ls"], result(exit_code=1))
    cli.on(["volume", "ls"], result("bnd-v\n"))
    found, failures = discover(cli, {LABEL_RUN: RUN, LABEL_AUDIT: AUDIT}, ["container", "network", "volume"], 5)
    assert [(c.kind, c.ref) for c in found] == [("container", CID), ("volume", "bnd-v")]
    assert failures == ["networks: the label listing failed; candidates are unknown"]
    (listing,) = [c for c in cli.commands() if c[:1] == ("ps",)]
    assert listing == (
        "ps",
        "--all",
        "--no-trunc",
        "--quiet",
        "--filter",
        f"label={LABEL_AUDIT}={AUDIT}",
        "--filter",
        f"label={LABEL_RUN}={RUN}",
    )
    assert all(c[:1] != ("rm",) and c[1:2] != ("rm",) for c in cli.commands())


def test_record_entries_match_selectors_on_their_own_fields_only() -> None:
    entry = _entry()
    assert entry_matches(entry, {LABEL_RUN: RUN, LABEL_EXECUTION: EXECUTION})
    assert not entry_matches(entry, {LABEL_RUN: "run_other"})
    assert not entry_matches(entry, {"ontral.boundary.standin": "data"}), "an unknown key never matches"
    assert not entry_matches(_entry(execution=None, run=None), {LABEL_RUN: RUN})


def test_residual_lists_are_truncated_truthfully() -> None:
    items = [f"container {i:064d}: left" + "x" * 400 for i in range(1500)]
    capped = cap(items, 1000)
    assert len(capped) == 1000
    assert capped[-1] == "... 501 more not shown"
    assert all(len(item) <= 256 for item in capped)
    assert cap(items[:3], 100) == tuple(item[:256] for item in items[:3])
    assert cap(items, 100)[-1] == "... 1401 more not shown"


@pytest.mark.parametrize(
    "selector",
    [
        {},
        {"com.example": "x"},
        {LABEL_RUN: "bad value"},
        {"ontral.boundary.kind": "x"},
        {f"ontral.boundary.k{i}": "x" for i in range(9)},
        {LABEL_RUN: 1},
    ],
)
def test_selectors_are_boundary_labels_only(selector: dict[str, object]) -> None:
    with pytest.raises(BoundaryError) as caught:
        check_selector(selector)  # type: ignore[arg-type]
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT
    assert check_selector({LABEL_OWNER: "bnd-test"}) == {LABEL_OWNER: "bnd-test"}
    assert check_selector({LABEL_EXECUTION: EXECUTION}) == {LABEL_EXECUTION: EXECUTION}

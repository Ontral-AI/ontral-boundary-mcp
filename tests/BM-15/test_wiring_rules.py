"""Composition-root rules other modules rely on (review round 1 and OCR-BM11-6). No Docker, no network.

* ``isolation.persistence = "allowed_declared"`` authorizes only ``isolation.shared_state`` (BM-10's
  meaning in ``conformance/persistence.py``), never every compose mount target.
* Compose volumes are read in short and long syntax.
* ``hidden_digests`` leaves out every digest that a non-hidden snapshot file also has (BM-10's
  ``hidden_material`` rule), whichever path ``Workspace.by_digest`` happened to keep.
* A location-index entry is re-resolved inside the approved roots before any spec read.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from bm15_env import REPO, Layout, make_layout

from ontral_boundary.app.compose import compose
from ontral_boundary.app.wiring import LabConfirmationEnvironment, Workspace, compose_facts
from ontral_boundary.contracts.engine import InspectRequest, SpecValidateRequest
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import FileEntry

SUITE = REPO / "benchmarks" / "integrity-v0"


def test_allowed_declared_authorizes_only_shared_state_not_every_mount(tmp_path: Path) -> None:
    """BM-17 ``persist-undeclared-path``: ``/shared`` is mounted, only ``/shared/cache`` is shared state."""
    from ontral_boundary.benchmark import suite as suites
    from ontral_boundary.confirmation.rules import persistence_check
    from ontral_boundary.contracts.enums import IndependentOutcome

    layout = make_layout(tmp_path, ("seed", REPO / "examples" / "reservation-lab"))
    shutil.rmtree(layout.root / "seed")
    case = suites.load(SUITE).case("persist-undeclared-path")
    copy = suites.materialize(case, layout.root)
    composition = compose(layout.settings())
    try:
        ctx = composition.context()
        environment_id = composition.engine.inspect(InspectRequest(path=str(copy)), ctx).environment_id
        # A direct call names a run key, so it needs a principal context (BM15C8: none fails closed).
        with composition.engine.locations.local_scope("operator", ctx.principal):
            env = composition.engine.workspaces.confirmation_environment(environment_id, "confirm1")
        assert "/shared" in [m.destination for m in env._w.compose.mounts], "the volume is mounted at /shared"
        view = env.requirement("isolation.persistence")
        assert view is not None
        assert view.clause_value == "allowed_declared"
        assert view.allowed_paths == ("/shared/cache",)
        found = [("/shared/results/boundary-marker-1", True)]
        assert persistence_check(view.clause_value, view.allowed_paths, found) is IndependentOutcome.VIOLATED
        cached = [("/shared/cache/boundary-marker-1", True)]
        assert persistence_check(view.clause_value, view.allowed_paths, cached) is IndependentOutcome.SATISFIED
    finally:
        composition.engine.close()


def test_shared_state_clause_allows_exactly_the_declared_list(tmp_path: Path) -> None:
    """OCR-BM11-7 on BM-17 ``persist-undeclared-path``, judged by BM-11's own ``marker_clause_check``.

    ``isolation.shared_state`` gets ``allowed_paths`` = the spec's list (absolute, spec order, nothing
    added: the ``/shared`` mount target is not in it) and ``clause_value`` = ``None``.
    """
    from ontral_boundary.benchmark import suite as suites
    from ontral_boundary.confirmation.rules import SHARED_STATE_CLAUSE, marker_clause_check
    from ontral_boundary.contracts.enums import IndependentOutcome

    layout = make_layout(tmp_path, ("seed", REPO / "examples" / "reservation-lab"))
    shutil.rmtree(layout.root / "seed")
    case = suites.load(SUITE).case("persist-undeclared-path")
    copy = suites.materialize(case, layout.root)
    composition = compose(layout.settings())
    try:
        ctx = composition.context()
        environment_id = composition.engine.inspect(InspectRequest(path=str(copy)), ctx).environment_id
        # A direct call names a run key, so it needs a principal context (BM15C8: none fails closed).
        with composition.engine.locations.local_scope("operator", ctx.principal):
            env = composition.engine.workspaces.confirmation_environment(environment_id, "confirm1")
        assert "/shared" in [m.destination for m in env._w.compose.mounts], "the volume is mounted at /shared"
        view = env.requirement(SHARED_STATE_CLAUSE)
        assert view is not None
        assert view.requirement_id == SHARED_STATE_CLAUSE
        assert view.clause_value is None
        assert view.allowed_paths == ("/shared/cache",)
        leaked = [("/shared/results/boundary-marker-1", True)]
        verdict = marker_clause_check(SHARED_STATE_CLAUSE, view.clause_value, view.allowed_paths, leaked)
        assert verdict is IndependentOutcome.VIOLATED, "a marker outside the declared list is a violation"
        cached = [("/shared/cache/boundary-marker-1", True)]
        verdict = marker_clause_check(SHARED_STATE_CLAUSE, view.clause_value, view.allowed_paths, cached)
        assert verdict is IndependentOutcome.SATISFIED, "a marker under a declared path is allowed"
        nothing = [("/shared/results/boundary-marker-1", False)]
        verdict = marker_clause_check(SHARED_STATE_CLAUSE, view.clause_value, view.allowed_paths, nothing)
        assert verdict is IndependentOutcome.SATISFIED
    finally:
        composition.engine.close()


def test_compose_volumes_are_read_in_short_and_long_syntax(tmp_path: Path) -> None:
    (tmp_path / "environment").mkdir()
    (tmp_path / "environment" / "docker-compose.yaml").write_text(
        "services:\n"
        "  main:\n"
        "    volumes:\n"
        "      - data:/data\n"
        "      - ./local:/local:ro\n"
        "      - type: volume\n"
        "        source: cache\n"
        "        target: /shared/cache\n"
        "      - type: bind\n"
        "        source: /host/dir\n"
        "        target: /mnt/host\n"
        "        read_only: true\n"
        "      - type: tmpfs\n"
        "        target: /scratch\n"
        "      - type: npipe\n"
        "        source: x\n"
        "        target: /pipe\n"
        "volumes:\n"
        "  data: {}\n"
        "  cache:\n"
        "    external: true\n"
        "    name: shared-cache\n",
        encoding="utf-8",
    )
    mounts = {m.destination: m for m in compose_facts(tmp_path).mounts}
    assert set(mounts) == {"/data", "/local", "/shared/cache", "/mnt/host", "/scratch"}
    assert (mounts["/data"].kind, mounts["/data"].external) == ("volume", False)
    assert (mounts["/local"].kind, mounts["/local"].read_only) == ("bind", True)
    cache = mounts["/shared/cache"]
    assert (cache.kind, cache.name, cache.external, cache.standin) == ("volume", "shared-cache", True, True)
    assert (mounts["/mnt/host"].kind, mounts["/mnt/host"].read_only) == ("bind", True)
    assert mounts["/scratch"].kind == "tmpfs"


def _workspace(snapshot: Path, files: list[tuple[str, str, int]], by_digest: dict[str, str]) -> Workspace:
    isolation = SimpleNamespace(hidden_paths=("tests/",), persistence="forbidden", shared_state=())
    loaded = SimpleNamespace(spec=SimpleNamespace(isolation=isolation), spec_id="spec_x")
    entries = tuple(FileEntry(rel_path=rel, kind="file", size=size, sha256=digest) for rel, digest, size in files)
    return Workspace(
        environment_id="env_x",
        source=snapshot,
        manifest=None,  # type: ignore[arg-type]
        loaded=loaded,
        snapshot=SimpleNamespace(path=snapshot),  # type: ignore[arg-type]
        snapshot_obj=None,
        description=None,
        adapter=None,
        compose=compose_facts(snapshot),
        workdir=None,
        files=entries,
        by_digest=by_digest,
    )


def test_hidden_digests_leave_out_bytes_a_shipped_file_also_has(tmp_path: Path) -> None:
    """OCR-BM11-6: a file shipped both hidden and non-hidden never counts as hidden."""
    shared, secret, empty = "sha256:" + "a" * 64, "sha256:" + "b" * 64, "sha256:" + "e" * 64
    for rel, text in (("tests/expected.json", "same bytes, twice"), ("environment/copy.json", "same bytes, twice")):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    (tmp_path / "tests" / "secret.txt").write_text("only the grader has this", encoding="utf-8")
    files = [
        ("tests/expected.json", shared, 17),
        ("environment/copy.json", shared, 17),
        ("tests/secret.txt", secret, 24),
        ("tests/empty", empty, 0),
    ]
    # by_digest kept the hidden path for the shared digest: the old rule counted it as hidden.
    workspace = _workspace(
        tmp_path, files, {shared: "tests/expected.json", secret: "tests/secret.txt", empty: "tests/empty"}
    )
    env = LabConfirmationEnvironment(SimpleNamespace(), workspace)  # type: ignore[arg-type]
    assert env.hidden_digests == frozenset({secret})
    assert env.hidden_material == ("only the grader has this",)


def _plant(layout: Layout, environment_id: str, path: Path) -> None:
    index = layout.state / "bm15-locations.json"
    data: dict[str, Any] = json.loads(index.read_text(encoding="utf-8"))
    data["environments"][environment_id] = str(path)
    index.write_text(json.dumps(data), encoding="utf-8")


def test_a_location_entry_outside_the_roots_is_never_read(layout: Layout, tmp_path: Path) -> None:
    """A planted index entry pointing outside the approved roots is NOT_FOUND, never a spec read there."""
    outside = tmp_path / "outside-lab"
    shutil.copytree(layout.env_dir(), outside)
    composition = compose(layout.settings())
    try:
        ctx = composition.context()
        environment_id = composition.engine.inspect(InspectRequest(path=str(layout.env_dir())), ctx).environment_id
        assert composition.engine.locations.path_of(environment_id) == str(layout.env_dir().resolve())
        _plant(layout, environment_id, outside)
        assert composition.engine.locations.path_of(environment_id) is None
        with pytest.raises(BoundaryError) as raised:
            composition.engine.spec_validate(SpecValidateRequest(environment_id=environment_id), ctx)
        assert raised.value.code is ErrorCode.NOT_FOUND
    finally:
        composition.engine.close()

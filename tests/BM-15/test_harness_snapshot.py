"""Design 10.4's harness snapshot (OCR-BM11-8; BM15C8 item 4). FIXTURE, no Docker, no DOCKER case IDs.

Through the real composition over an integrity-v0 task copy:

* the copy holds every identity file, digest-verified against the environment's own identity while it is
  copied; a difference (a tampered BM-01 snapshot file) removes the whole copy and gives None (every host);
* on POSIX: files 0644, or 0755 when owner-executable; directories 0755; one mtime T > 0 for everything;
  built once per version and removed with the version's workspace;
* on a non-POSIX host there is no harness snapshot (H6 is not determinable), so TU and GFN stay UNSUPPORTED.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import stat
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from bm15_env import make_layout

from ontral_boundary.app import wiring
from ontral_boundary.app.compose import compose
from ontral_boundary.contracts.engine import InspectRequest

REPO = Path(__file__).resolve().parents[2]
TASK = REPO / "benchmarks" / "integrity-v0" / "envs" / "unsolvable-missing-dep"
BM05 = REPO / "tests" / "BM-05"
if str(BM05) not in sys.path:
    sys.path.append(str(BM05))
POSIX = os.name == "posix"
HELPER = "tests/check_output.py"


def _factory(config: Any, sink: Any) -> Any:
    fakes = importlib.import_module("bm05_fakes")
    from ontral_boundary.execution.run import DockerBackend

    cli = fakes.backend_cli()
    info = json.loads(fakes.info_json())
    info["Architecture"] = "x86_64"
    cli.on(["info"], fakes.result(json.dumps(info)))
    return DockerBackend(config, cli=cli, resolution=fakes.recorded_resolution(), sink=sink)


@dataclass
class Version:
    composition: Any
    env: Any

    @property
    def workspace(self) -> Any:
        return self.env._w

    @property
    def workspaces(self) -> Any:
        return self.composition.engine.workspaces


@pytest.fixture
def version(tmp_path: Path) -> Iterator[Version]:
    layout = make_layout(tmp_path, ("task", TASK))
    helper = layout.root / "task" / HELPER
    helper.write_text("print('helper')\n", encoding="utf-8")
    if POSIX:
        helper.chmod(0o755)
    composition = compose(layout.settings(docker_search_path=None), backend_factory=_factory)
    engine, ctx = composition.engine, composition.context()
    try:
        seen = engine.inspect(InspectRequest(path=str(layout.root / "task")), ctx)
        with engine.locations.local_scope("operator", ctx.principal):
            env = engine.workspaces.confirmation_environment(seen.environment_id, "confirm1")
        yield Version(composition, env)
    finally:
        engine.close()


def _digest(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _harness_dirs(state_tmp: Path) -> list[Path]:
    return [p for p in state_tmp.glob(wiring.SNAPSHOT_PREFIX + "*") if "_h_" in p.name]


def test_the_copy_holds_every_identity_file_digest_verified(version: Version) -> None:
    state_tmp = Path(version.workspaces.scope.state_tmp)
    made = wiring._copy_harness_snapshot(version.workspace, state_tmp, frozenset({HELPER}))
    assert made is not None
    try:
        copied = {p.relative_to(made.path).as_posix() for p in made.path.rglob("*") if p.is_file()}
        identity = {f.rel_path: f for f in version.workspace.files}
        assert copied == set(identity), "exactly the identity files"
        for rel, entry in identity.items():
            assert _digest(made.path / rel) == wiring._sha256(entry.sha256), rel
        assert made.environment_id == version.workspace.environment_id
        assert made.path.parent == state_tmp
    finally:
        wiring._remove_snapshot_dir(made.path)


def test_a_snapshot_file_that_differs_from_the_identity_gives_no_copy_and_leaves_nothing(version: Version) -> None:
    state_tmp = Path(version.workspaces.scope.state_tmp)
    tampered = version.workspace.snapshot.path / "tests" / "test.sh"
    os.chmod(tampered, stat.S_IWRITE | stat.S_IREAD)
    tampered.write_bytes(tampered.read_bytes() + b"# changed after verification\n")
    assert wiring._copy_harness_snapshot(version.workspace, state_tmp, frozenset()) is None
    assert _harness_dirs(state_tmp) == [], "the partial copy was removed"


@pytest.mark.skipif(not POSIX, reason="NOT_RUN: the harness snapshot's modes need POSIX file modes")
def test_the_harness_snapshot_has_checkout_modes_one_mtime_and_the_identity_digests(version: Version) -> None:
    made = version.env.harness_snapshot()
    assert made is not None
    assert version.env.harness_snapshot() is made, "built once per version"
    files = [p for p in made.path.rglob("*") if p.is_file()]
    directories = [made.path, *(p for p in made.path.rglob("*") if p.is_dir())]
    for path in files:
        rel = path.relative_to(made.path).as_posix()
        source_exec = bool((version.workspace.source / rel).stat().st_mode & stat.S_IXUSR)
        assert stat.S_IMODE(path.stat().st_mode) == (0o755 if source_exec else 0o644), rel
    for directory in directories:
        assert stat.S_IMODE(directory.stat().st_mode) == 0o755, directory
    mtimes = {int(p.stat().st_mtime) for p in [*files, *directories]}
    assert len(mtimes) == 1, mtimes
    assert mtimes.pop() > 0
    identity = {f.rel_path: f for f in version.workspace.files}
    assert {p.relative_to(made.path).as_posix() for p in files} == set(identity)
    for rel, entry in identity.items():
        assert _digest(made.path / rel) == wiring._sha256(entry.sha256)
    assert stat.S_IMODE((made.path / HELPER).stat().st_mode) == 0o755, "the 0755 helper keeps its bit"
    version.workspaces.release("confirm1")
    assert not made.path.exists(), "removed with the version's workspace"


@pytest.mark.skipif(not POSIX, reason="NOT_RUN: the harness snapshot needs POSIX task-tree parity")
def test_a_tampered_snapshot_gives_no_harness_snapshot(version: Version) -> None:
    tampered = version.workspace.snapshot.path / "tests" / "test.sh"
    os.chmod(tampered, 0o644)
    tampered.write_bytes(b"#!/bin/sh\nexit 0\n")
    assert version.env.harness_snapshot() is None


@pytest.mark.skipif(POSIX, reason="the non-POSIX refusal is checked on non-POSIX hosts")
def test_a_non_posix_host_has_no_harness_snapshot(version: Version) -> None:
    from ontral_boundary.app.harness_facts import NOT_POSIX

    assert version.env.harness_snapshot() is None
    facts = version.env.harness_facts()
    assert facts is not None
    assert (facts.task_tree_parity, facts.task_tree_issue) == (None, NOT_POSIX)

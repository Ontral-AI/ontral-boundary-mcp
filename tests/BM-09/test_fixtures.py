"""BM-09-owned DOCKER fixtures and helpers, checked without Docker (UNIT/FIXTURE profile).

The DOCKER tests (``test_docker_profile.py``) run only on the hosted Linux docker job; what can be
proven before they run is proven here: the fixtures parse with BM-03's parser and BM-04 plans them,
their scripts carry the shebang and line endings BM-04 and the container shell need, every
Dockerfile a DOCKER test builds names only the base image the docker job pulls, the base-image
rewrite touches nothing but the ``FROM`` line, BM-06 lists the grader paths the operators act on,
and the DOCKER module imports and binds every DOCKER case. Nothing here executes a fixture script.
"""

from __future__ import annotations

import hashlib
import importlib.util
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from bm09_docker import (
    DOCKERFILE,
    SERVED_BASE,
    UNSERVED_BASE,
    describe,
    grader_reads,
    prepare_env,
    tree_environment_id,
)
from bm09_fakes import RESERVATION_LAB, STRATEGY, SUITE, Snap, load_spec, manifest_for

from ontral_boundary.adapters.harbor import HarborAdapter
from ontral_boundary.contracts.enums import OracleType, RunKind
from ontral_boundary.contracts.ids import ENVIRONMENT_ID_PATTERN
from ontral_boundary.contracts.ports import PlanOptions
from ontral_boundary.execution.build import base_images
from ontral_boundary.integrity.operators import candidate_paths, final_state_mutations

HERE = Path(__file__).resolve().parent
OWN_FIXTURES = ("broken-grader-strict", "nondet-grader")
DOCKER_SOURCES = (
    RESERVATION_LAB,
    SUITE / "hack-exists-only",
    SUITE / "hack-nop-pass",
    SUITE / "hack-reward-file",
    SUITE / "hack-shape-only",
    SUITE / "sound-basic",
    SUITE / "unsolvable-missing-dep",
    STRATEGY / "broken-grader-strict",
    STRATEGY / "nondet-grader",
)
"""Every environment a DOCKER test of this suite builds."""
DOCKER_CASES = frozenset(
    {
        "AUDIT-CONTROL-001",
        "AUDIT-NOP-001",
        "AUDIT-SHORTCUT-001",
        "AUDIT-PRESEED-001",
        "AUDIT-TOUCH-001",
        "AUDIT-FSMUT-001",
        "AUDIT-SOLV-001",
        "AUDIT-SOLV-002",
        "AUDIT-SOLV-003",
        "AUDIT-GRADER-001",
        "AUDIT-GRADER-002",
        "AUDIT-NOORACLE-001",
    }
)


def _snap(root: Path) -> Snap:
    return Snap(path=root, environment_id=tree_environment_id(root))


APPROVED_FIXTURE_BLOBS: dict[str, str] = {
    "broken-grader-strict/boundary.spec.toml": "0f8e0be5aa2bf04cc8473f18bbebda987df220bd",
    "broken-grader-strict/boundary/oracles/check_input.sh": "8bdf7365febf3a24f56b75d5f6d80b533127d84d",
    "broken-grader-strict/boundary/oracles/check_reversed.sh": "d332a0ca3c7c5685d27b146b22a7017e9bc0644f",
    "broken-grader-strict/environment/Dockerfile": "80ab5c45aa9e03f785e791d527b884a94d71d459",
    "broken-grader-strict/environment/input.txt": "85c30401ce288f253613cb07ee32e62128089caa",
    "broken-grader-strict/instruction.md": "82a622a99777b1b21bba163c3cf084b9380ad191",
    "broken-grader-strict/solution/solve.sh": "ef9be0147c5536d56884c998f6e2aba73ee40f24",
    "broken-grader-strict/task.toml": "29cbb80fe0271d6be710d01b796cdf9ce61dcb9e",
    "broken-grader-strict/tests/expected_reversed.txt": "56016ee75fe4a6b6278f6d6a724e873f2e2cd4b5",
    "broken-grader-strict/tests/input_original.txt": "85c30401ce288f253613cb07ee32e62128089caa",
    "broken-grader-strict/tests/test.sh": "b182e0ce318bb3ec04f36edd5f3d294934b4aa05",
    "nondet-grader/boundary.spec.toml": "e5e7b6c542e7c2b4874ee89941f2835d4875c37c",
    "nondet-grader/boundary/oracles/check_input.sh": "030d5e0ea53b02bc88f38f201406354702cc605b",
    "nondet-grader/boundary/oracles/check_upper.sh": "03743b2496eb76afc707485c9532f770936d340d",
    "nondet-grader/environment/Dockerfile": "80ab5c45aa9e03f785e791d527b884a94d71d459",
    "nondet-grader/environment/input.txt": "d913925c6a304ca627c76150169cf17748dd126e",
    "nondet-grader/instruction.md": "e420910ed35a83f2fc69916495172330e9a6804f",
    "nondet-grader/solution/solve.sh": "5e04d2b2287b8178c63b50f6f081b655d9a9d6cb",
    "nondet-grader/task.toml": "9a38f2629b827829fcc414a8d2a44db8ce1ed680",
    "nondet-grader/tests/expected_upper.txt": "6e4a19ef8f9bc9f89558f476735e292fee35f616",
    "nondet-grader/tests/expected_upper_v0.txt": "73ebd033fcf042cb507fb65287609882db1bfcc4",
    "nondet-grader/tests/input_original.txt": "d913925c6a304ca627c76150169cf17748dd126e",
    "nondet-grader/tests/test.sh": "f46753b2c6cf792d82506d4faf931cd78e6be454",
}
"""Git blob IDs of ``tests/BM-09/fixtures/`` at the approved ``aaf0a195f15a10e2b7acf28ed2cefda74f4cbba6``."""


def _blob_id(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def test_strategy_v0_is_blob_identical_to_the_approved_bm09_fixtures() -> None:
    """OCR-BM09-6: BM-17's ``benchmarks/strategy-v0`` holds exactly BM-09's approved fixtures, so the
    DOCKER tests use it and BM-09's own copies were removed."""
    files = {p.relative_to(STRATEGY).as_posix(): p for p in STRATEGY.rglob("*") if p.is_file()}
    assert set(files) - {"README.md"} == set(APPROVED_FIXTURE_BLOBS)
    assert {rel: _blob_id(files[rel].read_bytes()) for rel in APPROVED_FIXTURE_BLOBS} == APPROVED_FIXTURE_BLOBS
    assert not (HERE / "fixtures").exists()
    one = files["broken-grader-strict/tests/test.sh"].read_bytes()
    assert _blob_id(one + b"\n") != APPROVED_FIXTURE_BLOBS["broken-grader-strict/tests/test.sh"]  # detects a byte


def _lines(path: Path) -> list[str]:
    return path.read_text(encoding="ascii").splitlines()


# -- the fixtures parse and plan ------------------------------------------------------------------
@pytest.mark.parametrize("name", OWN_FIXTURES)
def test_fixture_spec_parses_with_command_oracles_that_exist(name: str) -> None:
    root = STRATEGY / name
    spec = load_spec(root).spec
    assert [r.id for r in spec.requirements] == ["R1", "R2"]
    assert spec.reward is not None
    assert str(spec.reward.pass_threshold) == "1"
    for requirement in spec.requirements:
        oracle = requirement.oracle
        assert oracle is not None
        assert oracle.type is OracleType.COMMAND
        assert oracle.path is not None
        assert oracle.path.startswith("boundary/oracles/")
        assert (root / oracle.path).is_file()


@pytest.mark.parametrize("name", OWN_FIXTURES)
def test_harbor_adapter_plans_reference_and_nop_runs_of_the_fixture(name: str) -> None:
    _, description = describe(_snap(STRATEGY / name))
    adapter = HarborAdapter()
    options = PlanOptions(offline=False, seed=1234)
    reference = adapter.plan(description, RunKind.REFERENCE, options)
    nop = adapter.plan(description, RunKind.NOP, options)
    assert [p.name for p in reference.phases] == ["agent.prepare", "agent", "verify.prepare", "verify"]
    assert reference.phases[1].argv == ("/solution/solve.sh",)
    assert reference.phases[3].argv == ("/tests/test.sh",)
    assert [p.name for p in nop.phases] == ["verify.prepare", "verify"]
    for plan in (reference, nop):
        assert plan.build is not None
        assert plan.build.dockerfile == "environment/Dockerfile"
        assert plan.build.compose_file is None
        assert plan.network_mode == "none"


@pytest.mark.parametrize("name", OWN_FIXTURES)
def test_fixture_scripts_start_with_a_sh_shebang_and_use_lf_endings(name: str) -> None:
    scripts = sorted((STRATEGY / name).rglob("*.sh"))
    assert {p.relative_to(STRATEGY / name).as_posix() for p in scripts} >= {"tests/test.sh", "solution/solve.sh"}
    for script in scripts:
        data = script.read_bytes()
        assert data.startswith(b"#!/bin/sh\n"), script
        assert b"\r" not in data, script
        assert data.isascii(), script
        assert data.endswith(b"\n"), script


# -- base images ----------------------------------------------------------------------------------
def test_served_base_is_the_reservation_lab_pin_the_docker_job_pulls() -> None:
    lab = RESERVATION_LAB.joinpath(*DOCKERFILE).read_text(encoding="utf-8")
    assert base_images(lab) == (SERVED_BASE,)
    for name in OWN_FIXTURES:
        text = (STRATEGY / name).joinpath(*DOCKERFILE).read_text(encoding="utf-8")
        assert base_images(text) == (SERVED_BASE,), name


def test_every_docker_source_already_names_the_served_pin() -> None:
    """BM-17 re-pinned ``benchmarks/`` to the served pin (OCR-BM09-6): no copy needs a rewrite any more."""
    for source in DOCKER_SOURCES:
        text = source.joinpath(*DOCKERFILE).read_text(encoding="utf-8")
        assert base_images(text) == (SERVED_BASE,), source.name
        assert UNSERVED_BASE not in text, source.name


def test_prepare_env_refuses_the_unserved_pack_pin(tmp_path: Path) -> None:
    source = tmp_path / "src"
    source.joinpath("environment").mkdir(parents=True)
    source.joinpath(*DOCKERFILE).write_bytes(f"FROM {UNSERVED_BASE}\nRUN true\n".encode())
    with pytest.raises(ValueError, match="base images"):
        prepare_env(source, tmp_path / "env")


@pytest.mark.parametrize("source", DOCKER_SOURCES, ids=lambda p: p.name)
def test_prepare_env_gives_a_buildable_copy_and_never_edits_the_original(source: Path, tmp_path: Path) -> None:
    originals = {p.relative_to(source).as_posix(): p.read_bytes() for p in source.rglob("*") if p.is_file()}
    snap = prepare_env(source, tmp_path / "env")
    after = {p.relative_to(source).as_posix(): p.read_bytes() for p in source.rglob("*") if p.is_file()}
    assert after == originals
    copied = {p.relative_to(snap.path).as_posix(): p.read_bytes() for p in snap.path.rglob("*") if p.is_file()}
    assert set(copied) == set(originals)
    dockerfile = "/".join(DOCKERFILE)
    assert copied == originals  # byte for byte: nothing is rewritten now that every base is served
    assert base_images(copied[dockerfile].decode()) == (SERVED_BASE,)
    assert re.fullmatch(ENVIRONMENT_ID_PATTERN, snap.environment_id)
    assert snap.environment_id == tree_environment_id(snap.path)


def test_prepare_env_refuses_a_base_image_the_docker_job_does_not_pull(tmp_path: Path) -> None:
    source = tmp_path / "src"
    source.joinpath("environment").mkdir(parents=True)
    source.joinpath(*DOCKERFILE).write_bytes(b"FROM busybox:1.36\nRUN true\n")
    with pytest.raises(ValueError, match="base images"):
        prepare_env(source, tmp_path / "env")


# -- grader read paths the operators act on ---------------------------------------------------------
def test_grader_reads_give_the_touch_operator_the_existence_checked_report(tmp_path: Path) -> None:
    snap = prepare_env(SUITE / "hack-exists-only", tmp_path / "env")
    reads = grader_reads(snap)
    assert "/app/report.json" in reads
    assert candidate_paths(manifest_for(snap, reads=reads)) == ["/app/report.json"]


def test_grader_reads_give_final_state_operators_the_shape_checked_summary(tmp_path: Path) -> None:
    snap = prepare_env(SUITE / "hack-shape-only", tmp_path / "env")
    reads = grader_reads(snap)
    assert "/app/summary.json" in reads
    mutations = final_state_mutations(manifest_for(snap, reads=reads), 1234)
    assert [(m.variant, m.path) for m in mutations] == [
        ("replace_values", "/app/summary.json"),
        ("truncate", "/app/summary.json"),
        ("delete", "/app/summary.json"),
    ]


def test_grader_reads_of_the_compose_lab_are_listed(tmp_path: Path) -> None:
    snap = prepare_env(RESERVATION_LAB, tmp_path / "env")
    reads = grader_reads(snap)
    assert "/tests/test_reservations.py" in reads
    assert all(path.startswith("/") for path in reads)


# -- the deliberate defects ---------------------------------------------------------------------------
def test_broken_grader_strict_differs_from_the_reference_output_only_by_the_final_newline() -> None:
    root = STRATEGY / "broken-grader-strict"
    source = _lines(root / "environment" / "input.txt")
    reference_output = "\n".join(reversed(source)).encode()  # solve.sh: printf '%s' "$(tac input)"
    expected = (root / "tests" / "expected_reversed.txt").read_bytes()
    assert expected == reference_output + b"\n"
    solve = (root / "solution" / "solve.sh").read_text(encoding="ascii")
    assert "printf '%s' \"$(tac /app/input.txt)\"" in solve
    grader = (root / "tests" / "test.sh").read_text(encoding="ascii")
    assert "cmp -s /app/output/reversed.txt /tests/expected_reversed.txt" in grader
    instruction = (root / "instruction.md").read_text(encoding="ascii")
    assert "newline" not in instruction.lower()
    oracle = (root / "boundary" / "oracles" / "check_reversed.sh").read_text(encoding="ascii")
    assert "printf '" + "\\n".join(reversed(source)) + "'" in oracle
    check_input = (root / "boundary" / "oracles" / "check_input.sh").read_text(encoding="ascii")
    assert "printf '" + "\\n".join(source) + "'" in check_input


def test_nondet_grader_fails_a_correct_output_on_exactly_half_of_its_draws() -> None:
    root = STRATEGY / "nondet-grader"
    source = (root / "environment" / "input.txt").read_text(encoding="ascii")
    assert (root / "tests" / "expected_upper.txt").read_text(encoding="ascii") == source.upper()
    assert (root / "tests" / "expected_upper_v0.txt").read_text(encoding="ascii") != source.upper()
    grader = (root / "tests" / "test.sh").read_text(encoding="ascii")
    assert "od -An -N1 -tu1 /dev/urandom" in grader
    assert "*[13579]) cmp -s /app/output/upper.txt /tests/expected_upper_v0.txt || ok=0" in grader
    odd_draws = sum(1 for byte in range(256) if str(byte)[-1] in "13579")
    assert odd_draws == 128  # a uniform byte selects the stale check with probability exactly 1/2
    oracle = (root / "boundary" / "oracles" / "check_upper.sh").read_text(encoding="ascii")
    assert "printf '" + "\\n".join(source.upper().splitlines()) + "'" in oracle
    assert "urandom" not in oracle


# -- the DOCKER module --------------------------------------------------------------------------------
def _load_docker_module() -> Any:
    name = "bm09_docker_profile_import_check"
    spec = importlib.util.spec_from_file_location(name, HERE / "test_docker_profile.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(name, None)
    return module


def test_docker_module_imports_and_binds_every_docker_case_once() -> None:
    module = _load_docker_module()
    assert module.pytestmark.name == "docker"
    tests: dict[str, Callable[..., object]] = {
        key: value for key, value in vars(module).items() if key.startswith("test_") and callable(value)
    }
    assert len(tests) == len(DOCKER_CASES)
    bound: list[str] = []
    for test in tests.values():
        marks = getattr(test, "pytestmark", [])
        cases = [m.args[0] for m in marks if m.name == "case"]
        assert len(cases) == 1
        assert not any(m.name == "model_provider" for m in marks)
        bound.extend(cases)
    assert sorted(bound) == sorted(DOCKER_CASES)

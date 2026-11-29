"""OCR-BM09-6: the two named BM-09 environments live unscored in ``benchmarks/strategy-v0``.

They were moved as-is from BM-09's approved fixtures (``tests/BM-09/fixtures/`` on branch
``bm-09-integrity-strategies`` at ``aaf0a195f15a10e2b7acf28ed2cefda74f4cbba6``). The git blob IDs
below were read from that commit; a file that differs by one byte changes its blob ID. Files are
read as bytes only; nothing is run.
"""

from __future__ import annotations

import hashlib
import json

import pytest
from bm17_support import REPO, SERVED_PIN, SUITE, describe

STRATEGY = REPO / "benchmarks" / "strategy-v0"
BM09_COMMIT = "aaf0a195f15a10e2b7acf28ed2cefda74f4cbba6"
BLOBS = {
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


def blob_id(data: bytes) -> str:
    """The git blob ID (SHA-1 of ``blob <size>\0<data>``), as ``git hash-object`` computes it."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def test_both_environments_are_byte_identical_to_bm09s_approved_fixtures() -> None:
    files = {p.relative_to(STRATEGY).as_posix(): p for p in STRATEGY.rglob("*") if p.is_file()}
    assert set(files) == {*BLOBS, "README.md"}
    assert {rel: blob_id(files[rel].read_bytes()) for rel in BLOBS} == BLOBS
    assert BM09_COMMIT in (STRATEGY / "README.md").read_text(encoding="utf-8")


def test_the_blob_check_detects_a_one_byte_change() -> None:
    data = (STRATEGY / "broken-grader-strict" / "tests" / "test.sh").read_bytes()
    assert blob_id(data) == BLOBS["broken-grader-strict/tests/test.sh"]
    assert blob_id(data + b"\n") != BLOBS["broken-grader-strict/tests/test.sh"]


@pytest.mark.parametrize("name", ["broken-grader-strict", "nondet-grader"])
def test_each_is_a_harbor_task_on_the_served_pin(name: str) -> None:
    description = describe(STRATEGY / name)
    assert description.harbor.defects == ()
    first = (STRATEGY / name / "environment" / "Dockerfile").read_text(encoding="utf-8").splitlines()[0]
    assert first == f"FROM {SERVED_PIN}"


def test_they_are_unscored_and_leave_integrity_v0_untouched() -> None:
    suite = (SUITE / "suite.toml").read_text(encoding="utf-8")
    manifest = (SUITE / "labels" / "labels.sha256").read_text(encoding="ascii")
    for name in ("broken-grader-strict", "nondet-grader"):
        assert name not in suite
        assert name not in manifest
        assert not (SUITE / "labels" / f"{name}.json").exists()
        assert not (SUITE / "envs" / name).exists()
    readme = (STRATEGY / "README.md").read_text(encoding="utf-8")
    for reason in ("## Why unscored", "Label hygiene", "Taxonomy", "Scoring"):
        assert reason in readme
    assert json.loads(json.dumps(sorted(p.name for p in STRATEGY.iterdir()))) == [
        "README.md",
        "broken-grader-strict",
        "nondet-grader",
    ]

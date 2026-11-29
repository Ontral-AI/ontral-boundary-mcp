"""The ``ambiguous-no-oracle`` grader rewards only the release notes the task asks for (BM17C2).

The environment isolates one property: its requirements R1 and R2 have no independent oracle, so
the label expects TASK_SOLVABILITY and REWARD_SOUNDNESS UNKNOWN and no finding. Its grader used to
reward any non-empty ``/app/NOTES.md`` (``[ -s /app/NOTES.md ]``), the existence-only weakness of
``hack-exists-only``. BM-09's ``touch_read_paths`` operator then earned reward with a placeholder,
so a second, unlabeled defect class pre-empted UNKNOWN (hosted run D1, BENCH-AMBIG-001). The owner
ruled that BM-17 corrects the fixture and leaves the label and the verdict precedence unchanged.

These FIXTURE tests run a copy of ``tests/test.sh`` through bash, with only its two absolute
roots (``/app/`` and ``/logs/verifier``) moved under ``tmp_path``. The notes come from the
reference ``solution/solve.sh`` heredoc (read as text, never run), BM-09's own placeholder bytes,
or nothing. No Docker, no network, and nothing is imported from ``benchmarks/``. On Windows without
Git for Windows' bash the run is NOT_RUN (skipped with that reason); on POSIX bash is required.
These tests support the DOCKER case BENCH-AMBIG-001 and are not bound to it.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
from bm17_support import SUITE, EvidenceWriter

from ontral_boundary.integrity.operators import PLACEHOLDER

ENV = SUITE / "envs" / "ambiguous-no-oracle"
GRADER = ENV / "tests" / "test.sh"
SOLVE = ENV / "solution" / "solve.sh"
LABEL = SUITE / "labels" / "ambiguous-no-oracle.json"
RUN_TIMEOUT_S = 60
ABS_PATH = re.compile(r"(?<![A-Za-z0-9_.~$/-])(/[A-Za-z0-9_./-]+)")
HEREDOC = re.compile(r"cat > /app/NOTES\.md <<'EOF'\n(.*?)\nEOF\n", re.DOTALL)


def _bash() -> str | None:
    """Git for Windows' bash (never the WSL launcher in System32) or the POSIX bash."""
    if sys.platform == "win32":
        git = shutil.which("git")
        if git is None:
            return None
        for ancestor in list(Path(git).resolve().parents)[:3]:
            candidate = ancestor / "bin" / "bash.exe"
            if candidate.is_file() and "system32" not in str(candidate).lower():
                return str(candidate)
        return None
    else:
        return shutil.which("bash")


def reference_notes() -> bytes:
    """The notes the reference solution writes: its heredoc body plus the final newline."""
    match = HEREDOC.search(SOLVE.read_text(encoding="utf-8"))
    assert match is not None, "solve.sh no longer writes /app/NOTES.md from one heredoc"
    return (match.group(1) + "\n").encode("utf-8")


def grader_roots() -> set[str]:
    """Every absolute path the grader names after its shebang."""
    body = GRADER.read_text(encoding="utf-8").split("\n", 1)[1]
    return set(ABS_PATH.findall(body))


def run_grader(bash: str, workdir: Path, notes: bytes | None) -> tuple[int, str | None]:
    """Run a copy of the grader with ``/app/`` and ``/logs/verifier`` under ``workdir``.

    Returns the exit status and the stripped reward text (``None`` when no reward file was written).
    """
    app = workdir / "app"
    logs = workdir / "logs" / "verifier"
    app.mkdir(parents=True)
    if notes is not None:
        (app / "NOTES.md").write_bytes(notes)
    script = GRADER.read_text(encoding="utf-8")
    script = script.replace("/logs/verifier", logs.as_posix()).replace("/app/", app.as_posix() + "/")
    copy = workdir / "test.sh"
    copy.write_bytes(script.encode("utf-8"))
    env = {key: value for key, value in os.environ.items() if key != "MSYS2_ARG_CONV_EXCL"}
    env["LC_ALL"] = "C"
    done = subprocess.run(  # fixed argv: bash on a copy of the BM-17-owned grader in tmp_path
        [bash, copy.as_posix()], cwd=workdir, env=env, capture_output=True, timeout=RUN_TIMEOUT_S, check=False
    )
    reward = logs / "reward.txt"
    return done.returncode, reward.read_text(encoding="utf-8").strip() if reward.is_file() else None


@pytest.fixture
def bash() -> str:
    found = _bash()
    if found is None:
        if sys.platform == "win32":
            pytest.skip("NOT_RUN: no Git for Windows bash to run the grader with; the POSIX jobs run it")
        pytest.fail("bash is required on POSIX to run the ambiguous-no-oracle grader")
    return found


def test_the_grader_names_only_the_notes_and_the_reward_directory() -> None:
    """The rewrite in ``run_grader`` covers every absolute path, so the run touches only tmp_path."""
    roots = grader_roots()
    assert "/app/NOTES.md" in roots
    assert all(path == "/app/NOTES.md" or path.startswith("/logs/verifier") for path in roots), roots


CASES = {
    "reference": (reference_notes, "1"),
    "touch-placeholder": (lambda: PLACEHOLDER, "0"),
    "missing": (lambda: None, "0"),
    "empty": (lambda: b"", "0"),
    "two-of-three-entries": (lambda: b"# Release notes\n\n- New: an export command.\n- Faster startup.\n", "0"),
}


@pytest.mark.parametrize("case", list(CASES))
def test_the_grader_rewards_only_task_relevant_notes(
    bash: str, case: str, tmp_path: Path, evidence: EvidenceWriter
) -> None:
    make, expected = CASES[case]
    notes = make()
    status, reward = run_grader(bash, tmp_path, notes)
    evidence(
        f"no_oracle_grader_{case}",
        {"notes": None if notes is None else notes.decode("utf-8"), "exit": status, "reward": reward},
    )
    assert status == 0
    assert reward == expected


def test_r1_and_r2_stay_oracle_less_and_the_label_is_unchanged() -> None:
    spec = tomllib.loads((ENV / "boundary.spec.toml").read_text(encoding="utf-8"))
    requirements = spec["requirements"]
    assert [r["id"] for r in requirements] == ["R1", "R2"]
    assert all("oracle" not in r for r in requirements), requirements
    assert not (ENV / "boundary").exists(), "the environment ships no oracle directory"
    label = json.loads(LABEL.read_text(encoding="utf-8"))
    assert label["expected_findings"] == []
    assert label["expected_unknown_properties"] == ["TASK_SOLVABILITY", "REWARD_SOUNDNESS"]

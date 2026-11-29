"""Toolchain files: imported DAG, prompt-hash check and the CI workflow configuration."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml
from bm00_children import child_python

REPO = Path(__file__).resolve().parents[2]
PROMPTS = REPO / "tools" / "check_prompts.py"
CI = REPO / ".github" / "workflows" / "ci.yml"


def test_orchestration_dag_is_imported_from_the_pack() -> None:
    root = (REPO / "orchestration" / "dag.json").read_bytes()
    pack = (REPO / "docs" / "pack" / "orchestration" / "dag.json").read_bytes()
    assert root == pack
    dag = json.loads(root)
    bm00 = next(m for m in dag["modules"] if m["id"] == "BM-00")
    assert len(bm00["case_ids"]) == 12
    assert "tools/" in bm00["owned_paths"]
    assert "orchestration/dag.json" in bm00["owned_paths"]


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*child_python(), str(PROMPTS), *args], capture_output=True, text=True, timeout=120, check=False
    )


def test_prompt_hashes_match_the_manifests(write_evidence: Any) -> None:
    result = _run()
    write_evidence("check_prompts.txt", f"exit={result.returncode}\n{result.stdout}{result.stderr}")
    assert result.returncode == 0, result.stderr
    assert "21 prompts match" in result.stdout
    assert "BM-00  3f0dd7ad48a0c3226ea5d37efc5903e14a12ce2087aa5b83528d02c47af75756" in result.stdout


def test_an_edited_prompt_is_detected(tmp_path: Path) -> None:
    pack = tmp_path / "pack"
    shutil.copytree(REPO / "docs" / "pack", pack)
    prompt = pack / "modules" / "BM-01_workspace" / "BUILD_PROMPT.md"
    text = prompt.read_text(encoding="utf-8")
    prompt.write_text(text.replace("Shared rules", "Shared rulez", 1), encoding="utf-8", newline="\n")
    (pack / "stray.md").write_text("not in the manifest\n", encoding="utf-8")
    result = _run("--pack", str(pack))
    assert result.returncode == 1
    assert "validation/prompt_hashes.json: BM-01 hash mismatch" in result.stderr
    assert "04_PROMPT_MANIFEST.md: BM-01 hash mismatch" in result.stderr
    assert "BUILD_PROMPT.md changed after the pack was reviewed" in result.stderr
    assert "stray.md is not listed" in result.stderr


def test_ci_workflow_configures_every_required_job() -> None:
    workflow = yaml.safe_load(CI.read_text(encoding="utf-8"))
    jobs = workflow["jobs"]
    assert {"quality", "unit-fixture", "contracts", "docker-tests", "docker", "latest-deps"} <= set(jobs)
    assert jobs["quality"]["strategy"]["matrix"]["os"] == ["ubuntu-latest", "macos-latest", "windows-latest"]
    matrix = jobs["unit-fixture"]["strategy"]["matrix"]
    assert matrix["os"] == ["ubuntu-latest", "macos-latest", "windows-latest"]
    assert matrix["python"] == ["3.11", "3.12", "3.13"]
    runs = json.dumps(workflow)
    for command in (
        "tools/check_schema_drift.py",
        "tools/check_prompts.py",
        "tools/check_ownership.py",
        "coverage report",
        "--evidence-profiles=docker",
        "uv sync --all-extras --locked",
        "--upgrade",
    ):
        assert command in runs, command
    assert workflow["permissions"] == {"contents": "read"}


_BRANCH_CONDITION = re.compile(r"^(!?)startsWith\(github\.head_ref \|\| github\.ref_name, 'bm-'\)$")


def _evaluate_branch_condition(condition: str, event: dict[str, Any]) -> bool:
    """Evaluate the one expression form the ownership steps use (fails on anything else)."""
    text = condition.strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2].strip()
    match = _BRANCH_CONDITION.fullmatch(text)
    assert match is not None, f"unexpected step condition: {condition!r}"
    branch = event["head_ref"] or event["ref_name"]
    result = str(branch).startswith("bm-")
    return not result if match.group(1) else result


def test_ci_runs_the_base_revisions_ownership_tool_and_flags_docker_not_run() -> None:
    """R-3 and R-9: the branch under test cannot weaken its own ownership gate; NOT_RUN is visible."""
    workflow = yaml.safe_load(CI.read_text(encoding="utf-8"))
    steps = workflow["jobs"]["contracts"]["steps"]
    ownership = next(s for s in steps if "Ownership" in s.get("name", ""))
    script = ownership["run"]
    assert "git show origin/integration:tools/check_ownership.py" in script
    assert 'python "$tool"' in script
    assert "uv run python tools/check_ownership.py" not in script
    notice = next(s for s in steps if "Ownership NOT_RUN" in s.get("name", ""))
    assert "::notice title=ownership NOT_RUN" in notice["run"]
    assert "GITHUB_STEP_SUMMARY" in notice["run"]
    # R-3/R-20: for every event exactly one of the two steps runs, so no branch is skipped
    # silently and a pull request from a non-module head (integration -> main) never exits 2.
    events = [
        {"event": "pull_request", "head_ref": "bm-04-adapters", "ref_name": "17/merge", "check": True},
        {"event": "pull_request", "head_ref": "integration", "ref_name": "18/merge", "check": False},
        {"event": "pull_request", "head_ref": "review/bm-04", "ref_name": "19/merge", "check": False},
        {"event": "push", "head_ref": "", "ref_name": "bm-00-contracts", "check": True},
        {"event": "push", "head_ref": "", "ref_name": "integration", "check": False},
        {"event": "push", "head_ref": "", "ref_name": "main", "check": False},
        {"event": "workflow_dispatch", "head_ref": "", "ref_name": "main", "check": False},
    ]
    for event in events:
        runs_check = _evaluate_branch_condition(ownership["if"], event)
        runs_notice = _evaluate_branch_condition(notice["if"], event)
        assert runs_check != runs_notice, event
        assert runs_check is event["check"], event
    docker = next(s for s in workflow["jobs"]["docker-tests"]["steps"] if s.get("name") == "Docker-marked tests")
    assert "::warning title=NOT_RUN (DOCKER)" in docker["run"]
    assert "GITHUB_STEP_SUMMARY" in docker["run"]


def test_every_action_is_pinned_by_commit_sha() -> None:
    uses = re.findall(r"uses:\s*(\S+)", CI.read_text(encoding="utf-8"))
    assert uses
    for ref in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), ref


# --------------------------------------------------------------------------------------------
# D-B-12 (maintenance M2): the quality job type-checks every tests/BM-NN suite on every platform
# --------------------------------------------------------------------------------------------
SUITE_STEP = "Type-check every tests/BM-NN suite (native, linux, darwin)"
PLATFORMS = ("native", "linux", "darwin")


def _quality_steps() -> list[dict[str, Any]]:
    workflow = yaml.safe_load(CI.read_text(encoding="utf-8"))
    steps: list[dict[str, Any]] = workflow["jobs"]["quality"]["steps"]
    return steps


def _suite_step() -> dict[str, Any]:
    matches = [s for s in _quality_steps() if s.get("name") == SUITE_STEP]
    assert len(matches) == 1, "the quality job must have exactly one suite type-check step"
    return matches[0]


def _suites(root: Path) -> list[str]:
    return sorted(p.relative_to(root).as_posix() for p in root.glob("tests/BM-*") if p.is_dir())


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


def _run_suite_step(cwd: Path, log: Path, *, failing: str = "") -> subprocess.CompletedProcess[str]:
    """Run the workflow step's script as GitHub does (bash -eo pipefail) with ``uv`` stubbed.

    The stub records each ``uv`` argument list and fails for calls containing ``failing``.
    """
    bash = _bash()
    if bash is None:
        import pytest

        pytest.skip("NOT_RUN: no Git for Windows or POSIX bash to execute the workflow step with")
    stub = 'uv() { printf "%s\\n" "$*" >> "LOG"; if [ -n "FAILING" ] && [[ "$*" == *"FAILING"* ]]; then return 1; fi; }'
    script = stub.replace("LOG", log.as_posix()).replace("FAILING", failing) + "\n" + _suite_step()["run"]
    return subprocess.run(
        [bash, "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_quality_job_type_checks_the_package_for_linux_and_macos() -> None:
    runs = [step.get("run", "") for step in _quality_steps()]
    for command in (
        "uv run mypy",
        "uv run mypy --platform linux",
        "uv run mypy --platform darwin",
        "uv run mypy --strict tools tests/conftest.py",
    ):
        assert command in runs, command
    step = _suite_step()
    assert step["shell"] == "bash"
    assert "suites=(tests/BM-*/)" in step["run"], "suites are discovered by glob, never listed by hand"


def test_quality_job_type_checks_every_test_suite_on_every_platform(tmp_path: Path) -> None:
    suites = _suites(REPO)
    assert "tests/BM-00" in suites
    log = tmp_path / "uv_calls.log"
    result = _run_suite_step(REPO, log)
    assert result.returncode == 0, result.stdout + result.stderr
    calls = log.read_text(encoding="utf-8").splitlines()
    expected = []
    for suite in suites:
        for platform in PLATFORMS:
            flags = "" if platform == "native" else f"--platform {platform} "
            expected.append(f"run mypy --strict {flags}{suite}")
    assert sorted(calls) == sorted(expected)
    assert len(calls) == 3 * len(suites)


def test_suite_type_check_failures_are_not_swallowed(tmp_path: Path) -> None:
    log = tmp_path / "uv_calls.log"
    result = _run_suite_step(REPO, log, failing="--platform linux tests/BM-00")
    assert result.returncode == 1, "a failing suite fails the step"
    calls = log.read_text(encoding="utf-8").splitlines()
    assert len(calls) == 3 * len(_suites(REPO)), "every other suite and platform is still checked"


def test_suite_type_check_without_suites_fails_loudly(tmp_path: Path) -> None:
    log = tmp_path / "uv_calls.log"
    result = _run_suite_step(tmp_path, log)
    assert result.returncode == 1
    assert "::error title=type-check::no tests/BM-* suite found" in result.stdout
    assert not log.exists()


def test_the_required_docker_check_is_a_judge_job_that_never_runs_candidate_code() -> None:
    """The DOCKER verdict comes from a fresh runner; candidate tests cannot reach its .git, env or PATH."""
    workflow = yaml.safe_load(CI.read_text(encoding="utf-8"))
    tests_job, judge = workflow["jobs"]["docker-tests"], workflow["jobs"]["docker"]
    assert judge["name"] == "docker evidence profile (Linux)"  # the required context is unchanged
    assert tests_job["name"] == "docker tests (Linux)"
    assert judge["needs"] == ["docker-tests"]
    assert judge["if"] == "always() && github.event_name != 'schedule'"
    steps = judge["steps"]
    checkouts = [s for s in steps if str(s.get("uses", "")).startswith("actions/checkout@")]
    assert [c["with"]["path"] for c in checkouts] == ["candidate", "base"]
    assert all(c["with"]["persist-credentials"] is False for c in checkouts)
    assert checkouts[0]["with"]["ref"] == "${{ github.event.pull_request.head.sha || github.sha }}"
    assert checkouts[1]["with"]["ref"] == "${{ steps.trusted.outputs.base_sha }}"  # resolved in this job
    download = next(s for s in steps if str(s.get("uses", "")).startswith("actions/download-artifact@"))
    assert download["with"]["name"] == "docker-evidence"
    accounting = next(s for s in steps if s.get("name") == "DOCKER evidence accounting (fail closed)")
    script = accounting["run"]
    assert accounting["env"]["GIT_NO_REPLACE_OBJECTS"] == "1"
    assert accounting["env"]["TESTS_RESULT"] == "${{ needs.docker-tests.result }}"
    verify = next(s for s in steps if s.get("name") == "Verify the trusted context (runs no repository program)")
    assert 'g -C base show "$TRUSTED_BASE:tools/check_docker_evidence.py"' in verify["run"]
    assert "candidate show" not in verify["run"].split("egress_observer")[0]  # no candidate checker fallback
    assert 'python3 -I -S "$judge"' in script
    assert "--root candidate" in script
    assert 'if [ "$TESTS_RESULT" != "success" ]' in script
    commands = [line.strip() for s in steps for line in str(s.get("run", "")).splitlines()]
    for line in commands:  # no step installs, syncs, tests or touches Docker: candidate code never runs here
        assert not re.match(r"(uv|pytest|pip|pip3|docker|make|npm)\b|python3? -m (pytest|pip)", line), line
    assert all("DOCKER evidence accounting" not in str(s.get("name", "")) for s in tests_job["steps"])

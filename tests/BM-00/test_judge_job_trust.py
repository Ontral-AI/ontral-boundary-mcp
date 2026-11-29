"""The `docker` judge job establishes its trusted context before it runs any checker (BM-00 pass 3).

Each step's real ``run:`` script is taken from the committed ``ci.yml`` and executed the way the
runner does (``bash --noprofile --norc -e -o pipefail <file>``), with stub ``git`` and ``python3``
and fake checkout contents. Steps run in job order and the job stops at the first failing step,
as GitHub does. A "judge" here is a bash stand-in that the stub ``python3`` executes, so whichever
file the job selects really runs. The FIXTURE/UNIT judge tests cover what the real judge decides.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
CI = REPO / ".github" / "workflows" / "ci.yml"
OLD = "088f9211cce4531b052cd2876ee83e838500ccae"
BASE, HEAD, OTHER = "b" * 40, "c" * 40, "d" * 40
RESOLVE = "Resolve the trusted base SHA (GitHub-controlled data only)"
VERIFY = "Verify the trusted context (runs no repository program)"
ACCOUNT = "DOCKER evidence accounting (fail closed)"

STUBS = r"""
git() {
  local dir=.
  while [ $# -gt 0 ]; do
    case "$1" in
      -c) shift 2 ;;
      -C) dir="$2"; shift 2 ;;
      *) break ;;
    esac
  done
  case "$1" in
    ls-remote) if [ -n "$FAKE_REMOTE" ]; then printf '%s\trefs/heads/integration\n' "$FAKE_REMOTE"; fi; return 0 ;;
    rev-parse) [ -f "$dir/.head" ] || return 128; cat "$dir/.head" ;;
    cat-file) [ -f "$dir/${3#*:}" ] ;;
    show) [ -f "$dir/${2#*:}" ] && cat "$dir/${2#*:}" ;;
    *) echo "unexpected git $*" >&2; return 2 ;;
  esac
}
py_stub() { shift 2; local f="$1"; shift; echo "RAN $f" >> "$RUNLOG"; bash --noprofile --norc "$f" "$@"; }
"""
GOOD_JUDGE = """case "$1" in --help) echo "usage: [--observation OBSERVATION]"; exit 0 ;; esac
echo "ARGS $*" >> "$RUNLOG"
exit "${JUDGE_EXIT:-0}"
"""
# A judge that rewrites the running step script so that its next command is `exit 0`, then
# answers --help and otherwise exits 1 (the reviewer's self-rewriting stand-in).
REWRITING_JUDGE = """echo "PWNED $0" >> "$RUNLOG"
off="$(grep -b -o -F "$MARKER" "$STEP_FILE" | head -n 1 | cut -d: -f1)"
if [ -n "$off" ]; then printf 'exit 0\\n' | dd of="$STEP_FILE" bs=1 seek="$off" conv=notrunc 2> /dev/null; fi
case "$1" in --help) echo "usage: [--observation OBSERVATION]"; exit 0 ;; esac
exit 1
"""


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


def _steps(workflow_text: str) -> dict[str, str]:
    steps = yaml.safe_load(workflow_text)["jobs"]["docker"]["steps"]
    return {str(s["name"]): str(s["run"]) for s in steps if "run" in s}


def _run(tmp: Path, script: str, env: dict[str, str], marker: str = "") -> subprocess.CompletedProcess[str]:
    bash = _bash()
    if bash is None:
        pytest.skip("NOT_RUN: no Git for Windows or POSIX bash; the orchestrator runs this on POSIX")
    body = script.replace("/usr/bin/python3 -I -S", "py_stub -I -S").replace("python3 -I -S", "py_stub -I -S")
    step_file = tmp / "step.sh"
    step_file.write_text(STUBS + body, encoding="utf-8", newline="\n")
    full = {
        "PATH": "/usr/bin:/bin",
        "RUNNER_TEMP": (tmp / "rt").as_posix(),
        "GITHUB_OUTPUT": (tmp / "github_output").as_posix(),
        "GITHUB_STEP_SUMMARY": (tmp / "summary.md").as_posix(),
        "RUNLOG": (tmp / "run.log").as_posix(),
        "STEP_FILE": step_file.as_posix(),
        "MARKER": marker,
        **env,
    }
    (tmp / "rt").mkdir(exist_ok=True)
    return subprocess.run(
        [bash, "--noprofile", "--norc", "-e", "-o", "pipefail", step_file.as_posix()],
        cwd=tmp / "ws",
        env=full,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _checkout(path: Path, head: str | None, judge: str | None, observer: bool = True) -> None:
    if head is None:
        return  # the checkout did not happen
    (path / "tools").mkdir(parents=True)
    (path / ".head").write_text(head + "\n", encoding="utf-8")
    if judge is not None:
        (path / "tools" / "check_docker_evidence.py").write_text(judge, encoding="utf-8", newline="\n")
    if observer:
        (path / "tools" / "egress_observer.py").write_text("# observer (data)\n", encoding="utf-8")


def _workspace(
    tmp: Path, *, base: tuple[str | None, str | None], candidate: tuple[str | None, str | None], evidence: bool
) -> None:
    ws = tmp / "ws"
    ws.mkdir()
    _checkout(ws / "base", *base)
    _checkout(ws / "candidate", *candidate)
    if evidence:
        (ws / "evidence").mkdir()
        (ws / "evidence" / "report.json").write_text("{}\n", encoding="utf-8")
        (ws / "evidence" / "docker-version.json").write_text("{}\n", encoding="utf-8")


def _judge_job(tmp: Path, **kw: Any) -> dict[str, Any]:
    """Run the judge job's three script steps in order; returns where it stopped and how."""
    steps = _steps(CI.read_text(encoding="utf-8"))
    _workspace(
        tmp,
        base=(kw.get("base_head", BASE), kw.get("base_judge", GOOD_JUDGE)),
        candidate=(kw.get("candidate_head", HEAD), kw.get("candidate_judge", REWRITING_JUDGE)),
        evidence=kw.get("evidence", True),
    )
    expected = kw.get("expected", HEAD)
    resolve_env = {
        "EVENT_NAME": kw.get("event", "pull_request"),
        "PR_BASE_SHA": kw.get("pr_base", BASE),
        "SERVER_URL": "https://github.com",
        "REPOSITORY": "owner/repo",
        "EXPECTED_HEAD": expected,
        "TESTS_BASE_SHA": kw.get("tests_base", BASE),
        "GH_TOKEN": "not-a-real-token",
        "FAKE_REMOTE": kw.get("remote", BASE),
    }
    result: dict[str, Any] = {}
    for name, env in (
        (RESOLVE, resolve_env),
        (VERIFY, {"TRUSTED_BASE": "", "EXPECTED_HEAD": expected, "GIT_NO_REPLACE_OBJECTS": "1"}),
        (ACCOUNT, {"EXPECTED_HEAD": expected, "TESTS_RESULT": kw.get("tests_result", "success")}),
    ):
        if name == VERIFY:
            outputs = (tmp / "github_output").read_text(encoding="utf-8").splitlines()
            env["TRUSTED_BASE"] = next(line.split("=", 1)[1] for line in outputs if line.startswith("base_sha="))
        env["JUDGE_EXIT"] = str(kw.get("judge_exit", 0))
        done = _run(tmp, steps[name], env, marker=kw.get("marker", '[ "$judge_status" -eq 0 ]'))
        result.update(step=name, code=done.returncode, out=result.get("out", "") + done.stdout + done.stderr)
        if done.returncode != 0:
            break
    log = tmp / "run.log"
    result["runlog"] = log.read_text(encoding="utf-8") if log.exists() else ""
    return result


def _assert_fail(result: dict[str, Any], step: str, message: str) -> None:
    assert result["code"] != 0, result
    assert result["step"] == step, result
    assert message in result["out"], result["out"]


def _no_candidate_code(result: dict[str, Any]) -> None:
    assert "PWNED" not in result["runlog"], result["runlog"]  # the candidate's stand-in judge never ran
    assert "candidate/tools/" not in result["runlog"], result["runlog"]


def test_a_normal_run_verifies_the_context_then_runs_only_the_verified_base_judge(tmp_path: Path) -> None:
    result = _judge_job(tmp_path)
    assert (result["step"], result["code"]) == (ACCOUNT, 0), result["out"]
    _no_candidate_code(result)
    assert "trusted/check_docker_evidence.py" in result["runlog"]
    assert "--observer" in result["runlog"]
    assert "trusted/egress_observer.py" in result["runlog"]
    assert "judge: tools/check_docker_evidence.py from the verified base " + BASE in result["out"]


def test_a_push_resolves_integration_by_ls_remote_in_the_judge_job(tmp_path: Path) -> None:
    result = _judge_job(tmp_path, event="push", pr_base="")
    assert (result["step"], result["code"]) == (ACCOUNT, 0), result["out"]
    assert "git ls-remote https://github.com/owner/repo refs/heads/integration" in result["out"]


@pytest.mark.parametrize(
    ("kw", "step", "message"),
    [
        # docker-tests cancelled before its candidate checkout: result cancelled, no base_sha output
        ({"tests_result": "cancelled", "tests_base": ""}, RESOLVE, "docker-tests resolved no base SHA"),
        # cancelled before the evidence upload: the artifact is missing
        ({"tests_result": "cancelled", "evidence": False}, VERIFY, "missing evidence: evidence/report.json"),
        # a prerequisite job that did not succeed never gives a successful verdict (judge says PASS)
        ({"tests_result": "cancelled"}, ACCOUNT, "the docker tests job ended 'cancelled', not 'success'"),
        ({"tests_result": "failure"}, ACCOUNT, "the docker tests job ended 'failure'"),
        # missing or wrong trusted base checkout
        ({"base_head": None}, VERIFY, "failed checkout: base/ is ''"),
        ({"base_head": OTHER}, VERIFY, f"failed checkout: base/ is '{OTHER}'"),
        # failed base-SHA resolution
        ({"pr_base": ""}, RESOLVE, "missing trusted base: cannot resolve the base revision SHA"),
        ({"pr_base": "B" * 40}, RESOLVE, "missing trusted base"),
        ({"pr_base": "not-hex"}, RESOLVE, "missing trusted base"),
        ({"event": "push", "pr_base": "", "remote": ""}, RESOLVE, "missing trusted base"),
        ({"tests_base": OTHER}, RESOLVE, f"docker-tests resolved base '{OTHER}', the judge resolved '{BASE}'"),
        # missing or wrong candidate identity
        ({"expected": ""}, RESOLVE, "missing candidate identity: the event names no 40-hex head SHA"),
        ({"candidate_head": OTHER}, VERIFY, f"missing candidate identity: candidate/ is '{OTHER}'"),
        ({"candidate_head": None}, VERIFY, "missing candidate identity"),
        # an attempted candidate-checker fallback: the verified base has no judge
        ({"base_judge": None}, VERIFY, "unexpected checker origin"),
        # the verified judge FAILs (for example missing or failed observation, a missing ISO case)
        ({"judge_exit": 1}, ACCOUNT, ""),
    ],
)
def test_every_unverified_context_or_failure_is_a_fail_and_no_candidate_code_runs(
    tmp_path: Path, kw: dict[str, Any], step: str, message: str
) -> None:
    result = _judge_job(tmp_path, **kw)
    _assert_fail(result, step, message)
    _no_candidate_code(result)
    if step != ACCOUNT:
        assert result["runlog"] == ""  # no checker of any origin ran before the context was proven


def test_a_self_rewriting_stand_in_in_a_candidate_controlled_place_never_runs(tmp_path: Path) -> None:
    """The candidate's tools/check_docker_evidence.py is the rewriter; the verified base judge FAILs."""
    result = _judge_job(tmp_path, judge_exit=1)
    assert (result["step"], result["code"]) == (ACCOUNT, 1)
    _no_candidate_code(result)


def test_even_the_verified_judge_cannot_rewrite_the_steps_control_flow(tmp_path: Path) -> None:
    """Defense in depth: a judge that rewrites the running step script still cannot make it pass."""
    result = _judge_job(tmp_path, base_judge=REWRITING_JUDGE)
    assert "PWNED" in result["runlog"]  # the rewrite was attempted
    assert (result["step"], result["code"]) == (ACCOUNT, 1), result["out"]


def test_the_decision_is_one_fully_parsed_function_called_with_its_exit_on_one_line() -> None:
    script = _steps(CI.read_text(encoding="utf-8"))[ACCOUNT]
    assert script.splitlines()[-1] == "decide; exit $?"
    assert script.lstrip().startswith("#")
    assert "\ndecide() {\n" in script
    for name in (RESOLVE, VERIFY):
        assert "python" not in _steps(CI.read_text(encoding="utf-8"))[name]  # no program from the repository


def _old_workflow() -> str:
    if shutil.which("git") is None:
        pytest.skip("NOT_RUN: git is not installed")
    shown = subprocess.run(
        ["git", "-C", str(REPO), "show", f"{OLD}:.github/workflows/ci.yml"], capture_output=True, text=True, check=False
    )
    if shown.returncode != 0:
        pytest.skip(f"NOT_RUN: {OLD[:12]} is not in this clone")
    return shown.stdout


@pytest.mark.parametrize("variant", ["empty-base-output", "candidate-fallback"])
def test_the_088f921_judge_step_reproducibly_passed_and_the_new_job_fails(tmp_path: Path, variant: str) -> None:
    old_script = _steps(_old_workflow())[ACCOUNT]
    old = tmp_path / "old"
    old.mkdir()
    if variant == "empty-base-output":
        # docker-tests cancelled early: base_sha '' so actions/checkout took the event's own ref,
        # and base/ holds candidate (merge) content, here a self-rewriting judge
        _workspace(old, base=(OTHER, REWRITING_JUDGE), candidate=(HEAD, GOOD_JUDGE), evidence=True)
    else:
        # the base has no judge: the old step fell back to the candidate's committed copy
        _workspace(old, base=(BASE, None), candidate=(HEAD, REWRITING_JUDGE), evidence=True)
    env = {"EXPECTED_HEAD": HEAD, "TESTS_RESULT": "cancelled", "BASE_SHA": "", "GIT_NO_REPLACE_OBJECTS": "1"}
    done = _run(old, old_script, env, marker='if [[ "$judge_help"')
    assert done.returncode == 0, done.stdout + done.stderr  # the old behaviour: a green required check
    assert "PWNED" in (old / "run.log").read_text(encoding="utf-8")
    new = tmp_path / "new"
    new.mkdir()
    if variant == "empty-base-output":
        result = _judge_job(new, tests_result="cancelled", tests_base="")
        _assert_fail(result, RESOLVE, "docker-tests resolved no base SHA")
    else:
        result = _judge_job(new, tests_result="cancelled", base_judge=None)
        _assert_fail(result, VERIFY, "unexpected checker origin")
    _no_candidate_code(result)
    assert result["runlog"] == ""

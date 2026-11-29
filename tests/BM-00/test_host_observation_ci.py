"""ci.yml and pyproject.toml for host observation (ISO-EGRESS-002): step split, trusted observer, cleanup."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
CI = REPO / ".github" / "workflows" / "ci.yml"
MAIN_STEP = "Docker-marked tests"
BASE_STEP = "Check out the base revision (egress observer)"
OBSERVED_STEP = "Host-observed docker tests (base-revision egress observer)"
CLEANUP_STEP = "Egress observer cleanup (always)"


def _workflow() -> dict[str, Any]:
    loaded: dict[str, Any] = yaml.safe_load(CI.read_text(encoding="utf-8"))
    return loaded


def _steps(job: str) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = _workflow()["jobs"][job]["steps"]
    return steps


def _step(job: str, name: str) -> dict[str, Any]:
    matches = [s for s in _steps(job) if s.get("name") == name]
    assert len(matches) == 1, name
    return matches[0]


def test_the_required_jobs_and_their_names_are_unchanged() -> None:
    jobs = _workflow()["jobs"]
    # remote-http (OCR-BM16-2) is the one job outside the required contexts; the 14 required checks are unchanged.
    assert set(jobs) == {"quality", "unit-fixture", "contracts", "docker-tests", "docker", "remote-http", "latest-deps"}
    names = {k: v["name"] for k, v in jobs.items()}
    assert names == {
        "quality": "lint + type (${{ matrix.os }})",
        "unit-fixture": "unit + fixture (${{ matrix.os }}, py${{ matrix.python }})",
        "contracts": "schema drift + prompt hashes + ownership",
        "docker-tests": "docker tests (Linux)",
        "docker": "docker evidence profile (Linux)",
        "remote-http": "remote-http (Linux)",
        "latest-deps": "fresh resolution (weekly)",
    }
    quality = len(jobs["quality"]["strategy"]["matrix"]["os"])
    unit = len(jobs["unit-fixture"]["strategy"]["matrix"]["os"]) * len(
        jobs["unit-fixture"]["strategy"]["matrix"]["python"]
    )
    assert quality + unit + 2 == 14  # 3 quality + 9 unit + contracts + docker judge


def test_the_docker_step_is_split_by_the_host_observation_marker() -> None:
    main = _step("docker-tests", MAIN_STEP)
    observed = _step("docker-tests", OBSERVED_STEP)
    assert 'uv run pytest -m "docker and not host_observation"' in main["run"]
    assert "--evidence-report docker-evidence/report.json" in main["run"]
    assert 'uv run pytest -m "docker and host_observation"' in observed["run"]
    assert "--evidence-report docker-evidence/observed-report.json" in observed["run"]
    assert "--evidence-profiles=docker" in observed["run"]
    assert observed["env"] == main["env"]  # the same DOCKER switches
    assert observed["timeout-minutes"] == 15
    runs = [str(s.get("run", "")) for s in _steps("docker-tests")]
    assert sum("uv run pytest" in r for r in runs) == 2
    assert not any(re.search(r"pytest -m docker\b(?! and)", r) for r in runs)


def test_the_observed_step_runs_the_base_revisions_observer_on_isolated_system_python() -> None:
    steps = _steps("docker-tests")
    names = [s.get("name") for s in steps]
    assert names.index(MAIN_STEP) < names.index(BASE_STEP) < names.index(OBSERVED_STEP) < names.index(CLEANUP_STEP)
    base = _step("docker-tests", BASE_STEP)
    assert str(base["uses"]).startswith("actions/checkout@")
    assert base["with"] == {
        "ref": "${{ steps.base.outputs.sha }}",
        "path": "observer-base",
        "persist-credentials": False,
    }
    script = _step("docker-tests", OBSERVED_STEP)["run"]
    assert 'cp observer-base/tools/egress_observer.py "$observer"' in script
    assert 'git show "HEAD:tools/egress_observer.py" > "$observer"' in script  # first introduction only
    assert "rm -rf observer-base" in script
    # Cancellation is passed to the observer, which passes it to the pytest child.
    assert "--evidence-dir docker-evidence/observed-artifacts &\n" in script
    assert "trap 'kill -INT \"$observer_pid\" 2> /dev/null' INT" in script
    assert "trap 'kill -TERM \"$observer_pid\" 2> /dev/null' TERM" in script
    assert '/usr/bin/python3 -I -S "$observer" observe --record docker-evidence/egress-observation.json' in script
    assert "--child-timeout-s 720 --" in script
    assert "uv run python tools/egress_observer.py" not in script  # never the candidate's working tree copy


def test_the_cleanup_step_always_runs_and_removes_every_observer_resource() -> None:
    step = _step("docker-tests", CLEANUP_STEP)
    assert step["if"] == "always()"
    script = step["run"]
    assert "sudo -n nft delete table inet bnd_egress_obs" in script
    assert "sudo -n systemctl stop bnd-egress-obs-hold.service" in script
    assert "--filter label=ontral.boundary.egress-observer | xargs -r docker rm -f" in script
    assert "--filter label=ontral.boundary.egress-observer | xargs -r docker network rm" in script
    assert script.rstrip().endswith("exit 0")
    upload = next(s for s in _steps("docker-tests") if str(s.get("uses", "")).startswith("actions/upload-artifact@"))
    assert upload["with"]["path"] == "docker-evidence/"  # the observed report and record are uploaded


def test_the_judge_is_handed_the_observed_report_the_record_and_the_trusted_observer() -> None:
    script = _step("docker", "DOCKER evidence accounting (fail closed)")["run"]
    assert 'help="$(/usr/bin/python3 -I -S "$judge" --help)"' in script
    assert (
        "args=(--observed-report evidence/observed-report.json --observation evidence/egress-observation.json"
        ' --observer "$RUNNER_TEMP/trusted/egress_observer.py")'
    ) in script
    assert '"${args[@]}" || judge_status=$?' in script


def test_the_host_observation_marker_is_registered() -> None:
    config = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    markers = config["tool"]["pytest"]["ini_options"]["markers"]
    assert "host_observation: runs inside BM-00's trusted host-network observer (ISO-EGRESS-002)" in markers
    assert "--strict-markers" in config["tool"]["pytest"]["ini_options"]["addopts"]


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


@pytest.mark.parametrize(
    ("observer_exit", "step_exit", "annotation"),
    [
        (0, 0, ""),
        (5, 0, "::warning title=NOT_RUN (host_observation)::No 'docker and host_observation' tests were collected"),
        (69, 0, "::warning title=NOT_RUN (host_observation)::The egress observation was not established"),
        (1, 1, ""),
        (2, 2, ""),
        (4, 4, ""),
        (70, 70, ""),
        (71, 71, ""),  # FU-BM00-2: a failure after the child ran is never accepted
        (124, 124, ""),
        (127, 127, ""),  # FU-BM00-2: a child that could not be started is never accepted
        (130, 130, ""),
    ],
)
def test_the_observed_step_exit_rule(tmp_path: Path, observer_exit: int, step_exit: int, annotation: str) -> None:
    """Run the step's script as GitHub does (bash -eo pipefail) with the observer and git stubbed."""
    bash = _bash()
    if bash is None:
        pytest.skip("NOT_RUN: no Git for Windows or POSIX bash to execute the workflow step with")
    (tmp_path / "observer-base" / "tools").mkdir(parents=True)
    (tmp_path / "observer-base" / "tools" / "egress_observer.py").write_text("# base\n", encoding="utf-8")
    script = _step("docker-tests", OBSERVED_STEP)["run"].replace("/usr/bin/python3", "observer_stub")
    stub = (
        f"observer_stub() {{ printf '%s\\n' \"$*\" > observer_args.txt; return {observer_exit}; }}\n"
        "git() { echo 0123456789abcdef0123456789abcdef01234567; }\n"
    )
    summary = tmp_path / "summary.md"
    done = subprocess.run(
        [bash, "--noprofile", "--norc", "-eo", "pipefail", "-c", stub + script],
        cwd=tmp_path,
        env={
            "PATH": "/usr/bin:/bin",
            "RUNNER_TEMP": (tmp_path / "rt").as_posix(),
            "GITHUB_STEP_SUMMARY": summary.as_posix(),
        },
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == step_exit, done.stdout + done.stderr
    if annotation:
        assert annotation in done.stdout
        assert "the docker judge fails once ISO-EGRESS-002 is required" in done.stdout
    else:
        assert "NOT_RUN (host_observation)" not in done.stdout
    assert (tmp_path / "rt" / "bnd-observer" / "egress_observer.py").read_text(encoding="utf-8") == "# base\n"
    assert not (tmp_path / "observer-base").exists()
    args = (tmp_path / "observer_args.txt").read_text(encoding="utf-8")
    assert args.startswith("-I -S ")
    assert "-- uv run pytest -m docker and host_observation" in args
    assert f"observer exit {observer_exit}" in summary.read_text(encoding="utf-8")


RESOLVE_STEP = "Resolve the base revision SHA (once, for both jobs)"


def test_one_base_sha_is_resolved_before_candidate_code_and_used_by_both_jobs() -> None:
    jobs = _workflow()["jobs"]
    assert jobs["docker-tests"]["outputs"] == {"base_sha": "${{ steps.base.outputs.sha }}"}
    steps = _steps("docker-tests")
    names = [s.get("name") for s in steps]
    resolve = _step("docker-tests", RESOLVE_STEP)
    assert resolve["id"] == "base"
    assert resolve["env"] == {"PR_BASE_SHA": "${{ github.event.pull_request.base.sha }}"}
    first_candidate_code = next(i for i, s in enumerate(steps) if "uv sync" in str(s.get("run", "")))
    assert names.index(RESOLVE_STEP) < first_candidate_code  # before any candidate code runs
    refs = [str(s["with"]["ref"]) for s in steps if str(s.get("uses", "")).startswith("actions/checkout@")]
    assert refs == ["${{ github.event.pull_request.head.sha || github.sha }}", "${{ steps.base.outputs.sha }}"]
    judge = _steps("docker")
    judge_refs = [str(s["with"]["ref"]) for s in judge if str(s.get("uses", "")).startswith("actions/checkout@")]
    assert judge_refs[1] == "${{ steps.trusted.outputs.base_sha }}"  # resolved in the judge job itself
    assert "github.base_ref" not in CI.read_text(encoding="utf-8")  # no branch-name base checkout remains
    resolve_judge = _step("docker", "Resolve the trusted base SHA (GitHub-controlled data only)")
    assert resolve_judge["env"]["TESTS_BASE_SHA"] == "${{ needs.docker-tests.outputs.base_sha }}"  # compared only


@pytest.mark.parametrize(
    ("pr_base", "remote", "code", "expected"),
    [
        ("a" * 40, "b" * 40, 0, "a" * 40),  # pull request: its base SHA, origin not consulted
        ("", "b" * 40, 0, "b" * 40),  # push / dispatch: integration's tip, read once
        ("", "", 1, ""),  # unresolvable: the job fails, never a branch-name fallback
        ("not-a-sha", "", 1, ""),
    ],
)
def test_the_resolve_step_emits_one_40_hex_sha_or_fails(
    tmp_path: Path, pr_base: str, remote: str, code: int, expected: str
) -> None:
    bash = _bash()
    if bash is None:
        pytest.skip("NOT_RUN: no Git for Windows or POSIX bash to execute the workflow step with")
    stub = "git() { [ -n 'REMOTE' ] && printf '%s\\trefs/heads/integration\\n' 'REMOTE'; return 0; }\n"
    stub = stub.replace("REMOTE", remote)
    out = tmp_path / "github_output"
    done = subprocess.run(
        [bash, "--noprofile", "--norc", "-eo", "pipefail", "-c", stub + _step("docker-tests", RESOLVE_STEP)["run"]],
        cwd=tmp_path,
        env={"PATH": "/usr/bin:/bin", "PR_BASE_SHA": pr_base, "GITHUB_OUTPUT": out.as_posix()},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == code, done.stdout + done.stderr
    if code == 0:
        assert out.read_text(encoding="utf-8").splitlines() == [f"sha={expected}"]
    else:
        assert "::error title=base revision::cannot resolve the base revision SHA" in done.stdout
        assert not out.exists()


# --- When the observer steps run (D1: ISO-EGRESS-002 is diagnosed even after a failed DOCKER step) ---
TRUST_STEP = "Trust gate (same-repository code only)"
FIXTURE_STEP = "Pinned Docker fixtures and before-inventory"
STATUS_FUNCTIONS = frozenset({"success", "failure", "always", "cancelled"})
_TOKEN = re.compile(r"\s*(&&|\|\||==|!=|!|\(|\)|'[^']*'|[A-Za-z_][A-Za-z0-9_.\-]*)")


_OPERAND = re.compile(r"steps\.([A-Za-z_][A-Za-z0-9_\-]*)\.outcome")


class _Condition:
    """GitHub Actions' ``if:`` for the subset the docker-tests steps use; anything else is refused.

    Without a status function the condition is ``success() && (<expression>)``, as GitHub applies it.
    ``steps.<id>.outcome`` must name a step of the job; string comparison is case-insensitive.
    """

    def __init__(self, expression: str, *, failed: bool, cancelled: bool, outcomes: dict[str, str], ids: set[str]):
        text = expression.strip()
        if text.startswith("${{") and text.endswith("}}"):
            text = text[3:-2].strip()
        self.symbols: list[str] = []
        pos = 0
        while pos < len(text):
            match = _TOKEN.match(text, pos)
            assert match is not None, f"unsupported expression syntax: {text[pos:]!r}"
            self.symbols.append(match.group(1))
            pos = match.end()
        self.expression, self.cursor = expression, 0
        self.failed, self.cancelled, self.outcomes, self.ids = failed, cancelled, outcomes, ids

    def value(self) -> bool:
        result = bool(self._either())
        assert self.cursor == len(self.symbols), f"trailing tokens in {self.expression!r}"
        return result if STATUS_FUNCTIONS & set(self.symbols) else self._status("success") and result

    def _take(self, expected: str | None = None) -> str:
        assert self.cursor < len(self.symbols), f"truncated expression: {self.expression!r}"
        symbol = self.symbols[self.cursor]
        self.cursor += 1
        assert expected is None or symbol == expected, (symbol, expected)
        return symbol

    def _peek(self) -> str | None:
        return self.symbols[self.cursor] if self.cursor < len(self.symbols) else None

    def _status(self, name: str) -> bool:
        return {
            "always": True,
            "cancelled": self.cancelled,
            "failure": self.failed,
            "success": not self.failed and not self.cancelled,
        }[name]

    def _primary(self) -> bool | str:
        symbol = self._take()
        if symbol == "(":
            inner = self._either()
            self._take(")")
            return inner
        if symbol.startswith("'"):
            return symbol[1:-1]
        if symbol in STATUS_FUNCTIONS:
            self._take("(")
            self._take(")")
            return self._status(symbol)
        operand = _OPERAND.fullmatch(symbol)
        assert operand is not None, f"unsupported operand {symbol!r}"
        assert operand.group(1) in self.ids, f"no step has id {operand.group(1)!r}"
        return self.outcomes.get(operand.group(1), "")

    def _compare(self) -> bool | str:
        left = self._primary()
        if self._peek() in ("==", "!="):
            operator = self._take()
            equal = str(left).lower() == str(self._primary()).lower()
            return equal if operator == "==" else not equal
        return left

    def _unary(self) -> bool | str:
        if self._peek() == "!":
            self._take()
            return not bool(self._unary())
        return self._compare()

    def _both(self) -> bool | str:
        result = self._unary()
        while self._peek() == "&&":
            self._take()
            right = self._unary()
            result = bool(result) and bool(right)
        return result

    def _either(self) -> bool | str:
        result = self._both()
        while self._peek() == "||":
            self._take()
            right = self._both()
            result = bool(result) or bool(right)
        return result


def _evaluate(expression: str, *, failed: bool, cancelled: bool, outcomes: dict[str, str], ids: set[str]) -> bool:
    return _Condition(expression, failed=failed, cancelled=cancelled, outcomes=outcomes, ids=ids).value()


def _label(step: dict[str, Any]) -> str:
    return str(step.get("name") or step.get("id") or step.get("uses") or step.get("run"))


def _simulate(results: dict[str, str], cancel_at: str | None = None) -> tuple[dict[str, str], str]:
    """Each docker-tests step's outcome, run in order as GitHub does, and the job's result.

    ``results`` gives the outcome of a step that runs (default success); ``cancel_at`` is the step
    during which the run is cancelled. A step whose ``if:`` is false is ``skipped``.
    """
    steps = _steps("docker-tests")
    ids = {str(s["id"]) for s in steps if "id" in s}
    outcomes: dict[str, str] = {}
    record: dict[str, str] = {}
    failed = cancelled = False
    for step in steps:
        label = _label(step)
        condition = str(step.get("if", "success()"))
        runs = _evaluate(condition, failed=failed, cancelled=cancelled, outcomes=outcomes, ids=ids)
        outcome = results.get(label, "success") if runs else "skipped"
        if runs and label == cancel_at:
            outcome, cancelled = "cancelled", True
        failed = failed or outcome == "failure"
        record[label] = outcome
        if "id" in step:
            outcomes[str(step["id"])] = outcome
    job = "cancelled" if cancelled else "failure" if failed else "success"
    return record, job


@pytest.mark.parametrize(
    ("results", "cancel_at", "base", "observed", "job"),
    [
        ({}, None, "success", "success", "success"),
        # D1: the DOCKER step failed. The observer still runs in the same paid run; the job still fails.
        ({MAIN_STEP: "failure"}, None, "success", "success", "failure"),
        ({MAIN_STEP: "failure", OBSERVED_STEP: "failure"}, None, "success", "failure", "failure"),
        # A precondition of the DOCKER step failed: nothing Docker-authorised runs after it.
        ({TRUST_STEP: "failure"}, None, "skipped", "skipped", "failure"),
        ({FIXTURE_STEP: "failure"}, None, "skipped", "skipped", "failure"),
        # The observer never runs without its base-revision checkout.
        ({MAIN_STEP: "failure", BASE_STEP: "failure"}, None, "failure", "skipped", "failure"),
        # Cancelled: neither runs.
        ({}, MAIN_STEP, "skipped", "skipped", "cancelled"),
        ({}, BASE_STEP, "cancelled", "skipped", "cancelled"),
    ],
)
def test_the_observer_steps_run_unless_cancelled_or_the_docker_step_never_ran(
    results: dict[str, str], cancel_at: str | None, base: str, observed: str, job: str
) -> None:
    record, result = _simulate(results, cancel_at)
    assert (record[BASE_STEP], record[OBSERVED_STEP], result) == (base, observed, job)
    assert record[CLEANUP_STEP] == "success"  # the observer cleanup always runs
    assert record["Upload Docker evidence"] == "success"


def test_the_observer_condition_leaves_the_judge_the_job_limit_and_the_checks_unchanged() -> None:
    jobs = _workflow()["jobs"]
    assert jobs["docker-tests"]["timeout-minutes"] == 240
    assert _step("docker-tests", MAIN_STEP)["id"] == "docker_marked"
    assert _step("docker-tests", BASE_STEP)["id"] == "observer_base"
    assert "if" not in _step("docker-tests", MAIN_STEP)  # the DOCKER step itself keeps success()
    assert _step("docker-tests", CLEANUP_STEP)["if"] == "always()"
    assert jobs["docker"]["needs"] == ["docker-tests"]
    account = _step("docker", "DOCKER evidence accounting (fail closed)")
    assert account["env"]["TESTS_RESULT"] == "${{ needs.docker-tests.result }}"
    assert 'if [ "$TESTS_RESULT" != "success" ]; then' in account["run"]  # a failed DOCKER step fails the judge
    assert not any(s.get("continue-on-error") for s in _steps("docker-tests"))  # failures reach the job result


def test_the_expression_model_follows_githubs_implicit_success_rule() -> None:
    """Controls for the evaluator itself: without a status function a failure earlier skips the step."""
    kwargs: dict[str, Any] = {"cancelled": False, "outcomes": {"x": "failure"}, "ids": {"x"}}
    assert _evaluate("success()", failed=False, **kwargs)
    assert not _evaluate("success()", failed=True, **kwargs)
    assert not _evaluate("${{ steps.x.outcome == 'failure' }}", failed=True, **kwargs)  # success() && ...
    assert _evaluate("${{ !cancelled() && steps.x.outcome == 'failure' }}", failed=True, **kwargs)
    assert _evaluate("${{ !cancelled() && steps.x.outcome != 'success' }}", failed=True, **kwargs)
    assert not _evaluate("${{ !cancelled() && steps.x.outcome == 'success' }}", failed=True, **kwargs)
    assert not _evaluate("${{ !cancelled() }}", failed=False, cancelled=True, outcomes={}, ids=set())
    assert _evaluate("always()", failed=True, cancelled=True, outcomes={}, ids=set())
    with pytest.raises(AssertionError, match="no step has id"):
        _evaluate("${{ steps.y.outcome == 'success' }}", failed=False, **kwargs)
    with pytest.raises(AssertionError, match="unsupported"):
        _evaluate("${{ github.event_name != 'schedule' }}", failed=False, **kwargs)

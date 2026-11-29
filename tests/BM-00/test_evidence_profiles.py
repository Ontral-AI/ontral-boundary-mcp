"""tests/conftest.py: missing evidence profiles are NOT_RUN in output and in the evidence report."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from bm00_children import child_python

REPO = Path(__file__).resolve().parents[2]

SAMPLE = """
import pytest

@pytest.mark.case("CASE-UNIT-001")
def test_unit() -> None:
    assert True

@pytest.mark.docker
@pytest.mark.case("CASE-DOCKER-001")
def test_needs_docker() -> None:
    assert True

@pytest.mark.case("CASE-MIXED-001")
def test_mixed_unit_part() -> None:
    assert True

@pytest.mark.mcp_host
@pytest.mark.case("CASE-MIXED-001")
def test_mixed_host_part() -> None:
    assert True

@pytest.mark.case("CASE-FAIL-001")
def test_failing() -> None:
    assert False
"""

INI = """[pytest]
addopts = -p no:cacheprovider
markers =
    docker: d
    mcp_host: m
    model_provider: p
    remote_http: r
    case(case_id): c
"""


def _run(tmp_path: Path, *args: str) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
    project = tmp_path / "project"
    (project / "tests").mkdir(parents=True)
    shutil.copyfile(REPO / "tests" / "conftest.py", project / "tests" / "conftest.py")
    (project / "tests" / "test_sample.py").write_text(SAMPLE, encoding="utf-8")
    (project / "pytest.ini").write_text(INI, encoding="utf-8")
    report = tmp_path / "report.json"
    env = {k: v for k, v in os.environ.items() if k not in ("BOUNDARY_EVIDENCE_PROFILES", "PYTEST_ADDOPTS")}
    proc = subprocess.run(
        [
            *child_python(),
            "-m",
            "pytest",
            "-q",
            "--rootdir",
            str(project),
            str(project / "tests"),
            "--evidence-report",
            str(report),
            *args,
        ],
        capture_output=True,
        text=True,
        cwd=project,
        env=env,
        timeout=180,
        check=False,
    )
    return proc, json.loads(report.read_text(encoding="utf-8"))


def test_missing_profiles_are_not_run_never_pass(tmp_path: Path) -> None:
    proc, report = _run(tmp_path)
    assert "evidence profiles: NOT_RUN (not a pass)" in proc.stdout
    assert "NOT_RUN" in proc.stdout
    cases = report["cases"]
    assert isinstance(cases, dict)
    assert cases["CASE-UNIT-001"]["result"] == "PASS"
    assert cases["CASE-DOCKER-001"]["result"] == "NOT_RUN"
    assert cases["CASE-DOCKER-001"]["profiles"] == ["DOCKER"]
    assert cases["CASE-MIXED-001"]["result"] == "NOT_RUN", "a partly skipped case is not a pass"
    assert cases["CASE-FAIL-001"]["result"] == "FAIL"
    assert proc.returncode == 1


def test_enabled_profile_runs_the_marked_test(tmp_path: Path) -> None:
    _, report = _run(tmp_path, "--evidence-profiles=docker", "-k", "not failing")
    cases = report["cases"]
    assert isinstance(cases, dict)
    assert cases["CASE-DOCKER-001"]["result"] == "PASS"
    assert cases["CASE-MIXED-001"]["result"] == "NOT_RUN"  # mcp_host still unavailable
    assert "CASE-FAIL-001" not in cases  # deselected tests are not reported at all

"""REL-CI-001: CI and the release workflow enforce the quality bar (static checks).

The case also needs a green hosted CI run on the release commit; builders cannot push, so that part
is NOT_RUN here and the orchestrator records the run link in docs/modules/BM-18.md.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
CI = REPO / ".github" / "workflows" / "ci.yml"
RELEASE = REPO / ".github" / "workflows" / "release.yml"
SHA = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
ZERO_SHA = "0" * 40


def workflow(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8"))
    return data


def triggers(flow: dict[str, Any]) -> Any:
    keys: dict[Any, Any] = dict(flow)
    return keys.get("on", keys.get(True))  # YAML 1.1 reads a bare `on` key as True


def steps_text(job: dict[str, Any]) -> str:
    return "\n".join(str(step.get("run", "")) + " " + str(step.get("uses", "")) for step in job.get("steps", []))


def uses(flow: dict[str, Any]) -> list[str]:
    return [str(step["uses"]) for job in flow["jobs"].values() for step in job.get("steps", []) if "uses" in step]


@pytest.mark.case("REL-CI-001")
def test_ci_runs_every_required_check() -> None:
    flow = workflow(CI)
    jobs = flow["jobs"]
    quality = steps_text(jobs["quality"])
    for command in (
        "ruff format --check",
        "ruff check",
        "mypy --platform linux",
        "mypy --platform darwin",
        "mypy --strict",
    ):
        assert command in quality, command
    assert set(jobs["quality"]["strategy"]["matrix"]["os"]) == {"ubuntu-latest", "macos-latest", "windows-latest"}
    unit = jobs["unit-fixture"]
    assert set(unit["strategy"]["matrix"]["os"]) == {"ubuntu-latest", "macos-latest", "windows-latest"}
    assert {"3.11", "3.12", "3.13"} <= set(unit["strategy"]["matrix"]["python"])
    assert "coverage run -m pytest" in steps_text(unit)
    assert "coverage report" in steps_text(unit)
    contracts = steps_text(jobs["contracts"])
    assert "tools/check_schema_drift.py" in contracts
    assert "check_ownership" in contracts
    assert "docker" in jobs
    assert "remote-http" in jobs
    pyproject = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["tool"]["coverage"]["report"]["fail_under"] >= 85
    # The docs-command, claims, registry and surface checks are ordinary unmarked tests under
    # tests/BM-18, so the unit-fixture job collects them through testpaths.
    assert pyproject["tool"]["pytest"]["ini_options"]["testpaths"] == ["tests"]
    assert "not docker" in flow["env"]["PYTEST_UNIT_MARKERS"]


@pytest.mark.case("REL-CI-001")
def test_every_action_is_pinned_by_commit_sha() -> None:
    for path in (CI, RELEASE):
        bad = [u for u in uses(workflow(path)) if not SHA.match(u)]
        assert bad == [], f"{path.name}: actions not pinned by full commit SHA: {bad}"


@pytest.mark.case("REL-CI-001")
def test_release_workflow_is_tag_triggered_gated_and_tokenless() -> None:
    flow = workflow(RELEASE)
    on = triggers(flow)
    assert set(on) == {"push"}, on
    assert set(on["push"]) == {"tags"}, on
    assert flow["permissions"] == {}, "no workflow-level grant"
    allowed = {"contents": {"read", "write"}, "id-token": {"write"}, "attestations": {"write"}, "actions": {"read"}}
    for name, job in flow["jobs"].items():
        perms = job.get("permissions")
        assert isinstance(perms, dict), f"{name}: job-level permissions must be explicit"
        assert all(k in allowed and v in allowed[k] for k, v in perms.items()), f"{name}: {perms}"
    writers = {n for n, j in flow["jobs"].items() if "write" in j["permissions"].values()}
    assert writers == {"provenance", "publish", "github-release"}, writers
    assert flow["jobs"]["github-release"]["permissions"] == {"contents": "write"}
    jobs = flow["jobs"]
    publish = jobs["publish"]
    assert publish["environment"]["name"] == "pypi"
    assert publish["permissions"]["id-token"] == "write"
    assert "uv publish --trusted-publishing always" in steps_text(publish)
    assert set(publish["needs"]) >= {"provenance"}
    assert "attest-build-provenance" in steps_text(jobs["provenance"])
    assert jobs["provenance"]["permissions"]["attestations"] == "write"
    assert "check_docker_evidence.py" in steps_text(jobs["judge"])
    assert "--release" in steps_text(jobs["judge"])
    assert "bm18_advisories.py" in steps_text(jobs["advisories"])
    assert set(jobs["build"]["needs"]) == {"verify", "judge", "advisories"}
    text = RELEASE.read_text(encoding="utf-8")
    assert re.findall(r"secrets\.[A-Za-z_]+", text) == [], "no stored secrets: trusted publishing only"
    assert "--draft" in steps_text(jobs["github-release"])


@pytest.mark.case("REL-CI-001")
def test_release_provenance_action_has_a_verified_pin() -> None:
    placeholders = [u for u in uses(workflow(RELEASE)) if u.endswith("@" + ZERO_SHA)]
    if placeholders:
        pytest.skip(
            f"NOT_RUN: release.yml still holds the PIN REQUIRED placeholder for {placeholders}; "
            "the release owner pins it"
        )


@pytest.mark.case("REL-CI-001")
def test_green_hosted_ci_run_on_the_release_commit() -> None:
    pytest.skip(
        "NOT_RUN: needs a green hosted CI run on the release commit (builders cannot push); "
        "recorded by the orchestrator"
    )


def test_sha_pattern_rejects_tags() -> None:
    assert SHA.match("actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683")
    assert not SHA.match("actions/checkout@v4")

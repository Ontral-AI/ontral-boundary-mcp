"""MCP-TOOL-INSPECT-001 and the manifest builder: complete, schema-valid, golden, no execution."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from ontral_boundary.contracts.records import EnvironmentManifest
from ontral_boundary.inspection.manifest import STATIC_SCOPE, manifest_bytes
from ontral_boundary.workspace.readers import read_bytes
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.scope import RootScope

HERE = Path(__file__).resolve().parent
FIXTURE_NAMES = (
    "all-rules",
    "control-separate",
    "lab-v18",
    "lab-v19",
    "rule-egress",
    "rule-hidden-context",
    "rule-hidden-mount",
    "rule-no-solution",
    "rule-unpinned",
)
"""The committed fixture trees (explicit, so a planted collection canary never becomes a test ID)."""
RESOLUTION_FIXTURES = ("res-base", "res-cases")
"""Image-resolution trees (OCR-BM12-9): a task without ``environment/`` and per-case overlays for it
(``test_image_resolution.py`` validates each combined tree)."""


def _validate(schema: dict[str, Any], instance: Any) -> list[str]:
    Draft202012Validator.check_schema(schema)
    return [f"{list(e.absolute_path)}: {e.message}" for e in Draft202012Validator(schema).iter_errors(instance)]


def _docker_free_path() -> str:
    kept = [d for d in os.environ.get("PATH", "").split(os.pathsep) if d and shutil.which("docker", path=d) is None]
    return os.pathsep.join(kept)


@pytest.mark.case("MCP-TOOL-INSPECT-001")
def test_inspect_returns_a_complete_manifest_without_docker(
    kit: Any, spy: Any, schema: Any, evidence: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    tree = kit.copy("lab-v18", "lab")
    docker_before = shutil.which("docker")
    monkeypatch.setenv("PATH", _docker_free_path())
    assert shutil.which("docker") is None, "Docker is absent from PATH for this inspection"

    with spy(tree) as watched:
        report = kit.inspect("lab")

    # No subprocess, exec, spawn, startfile, socket connect/bind/send or DNS lookup.
    assert watched.log.calls == []
    assert watched.log.audit == []
    # Every environment file opened was opened by BM-01's readers.
    assert watched.log.opens, "the audit hook saw the reads"
    assert [o for o in watched.log.opens if not o["via_bm01_readers"]] == []

    # The required items live in the InspectResult (ID, known unknowns, next actions) plus the
    # persisted manifest its resource URI names, fetched here through get() (MAC-verified).
    result = report.result.model_dump(mode="json")
    env = report.result.environment_id
    assert env.startswith("env_")
    assert report.result.resources == (f"boundary://environment/{env}",)
    persisted = kit.service().get(env, kit.ctx())
    assert persisted == report.manifest
    manifest = persisted.model_dump(mode="json")
    assert _validate(schema("tools/boundary_inspect.output.schema.json"), result) == []
    assert _validate(schema("environment_manifest.schema.json"), manifest) == []
    assert manifest["environment_id"] == env
    # Task source.
    assert manifest["task_ids"] == ["boundary/reservation-lab"]
    assert manifest["task"]["instruction_digest"] == manifest["components"]["INSTRUCTION"]["digest"]
    assert manifest["task"]["instruction_excerpt"]["untrusted"] is True
    # Grader entry and reward source.
    assert manifest["grader"]["entry"] == "tests/test.sh"
    assert "/app/fixtures/expected_inventory.json" in manifest["grader"]["reads_paths"]
    assert manifest["reward_source"] == {"kind": "harbor_verifier_files", "path": "/logs/verifier"}
    # Reference solution.
    assert manifest["reference_solution"] == {"present": True, "entry": "solution/solve.sh"}
    # Runtime: base images, compose services and volumes.
    runtime = manifest["runtime"]
    assert runtime["dockerfile"] == "environment/Dockerfile"
    assert runtime["base_images"] == [
        {
            "ref": "python:3.12-slim@sha256:558bb81cf74f2d2d82ca9f2722c5f930d4357db703cc293574c77ac1d3198a61",
            "pinned_by_digest": True,
        }
    ]
    assert runtime["compose"]["services"] == ["main"]
    assert runtime["compose"]["volumes"] == [
        {"name": "reservation-data", "external": True, "external_name": "reservation-lab-data"}
    ]
    assert runtime["compose"]["networks"] == [{"name": "lab", "internal": True, "external": False}]
    # Declared network.
    assert manifest["network"]["declared_egress"] == "deny"
    assert manifest["network"]["services"] == ["main"]
    # Observations and known unknowns.
    assert {o["rule"] for o in manifest["observations"]} >= {"OBS-EXTVOL", "OBS-HIDDEN-COPY"}
    assert STATIC_SCOPE in manifest["known_unknowns"]
    assert len(manifest["known_unknowns"]) >= 2
    assert result["known_unknowns"] == manifest["known_unknowns"]
    assert result["capabilities"] == manifest["capabilities"] == report.manifest.capabilities
    assert [a["tool"] for a in result["next_actions"]] == ["boundary_spec_validate", "boundary_audit"]
    evidence(
        "MCP-TOOL-INSPECT-001.json",
        {
            "inspect_result": result,
            "persisted_manifest_via_get": manifest,
            "required_items": {
                "environment ID": "InspectResult.environment_id",
                "task source": "manifest.task_ids, manifest.task",
                "grader entry": "manifest.grader.entry",
                "reward source": "manifest.reward_source",
                "reference solution": "manifest.reference_solution",
                "runtime base images": "manifest.runtime.base_images",
                "compose services and volumes": "manifest.runtime.compose",
                "declared network": "manifest.network",
                "observations": "manifest.observations",
                "known unknowns": "InspectResult.known_unknowns == manifest.known_unknowns",
            },
            "schema_validation": {"boundary_inspect.output": "valid", "environment_manifest": "valid"},
            "docker_on_original_path": docker_before is not None,
            "docker_on_inspection_path": shutil.which("docker") is not None,
            "spy_log": watched.log.to_json(),
        },
    )


@pytest.mark.case("MCP-TOOL-INSPECT-001")
def test_the_spy_does_record_and_refuse_what_it_watches(kit: Any, spy: Any) -> None:
    """Positive control: the spy is not vacuous."""
    tree = kit.copy("lab-v19", "lab")
    with spy(tree) as watched:
        with pytest.raises(RuntimeError):
            subprocess.run([sys.executable, "-c", "pass"], check=False)
        with pytest.raises(RuntimeError):
            socket.create_connection(("192.0.2.1", 80), timeout=0.01)
        with pytest.raises(RuntimeError):
            os.system("echo x")  # noqa: S605 - patched by the spy, so it never starts a process
        sys.audit("subprocess.Popen", sys.executable, [sys.executable], None, None)
        with (tree / "task.toml").open("rb") as handle:  # a raw open, not through BM-01
            handle.read(1)
    assert {"subprocess.run", "socket.create_connection", "os.system"} <= set(watched.log.calls)
    assert "subprocess.Popen" in watched.log.audit
    assert {"path": "task.toml", "via_bm01_readers": False} in watched.log.opens


@pytest.mark.case("MCP-TOOL-INSPECT-001")
def test_the_spy_sees_reads_through_bm01_readers_on_the_real_io_path(kit: Any, spy: Any) -> None:
    """Positive control: a read by BM-01's readers is seen on the I/O path this platform uses.

    On POSIX the readers open each component with ``dir_fd`` (the audit event then carries only
    the name); on Windows they open the full path. Either way the file open is recorded.
    """
    tree = kit.copy("lab-v19", "lab")
    target = SafePath.resolve(RootScope.from_settings([tree]), "task.toml")
    with spy(tree) as watched:
        data = read_bytes(target)
    assert data == (tree / "task.toml").read_bytes()
    assert watched.log.opens == [{"path": "task.toml", "via_bm01_readers": True}]


def test_the_fixture_list_names_every_committed_tree() -> None:
    present = sorted(p.name for p in (HERE / "fixtures").iterdir() if p.is_dir() and p.name != "zz-collect-canary")
    assert tuple(present) == tuple(sorted((*FIXTURE_NAMES, *RESOLUTION_FIXTURES)))


@pytest.mark.parametrize("name", FIXTURE_NAMES)
def test_every_fixture_gives_schema_valid_records(kit: Any, schema: Any, name: str) -> None:
    kit.copy(name)
    report = kit.inspect(name)
    assert _validate(schema("tools/boundary_inspect.output.schema.json"), report.result.model_dump(mode="json")) == []
    assert _validate(schema("environment_manifest.schema.json"), report.manifest.model_dump(mode="json")) == []
    assert all(o.level.value == "OBSERVATION" for o in report.manifest.observations)
    assert report.manifest.known_unknowns, "known unknowns are always listed"


@pytest.mark.parametrize("name", ["lab-v18", "lab-v19"])
def test_lab_manifests_match_their_golden_files(kit: Any, name: str) -> None:
    kit.copy(name)
    report = kit.inspect(name)
    golden = json.loads((HERE / "golden" / f"{name}.manifest.json").read_text(encoding="utf-8"))
    assert report.manifest.model_dump(mode="json") == golden
    assert manifest_bytes(EnvironmentManifest.model_validate(golden)) == report.manifest_bytes()


def test_the_manifest_holds_no_host_path(kit: Any) -> None:
    kit.copy("lab-v18", "lab")
    data = kit.inspect("lab").manifest_bytes().decode("utf-8")
    for host in (str(kit.root), str(kit.root).replace("\\", "/"), str(Path.home()), "\\\\", "C:"):
        assert host not in data

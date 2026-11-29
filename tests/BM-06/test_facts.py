"""Static facts: spec hidden paths, writable paths, external dependencies and unreadable inputs."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

PIN = "python:3.12-slim@sha256:558bb81cf74f2d2d82ca9f2722c5f930d4357db703cc293574c77ac1d3198a61"
COMPOSE = "environment/docker-compose.yaml"


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


@pytest.mark.parametrize(
    ("spec", "note"),
    [
        ("schema_version = [unclosed\n", "boundary.spec.toml: not read for inspection (INVALID_ARGUMENT)"),
        ('[isolation]\nhidden_paths = "tests/"\n', "isolation.hidden_paths is not a list"),
        ('[isolation]\nhidden_paths = ["/etc/passwd", "../outside", "", 3]\n', "not a relative task path; ignored"),
    ],
)
def test_a_malformed_spec_is_a_known_unknown_not_a_failure(kit: Any, spec: str, note: str) -> None:
    tree = kit.copy("lab-v18", "lab")
    _write(tree / "boundary.spec.toml", spec)
    report = kit.inspect("lab")
    assert any(note in u for u in report.manifest.known_unknowns), report.manifest.known_unknowns
    assert report.result.spec.found is True
    assert "/etc/passwd" not in report.manifest_bytes().decode("utf-8")
    hidden = [o for o in report.manifest.observations if o.rule == "OBS-HIDDEN-COPY"]
    # No spec hidden path is used, but the grader-only expected-state file is still found.
    assert [o.location for o in hidden] == ["environment/Dockerfile:5"]
    assert "spec hidden path" not in (hidden[0].detail or "")
    assert "read only by the grader" in (hidden[0].detail or "")


def test_spec_hidden_directories_and_bind_mounts_of_them(kit: Any) -> None:
    tree = kit.copy("rule-hidden-mount", "t")
    _write(tree / "environment" / "secrets" / "answer.json", '{"a": 1}\n')
    _write(tree / COMPOSE, "services:\n  main:\n    volumes:\n      - ./secrets:/opt/secrets:ro\n")
    _write(tree / "boundary.spec.toml", '[isolation]\nhidden_paths = ["environment/secrets/"]\n')
    report = kit.inspect("t")
    hidden = [o for o in report.manifest.observations if o.rule == "OBS-HIDDEN-COPY"]
    assert [o.location for o in hidden] == [COMPOSE]
    assert "spec hidden path" in (hidden[0].detail or "")
    assert report.manifest.paths is not None
    assert "environment/secrets/" in report.manifest.paths.hidden_candidates


def test_dockerignore_is_noted_and_not_applied(kit: Any) -> None:
    tree = kit.copy("lab-v18", "lab")
    _write(tree / "environment" / ".dockerignore", "fixtures/\n")
    report = kit.inspect("lab")
    assert any(".dockerignore is not applied" in u for u in report.manifest.known_unknowns)
    assert [o.location for o in report.manifest.observations if o.rule == "OBS-HIDDEN-COPY"] == [
        "environment/Dockerfile:5"
    ]


def test_declared_writable_paths_and_reward_writability_from_volumes(kit: Any) -> None:
    tree = kit.copy("control-separate", "t")
    _write(
        tree / COMPOSE,
        "services:\n  main:\n    volumes:\n      - data:/data\n      - cfg:/etc/cfg:ro\n      - /scratch\n"
        "      - logs:/logs\nvolumes:\n  data: {}\n  cfg: {}\n  logs: {}\n",
    )
    _write(tree / "environment" / "Dockerfile", f"FROM {PIN}\nVOLUME /cache\n")
    report = kit.inspect("t")
    assert report.manifest.paths is not None
    assert report.manifest.paths.declared_writable == ("/cache", "/data", "/logs", "/scratch")
    reward = [o for o in report.manifest.observations if o.rule == "OBS-REWARD-WRITABLE"]
    assert [o.location for o in reward] == ["/logs/verifier"]
    assert "'/logs'" in (reward[0].detail or "")


def test_external_dependencies_are_listed(kit: Any) -> None:
    tree = kit.copy("lab-v18", "lab")
    _write(
        tree / "environment" / "Dockerfile",
        f"FROM {PIN}\nADD https://example.invalid/data.tgz /opt/\nCOPY app/ /app/\n",
    )
    task = tree / "task.toml"
    text = task.read_text(encoding="utf-8").replace(
        'network_mode = "no-network"', 'network_mode = "allowlist"\nallowed_hosts = ["pypi.org"]'
    )
    _write(task, text)
    report = kit.inspect("lab")
    assert report.manifest.external_dependencies == (
        "host:pypi.org",
        "url:https://example.invalid/data.tgz",
        "volume:reservation-lab-data",
    )
    assert report.manifest.network is not None
    assert report.manifest.network.declared_egress == "allowlist"


def test_oversized_grader_and_instruction_files_are_reported(kit: Any) -> None:
    tree = kit.copy("lab-v19", "lab")
    _write(tree / "tests" / "test.sh", "#!/bin/bash\n" + "# padding\n" * 30_000)
    _write(tree / "instruction.md", "x" * (1024 * 1024 + 10))
    report = kit.inspect("lab")
    unknowns = report.manifest.known_unknowns
    assert any(u.startswith("tests/test.sh: not read for grader paths (INPUT_TOO_LARGE)") for u in unknowns)
    assert any(u.startswith("instruction.md: not read for an excerpt (INPUT_TOO_LARGE)") for u in unknowns)
    assert report.manifest.task is not None
    assert report.manifest.task.instruction_excerpt is None
    assert report.manifest.task.instruction_digest is not None
    assert "Instruction: digest" in report.summary

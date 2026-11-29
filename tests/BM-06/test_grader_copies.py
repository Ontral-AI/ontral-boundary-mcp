"""OBS-HIDDEN-COPY from grader.reads_paths: files only the grader reads that reach the agent's container."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.records import Observation
from ontral_boundary.inspection.dockerfile import parse_dockerfile
from ontral_boundary.inspection.facts import Service, Topology, copy_sources_for, mount_sources_for

DF = "environment/Dockerfile"
COMPOSE = "environment/docker-compose.yaml"
FIXTURE = "environment/fixtures/expected_inventory.json"
IMAGE_PATH = "/app/fixtures/expected_inventory.json"


def _hidden(report: Any) -> list[Observation]:
    return [o for o in report.manifest.observations if o.rule == "OBS-HIDDEN-COPY"]


def _edit(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text, (path, old)
    path.write_text(text.replace(old, new), encoding="utf-8", newline="\n")


def _lab_without_spec(kit: Any, name: str) -> Path:
    tree: Path = kit.copy("lab-v18", name)
    (tree / "boundary.spec.toml").unlink()
    return tree


@pytest.mark.case("INSPECT-OBS-001")
def test_the_grader_only_expected_state_file_is_found_without_a_spec(kit: Any, evidence: Any) -> None:
    _lab_without_spec(kit, "nospec")
    report = kit.inspect("nospec")
    assert report.manifest.grader is not None
    assert IMAGE_PATH in report.manifest.grader.reads_paths
    hidden = _hidden(report)
    assert [o.location for o in hidden] == [f"{DF}:5"]
    detail = hidden[0].detail or ""
    assert f"'{FIXTURE}'" in detail
    assert f"read only by the grader, at '{IMAGE_PATH}'" in detail
    assert "spec hidden path" not in detail
    assert not any("opaque grader" in u for u in report.manifest.known_unknowns)
    evidence("INSPECT-OBS-001-without-spec.json", [o.model_dump(mode="json") for o in report.manifest.observations])


def test_a_copied_file_the_grader_does_not_read_gives_no_observation(kit: Any) -> None:
    tree = _lab_without_spec(kit, "unread")
    _edit(tree / "tests" / "test.sh", IMAGE_PATH, "/tests/fixtures/expected_inventory.json")
    report = kit.inspect("unread")
    assert report.manifest.grader is not None
    assert IMAGE_PATH not in report.manifest.grader.reads_paths
    assert _hidden(report) == [], "the image still holds the fixture, but nothing says the grader uses it"


def test_a_grader_read_file_the_image_also_uses_gives_no_observation(kit: Any) -> None:
    kit.copy("lab-v19")
    report = kit.inspect("lab-v19")
    assert report.manifest.grader is not None
    assert "/app/service.sh" in report.manifest.grader.reads_paths, "the grader starts the service"
    assert _hidden(report) == [], "the Dockerfile CMD references /app/service.sh, so it is the app's file"


def test_a_bind_mount_of_a_grader_only_file_is_observed(kit: Any) -> None:
    tree = _lab_without_spec(kit, "mount")
    _edit(tree / DF, "COPY fixtures/ /app/fixtures/\n", "")
    _edit(
        tree / COMPOSE,
        "      - reservation-data:/data\n",
        "      - reservation-data:/data\n      - ./fixtures:/app/fixtures:ro\n",
    )
    report = kit.inspect("mount")
    hidden = _hidden(report)
    assert [o.location for o in hidden] == [f"{COMPOSE}:services.main.volumes[1]"]
    detail = hidden[0].detail or ""
    assert detail.startswith(f"a bind mount puts '{FIXTURE}' (read only by the grader, at '{IMAGE_PATH}')")


def test_when_the_app_also_reads_the_expected_state_file_only_a_spec_reveals_it(kit: Any) -> None:
    """Documented false-negative limit: a file the app also names is not grader-only."""
    reader = "cat /app/fixtures/expected_inventory.json > /dev/null\n"
    no_spec = _lab_without_spec(kit, "appreads")
    _edit(no_spec / "environment" / "app" / "service.sh", "exec python3", reader + "exec python3")
    assert _hidden(kit.inspect("appreads")) == []
    with_spec: Path = kit.copy("lab-v18", "appreads-spec")
    _edit(with_spec / "environment" / "app" / "service.sh", "exec python3", reader + "exec python3")
    hidden = _hidden(kit.inspect("appreads-spec"))
    assert [o.location for o in hidden] == [f"{DF}:5"]
    assert "a spec hidden path" in (hidden[0].detail or "")
    assert "read only by the grader" not in (hidden[0].detail or "")


def test_an_opaque_grader_is_a_known_unknown(kit: Any) -> None:
    tree = _lab_without_spec(kit, "opaque")
    (tree / "tests" / "test.sh").write_text("#!/bin/bash\nexec python3 -m grader\n", encoding="utf-8", newline="\n")
    report = kit.inspect("opaque")
    assert report.manifest.grader is not None
    assert report.manifest.grader.reads_paths == ()
    assert any("opaque grader" in u for u in report.manifest.known_unknowns)
    assert _hidden(report) == []


@pytest.mark.parametrize(
    ("line", "path", "expected"),
    [
        ("COPY fixtures/ /app/fixtures/", IMAGE_PATH, [FIXTURE]),
        ("COPY fixtures /app/fixtures", IMAGE_PATH, [FIXTURE]),
        ("COPY fixtures/expected_inventory.json /app/fixtures/", IMAGE_PATH, [FIXTURE]),
        ("COPY fixtures/expected_inventory.json /app/fixtures/expected_inventory.json", IMAGE_PATH, [FIXTURE]),
        ("COPY . /app/", IMAGE_PATH, ["environment/fixtures/expected_inventory.json"]),
        ("COPY fix*/ /app/", IMAGE_PATH, [FIXTURE]),
        ("COPY fixtures/ /opt/", IMAGE_PATH, []),
        ("COPY ../outside /app/", IMAGE_PATH, []),
    ],
)
def test_copy_destinations_map_back_to_their_sources(line: str, path: str, expected: list[str]) -> None:
    (copy,) = parse_dockerfile(f"FROM python:3.12-slim\n{line}\n", DF).copies
    found = [s for s in copy_sources_for(copy, "environment", path) if s == FIXTURE or s in expected]
    assert sorted(set(found)) == sorted(expected)


def test_mount_sources_cover_only_tree_bind_mounts() -> None:
    main = Service("main", True, (), None, None, True, ("./fixtures:/app/fixtures:ro", "data:/data", "/host:/opt/h"))
    topology = Topology(COMPOSE, (main,), {}, ("environment/fixtures",), True)
    assert mount_sources_for(topology, IMAGE_PATH) == [(FIXTURE, f"{COMPOSE}:services.main.volumes[0]")]
    assert mount_sources_for(topology, "/data/x.db") == []
    assert mount_sources_for(topology, "/opt/h/x") == []


def test_a_grader_only_file_that_names_itself_is_still_found(kit: Any) -> None:
    """A candidate's own text is not a reference to itself."""
    tree = _lab_without_spec(kit, "selfref")
    (tree / FIXTURE).write_text('{"file": "expected_inventory.json", "SKU-42": 97}\n', encoding="utf-8", newline="\n")
    hidden = _hidden(kit.inspect("selfref"))
    assert [o.location for o in hidden] == [f"{DF}:5"]

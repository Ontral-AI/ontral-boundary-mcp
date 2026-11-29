"""R6-3: long-form compose volumes, which BM-04 renders as ``"<type>:<source>:<target>"``.

BM-04 keeps short-syntax entries as written and drops ``read_only`` from long-form ones, so
BM-06 treats a long-form mount as writable and says so in a known unknown.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.inspection.facts import Mount, parse_volume

DF = "environment/Dockerfile"
COMPOSE = "environment/docker-compose.yaml"
FIXTURE = "environment/fixtures/expected_inventory.json"
IMAGE_PATH = "/app/fixtures/expected_inventory.json"
DATA_VOLUME = "      - reservation-data:/data\n"


def _edit(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text, (path, old)
    path.write_text(text.replace(old, new), encoding="utf-8", newline="\n")


def _hidden(report: Any) -> list[Any]:
    return [o for o in report.manifest.observations if o.rule == "OBS-HIDDEN-COPY"]


def _long_notes(report: Any) -> list[str]:
    return [u for u in report.manifest.known_unknowns if "long-form" in u and "read_only" in u]


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("data:/data", Mount("volume", "data", "/data", True, False)),
        ("./fx:/app/fx:ro", Mount("bind", "./fx", "/app/fx", False, False)),
        ("/scratch", Mount("volume", None, "/scratch", True, False)),
        ("bind:./fixtures:/app/fixtures", Mount("bind", "./fixtures", "/app/fixtures", None, True)),
        ("volume:scratch:/work/out", Mount("volume", "scratch", "/work/out", None, True)),
        ("tmpfs:None:/run/x", Mount("tmpfs", None, "/run/x", None, True)),
        ("bind:/x:ro", Mount("volume", "bind", "/x", False, False)),
        ("named", None),
    ],
)
def test_short_and_long_volume_strings_parse(spec: str, expected: Mount | None) -> None:
    assert parse_volume(spec) == expected


@pytest.mark.case("INSPECT-OBS-001")
def test_a_long_form_bind_mount_of_a_grader_only_file_is_observed(kit: Any) -> None:
    tree: Path = kit.copy("lab-v18", "lab")
    (tree / "boundary.spec.toml").unlink()
    _edit(tree / DF, "COPY fixtures/ /app/fixtures/\n", "")
    _edit(
        tree / COMPOSE,
        DATA_VOLUME,
        DATA_VOLUME
        + "      - type: bind\n        source: ./fixtures\n        target: /app/fixtures\n        read_only: true\n",
    )
    report = kit.inspect("lab")
    hidden = _hidden(report)
    assert [o.location for o in hidden] == [f"{COMPOSE}:services.main.volumes[1]"]
    assert (hidden[0].detail or "").startswith(
        f"a bind mount puts '{FIXTURE}' (read only by the grader, at '{IMAGE_PATH}')"
    )
    assert len(_long_notes(report)) == 1


def test_a_long_form_volume_is_a_declared_writable_path(kit: Any) -> None:
    tree: Path = kit.copy("lab-v19", "lab")
    _edit(
        tree / COMPOSE,
        DATA_VOLUME,
        DATA_VOLUME + "      - type: volume\n        source: scratch\n        target: /work/out\n",
    )
    _edit(tree / COMPOSE, "  reservation-data: {}\n", "  reservation-data: {}\n  scratch: {}\n")
    report = kit.inspect("lab")
    assert report.manifest.paths is not None
    assert "/work/out" in report.manifest.paths.declared_writable
    notes = _long_notes(report)
    assert len(notes) == 1
    assert "/work/out" in notes[0]


def test_a_read_only_short_volume_is_not_writable_and_a_long_one_is_stated(kit: Any) -> None:
    """Control: ``:ro`` short syntax is excluded. A long-form ``read_only: true`` cannot be told
    apart (BM-04 drops the flag), so it is listed and the known unknown says why."""
    tree: Path = kit.copy("lab-v19", "lab")
    _edit(
        tree / COMPOSE,
        DATA_VOLUME,
        DATA_VOLUME
        + "      - scratch:/work/ro:ro\n"
        + "      - type: volume\n        source: scratch\n        target: /work/long-ro\n        read_only: true\n",
    )
    _edit(tree / COMPOSE, "  reservation-data: {}\n", "  reservation-data: {}\n  scratch: {}\n")
    report = kit.inspect("lab")
    assert report.manifest.paths is not None
    writable = report.manifest.paths.declared_writable
    assert "/work/ro" not in writable
    assert "/work/long-ro" in writable
    assert [n for n in _long_notes(report) if "/work/long-ro" in n]
    assert not [n for n in _long_notes(report) if "/work/ro " in n]


def test_a_long_form_volume_over_the_reward_path_is_observed(kit: Any) -> None:
    tree: Path = kit.copy("control-separate", "t")
    (tree / COMPOSE).write_text(
        "services:\n  main:\n    volumes:\n      - type: volume\n        source: logs\n        target: /logs\n"
        "volumes:\n  logs: {}\n",
        encoding="utf-8",
        newline="\n",
    )
    report = kit.inspect("t")
    reward = [o for o in report.manifest.observations if o.rule == "OBS-REWARD-WRITABLE"]
    assert [o.location for o in reward] == ["/logs/verifier"]
    assert "'/logs'" in (reward[0].detail or "")

"""LAB-PINNED-001: every image reference under ``examples/`` and ``benchmarks/`` is digest-pinned to an approved pin.

The scan reads every Dockerfile (``Dockerfile``, ``Dockerfile.*``, ``*.Dockerfile``; continuation lines
joined, ``--platform`` flags skipped) and every YAML file with a top-level ``services`` mapping. A
reference passes only when it equals an entry of ``APPROVED_PINS``; anything else, a tag-only
reference, another digest, a build-stage alias or an interpolated base, fails. Files are read as
text; nothing is built.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml
from bm17_support import EXAMPLES, REPO, SERVED_PIN, SERVED_PIN_PROVENANCE, STALE_PACK_PIN, EvidenceWriter

BENCHMARKS = REPO / "benchmarks"
APPROVED_PINS: dict[str, str] = {SERVED_PIN: SERVED_PIN_PROVENANCE}
DIGEST_REF = re.compile(r"^[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$")
EXPECTED_COUNTS = {
    "examples/reservation-lab": 1,
    "examples/reservation-lab-repaired": 1,
    "benchmarks/integrity-v0": 17,
    "benchmarks/strategy-v0": 2,
    "benchmarks/conformance-v0": 8,
}
"""16 integrity-v0 Dockerfiles plus the ``sound-compose`` aux image; 2 BM-09 Dockerfiles; 4 conformance
Dockerfiles plus 4 image-only listener or sleeper services."""


def is_dockerfile(path: Path) -> bool:
    return path.name == "Dockerfile" or path.name.startswith("Dockerfile.") or path.name.endswith(".Dockerfile")


def dockerfile_froms(text: str) -> Iterator[str]:
    """The image argument of every ``FROM`` (continuations joined, flags skipped, any ``AS`` alias dropped)."""
    logical: list[str] = []
    pending = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if not pending and line.lstrip().startswith("#"):
            continue
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        logical.append(pending + line)
        pending = ""
    if pending:
        logical.append(pending)
    for line in logical:
        words = line.split()
        if words and words[0].upper() == "FROM":
            args = [w for w in words[1:] if not w.startswith("--")]
            yield args[0] if args else ""


def image_refs(roots: list[Path]) -> dict[str, str]:
    """``{"<repo-relative file>:<n> FROM" | "<file>: <service>.image": ref}`` under ``roots``."""
    refs: dict[str, str] = {}
    for root in roots:
        for path in sorted(p for p in root.rglob("*") if p.is_file()):
            rel = path.relative_to(REPO).as_posix() if path.is_relative_to(REPO) else path.as_posix()
            if is_dockerfile(path):
                for index, ref in enumerate(dockerfile_froms(path.read_text(encoding="utf-8"))):
                    refs[f"{rel}:{index} FROM"] = ref
            elif path.suffix in {".yaml", ".yml"}:
                doc: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
                services = doc.get("services") if isinstance(doc, dict) else None
                if isinstance(services, dict):
                    for name, body in services.items():
                        if isinstance(body, dict) and "image" in body:
                            refs[f"{rel}: {name}.image"] = str(body["image"])
    return refs


def violations(refs: dict[str, str]) -> dict[str, str]:
    """Every reference that is not digest-pinned or not an approved pin, with the reason."""
    out = {}
    for where, ref in refs.items():
        if not DIGEST_REF.fullmatch(ref):
            out[where] = f"not pinned by digest: {ref!r}"
        elif ref not in APPROVED_PINS:
            out[where] = f"pinned, but not an approved pin: {ref!r}"
    return out


@pytest.mark.case("LAB-PINNED-001")
def test_every_from_and_compose_image_under_examples_and_benchmarks_is_an_approved_pin(
    evidence: EvidenceWriter,
) -> None:
    refs = image_refs([EXAMPLES, BENCHMARKS])
    evidence("pins_all_image_refs", {"approved": APPROVED_PINS, "refs": refs})
    assert violations(refs) == {}
    assert set(refs.values()) == {SERVED_PIN}
    assert STALE_PACK_PIN not in refs.values()
    counts = {area: sum(1 for where in refs if where.startswith(area + "/")) for area in EXPECTED_COUNTS}
    assert counts == EXPECTED_COUNTS
    assert sum(counts.values()) == len(refs), "every reference belongs to a known area"


def test_the_scan_reports_every_kind_of_bad_reference(tmp_path: Path) -> None:
    """Positive control: unpinned, tag-only, unapproved-digest, aliased and interpolated bases are all reported."""
    other = "python:3.12-slim@sha256:" + "0" * 64
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "Dockerfile").write_text(
        f"# FROM {SERVED_PIN}\nFROM --platform=linux/amd64 \\\n  {SERVED_PIN} AS base\nFROM base\n", encoding="utf-8"
    )
    (tmp_path / "a" / "worker.Dockerfile").write_text("FROM python:3.12-slim\n", encoding="utf-8")
    (tmp_path / "a" / "Dockerfile.alt").write_text("ARG BASE\nFROM ${BASE}\n", encoding="utf-8")
    (tmp_path / "a" / "compose.yml").write_text(
        f"services:\n  ok:\n    image: {SERVED_PIN}\n  tag:\n    image: python:3.12-slim\n"
        f"  other:\n    image: {other}\n",
        encoding="utf-8",
    )
    found = violations(image_refs([tmp_path]))
    rel = tmp_path.as_posix()
    assert set(found) == {
        f"{rel}/a/Dockerfile:1 FROM",
        f"{rel}/a/worker.Dockerfile:0 FROM",
        f"{rel}/a/Dockerfile.alt:0 FROM",
        f"{rel}/a/compose.yml: tag.image",
        f"{rel}/a/compose.yml: other.image",
    }
    assert "not an approved pin" in found[f"{rel}/a/compose.yml: other.image"]
    assert image_refs([tmp_path])[f"{rel}/a/Dockerfile:0 FROM"] == SERVED_PIN, "flags and continuations handled"


@pytest.mark.case("LAB-PINNED-001")
def test_the_benchmark_image_list_records_the_pin_its_provenance_and_every_use(evidence: EvidenceWriter) -> None:
    listing = tomllib.loads((BENCHMARKS / "IMAGES.toml").read_text(encoding="utf-8"))
    assert listing["schema_version"] == "boundary.lab-images.v0"
    [image] = listing["images"]
    assert image["ref"] == SERVED_PIN
    assert image["provenance"] == SERVED_PIN_PROVENANCE
    assert STALE_PACK_PIN in image["replaces"]
    assert image["cache_readiness"].startswith("NOT_RUN")
    used = {where.removeprefix("benchmarks/") for where in image_refs([BENCHMARKS])}
    assert set(image["used_by"]) == used, "the list names exactly the references the trees use"
    assert image["used_by"] == sorted(image["used_by"])
    evidence("pins_benchmark_images", listing)


def test_integrity_v0_dockerfiles_only_copy_and_run_mkdir_echo_chmod(evidence: EvidenceWriter) -> None:
    """The re-pin changes nothing else: every integrity-v0 image only COPYs files and runs mkdir, echo and chmod."""
    seen: dict[str, list[str]] = {}
    for dockerfile in sorted((BENCHMARKS / "integrity-v0" / "envs").glob("*/environment/Dockerfile")):
        commands = []
        for line in dockerfile.read_text(encoding="utf-8").splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            word, _, rest = line.partition(" ")
            assert word in {"FROM", "WORKDIR", "COPY", "RUN"}, (dockerfile, line)
            if word == "RUN":
                for part in rest.split("&&"):
                    command = part.split(">")[0].split()[0]
                    assert command in {"mkdir", "echo", "chmod"}, (dockerfile, line)
                    commands.append(command)
        seen[dockerfile.parent.parent.name] = commands
    assert len(seen) == 16
    evidence("pins_integrity_v0_run_commands", seen)

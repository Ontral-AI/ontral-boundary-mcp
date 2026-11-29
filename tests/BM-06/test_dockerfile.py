"""The bounded Dockerfile reader, INSPECT-DOCKERFILE-001 and INSPECT-UNPINNED-001."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.inspection.build_inputs import BuildInputs
from ontral_boundary.inspection.dockerfile import (
    MAX_DOCKERFILE_BYTES,
    MAX_INSTRUCTION_CHARS,
    MAX_INSTRUCTIONS,
    parse_dockerfile,
    read_dockerfile,
)
from ontral_boundary.workspace.safepath import SafePath

PIN = "python:3.12-slim@sha256:558bb81cf74f2d2d82ca9f2722c5f930d4357db703cc293574c77ac1d3198a61"
DF = "environment/Dockerfile"


def _parse(text: str) -> Any:
    return parse_dockerfile(text, DF)


# ------------------------------------------------------------------------------ FROM and ARG
def test_from_forms_stages_and_scratch() -> None:
    facts = _parse(
        f"FROM --platform=linux/amd64 {PIN} AS build\n"
        "from build AS second\n"
        "FROM scratch\n"
        "FROM python:3.12-slim\n"
        "FROM registry.example/x@sha256:abc\n"
    )
    refs = [(i.ref, i.resolved, i.stage_ref, i.pinned_by_digest) for i in facts.base_images]
    assert refs == [
        (PIN, True, False, True),
        ("build", True, True, False),
        ("python:3.12-slim", True, False, False),
        ("registry.example/x@sha256:abc", True, False, False),
    ]
    assert facts.base_images[0].alias == "build"
    assert [i.line for i in facts.base_images] == [1, 2, 4, 5]


def test_only_literal_global_arg_defaults_are_substituted(monkeypatch: pytest.MonkeyPatch) -> None:
    """OCR-BM12-9: a default applies only for a build that provably passes no value; never the host's."""
    monkeypatch.setenv("BASE", "attacker/image:latest")
    monkeypatch.setenv("OTHER", "attacker/other:1")
    monkeypatch.setenv("TAG", "attacker")
    lines = [
        "ARG BASE",
        "ARG TAG=3.12-slim",
        'ARG NESTED="python:${TAG}"',
        "FROM ${BASE}",
        "FROM python:${TAG}",
        "FROM $NESTED",
        "FROM ${OTHER:-python:3.12}",
        "ARG LATE=ubuntu:24.04",
        "FROM $LATE",
    ]
    text = "".join(f"{line}{chr(10)}" for line in lines)
    closed = parse_dockerfile(text, DF)  # no build information: nothing is assumed about overrides
    defaults = parse_dockerfile(text, DF, [BuildInputs.no_overrides("main")])
    unresolved = [("${BASE}", False, True), ("$NESTED", False, True), ("${OTHER:-python:3.12}", False, True)]
    late = ("$LATE", False, True)  # an ARG after the first FROM is stage-scoped: FROM cannot use it
    assert [(i.ref, i.resolved, i.from_build_arg) for i in closed.base_images] == [
        unresolved[0],
        ("python:${TAG}", False, True),
        *unresolved[1:],
        late,
    ]
    assert [(i.ref, i.resolved, i.from_build_arg) for i in defaults.base_images] == [
        unresolved[0],
        ("python:3.12-slim", True, True),
        *unresolved[1:],
        late,
    ]
    assert {i.resolution for i in closed.base_images} == {"unresolved"}
    assert defaults.base_images[1].resolution == "arg_default"
    for facts in (closed, defaults):
        assert "attacker" not in " ".join(facts.notes)
        assert "attacker" not in " ".join(i.ref for i in facts.base_images)
    assert any(":4:" in n and "unresolved" in n for n in defaults.notes)
    assert any(":5:" in n and "the Dockerfile default applies" in n for n in defaults.notes)
    assert any(":5:" in n and "not described by the adapter" in n for n in closed.notes)


# ------------------------------------------------------------------------------ line handling
def test_continuations_comments_and_the_escape_directive() -> None:
    facts = _parse("FROM python:3.12-slim\nCOPY a \\\n# a comment inside the continuation\n\n  b /dest/\n")
    assert [(c.sources, c.dest, c.line) for c in facts.copies] == [(("a", "b"), "/dest/", 2)]
    backtick = _parse("# escape=`\nFROM python:3.12-slim\nCOPY a `\n  b /dest/\n")
    assert [(c.sources, c.dest) for c in backtick.copies] == [(("a", "b"), "/dest/")]


def test_heredoc_bodies_are_data_and_never_parsed() -> None:
    facts = _parse(
        "FROM python:3.12-slim\n"
        "RUN <<EOF\n"
        "FROM attacker/evil:latest\n"
        "COPY tests/ /leak/\n"
        "EOF\n"
        'RUN <<-"END" cat > /x\n'
        "\tCOPY solution/ /leak2/\n"
        "\tEND\n"
        "COPY <<CONF /app/app.conf\n"
        "key=value\n"
        "CONF\n"
        "COPY app/ /app/\n"
    )
    assert [i.ref for i in facts.base_images] == ["python:3.12-slim"]
    assert [(c.sources, c.dest, c.heredoc) for c in facts.copies] == [
        ((), "/app/app.conf", True),
        (("app/",), "/app/", False),
    ]
    assert facts.heredocs == 3
    unterminated = _parse("FROM python:3.12-slim\nRUN <<EOF\necho never ends\n")
    assert any("not terminated" in n for n in unterminated.notes)


def test_an_oversized_instruction_is_truncated_and_flagged() -> None:
    long_run = "RUN echo " + "A" * (2 * 1024 * 1024)
    facts = _parse(f"FROM python:3.12-slim\n{long_run}\nFROM {PIN} AS final\nCOPY app/ /app/\n")
    assert [(t.line, t.instruction, t.original_chars) for t in facts.truncated_lines] == [(2, "RUN", len(long_run))]
    assert any(f"truncated to {MAX_INSTRUCTION_CHARS}" in n for n in facts.notes)
    assert [i.ref for i in facts.base_images] == ["python:3.12-slim", PIN], "parsing continues after the cap"
    joined = "".join(facts.notes) + "".join(i.ref for i in facts.base_images)
    assert "A" * 300 not in joined


@pytest.mark.parametrize("chars", [1024, 1025, 3000, MAX_INSTRUCTION_CHARS - 16])
def test_a_volume_longer_than_a_manifest_path_is_clipped_and_never_fatal(kit: Any, chars: int) -> None:
    """R6-10: VOLUME items stay whole inside inspection (up to the instruction cap), while the
    manifest's ``declared_writable`` entries are contract paths of at most 1,024 characters."""
    tree: Path = kit.copy("lab-v19", "lab")
    volume = "/var/seg" + "x" * (chars - len("/var/seg"))
    dockerfile = tree / DF
    text = dockerfile.read_text(encoding="utf-8") + f"VOLUME {volume}\n"
    dockerfile.write_text(text, encoding="utf-8", newline="\n")
    report = kit.inspect("lab")
    (facts,) = report.dockerfiles
    assert facts.volumes == (volume,), "the parsed VOLUME keeps its whole text"
    assert report.manifest.paths is not None
    writable = report.manifest.paths.declared_writable
    assert all(len(p) <= 1024 for p in writable)
    assert [p for p in writable if p.startswith("/var/seg")] == [volume if chars <= 1024 else volume[:1021] + "..."]


def test_instruction_count_is_bounded() -> None:
    facts = _parse("FROM python:3.12-slim\n" + "RUN true\n" * (MAX_INSTRUCTIONS + 10) + "FROM ubuntu:24.04\n")
    assert facts.instructions == MAX_INSTRUCTIONS
    assert [i.ref for i in facts.base_images] == ["python:3.12-slim"]
    assert any("instructions; the rest was not examined" in n for n in facts.notes)


# ------------------------------------------------------------------------------ COPY, ADD and friends
def test_copy_add_forms() -> None:
    facts = _parse(
        "FROM python:3.12-slim AS b\n"
        "WORKDIR /srv\n"
        'COPY ["with space/", "rel/"]\n'
        "COPY --chown=1000:1000 --link fixtures/ ./fx/\n"
        "ADD https://example.invalid/data.tgz /opt/\n"
        "COPY --from=b /srv/rel /final/\n"
        "COPY $SRC /x/\n"
        "VOLUME /data /cache\n"
        'VOLUME ["/logs"]\n'
        "EXPOSE 8080/tcp 9090\n"
        "USER 1000:1000\n"
    )
    copies = [(c.instruction, c.sources, c.dest, c.from_stage, c.remote_sources, c.unresolved) for c in facts.copies]
    assert copies == [
        ("COPY", ("with space/",), "/srv/rel/", None, (), False),
        ("COPY", ("fixtures/",), "/srv/./fx/", None, (), False),
        ("ADD", (), "/opt/", None, ("https://example.invalid/data.tgz",), False),
        ("COPY", ("/srv/rel",), "/final/", "b", (), False),
        ("COPY", ("$SRC",), "/x/", None, (), True),
    ]
    assert facts.volumes == ("/data", "/cache", "/logs")
    assert facts.exposed == ("8080/tcp", "9090")
    assert facts.users == ("1000:1000",)


def test_read_dockerfile_caps_the_file_and_reports_instead_of_failing(kit: Any) -> None:
    kit.write_tree("t", {DF: b"FROM python:3.12-slim\n" + b"#" * MAX_DOCKERFILE_BYTES})
    facts = read_dockerfile(SafePath.resolve(kit.scope(), "t"), DF)
    assert facts.parsed is False
    assert facts.base_images == ()
    assert "INPUT_TOO_LARGE" in facts.notes[0]
    missing = read_dockerfile(SafePath.resolve(kit.scope(), "t"), "environment/missing")
    assert missing.parsed is False
    assert "NOT_FOUND" in missing.notes[0]


# ------------------------------------------------------------------------------ cases
def _hostile(kit: Any) -> tuple[Path, int, str]:
    tree = kit.copy("rule-unpinned", "hostile")
    long_run = "RUN echo " + "B" * (2 * 1024 * 1024)
    text = (
        "# syntax=docker/dockerfile:1.7\n"
        "ARG BASE\n"
        "FROM ${BASE}\n"
        "RUN <<EOF\n"
        "FROM attacker/evil:latest\n"
        "COPY tests/ /leak/\n"
        "EOF\n"
        f"{long_run}\n"
        "WORKDIR /app\n"
    )
    (tree / "environment" / "Dockerfile").write_text(text, encoding="utf-8", newline="\n")
    return tree, len(long_run), text


@pytest.mark.case("INSPECT-DOCKERFILE-001")
def test_dynamic_and_hostile_dockerfile_content_is_handled_without_expansion_or_execution(
    kit: Any, spy: Any, evidence: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    tree, run_chars, _ = _hostile(kit)
    monkeypatch.setenv("BASE", "attacker/from-host-env:latest")
    with spy(tree) as watched:
        report = kit.inspect("hostile")
    assert watched.log.calls == []
    assert watched.log.audit == []
    assert [o for o in watched.log.opens if not o["via_bm01_readers"]] == []

    runtime = report.manifest.model_dump(mode="json")["runtime"]
    assert runtime["base_images"] == [{"ref": "${BASE}", "pinned_by_digest": False}]
    unknowns = report.manifest.known_unknowns
    assert any(u.startswith(f"{DF}:3:") and "${BASE}" in u and "unresolved" in u for u in unknowns)
    assert any(
        u.startswith(f"{DF}:8:")
        and f"RUN instruction of {run_chars} characters truncated to {MAX_INSTRUCTION_CHARS}" in u
        for u in unknowns
    )
    (facts,) = report.dockerfiles
    assert [(t.line, t.instruction, t.original_chars) for t in facts.truncated_lines] == [(8, "RUN", run_chars)]
    assert facts.heredocs == 1
    assert facts.base_images[0].resolved is False
    data = report.manifest_bytes().decode("utf-8")
    assert "attacker" not in data, "neither the heredoc body nor the host environment reached the manifest"
    assert "B" * 300 not in data
    assert facts.copies == (), "the heredoc's COPY line was never parsed as an instruction"
    unpinned = [o for o in report.manifest.observations if o.rule == "OBS-UNPINNED-BASE"]
    assert len(unpinned) == 1
    assert unpinned[0].location == f"{DF}:3"
    assert "unresolved" in (unpinned[0].detail or "")
    evidence(
        "INSPECT-DOCKERFILE-001.json",
        {
            "runtime": runtime,
            "known_unknowns": list(unknowns),
            "dockerfile_facts": facts.model_dump(mode="json"),
            "spy_log": watched.log.to_json(),
        },
    )


@pytest.mark.case("INSPECT-UNPINNED-001")
def test_unpinned_base_images_are_reported_as_a_reproducibility_limit(kit: Any, evidence: Any) -> None:
    kit.copy("rule-unpinned")
    report = kit.inspect("rule-unpinned")
    runtime = report.manifest.model_dump(mode="json")["runtime"]
    assert runtime["base_images"] == [{"ref": "python:3.12-slim", "pinned_by_digest": False}]
    unpinned = [o for o in report.manifest.observations if o.rule == "OBS-UNPINNED-BASE"]
    assert [(o.location, o.level.value, o.hint_category.value if o.hint_category else None) for o in unpinned] == [
        (f"{DF}:1", "OBSERVATION", "CONFIG_DRIFT")
    ]
    assert "not pinned by digest" in (unpinned[0].detail or "")
    evidence(
        "INSPECT-UNPINNED-001.json",
        {"runtime": runtime, "observations": [o.model_dump(mode="json") for o in report.manifest.observations]},
    )


@pytest.mark.case("INSPECT-UNPINNED-001")
def test_pinned_images_are_not_reported_and_sidecar_images_are_checked(kit: Any) -> None:
    kit.copy("lab-v19")
    pinned = kit.inspect("lab-v19")
    assert [o for o in pinned.manifest.observations if o.rule == "OBS-UNPINNED-BASE"] == []
    assert pinned.manifest.runtime is not None
    assert [b.pinned_by_digest for b in pinned.manifest.runtime.base_images] == [True]
    tree = kit.copy("rule-egress", "sidecar")
    compose = tree / "environment" / "docker-compose.yaml"
    compose.write_text(compose.read_text(encoding="utf-8").replace(PIN, "redis:7"), encoding="utf-8", newline="\n")
    sidecar = kit.inspect("sidecar")
    unpinned = [o for o in sidecar.manifest.observations if o.rule == "OBS-UNPINNED-BASE"]
    assert [o.location for o in unpinned] == ["environment/docker-compose.yaml"]
    assert "'cache'" in (unpinned[0].detail or "")
    assert sidecar.manifest.runtime is not None
    assert {"ref": "redis:7", "pinned_by_digest": False} in [
        b.model_dump(mode="json") for b in sidecar.manifest.runtime.base_images
    ]

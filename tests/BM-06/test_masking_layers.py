"""Each credential-masking layer is load-bearing on its own (shared rules 15 and 16).

``test_secrets.py`` plants secrets where two layers overlap. Here each test plants a synthetic
secret where exactly one layer has to catch it, or where only the documented order works
(masked before the 600-character excerpt cut, before a clip, never longer):

=====================================================  =============================================
Test                                                   Layer it pins
=====================================================  =============================================
grader path literal, compose volume name, base ref     ``build_manifest``'s ``mask_json`` pass
Dockerfile CMD path literal (``referenced_paths``)     masking of the report's Dockerfile facts
short secrets                                          ``masked`` never lengthens a string
known unknown straddling the 280-character clip        ``known_unknowns`` masks before it clips
token straddling the excerpt's 600-character cut       ``untrusted_excerpt`` masks before it cuts
token straddling the excerpt's pre-cut (whitespace)    the whole instruction is masked first
token straddling an observation's 500-character clip   ``_obs`` masks before it clips
VOLUME path straddling the 1,024-character path cap    ``declared_writable`` masks, then clips (R6-10)
remote ADD source straddling the 128-character clip    ``external_dependencies`` masks, then clips
base image ref straddling the 256-character clip       ``base_images`` masks, then clips (R6-11)
Dockerfile ref or note straddling the reader's clips   the reader masks before it clips
long COPY source, returned facts                       matching fields are never cut before masking
token-named file, COPY dest and grader read            every surface (R6-4): manifest, report, row
masking note                                           its count is the number of masked values
grader script with a UTF-8 BOM                         the BOM is stripped before the shebang test
=====================================================  =============================================

Every credential is synthetic. A "partial token" is the token's first 8 characters
(``ghp_Synt``): BM-00's detector needs the full token, so a cut one can never be masked later.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.ports import AdapterDescription
from ontral_boundary.contracts.records import ReferenceSolution, RewardSource
from ontral_boundary.contracts.redaction import REDACTED
from ontral_boundary.inspection._mask import mask_json, masked
from ontral_boundary.inspection.dockerfile import CopyRef, DockerfileFacts, parse_dockerfile
from ontral_boundary.inspection.facts import StaticFacts
from ontral_boundary.inspection.manifest import base_images, known_unknowns
from ontral_boundary.inspection.observations import evaluate

GITHUB = "ghp_" + "Synthetic0" * 4
PARTIAL = GITHUB[:8]
AWS = "AKIA" + "SYNTHETIC0000000"
DF = "environment/Dockerfile"
COMPOSE = "environment/docker-compose.yaml"
UTF8_BOM = b"\xef\xbb\xbf"


def _stored(kit: Any) -> str:
    db = sqlite3.connect(kit.store.layout.db_path)
    try:
        return "\n".join(r[0] for r in db.execute("SELECT record_json FROM environments"))
    finally:
        db.close()


def _append(path: Path, text: str) -> None:
    path.write_text(path.read_text(encoding="utf-8") + text, encoding="utf-8", newline="\n")


# ------------------------------------------------------------------ build_manifest's mask_json pass
def test_a_grader_path_literal_is_masked_in_the_manifest(kit: Any) -> None:
    tree: Path = kit.copy("lab-v19", "lab")
    _append(tree / "tests" / "test.sh", f"cat /app/{GITHUB}/state.json > /dev/null\n")
    report = kit.inspect("lab")
    assert report.manifest.grader is not None
    assert f"/app/{REDACTED}/state.json" in report.manifest.grader.reads_paths
    assert GITHUB not in report.manifest_bytes().decode("utf-8")
    assert GITHUB not in _stored(kit)


def test_a_compose_volume_name_is_masked_in_the_manifest(kit: Any) -> None:
    tree: Path = kit.copy("lab-v19", "lab")
    _append(tree / COMPOSE, f"  {AWS}:\n    external: true\n")
    report = kit.inspect("lab")
    assert report.manifest.runtime is not None
    assert report.manifest.runtime.compose is not None
    names = [v.name for v in report.manifest.runtime.compose.volumes]
    assert REDACTED in names
    assert f"volume:{REDACTED}" in report.manifest.external_dependencies
    assert AWS not in report.manifest_bytes().decode("utf-8")
    assert AWS not in _stored(kit)


def test_a_base_image_reference_is_masked_in_the_manifest(kit: Any) -> None:
    tree: Path = kit.copy("rule-unpinned", "t")
    (tree / DF).write_text(
        f"FROM registry.example/{GITHUB}/python:3.12\nWORKDIR /app\n", encoding="utf-8", newline="\n"
    )
    report = kit.inspect("t")
    assert report.manifest.runtime is not None
    assert [b.ref for b in report.manifest.runtime.base_images] == [f"registry.example/{REDACTED}/python:3.12"]
    assert GITHUB not in report.manifest_bytes().decode("utf-8")
    assert GITHUB not in _stored(kit)


# ------------------------------------------------------------------ before the manifest's own clips
def test_a_declared_writable_path_is_masked_before_the_1024_character_clip(kit: Any) -> None:
    """R6-10: the whole VOLUME text is masked before it is cut to a 1,024-character contract path."""
    tree: Path = kit.copy("lab-v19", "lab")
    head = "/var/" + "v" * 1000 + "/"
    dockerfile = tree / DF
    text = dockerfile.read_text(encoding="utf-8") + f"VOLUME {head}{GITHUB}/data\n"
    dockerfile.write_text(text, encoding="utf-8", newline="\n")
    report = kit.inspect("lab")
    assert report.manifest.paths is not None
    assert [p for p in report.manifest.paths.declared_writable if p.startswith(head)] == [f"{head}{REDACTED}/data"]
    assert PARTIAL not in report.manifest_bytes().decode("utf-8")
    assert PARTIAL not in report.model_dump_json()
    assert PARTIAL not in _stored(kit)


def test_an_external_dependency_is_masked_before_the_128_character_clip(kit: Any) -> None:
    """R6-11: ``url:`` plus a remote ADD source whose bare token starts at item character 110."""
    tree: Path = kit.copy("rule-unpinned", "t")
    head = "https://example.invalid/" + "p" * 81 + "/"
    (tree / DF).write_text(
        f"FROM python:3.12-slim\nADD {head}{GITHUB}&x=1 /tmp/x.tgz\n", encoding="utf-8", newline="\n"
    )
    report = kit.inspect("t")
    assert len("url:" + head) == 110
    assert f"url:{head}{REDACTED}&x=1" in report.manifest.external_dependencies
    assert PARTIAL not in report.manifest_bytes().decode("utf-8")
    assert PARTIAL not in report.model_dump_json()
    assert PARTIAL not in _stored(kit)


def test_a_base_image_reference_is_masked_before_the_256_character_clip() -> None:
    """R6-11: a reference BM-06 did not parse itself (here the prebuilt image) is masked, then clipped."""
    description = AdapterDescription(
        adapter="harbor",
        adapter_version="0",
        reward_source=RewardSource(kind="harbor_verifier_files", path="/logs/verifier"),
        reference_solution=ReferenceSolution(present=True),
    )
    head = "registry.invalid/" + "r" * 226 + "/"
    assert len(head) == 256 - 3 - 9, "the token starts 9 characters before the clip cuts"
    long_tail = ":" + "t" * 40
    for tail, expected in ((":1", f"{head}{REDACTED}:1"), (long_tail, f"{head}{REDACTED}{long_tail}"[:253] + "...")):
        listed = base_images(description, StaticFacts(adapter="harbor", prebuilt_image=head + GITHUB + tail))
        assert listed == [{"ref": expected, "pinned_by_digest": False}], "masked first, so only the marker is cut"
        assert PARTIAL not in listed[0]["ref"]


# ------------------------------------------------------------------ the report's Dockerfile facts
def test_dockerfile_facts_returned_to_the_caller_are_masked(kit: Any) -> None:
    """``referenced_paths`` stay raw inside inspection (they are matched against grader paths), so
    the masking of the returned Dockerfile facts is what keeps a secret in them out of the report."""
    tree: Path = kit.copy("rule-unpinned", "t")
    script = f"/app/{GITHUB}/run.sh"
    (tree / DF).write_text(f'FROM python:3.12-slim\nCMD ["sh", "{script}"]\n', encoding="utf-8", newline="\n")
    report = kit.inspect("t")
    (facts,) = report.dockerfiles
    assert facts.referenced_paths == (f"/app/{REDACTED}/run.sh",)
    assert GITHUB not in report.model_dump_json()


def test_copy_sources_are_masked_in_the_returned_facts(kit: Any) -> None:
    tree: Path = kit.copy("rule-unpinned", "t")
    (tree / DF).write_text(f"FROM python:3.12-slim\nCOPY {GITHUB}.cfg /app/\n", encoding="utf-8", newline="\n")
    (facts,) = kit.inspect("t").dockerfiles
    assert [c.sources for c in facts.copies] == [(f"{REDACTED}.cfg",)]


# ------------------------------------------------------------------ masked() never lengthens
@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("password=abcdefg", "abcdefg"),
        ("token: abcdefgh", "abcdefgh"),
        ("secret=abcdefgh x", "abcdefgh"),
        ("api_key=12345678", "12345678"),
        (AWS, AWS),
    ],
)
def test_masking_never_lengthens_a_string(text: str, secret: str) -> None:
    """BM-00 would turn these into longer strings (a short value becomes [REDACTED])."""
    out = masked(text)
    assert len(out) <= len(text)
    assert secret not in out
    assert out != text
    nested = mask_json({"a": text, "b": [text]})
    assert len(nested["a"]) <= len(text)
    assert len(nested["b"][0]) <= len(text)
    assert secret not in json.dumps(nested)


# ------------------------------------------------------------------ before the 280-character clip
def _straddling(limit: int) -> str:
    """Text whose token starts 9 characters before ``limit - 3`` (where clipping cuts)."""
    pad = limit - 3 - 9 - 1
    return "x" * pad + " " + GITHUB + " and more text after it"


def test_known_unknowns_are_masked_before_the_280_character_clip() -> None:
    item = _straddling(280)
    for adapter_items, own in (([item], []), ([], [item])):
        listed = known_unknowns(adapter_items, own)
        assert all(len(u) <= 280 for u in listed)
        assert not any(PARTIAL in u for u in listed), listed
        assert any(REDACTED[:4] in u for u in listed)


# ------------------------------------------------------------------ before the 600-character excerpt cut
@pytest.mark.parametrize("words", [114, 116, 118])
def test_the_instruction_excerpt_is_masked_before_the_600_character_cut(kit: Any, words: int) -> None:
    tree: Path = kit.copy("lab-v19", "lab")
    text = "word " * words + GITHUB + " more words follow here\n" * 3
    (tree / "instruction.md").write_text(text, encoding="utf-8", newline="\n")
    report = kit.inspect("lab")
    assert report.manifest.task is not None
    excerpt = report.manifest.task.instruction_excerpt
    assert excerpt is not None
    assert len(excerpt.text) <= 600
    assert REDACTED[:4] in excerpt.text, "the token reaches the cut"
    assert PARTIAL not in excerpt.text
    assert PARTIAL not in _stored(kit)


def test_the_whole_instruction_is_masked_before_the_excerpt_is_cut(kit: Any) -> None:
    """A token straddling the excerpt's internal pre-cut (4 x 600 raw characters) reaches the
    excerpt when everything before it is whitespace, so the whole text must be masked first."""
    tree: Path = kit.copy("lab-v19", "lab")
    text = "\n" * 2380 + " " + GITHUB + " tail\n"
    (tree / "instruction.md").write_text(text, encoding="utf-8", newline="\n")
    report = kit.inspect("lab")
    assert report.manifest.task is not None
    excerpt = report.manifest.task.instruction_excerpt
    assert excerpt is not None
    assert PARTIAL not in excerpt.text
    assert REDACTED[:4] in excerpt.text


# ------------------------------------------------------------------ before an observation's 500-character clip
def test_observation_details_are_masked_before_the_500_character_clip() -> None:
    description = AdapterDescription(
        adapter="harbor",
        adapter_version="0",
        reward_source=RewardSource(kind="harbor_verifier_files", path="/logs/verifier"),
        reference_solution=ReferenceSolution(present=True),
    )
    details: list[str] = []
    for pad in range(300, 451, 5):
        dest = "/opt/" + "d" * pad + "/" + GITHUB + "/"
        copy = CopyRef(line=3, instruction="COPY", stage=0, sources=("solution/",), dest=dest)
        facts = StaticFacts(
            adapter="harbor",
            hidden_files=("solution/solve.sh",),
            dockerfiles=(DockerfileFacts(path=DF, parsed=True, copies=(copy,)),),
            contexts={DF: ""},
        )
        (observation,) = [o for o in evaluate(description, [], facts=facts) if o.rule == "OBS-HIDDEN-COPY"]
        details.append(observation.detail or "")
    assert all(len(d) <= 500 for d in details)
    assert not any(PARTIAL in d for d in details)
    assert any(d.endswith("...") and REDACTED[:4] in d[-20:] for d in details), "some token straddled the clip"


# ------------------------------------------------------------------ the Dockerfile reader's own clips
def test_dockerfile_refs_and_notes_are_masked_before_they_are_clipped() -> None:
    """Output-only reader text (notes, image references) is masked, then clipped."""
    raw = "registry.example/" + "a" * 50 + "/" + GITHUB + ":${TAG}"
    facts = parse_dockerfile(f"ARG TAG\nFROM {raw}\n", DF)
    text = json.dumps({"notes": facts.notes, "refs": [i.ref for i in facts.base_images]})
    assert PARTIAL not in text, text
    assert REDACTED[:4] in text


def test_long_copy_sources_are_never_cut_before_they_are_masked(kit: Any) -> None:
    """Matching fields keep their whole text inside inspection (so a secret-named path still
    matches) and are masked when the facts are returned, so no partial token is ever produced."""
    tree: Path = kit.copy("rule-unpinned", "t")
    source = "s" * 489 + "/" + GITHUB + "/"
    (tree / DF).write_text(f"FROM python:3.12-slim\nCOPY {source} /app/\n", encoding="utf-8", newline="\n")
    (facts,) = kit.inspect("t").dockerfiles
    text = json.dumps(facts.model_dump(mode="json"))
    assert PARTIAL not in text
    assert [c.sources for c in facts.copies] == [("s" * 489 + "/" + REDACTED + "/",)]


def test_a_secret_named_grader_file_is_found_and_masked_on_every_surface(kit: Any) -> None:
    """R6-4: a token-named expected-state file COPY'd to a token-named path that the grader reads.
    The grader-only rule must still match it (on the real names) while no surface shows them."""
    tree: Path = kit.copy("lab-v18", "lab")
    (tree / "boundary.spec.toml").unlink()
    fixtures = tree / "environment" / "fixtures"
    (fixtures / "expected_inventory.json").rename(fixtures / f"{GITHUB}.json")
    dockerfile = tree / DF
    text = dockerfile.read_text(encoding="utf-8").replace(
        "COPY fixtures/ /app/fixtures/\n", f"COPY fixtures/ /app/{AWS}/\nENV CACHE_DIR=/opt/{GITHUB}/cache\n"
    )
    dockerfile.write_text(text, encoding="utf-8", newline="\n")
    grader = tree / "tests" / "test.sh"
    grader.write_text(
        grader.read_text(encoding="utf-8").replace(
            "/app/fixtures/expected_inventory.json", f"/app/{AWS}/{GITHUB}.json"
        ),
        encoding="utf-8",
        newline="\n",
    )
    report = kit.inspect("lab", include_files=True, max_items=500)
    hidden = [o for o in report.manifest.observations if o.rule == "OBS-HIDDEN-COPY"]
    assert [o.location for o in hidden] == [f"{DF}:5"], "the grader-only file is still found"
    assert report.manifest.grader is not None
    assert f"/app/{REDACTED}/{REDACTED}.json" in report.manifest.grader.reads_paths
    (facts,) = report.dockerfiles
    assert f"/opt/{REDACTED}/cache" in facts.referenced_paths
    for secret in (GITHUB, AWS):
        assert secret not in report.model_dump_json(), secret
        assert secret not in report.summary
        assert secret not in _stored(kit)


def test_the_masking_note_counts_exactly_the_masked_values(kit: Any) -> None:
    tree: Path = kit.copy("lab-v19", "lab")
    (tree / "instruction.md").write_text(
        f"Use {GITHUB} and password=Synthetic-Pass-0042 here.\n", encoding="utf-8", newline="\n"
    )
    (tree / "environment" / "app" / f"{AWS}.txt").write_text("x\n", encoding="utf-8")
    report = kit.inspect("lab", include_files=True, max_items=500)
    (note,) = [u for u in report.manifest.known_unknowns if "credential-looking value(s)" in u]
    assert REDACTED not in note, "the note itself carries no marker"
    stated = int(note.split(" ", 1)[0])
    in_manifest = report.manifest_bytes().decode("utf-8").count(REDACTED)
    assert report.files is not None
    in_listing = report.files.model_dump_json().count(REDACTED)
    assert stated == in_manifest
    assert in_listing == 1
    assert report.masked_values == stated + in_listing


# ------------------------------------------------------------------ the grader script BOM
def test_a_grader_script_bom_is_removed_before_the_shebang_test(kit: Any) -> None:
    plain: Path = kit.copy("lab-v19", "plain")
    bom: Path = kit.copy("lab-v19", "bom")
    script = bom / "tests" / "test.sh"
    script.write_bytes(UTF8_BOM + script.read_bytes())
    plain_reads = kit.inspect("plain").manifest.grader
    bom_reads = kit.inspect("bom").manifest.grader
    assert plain_reads is not None
    assert bom_reads is not None
    assert (plain / "tests" / "test.sh").read_bytes().startswith(b"#!/bin/bash")
    assert "/bin/bash" not in bom_reads.reads_paths
    assert bom_reads.reads_paths == plain_reads.reads_paths

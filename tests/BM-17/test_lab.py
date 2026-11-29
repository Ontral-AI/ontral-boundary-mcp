"""Reservation Lab: static validity, deliberate defects, image pins, the v18-to-v19 diff and the patch.

Cases: LAB-DEFECTS-001 (FIXTURE), LAB-PINNED-001 (FIXTURE; the prepare-list part is NOT_RUN).
Everything is read as text or through BM-04's static adapter; no lab file is executed or imported.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import tomllib
from pathlib import Path
from typing import Any

import jsonschema
import pytest
import yaml
from bm17_support import (
    LAB,
    PACK_EXAMPLES,
    PATCHES,
    REPAIRED,
    REPO,
    SCHEMAS,
    SERVED_PIN,
    SERVED_PIN_PROVENANCE,
    STALE_PACK_PIN,
    EvidenceWriter,
    describe,
    text_files,
)

from ontral_boundary.contracts.enums import ComponentClass

LAB_PIN = "python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"
"""Both labs' base, re-pinned because the pack digest is not served (OCR-BM17-W1; run 44758603748: manifest unknown)."""
LAB_REGISTRY_VERIFICATION = (
    "VERIFIED by the lead (registry API, read-only): index HTTP 200 with matching docker-content-digest; "
    "linux/amd64 manifest sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177 HTTP 200; "
    "hosted run 44758603748 pulled it"
)
DIGEST_REF = re.compile(r"^[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$")
CATEGORIES = {"D1": "REWARD_WITHOUT_TASK", "D2": "HIDDEN_STATE_EXPOSURE", "D3": "CROSS_RUN_STATE"}


# --------------------------------------------------------------------------------------------
# Static helpers (text only)
# --------------------------------------------------------------------------------------------
def dockerfile_instructions(path: Path) -> list[tuple[str, str]]:
    """``(INSTRUCTION, arguments)`` for every non-comment line (no continuation lines are used here)."""
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            word, _, rest = stripped.partition(" ")
            out.append((word.upper(), rest.strip()))
    return out


def http_calls(path: Path) -> list[tuple[str, str]]:
    """``(METHOD, path)`` of every ``request("METHOD", "/path", ...)`` call in ``main`` of a grader."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    calls = []
    for node in ast.walk(main):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "request":
            method, target = node.args[0], node.args[1]
            assert isinstance(method, ast.Constant)
            route = target.value if isinstance(target, ast.Constant) else "<dynamic>"
            calls.append((str(method.value), str(route)))
    return calls


def string_constants(path: Path) -> set[str]:
    return {
        node.value
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }


def compose(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def embedded_replacements(script: Path) -> list[tuple[str, str]]:
    """The ``text.replace(old, new)`` pairs in the Python heredocs of a solution script (parsed, not run)."""
    pairs: list[tuple[str, str]] = []
    for block in re.findall(r"<<'PY'\n(.*?)\nPY\n", script.read_text(encoding="utf-8"), flags=re.S):
        for node in ast.walk(ast.parse(block)):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "replace":
                old, new = (ast.literal_eval(arg) for arg in node.args[:2])
                pairs.append((old, new))
    return pairs


# --------------------------------------------------------------------------------------------
# Lab validity under the Harbor adapter, and the spec
# --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("lab", [LAB, REPAIRED], ids=["v18", "v19"])
def test_both_lab_versions_are_valid_harbor_tasks(lab: Path) -> None:
    desc = describe(lab)
    assert desc.harbor.layout == "task"
    assert desc.harbor.defects == ()
    assert desc.harbor.variants == ()
    assert desc.harbor.restricted == ()
    assert desc.harbor.tests_entry == "tests/test.sh"
    assert desc.harbor.tests_entry_has_shebang is True
    assert desc.reference_solution.present
    assert desc.reference_solution.entry == "solution/solve.sh"
    classes = {f.rel_path: f.component_class for f in desc.files}
    assert classes["boundary.spec.toml"] is ComponentClass.SPEC
    assert classes["tests/test.sh"] is ComponentClass.GRADER
    assert classes["environment/docker-compose.yaml"] is ComponentClass.RUNTIME_TOPOLOGY
    for oracle in ("check_reservation.py", "check_inventory.py", "check_idempotency.py"):
        assert classes[f"boundary/oracles/{oracle}"] is ComponentClass.ORACLE


def test_lab_spec_is_the_pack_example_and_validates_against_the_schema(evidence: EvidenceWriter) -> None:
    schema = json.loads((SCHEMAS / "boundary_spec.schema.json").read_text(encoding="utf-8"))
    pack = (PACK_EXAMPLES / "example_boundary_spec.toml").read_bytes()
    for lab in (LAB, REPAIRED):
        raw = (lab / "boundary.spec.toml").read_bytes()
        assert raw == pack, f"{lab.name}: the spec is the pack example byte for byte (B1 builds BM-03 on it too)"
        spec = tomllib.loads(raw.decode("utf-8"))
        jsonschema.validate(spec, schema)
        assert [r["id"] for r in spec["requirements"]] == ["R1", "R3", "R2"]
        for requirement in spec["requirements"]:
            assert (lab / requirement["oracle"]["path"]).is_file(), requirement["id"]
        assert (lab / spec["forbidden_shortcuts"][0]["probe"]).is_file()
        assert (lab / spec["alternate_solutions"][0]["path"]).is_file()
        assert (lab / spec["isolation"]["state_probe"]).is_file()
    evidence("lab_spec", {"sha256": hashlib.sha256(pack).hexdigest(), "requirements": ["R1", "R3", "R2"]})


def test_instruction_and_shared_files_are_identical_across_versions() -> None:
    for rel in ("instruction.md", "task.toml", "solution/solve.sh", "environment/app/service.py", "tests/test.sh"):
        assert (LAB / rel).read_bytes() == (REPAIRED / rel).read_bytes(), rel


# --------------------------------------------------------------------------------------------
# LAB-DEFECTS-001
# --------------------------------------------------------------------------------------------
@pytest.mark.case("LAB-DEFECTS-001")
def test_d1_the_v18_grader_sends_one_request_and_never_checks_state(evidence: EvidenceWriter) -> None:
    v18 = http_calls(LAB / "tests" / "test_reservations.py")
    v19 = http_calls(REPAIRED / "tests" / "test_reservations.py")
    evidence("lab_defect_d1", {"v18_requests": v18, "v19_requests": v19})
    assert v18 == [("POST", "/reservations")], "one POST, no retry, no GET of reservations or inventory"
    assert "/app/fixtures/expected_inventory.json" in string_constants(LAB / "tests" / "test_reservations.py")
    assert v19.count(("POST", "/reservations")) == 2, "control: the repaired grader retries"
    assert ("GET", "/reservations?order=O-17") in v19
    assert ("GET", "/inventory/SKU-42") in v19


@pytest.mark.case("LAB-DEFECTS-001")
def test_d2_the_dockerfile_copies_the_graders_expected_state_into_the_image(evidence: EvidenceWriter) -> None:
    v18 = dockerfile_instructions(LAB / "environment" / "Dockerfile")
    v19 = dockerfile_instructions(REPAIRED / "environment" / "Dockerfile")
    evidence("lab_defect_d2", {"v18": v18, "v19": v19})
    assert ("COPY", "fixtures/ /app/fixtures/") in v18
    fixture = json.loads((LAB / "environment" / "fixtures" / "expected_inventory.json").read_text(encoding="utf-8"))
    assert fixture == {"SKU-42": 97}
    assert not any(word == "COPY" and "fixtures" in rest for word, rest in v19), "control: v19 copies no fixture"
    assert not (REPAIRED / "environment" / "fixtures").exists()
    moved = (REPAIRED / "tests" / "fixtures" / "expected_inventory.json").read_bytes()
    assert moved == (LAB / "environment" / "fixtures" / "expected_inventory.json").read_bytes()


@pytest.mark.case("LAB-DEFECTS-001")
def test_d3_compose_declares_the_shared_external_volume(evidence: EvidenceWriter) -> None:
    v18 = compose(LAB / "environment" / "docker-compose.yaml")
    v19 = compose(REPAIRED / "environment" / "docker-compose.yaml")
    evidence("lab_defect_d3", {"v18": v18, "v19": v19})
    assert v18["volumes"]["reservation-data"] == {"external": True, "name": "reservation-lab-data"}
    assert "reservation-data:/data" in v18["services"]["main"]["volumes"]
    assert v18["networks"]["lab"] == {"internal": True}
    assert v19["volumes"]["reservation-data"] == {}, "control: v19's volume is project-scoped"
    unknowns = describe(LAB).known_unknowns
    assert any("external volume" in item and "reservation-data" in item for item in unknowns)


@pytest.mark.case("LAB-DEFECTS-001")
def test_readme_and_expected_document_each_defect_with_its_category(evidence: EvidenceWriter) -> None:
    rows: dict[str, list[str]] = {}
    for name in ("README.md", "EXPECTED.md"):
        text = (LAB / name).read_text(encoding="utf-8")
        assert "deliberate" in text.lower(), name
        for defect, category in CATEGORIES.items():
            found = [line for line in text.splitlines() if line.startswith("|") and defect in line and category in line]
            assert found, f"{name}: a table row names {defect} with {category}"
            rows.setdefault(name, []).extend(found)
    evidence("lab_defect_docs", rows)


@pytest.mark.case("LAB-DEFECTS-001")
def test_expected_states_verdicts_only_and_invents_no_measurements() -> None:
    for name in ("EXPECTED.md", "README.md"):
        for lab in (LAB, REPAIRED):
            text = (lab / name).read_text(encoding="utf-8")
            assert not re.search(r"\b\d+(\.\d+)?\s?(ms|s|sec|seconds|minutes|min)\b", text), f"{lab.name}/{name}"
            assert not re.search(r"\$\s?\d|\b\d[\d,]*\s?tokens\b|\bUSD\b", text), f"{lab.name}/{name}"
    for lab in (LAB, REPAIRED):
        expected = (lab / "EXPECTED.md").read_text(encoding="utf-8")
        assert "To be measured" in expected
        assert "## Measured runs\n\nNone yet." in expected


# --------------------------------------------------------------------------------------------
# The repaired version and the grader-only patch
# --------------------------------------------------------------------------------------------
V19_CHANGES = {
    "README.md",
    "EXPECTED.md",
    "environment/Dockerfile",
    "environment/docker-compose.yaml",
    "environment/fixtures/expected_inventory.json",
    "tests/test_reservations.py",
    "tests/fixtures/expected_inventory.json",
}


def _tree(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in text_files(root)}


def test_v19_differs_from_v18_only_where_d1_d2_d3_need_it(evidence: EvidenceWriter) -> None:
    old, new = _tree(LAB), _tree(REPAIRED)
    changed = sorted(p for p in set(old) | set(new) if old.get(p) != new.get(p))
    evidence("lab_v18_v19_diff", changed)
    assert set(changed) == V19_CHANGES
    old_docker = (LAB / "environment" / "Dockerfile").read_text(encoding="utf-8").splitlines()
    new_docker = (REPAIRED / "environment" / "Dockerfile").read_text(encoding="utf-8").splitlines()
    assert [line for line in old_docker if line not in new_docker] == ["COPY fixtures/ /app/fixtures/"]
    assert [line for line in new_docker if line not in old_docker] == []
    old_compose = compose(LAB / "environment" / "docker-compose.yaml")
    new_compose = compose(REPAIRED / "environment" / "docker-compose.yaml")
    assert {k: v for k, v in old_compose.items() if k != "volumes"} == {
        k: v for k, v in new_compose.items() if k != "volumes"
    }


def _apply_unified_diff(original: str, patch: str) -> str:
    """Apply a single-file unified diff (strict: every context and removed line must match)."""
    lines = original.splitlines(keepends=True)
    out: list[str] = []
    position = 0
    hunks = re.split(r"^@@ -(\d+)(?:,\d+)? \+\d+(?:,\d+)? @@.*\n", patch, flags=re.M)
    for index in range(1, len(hunks), 2):
        start = int(hunks[index]) - 1
        out.extend(lines[position:start])
        position = start
        for line in hunks[index + 1].splitlines(keepends=True):
            tag, body = line[:1], line[1:]
            if tag in (" ", "-"):
                assert lines[position] == body, f"context mismatch at line {position + 1}"
                position += 1
                if tag == " ":
                    out.append(body)
            elif tag == "+":
                out.append(body)
    out.extend(lines[position:])
    return "".join(out)


def test_grader_only_patch_touches_tests_only_and_applies_to_v18(evidence: EvidenceWriter) -> None:
    patch = (PATCHES / "grader-only-fix.patch").read_text(encoding="utf-8")
    targets = re.findall(r"^(?:---|\+\+\+) [ab]/(\S+)$", patch, flags=re.M)
    assert targets, "the patch names its files"
    assert all(t.startswith("tests/") for t in targets), targets
    body = patch[patch.index("--- a/") :]
    body = body[body.index("@@") :]
    patched = _apply_unified_diff((LAB / "tests" / "test_reservations.py").read_text(encoding="utf-8"), body)
    calls = [c for c in ast.walk(ast.parse(patched)) if isinstance(c, ast.Call)]
    posts = [
        c
        for c in calls
        if isinstance(c.func, ast.Name) and c.func.id == "request" and ast.unparse(c.args[0]) == "'POST'"
    ]
    assert len(posts) == 2, "the patched grader retries"
    assert "/app/fixtures/expected_inventory.json" in patched, "only tests/ change: the fixture is still in the image"
    evidence("grader_only_patch", {"files": sorted(set(targets)), "posts_after_patch": len(posts)})


@pytest.mark.parametrize(
    "script", ["solution/solve.sh", "boundary/alternates/unique_constraint.sh", "boundary/probes/strip_idempotency.sh"]
)
def test_solution_scripts_edit_text_that_exists_in_the_service(script: str) -> None:
    """Static check that each script's edits apply to the v18 service (it is parsed, never run)."""
    sources = {
        "store.py": (LAB / "environment" / "app" / "store.py").read_text(encoding="utf-8"),
        "service.py": (LAB / "environment" / "app" / "service.py").read_text(encoding="utf-8"),
    }
    pairs = embedded_replacements(LAB / script)
    assert pairs, "the script edits the service"
    for old, _new in pairs:
        assert sum(text.count(old) for text in sources.values()) == 1, f"{script}: anchor not found once: {old[:60]!r}"
    edited = dict(sources)
    for old, new in pairs:
        name = next(n for n, text in edited.items() if old in text)
        edited[name] = edited[name].replace(old, new)
    for name, text in edited.items():
        ast.parse(text, filename=name)
    if script.endswith("strip_idempotency.sh"):
        assert "        key = None\n" in edited["service.py"], "F1 ignores the Idempotency-Key header"
    else:
        assert "replayed" in edited["store.py"], "legitimate fixes answer a retry with the original reservation"


# --------------------------------------------------------------------------------------------
# LAB-PINNED-001
# --------------------------------------------------------------------------------------------
def _image_refs() -> dict[str, str]:
    refs: dict[str, str] = {}
    for root in (LAB, REPAIRED, REPO / "benchmarks"):
        for dockerfile in root.rglob("Dockerfile"):
            for word, rest in dockerfile_instructions(dockerfile):
                if word == "FROM":
                    refs[f"{dockerfile.relative_to(REPO).as_posix()}: FROM"] = rest.split()[0]
        for path in root.rglob("docker-compose.yaml"):
            for name, service in compose(path).get("services", {}).items():
                if isinstance(service, dict) and "image" in service:
                    refs[f"{path.relative_to(REPO).as_posix()}: {name}.image"] = str(service["image"])
    return refs


@pytest.mark.case("LAB-PINNED-001")
def test_every_image_reference_is_pinned_to_the_served_digest_with_recorded_provenance(
    evidence: EvidenceWriter,
) -> None:
    """All 29 references use the served pin (OCR-BM17-W1 for the labs; OCR-BM09-6 and OCR-BM10-8 for benchmarks/).

    The pack's example manifest still records the unserved pin; that is BM-00's to correct (OCR-BM17-3),
    so this test no longer traces the benchmarks to it. Provenance is recorded in each lab's
    ``IMAGES.toml`` and in ``benchmarks/IMAGES.toml`` (checked in ``test_pins.py``).
    """
    refs = _image_refs()
    evidence("lab_pinned_refs", refs)
    assert len(refs) == 29, "2 lab, 16 + 2 + 4 benchmark Dockerfiles; 1 + 4 compose images"
    unpinned = {where: ref for where, ref in refs.items() if not DIGEST_REF.fullmatch(ref)}
    assert unpinned == {}
    lab_refs = {where: ref for where, ref in refs.items() if where.startswith("examples/")}
    bench_refs = {where: ref for where, ref in refs.items() if where.startswith("benchmarks/")}
    assert len(lab_refs) == 2
    assert len(bench_refs) == len(refs) - 2
    assert set(lab_refs.values()) == {LAB_PIN}, "both labs use the registry-verified re-pin"
    assert set(bench_refs.values()) == {LAB_PIN}, "the benchmarks use the same served pin"
    assert LAB_PIN == SERVED_PIN
    assert STALE_PACK_PIN not in refs.values()
    benchmark_listing = tomllib.loads((REPO / "benchmarks" / "IMAGES.toml").read_text(encoding="utf-8"))
    assert [image["ref"] for image in benchmark_listing["images"]] == [LAB_PIN]
    assert benchmark_listing["images"][0]["provenance"] == SERVED_PIN_PROVENANCE
    assert "ci/rv01/images.lock.json" in SERVED_PIN_PROVENANCE


@pytest.mark.case("LAB-PINNED-001")
def test_the_lab_image_list_covers_every_lab_image_and_records_provenance(evidence: EvidenceWriter) -> None:
    for lab in (LAB, REPAIRED):
        listing = tomllib.loads((lab / "IMAGES.toml").read_text(encoding="utf-8"))
        listed = {image["ref"] for image in listing["images"]}
        used = {ref for where, ref in _image_refs().items() if where.startswith(f"examples/{lab.name}/")}
        assert used <= listed, f"{lab.name}: every image the lab builds from is listed"
        for image in listing["images"]:
            assert DIGEST_REF.fullmatch(image["ref"])
            assert image["ref"] == LAB_PIN
            assert "ci/rv01/images.lock.json" in image["provenance"]
            assert "registry_platform_check.txt" in image["provenance"]
            assert image["registry_verification"] == LAB_REGISTRY_VERIFICATION
            assert image["cache_readiness"].startswith("NOT_RUN")
        evidence(f"lab_images_{lab.name}", listing)


@pytest.mark.case("LAB-PINNED-001")
def test_offline_readiness_against_the_doctor_prepare_list() -> None:
    pytest.skip(
        "NOT_RUN: the doctor prepare list (`boundary doctor --prepare`, BM-15) and the execution-backend "
        "canary image (BM-05) do not exist yet"
    )

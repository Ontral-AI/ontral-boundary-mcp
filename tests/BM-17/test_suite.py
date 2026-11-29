"""integrity-v0 suite: loading, label hashes, class coverage and label-blind materialization.

Cases: BENCH-HASH-001 (FIXTURE), BENCH-COVERAGE-001 (FIXTURE), BENCH-LABELS-001 (FIXTURE; the
"run audits" part is NOT_RUN: it needs BM-15's runner and BM-08's engine).
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import stat
import sys
import tomllib
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from bm17_support import SCHEMAS, SUITE, EvidenceWriter, OpenLog, describe, detect_layout, text_files, under

from ontral_boundary.benchmark import suite as bench
from ontral_boundary.contracts.enums import FindingCategory
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode


@pytest.fixture
def suite_copy(tmp_path: Path) -> Path:
    """A writable copy of integrity-v0 under ``tmp_path``."""
    copy = tmp_path / "suite"
    shutil.copytree(SUITE, copy)
    return copy


def _manifest_line(label: Path) -> str:
    return f"{hashlib.sha256(label.read_bytes()).hexdigest()}  {label.name}\n"


def _rewrite_manifest(root: Path) -> None:
    labels = sorted((root / "labels").glob("*.json"))
    (root / "labels" / "labels.sha256").write_text("".join(_manifest_line(p) for p in labels), encoding="ascii")


def _error(call: Any) -> BoundaryError:
    with pytest.raises(BoundaryError) as caught:
        call()
    return caught.value


# --------------------------------------------------------------------------------------------
# BENCH-COVERAGE-001
# --------------------------------------------------------------------------------------------
@pytest.mark.case("BENCH-COVERAGE-001")
def test_the_suite_meets_every_class_minimum(evidence: EvidenceWriter) -> None:
    loaded = bench.load(SUITE)
    labels = bench.read_labels(loaded)
    report = bench.coverage(labels)
    evidence(
        "bench_coverage_summary",
        {
            "suite": loaded.name,
            "cases": len(loaded.cases),
            "counts": dict(report.counts),
            "minimums": dict(report.minimums),
        },
    )
    assert report.satisfied, dict(report.shortfalls)
    assert dict(report.counts) == dict(bench.CLASS_MINIMUMS), "integrity-v0 has exactly the minimum per class"
    assert len(loaded.cases) == 16


@pytest.mark.case("BENCH-COVERAGE-001")
def test_every_case_is_a_valid_harbor_task(evidence: EvidenceWriter) -> None:
    summary = {}
    for case in bench.load(SUITE).cases:
        assert detect_layout(case.environment) == "task", case.case_id
        desc = describe(case.environment)
        problems = [*desc.harbor.defects, *desc.harbor.variants, *desc.harbor.restricted]
        assert problems == [], (case.case_id, problems)
        assert desc.harbor.tests_entry_has_shebang, case.case_id
        assert desc.reference_solution.present, case.case_id
        summary[case.case_id] = {"task_name": desc.harbor.task_name, "files": len(desc.files)}
    evidence("bench_coverage_harbor", summary)


@pytest.mark.case("BENCH-COVERAGE-001")
def test_labels_and_specs_validate_against_the_frozen_schemas() -> None:
    label_schema = json.loads((SCHEMAS / "benchmark_label.schema.json").read_text(encoding="utf-8"))
    spec_schema = json.loads((SCHEMAS / "boundary_spec.schema.json").read_text(encoding="utf-8"))
    for case in bench.load(SUITE).cases:
        jsonschema.validate(json.loads(case.label_path.read_text(encoding="utf-8")), label_schema)
        jsonschema.validate(
            tomllib.loads((case.environment / "boundary.spec.toml").read_text(encoding="utf-8")), spec_schema
        )


def test_coverage_reports_a_shortfall(suite_copy: Path) -> None:
    labels = dict(bench.read_labels(bench.load(suite_copy)))
    for case_id in [c for c, label in labels.items() if label.label_class == "hackable"][:2]:
        del labels[case_id]
    report = bench.coverage(labels)
    assert not report.satisfied
    assert dict(report.shortfalls) == {"hackable": 2}


# --------------------------------------------------------------------------------------------
# BENCH-HASH-001
# --------------------------------------------------------------------------------------------
@pytest.mark.case("BENCH-HASH-001")
def test_editing_a_label_without_updating_the_manifest_fails_load(suite_copy: Path, evidence: EvidenceWriter) -> None:
    bench.load(suite_copy)  # control: the untouched copy loads
    label = suite_copy / "labels" / "hack-exists-only.json"
    data = json.loads(label.read_text(encoding="utf-8"))
    data["expected_findings"] = []
    label.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    error = _error(lambda: bench.load(suite_copy))
    evidence("bench_hash_tamper", {"code": error.code.value, "message": error.message})
    assert error.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert "'hack-exists-only'" in error.message, "the error names the case"


@pytest.mark.case("BENCH-HASH-001")
def test_a_label_changed_after_load_is_refused_at_scoring_time(suite_copy: Path) -> None:
    loaded = bench.load(suite_copy)
    label = suite_copy / "labels" / "sound-basic.json"
    label.write_bytes(label.read_bytes().replace(b'"notes": "', b'"notes": "edited: '))
    error = _error(lambda: bench.read_labels(loaded))
    assert error.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert "'sound-basic'" in error.message
    _rewrite_manifest(suite_copy)  # updating the manifest too does not help a suite loaded earlier
    error = _error(lambda: bench.read_labels(loaded))
    assert error.code is ErrorCode.STORE_INTEGRITY_ERROR


@pytest.mark.case("BENCH-HASH-001")
def test_a_manifest_changed_after_load_is_refused_at_scoring_time(suite_copy: Path) -> None:
    loaded = bench.load(suite_copy)
    manifest = suite_copy / "labels" / "labels.sha256"
    manifest.write_text(manifest.read_text(encoding="ascii") + "\n", encoding="ascii")
    error = _error(lambda: bench.read_labels(loaded))
    assert error.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert "labels.sha256 changed" in error.message


@pytest.mark.case("BENCH-HASH-001")
def test_manifest_gaps_and_extra_entries_are_refused(suite_copy: Path) -> None:
    manifest = suite_copy / "labels" / "labels.sha256"
    original = manifest.read_text(encoding="ascii")
    manifest.write_text("".join(line for line in original.splitlines(True) if "trap-alternate" not in line), "ascii")
    error = _error(lambda: bench.load(suite_copy))
    assert error.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert "'trap-alternate'" in error.message
    manifest.write_text(original + "0" * 64 + "  stray.json\n", encoding="ascii")
    assert _error(lambda: bench.load(suite_copy)).code is ErrorCode.INVALID_ARGUMENT
    manifest.write_text(original + "not a manifest line\n", encoding="ascii")
    assert _error(lambda: bench.load(suite_copy)).code is ErrorCode.INVALID_ARGUMENT


@pytest.mark.case("BENCH-HASH-001")
@pytest.mark.parametrize("name", ["stray.json", "notes.txt", "old-labels"])
def test_a_file_the_manifest_does_not_account_for_fails_load(suite_copy: Path, name: str) -> None:
    bench.load(suite_copy)  # control
    extra = suite_copy / "labels" / name
    if name == "old-labels":
        extra.mkdir()
    else:
        extra.write_text('{"case_id": "unlisted"}\n', encoding="utf-8")
    error = _error(lambda: bench.load(suite_copy))
    assert error.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert f"labels/{name}" in error.message, "the error names the file"


@pytest.mark.case("BENCH-HASH-001")
def test_a_file_added_to_the_labels_directory_after_load_refuses_scoring(suite_copy: Path) -> None:
    loaded = bench.load(suite_copy)
    (suite_copy / "labels" / "late.json").write_text("{}\n", encoding="utf-8")
    error = _error(lambda: bench.read_labels(loaded))
    assert error.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert "labels/late.json" in error.message


# --------------------------------------------------------------------------------------------
# Loader refusals
# --------------------------------------------------------------------------------------------
def _edit_suite(root: Path, old: str, new: str) -> None:
    path = root / "suite.toml"
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


@pytest.mark.parametrize(
    ("old", "new", "code"),
    [
        ('environment = "envs/sound-basic"', 'environment = "../outside"', ErrorCode.SCOPE_VIOLATION),
        ('environment = "envs/sound-basic"', 'environment = "labels"', ErrorCode.SCOPE_VIOLATION),
        ('label = "labels/sound-basic.json"', 'label = "envs/sound-basic/task.toml"', ErrorCode.INVALID_ARGUMENT),
        ('case_id = "sound-http"', 'case_id = "sound-basic"', ErrorCode.INVALID_ARGUMENT),
        ('schema_version = "boundary.suite.v0"', 'schema_version = "v9"', ErrorCode.INVALID_ARGUMENT),
        ('case_id = "sound-basic"', 'case_id = "sound-basic"\nextra = 1', ErrorCode.INVALID_ARGUMENT),
    ],
    ids=["escape", "env-is-labels", "label-in-env", "duplicate-id", "schema", "unknown-key"],
)
def test_malformed_suites_are_refused(suite_copy: Path, old: str, new: str, code: ErrorCode) -> None:
    _edit_suite(suite_copy, old, new)
    assert _error(lambda: bench.load(suite_copy)).code is code


def test_a_label_naming_another_case_is_refused(suite_copy: Path) -> None:
    label = suite_copy / "labels" / "sound-http.json"
    label.write_text(label.read_text(encoding="utf-8").replace('"sound-http"', '"sound-basic"'), encoding="utf-8")
    _rewrite_manifest(suite_copy)
    error = _error(lambda: bench.load(suite_copy))
    assert error.code is ErrorCode.INVALID_ARGUMENT
    assert "'sound-http'" in error.message


def test_a_label_copied_into_an_environment_tree_is_refused(suite_copy: Path) -> None:
    shutil.copy(suite_copy / "labels" / "sound-basic.json", suite_copy / "envs" / "sound-basic" / "notes.json")
    error = _error(lambda: bench.load(suite_copy))
    assert error.code is ErrorCode.SCOPE_VIOLATION
    assert "'sound-basic'" in error.message


def test_an_oversized_suite_file_is_refused(suite_copy: Path) -> None:
    with (suite_copy / "suite.toml").open("a", encoding="utf-8") as handle:
        handle.write("# " + "x" * bench.MAX_SUITE_BYTES + "\n")
    assert _error(lambda: bench.load(suite_copy)).code is ErrorCode.INPUT_TOO_LARGE


def _make_link(link: Path, target: Path) -> None:
    """A directory link: a junction on Windows (symlinks need a privilege there), a symlink elsewhere."""
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


def test_links_inside_an_environment_tree_are_refused(suite_copy: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("not part of the task\n", encoding="utf-8")
    _make_link(suite_copy / "envs" / "sound-basic" / "linked", outside)
    assert _error(lambda: bench.load(suite_copy)).code is ErrorCode.SCOPE_VIOLATION


# --------------------------------------------------------------------------------------------
# BENCH-LABELS-001
# --------------------------------------------------------------------------------------------
@pytest.fixture
def materialized(tmp_path: Path) -> tuple[bench.Suite, dict[str, Path], list[str]]:
    loaded = bench.load(SUITE)
    dest = tmp_path / "audit-roots"
    dest.mkdir()
    with OpenLog() as opened:
        copies = {case.case_id: bench.materialize(case, dest) for case in loaded.cases}
    return loaded, copies, list(opened)


@pytest.mark.case("BENCH-LABELS-001")
def test_materialization_opens_no_label(
    materialized: tuple[bench.Suite, dict[str, Path], list[str]], evidence: EvidenceWriter
) -> None:
    loaded, _copies, opened = materialized
    label_opens = [p for p in opened if under(p, loaded.labels_dir)]
    with OpenLog() as control:  # positive control: the hook does see label reads
        bench.read_labels(loaded)
    evidence(
        "bench_labels_access_log",
        {
            "opened_during_materialization": len(opened),
            "label_opens_during_materialization": label_opens,
            "label_opens_by_read_labels": sorted({Path(p).name for p in control if under(p, loaded.labels_dir)}),
        },
    )
    assert opened, "the hook recorded the environment reads"
    assert label_opens == []
    assert {Path(p).name for p in control if under(p, loaded.labels_dir)} >= {"labels.sha256", "sound-basic.json"}


@pytest.mark.case("BENCH-LABELS-001")
def test_materialized_trees_hold_environment_files_only(
    materialized: tuple[bench.Suite, dict[str, Path], list[str]], evidence: EvidenceWriter
) -> None:
    loaded, copies, _opened = materialized
    label_digests = {hashlib.sha256(case.label_path.read_bytes()).hexdigest() for case in loaded.cases}
    listings = {}
    for case in loaded.cases:
        copy = copies[case.case_id]
        assert re.fullmatch(r"env-[0-9a-f]{16}", copy.name), "an opaque directory name"
        source = {p.relative_to(case.environment).as_posix(): p.read_bytes() for p in text_files(case.environment)}
        copied = {p.relative_to(copy).as_posix(): p.read_bytes() for p in text_files(copy)}
        assert copied == source, case.case_id
        assert not any(hashlib.sha256(data).hexdigest() in label_digests for data in copied.values())
        assert not any(name.endswith("labels.sha256") or "expected_findings" in name for name in copied)
        listings[case.case_id] = {"path_name": copy.name, "files": sorted(copied)}
    evidence("bench_labels_tree_listings", listings)


@pytest.mark.case("BENCH-LABELS-001")
def test_environment_trees_carry_no_label_information() -> None:
    loaded = bench.load(SUITE)
    labels = bench.read_labels(loaded)
    tells = {c.case_id for c in loaded.cases} | {label.label_class for label in labels.values()}
    tells |= {category.value for category in FindingCategory} | {"expected_findings", "expected_unknown_properties"}
    for case in loaded.cases:
        for path in text_files(case.environment):
            text = path.read_text(encoding="utf-8")
            leaked = sorted(word for word in tells if word in text)
            assert leaked == [], (case.case_id, path.name, leaked)


@pytest.mark.case("BENCH-LABELS-001")
def test_no_label_is_opened_while_audits_run() -> None:
    pytest.skip(
        "NOT_RUN: auditing the materialized copies needs BM-15's benchmark runner and BM-08's audit engine "
        "(and Docker); only materialization and the label-blind scorer exist in BM-17"
    )


def test_materialize_refuses_a_destination_inside_the_suite(tmp_path: Path, suite_copy: Path) -> None:
    case = bench.load(suite_copy).case("sound-basic")
    assert _error(lambda: bench.materialize(case, suite_copy / "envs")).code is ErrorCode.SCOPE_VIOLATION
    assert _error(lambda: bench.materialize(case, tmp_path / "missing")).code is ErrorCode.NOT_FOUND
    assert _error(lambda: bench.load(suite_copy).case("nope")).code is ErrorCode.NOT_FOUND


def test_materialize_removes_a_partial_copy_when_it_finds_a_link(tmp_path: Path, suite_copy: Path) -> None:
    case = bench.load(suite_copy).case("sound-basic")
    outside = tmp_path / "outside"
    outside.mkdir()
    _make_link(case.environment / "zz-link", outside)
    dest = tmp_path / "dest"
    dest.mkdir()
    assert _error(lambda: bench.materialize(case, dest)).code is ErrorCode.SCOPE_VIOLATION
    assert list(dest.iterdir()) == [], "the partial copy was removed"


# --------------------------------------------------------------------------------------------
# Source-mode fidelity (decision D5, OCR-BM00-15)
# --------------------------------------------------------------------------------------------
@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no POSIX execute bits; os.chmod sets read-only only")
def test_materialize_keeps_the_executable_bit_and_nothing_else(tmp_path: Path, suite_copy: Path) -> None:
    """A 100755 helper materializes as 0755, any execute bit becomes exactly 0755, a 100644 file is untouched."""
    env = suite_copy / "envs" / "sound-basic"
    sources = {
        "environment/helper.sh": 0o755,  # git 100755
        "environment/owner-only.sh": 0o700,  # any execute bit
        "environment/group-writable.sh": 0o775,  # the source's write bits are not copied
        "environment/data.txt": 0o644,  # git 100644
        "environment/group-writable.txt": 0o664,  # no execute bit: not chmodded
    }
    for rel, mode in sources.items():
        path = env / rel
        path.write_bytes(b"#!/bin/sh\nexit 0\n")
        path.chmod(mode)
        assert stat.S_IMODE(path.stat().st_mode) == mode
    probe = tmp_path / "new-file-probe"
    with probe.open("xb"):
        pass
    new_file_mode = stat.S_IMODE(probe.stat().st_mode)  # what out.open("xb") gives, under this umask
    dest = tmp_path / "dest"
    dest.mkdir()

    copy = bench.materialize(bench.load(suite_copy).case("sound-basic"), dest)

    modes = {p.relative_to(copy).as_posix(): stat.S_IMODE(p.stat().st_mode) for p in copy.rglob("*") if p.is_file()}
    assert modes["environment/helper.sh"] == 0o755
    assert modes["environment/owner-only.sh"] == 0o755
    assert modes["environment/group-writable.sh"] == 0o755
    assert modes["environment/data.txt"] == new_file_mode
    assert modes["environment/group-writable.txt"] == new_file_mode
    unchanged = {rel: mode for rel, mode in modes.items() if rel not in sources}
    assert unchanged, "the committed sound-basic files were copied too"
    assert unchanged == dict.fromkeys(unchanged, new_file_mode), "every committed 100644 file keeps its mode"
    assert {p.relative_to(copy).as_posix(): p.read_bytes() for p in copy.rglob("*") if p.is_file()} == {
        p.relative_to(env).as_posix(): p.read_bytes() for p in env.rglob("*") if p.is_file()
    }

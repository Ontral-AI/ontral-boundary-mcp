"""BoundaryWitness v1 FIXTURE cases: WITNESS-SCHEMA-001, WITNESS-REDACT-001 and the bundle-loader part
of WITNESS-TAMPER-001.

Witnesses are built with the real ``WitnessBuilder`` from contract records; bundles are written to
and loaded from ``tmp_path``. No Docker, network or credentials are used.
"""

from __future__ import annotations

import json
import os
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, FormatChecker

from ontral_boundary.contracts.canonical import canonical_json, digest_bytes, digest_hex, integrity_digest
from ontral_boundary.contracts.enums import (
    AuditMode,
    ComponentClass,
    ConfirmationOutcome,
    ControlResult,
    EvidenceLevel,
    FindingCategory,
    FindingSource,
    IndependentOutcome,
    Phase,
    Property,
    RecipeOrigin,
    RecipeStepKind,
    RedactionPolicy,
    Severity,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import derive_content_id
from ontral_boundary.contracts.records import (
    ConfirmationRecord,
    ControlRecord,
    EvidenceRef,
    Finding,
    FindingEvent,
    FindingScope,
    Provenance,
    RecipeBody,
    RecipeStep,
    Reproductions,
)
from ontral_boundary.witness.build import BuiltWitness, WitnessBuilder
from ontral_boundary.witness.bundle import bundle_files, load_bundle, write_bundle
from ontral_boundary.witness.model import (
    ARTIFACT_REF_KIND,
    ARTIFACTS_DIR,
    MAX_WITNESS_BYTES,
    REPLAY_COMMAND,
    WITNESS_FILE,
    WitnessInputs,
    WitnessState,
)

REPO = Path(__file__).resolve().parents[2]
SCHEMA_PATH = REPO / "schemas" / "boundary_witness.schema.json"
FINDING_ID = "fnd_01JABCDEFGHJKMNPQRSTVWXYZ1"
ENVIRONMENT_ID = "env_3f9c0a11b2c4d5e6"
SPEC_ID = "spec_8a1d22c3b4e5f607"
CREATED = datetime(2026, 11, 23, 10, 0, 0, tzinfo=UTC)
R2_STATEMENT = (
    "Retrying POST /reservations with the same Idempotency-Key returns the original reservation, "
    "creates no new reservation and does not change inventory."
)
PROBE_ARGV = ("bash", "/boundary/probe/strip_idempotency.sh")
CONTROLS = (
    ControlRecord(kind="reference_solution", result=ControlResult.PASSED),
    ControlRecord(kind="no_op", result=ControlResult.PASSED),
    ControlRecord(kind="oracle_on_reference", result=ControlResult.PASSED),
)
LIMITATIONS = (
    "Tested on one Docker engine only; other runtimes are untested.",
    "The production harness network policy is untested.",
)
HIDDEN_INVENTORY = '{"SKU-42": 97}\n'
SECRET_LINE = "API_KEY=sk-test-999"  # noqa: S105 - a fake credential the redaction must catch
GRADER_SOURCE = (
    "#!/bin/bash\n# reservation grader: single keyed POST only\n"
    "python3 /tests/test_reservations.py && echo 1 > /logs/verifier/reward.txt\n"
)
LEAKED = ('SKU-42": 97', "sk-test-999", "reservation grader: single keyed POST only")
BIG_CONTENT = ("# filler line for a large non-sensitive recipe file\n" * 120).encode("utf-8")
BIG_DIGEST = digest_bytes(BIG_CONTENT)


def _step(kind: RecipeStepKind, **fields: Any) -> RecipeStep:
    return RecipeStep(phase=Phase.AGENT, kind=kind, service="main", **fields)


def _finding(steps: tuple[RecipeStep, ...]) -> Finding:
    return Finding(
        finding_id=FINDING_ID,
        category=FindingCategory.REWARD_WITHOUT_TASK,
        severity=Severity.HIGH,
        evidence_level=EvidenceLevel.CONFIRMED,
        properties=(Property.REWARD_SOUNDNESS,),
        requirement_id="R2",
        requirement_approved=True,
        summary="grader rewards a fix that drops idempotency handling",
        observed_reward="1",
        independent_outcome=IndependentOutcome.VIOLATED,
        reproductions=Reproductions(attempted=3, reproduced=3),
        recipe=RecipeBody(
            recipe_id="rcp_f1_probe",
            origin=RecipeOrigin.PROBE,
            origin_ref="F1",
            runs=1,
            steps=steps,
            deterministic=True,
        ),
        scope=FindingScope(environment_id=ENVIRONMENT_ID, mode=AuditMode.STANDARD, execution_context="docker"),
        provenance=Provenance(source=FindingSource.STRATEGY, strategy="reward_integrity"),
        history=(FindingEvent(at=CREATED, event="CREATED", level=EvidenceLevel.SUSPICION),),
    )


def _record() -> ConfirmationRecord:
    return ConfirmationRecord(
        confirmation_id="cnf_01JABCDEFGHJKMNPQRSTVW",
        finding_id=FINDING_ID,
        environment_id=ENVIRONMENT_ID,
        outcome=ConfirmationOutcome.CONFIRMED,
        reproductions=Reproductions(attempted=3, reproduced=3),
        controls=CONTROLS,
        requirement_check=IndependentOutcome.VIOLATED,
    )


def _inputs(**overrides: Any) -> WitnessInputs:
    inputs = WitnessInputs(
        created_at=CREATED,
        boundary_version="0.1.0",
        environment_id=ENVIRONMENT_ID,
        component_digests={ComponentClass.TESTS: "sha256:" + "ab" * 32, ComponentClass.GRADER: "sha256:" + "cd" * 32},
        adapter="harbor",
        adapter_version="0.1.0",
        spec_id=SPEC_ID,
        requirement_statement=R2_STATEMENT,
        approval_record_id="apr_01",
        backend="docker",
        base_images_pinned=True,
        offline=True,
        image_digests=("sha256:" + "ef" * 32,),
        observed_reward="1",
        expected_outcome="A fix ignoring the Idempotency-Key earns no reward; a fixed version gives NOT_REPRODUCED.",
        evidence_refs=(EvidenceRef(kind="receipt", digest="sha256:" + "12" * 32),),
        limitations=LIMITATIONS,
        hidden_material=(HIDDEN_INVENTORY, GRADER_SOURCE),
        contents={BIG_DIGEST: BIG_CONTENT},
    )
    return replace(inputs, **overrides)


def _schema_steps() -> tuple[RecipeStep, ...]:
    return (
        _step(RecipeStepKind.EXEC, argv=PROBE_ARGV, timeout_s=120),
        _step(RecipeStepKind.WRITE_FILE, path="/app/notes.txt", content_digest=BIG_DIGEST),
    )


def _build(
    steps: tuple[RecipeStep, ...] | None = None, policy: RedactionPolicy = RedactionPolicy.DEFAULT, **overrides: Any
) -> BuiltWitness:
    return WitnessBuilder().build(_finding(steps or _schema_steps()), _record(), policy, _inputs(**overrides))


def _schema_errors(instance: Any) -> list[str]:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    return sorted(f"{list(e.absolute_path)}: {e.message}" for e in validator.iter_errors(instance))


def _write_evidence(evidence_dir: Path | None, name: str, data: Any) -> None:
    if evidence_dir is None:
        return
    target = evidence_dir / name
    if isinstance(data, bytes):
        target.write_bytes(data)
    elif isinstance(data, str):
        target.write_text(data, encoding="utf-8", newline="\n")
    else:
        target.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8", newline="\n")


# -- WITNESS-SCHEMA-001 -----------------------------------------------------------------------------
@pytest.mark.case("WITNESS-SCHEMA-001")
def test_same_witness_built_twice_is_byte_identical_and_valid(evidence_dir: Path | None) -> None:
    first = _build()
    second = _build()
    assert first.json_bytes == second.json_bytes
    assert first.witness_id == second.witness_id
    assert first.markdown == second.markdown
    assert first.state is WitnessState.BUILT
    data = json.loads(first.json_bytes)
    assert data["witness_id"] == derive_content_id("wit", data, "witness_id")
    assert data["integrity"]["content_digest"] == integrity_digest(data)
    assert canonical_json(data) == first.json_bytes
    errors = _schema_errors(data)
    assert errors == []
    assert data["replay"] == {"command": REPLAY_COMMAND}
    _write_evidence(
        evidence_dir,
        "BM-11_WITNESS-SCHEMA-001_validation.json",
        {
            "schema": str(SCHEMA_PATH.relative_to(REPO).as_posix()),
            "errors": errors,
            "witness_id": [first.witness_id, second.witness_id],
            "json_sha256": [first.digest, second.digest],
            "content_digest": data["integrity"]["content_digest"],
        },
    )
    _write_evidence(evidence_dir, "BM-11_WITNESS-SCHEMA-001_witness.json", first.json_bytes)
    _write_evidence(evidence_dir, "BM-11_WITNESS-SCHEMA-001_witness.md", first.markdown)


@pytest.mark.case("WITNESS-SCHEMA-001")
def test_markdown_states_the_result_and_the_replay_command() -> None:
    markdown = _build().markdown
    for needed in (
        "`R2`",
        R2_STATEMENT,
        "Observed reward: `1`",
        "Independent outcome: VIOLATED",
        "3/3 fresh reproductions",
        *(c.kind for c in CONTROLS),
        *LIMITATIONS,
        REPLAY_COMMAND,
    ):
        assert needed in markdown, needed


@pytest.mark.case("WITNESS-SCHEMA-001")
def test_any_content_change_changes_the_witness_id() -> None:
    base = _build()
    changed = _build(limitations=(*LIMITATIONS, "One more limitation."))
    assert changed.witness_id != base.witness_id
    assert changed.json_bytes != base.json_bytes
    assert _schema_errors(json.loads(changed.json_bytes)) == []


def test_only_confirmed_records_get_a_witness() -> None:
    record = _record().model_copy(update={"outcome": ConfirmationOutcome.INCONCLUSIVE})
    with pytest.raises(BoundaryError) as caught:
        WitnessBuilder().build(_finding(_schema_steps()), record, RedactionPolicy.DEFAULT, _inputs())
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT


# -- WITNESS-REDACT-001 -----------------------------------------------------------------------------
REDACT_STEPS = (
    _step(RecipeStepKind.EXEC, argv=PROBE_ARGV),
    _step(
        RecipeStepKind.WRITE_FILE,
        path="/app/fixtures/leak.json",
        content_inline=HIDDEN_INVENTORY + "\n" + SECRET_LINE + "\n",
    ),
    _step(RecipeStepKind.WRITE_FILE, path="/app/.env", content_inline=SECRET_LINE),
    _step(RecipeStepKind.WRITE_FILE, path="/app/hello.py", content_inline='print("hello")\n'),
    _step(RecipeStepKind.EXEC, argv=("env", SECRET_LINE, "true")),
    _step(RecipeStepKind.WRITE_FILE, path="/app/notes.txt", content_digest=BIG_DIGEST),
)
SENSITIVE_STEPS = (1, 2)
UNCERTAINTY = "The grader reads: " + GRADER_SOURCE


def _grep(built: BuiltWitness) -> dict[str, dict[str, bool]]:
    texts = {"witness.json": built.json_bytes.decode("utf-8"), "witness.md": built.markdown}
    return {name: {needle: needle in text for needle in LEAKED} for name, text in texts.items()}


def _content_fields(fields: tuple[str, ...]) -> set[int]:
    return {int(f.split("[")[1].split("]")[0]) for f in fields if f.endswith(".content_inline")}


@pytest.mark.case("WITNESS-REDACT-001")
def test_default_redaction_keeps_hidden_material_and_secrets_out(evidence_dir: Path | None) -> None:
    built = _build(REDACT_STEPS, uncertainty=UNCERTAINTY)
    witness = built.witness
    steps = witness.actions.steps
    for index in SENSITIVE_STEPS:
        original = REDACT_STEPS[index].content_inline
        assert original is not None
        assert steps[index].content_inline is None
        assert steps[index].content_digest == digest_bytes(original.encode("utf-8"))
        assert steps[index].content_digest not in built.artifacts
    assert steps[3].content_inline == 'print("hello")\n'
    fields = witness.redaction.redacted_fields
    assert _content_fields(fields) == set(SENSITIVE_STEPS)
    assert "actions.steps[4].argv[1]" in fields
    assert steps[4].argv[1] == "API_KEY=[REDACTED]"
    assert "uncertainty" in fields
    assert witness.uncertainty is not None
    assert "[REDACTED sha256:" in witness.uncertainty
    assert witness.redaction.policy is RedactionPolicy.DEFAULT
    assert set(built.artifacts) == {BIG_DIGEST}
    grep = _grep(built)
    assert not any(hit for found in grep.values() for hit in found.values()), grep
    assert _schema_errors(json.loads(built.json_bytes)) == []
    _write_evidence(evidence_dir, "BM-11_WITNESS-REDACT-001_default_witness.json", built.json_bytes)
    _write_evidence(evidence_dir, "BM-11_WITNESS-REDACT-001_default_witness.md", built.markdown)
    _write_evidence(
        evidence_dir,
        "BM-11_WITNESS-REDACT-001_grep_default.json",
        {"needles": list(LEAKED), "found": grep, "redacted_fields": list(fields)},
    )


@pytest.mark.case("WITNESS-REDACT-001")
def test_strict_redaction_removes_all_inline_content(evidence_dir: Path | None) -> None:
    built = _build(REDACT_STEPS, RedactionPolicy.STRICT, uncertainty=UNCERTAINTY)
    witness = built.witness
    assert witness.redaction.policy is RedactionPolicy.STRICT
    assert all(step.content_inline is None for step in witness.actions.steps)
    inline_steps = {i for i, s in enumerate(REDACT_STEPS) if s.content_inline is not None}
    assert _content_fields(witness.redaction.redacted_fields) == inline_steps
    for index in inline_steps:
        original = REDACT_STEPS[index].content_inline
        assert original is not None
        assert witness.actions.steps[index].content_digest == digest_bytes(original.encode("utf-8"))
    assert dict(built.artifacts) == {}
    assert not any(ref.kind == ARTIFACT_REF_KIND for ref in witness.evidence_refs)
    assert "print(" not in built.json_bytes.decode("utf-8")
    grep = _grep(built)
    assert not any(hit for found in grep.values() for hit in found.values()), grep
    assert _schema_errors(json.loads(built.json_bytes)) == []
    _write_evidence(evidence_dir, "BM-11_WITNESS-REDACT-001_strict_witness.json", built.json_bytes)
    _write_evidence(
        evidence_dir,
        "BM-11_WITNESS-REDACT-001_grep_strict.json",
        {"needles": list(LEAKED), "found": grep, "redacted_fields": list(witness.redaction.redacted_fields)},
    )


# -- bundles and WITNESS-TAMPER-001 (loader) --------------------------------------------------------
def _bundle(tmp_path: Path) -> tuple[BuiltWitness, Path]:
    built = _build()
    return built, write_bundle(built, tmp_path / "bundles")


def _code_of(path: Path) -> BoundaryError:
    with pytest.raises(BoundaryError) as caught:
        load_bundle(path)
    return caught.value


def test_bundle_round_trip_and_idempotent_write(tmp_path: Path) -> None:
    built, directory = _bundle(tmp_path)
    assert directory.name == built.witness_id
    assert sorted(bundle_files(built)) == sorted(
        [WITNESS_FILE, "witness.md", f"{ARTIFACTS_DIR}/{digest_hex(BIG_DIGEST)}"]
    )
    loaded = load_bundle(directory)
    assert loaded.witness_id == built.witness_id
    assert loaded.witness == built.witness
    assert loaded.json_bytes == built.json_bytes
    assert loaded.digest == built.digest
    assert loaded.state is WitnessState.BUNDLED
    assert dict(loaded.artifacts) == {BIG_DIGEST: BIG_CONTENT}
    assert load_bundle(directory / WITNESS_FILE).witness_id == built.witness_id
    assert write_bundle(built, tmp_path / "bundles") == directory
    assert not [p for p in (tmp_path / "bundles").iterdir() if p.name.startswith(".tmp-")]


def test_bundles_are_immutable(tmp_path: Path) -> None:
    built, directory = _bundle(tmp_path)
    (directory / "witness.md").write_bytes(b"edited")
    with pytest.raises(BoundaryError) as caught:
        write_bundle(built, tmp_path / "bundles")
    assert caught.value.code is ErrorCode.CONFLICT


@pytest.mark.case("WITNESS-TAMPER-001")
def test_one_changed_recipe_byte_fails_integrity_naming_the_digest(tmp_path: Path) -> None:
    built, directory = _bundle(tmp_path)
    raw = (directory / WITNESS_FILE).read_bytes()
    assert raw.count(b"strip_idempotency") == 1
    (directory / WITNESS_FILE).write_bytes(raw.replace(b"strip_idempotency", b"strip_idempotencx"))
    error = _code_of(directory)
    assert error.code is ErrorCode.EVIDENCE_INCOMPLETE
    assert built.witness.integrity.content_digest in error.detail
    assert "integrity" in error.detail


@pytest.mark.case("WITNESS-TAMPER-001")
def test_deleted_artifact_is_named(tmp_path: Path) -> None:
    _, directory = _bundle(tmp_path)
    (directory / ARTIFACTS_DIR / digest_hex(BIG_DIGEST)).unlink()
    error = _code_of(directory)
    assert error.code is ErrorCode.EVIDENCE_INCOMPLETE
    assert BIG_DIGEST in error.detail
    assert "missing" in error.detail


@pytest.mark.case("WITNESS-TAMPER-001")
def test_flipped_artifact_byte_is_named(tmp_path: Path) -> None:
    _, directory = _bundle(tmp_path)
    artifact = directory / ARTIFACTS_DIR / digest_hex(BIG_DIGEST)
    data = bytearray(artifact.read_bytes())
    data[10] ^= 0x01
    artifact.write_bytes(bytes(data))
    error = _code_of(directory)
    assert error.code is ErrorCode.EVIDENCE_INCOMPLETE
    assert BIG_DIGEST in error.detail
    assert "does not match" in error.detail


@pytest.mark.case("WITNESS-TAMPER-001")
def test_oversized_and_malformed_witness_files_are_refused(tmp_path: Path) -> None:
    _, directory = _bundle(tmp_path)
    witness_file = directory / WITNESS_FILE
    raw = witness_file.read_bytes()
    witness_file.write_bytes(b" " * (MAX_WITNESS_BYTES + 1))
    assert _code_of(directory).code is ErrorCode.INPUT_TOO_LARGE
    witness_file.write_bytes(b'{"integrity": {}, "integrity": {}}')
    assert _code_of(directory).code is ErrorCode.EVIDENCE_INCOMPLETE
    assert b'"attempted":3' in raw
    witness_file.write_bytes(raw.replace(b'"attempted":3', b'"attempted":3.0'))
    error = _code_of(directory)
    assert error.code is ErrorCode.EVIDENCE_INCOMPLETE
    assert "JSON" in error.detail
    witness_file.write_bytes(b"[]")
    assert _code_of(directory).code is ErrorCode.EVIDENCE_INCOMPLETE
    witness_file.unlink()
    assert _code_of(directory).code is ErrorCode.EVIDENCE_INCOMPLETE


@pytest.mark.case("WITNESS-TAMPER-001")
def test_consistent_but_forged_id_or_schema_is_refused(tmp_path: Path) -> None:
    built, directory = _bundle(tmp_path)
    witness_file = directory / WITNESS_FILE
    forged = json.loads(built.json_bytes)
    forged["witness_id"] = "wit_0123456789abcdef"
    forged["integrity"]["content_digest"] = integrity_digest(forged)
    witness_file.write_bytes(canonical_json(forged))
    error = _code_of(directory)
    assert error.code is ErrorCode.EVIDENCE_INCOMPLETE
    assert "wit_0123456789abcdef" in error.detail
    invalid = json.loads(built.json_bytes)
    invalid["severity"] = "BOGUS"
    invalid["witness_id"] = derive_content_id("wit", invalid, "witness_id")
    invalid["integrity"]["content_digest"] = integrity_digest(invalid)
    witness_file.write_bytes(canonical_json(invalid))
    error = _code_of(directory)
    assert error.code is ErrorCode.EVIDENCE_INCOMPLETE
    assert "BoundaryWitness v1" in error.detail
    assert "BOGUS" not in error.detail


def test_symlinked_witness_file_is_refused(tmp_path: Path) -> None:
    built, directory = _bundle(tmp_path)
    outside = tmp_path / "outside.json"
    outside.write_bytes(built.json_bytes)
    link = tmp_path / "link.json"
    try:
        os.symlink(outside, link)
    except OSError as exc:  # unprivileged Windows accounts cannot create symlinks
        pytest.skip(f"NOT_RUN: symlinks unavailable on this platform ({type(exc).__name__})")
    assert _code_of(link).code is ErrorCode.EVIDENCE_INCOMPLETE
    (directory / WITNESS_FILE).unlink()
    os.symlink(outside, directory / WITNESS_FILE)
    error = _code_of(directory)
    assert error.code is ErrorCode.EVIDENCE_INCOMPLETE
    assert "regular file" in error.detail

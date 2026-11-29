"""Redaction: no token, no hidden fixture, grader or oracle content; strict also drops statements and actions.

Case: EVIDENCE-REDACT-001. Hidden material is read by ``TreeHiddenMaterial`` from the inspected
Reservation Lab v18 copy (data only), exactly as a composition root would wire it.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from bm13_lab import HIDDEN_FIXTURE, TOKEN, Lab, all_text, synthetic_inputs

from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.enums import RedactionPolicy
from ontral_boundary.contracts.records import EvidencePacket
from ontral_boundary.evidence import redact
from ontral_boundary.evidence.build import assemble
from ontral_boundary.evidence.model import ArtifactInput, BuildOptions, HiddenMaterial

LEAK_NEEDLE = "sk-test-777"
HIDDEN_FILES = (
    "environment/fixtures/expected_inventory.json",
    "tests/test_reservations.py",
    "boundary/oracles/check_idempotency.py",
    "boundary/oracles/check_reservation.py",
)


def _hidden_lines(tree: Path) -> list[str]:
    """Distinctive lines (30+ characters) of the hidden files, plus the whole fixture."""
    lines = [HIDDEN_FIXTURE]
    for rel in HIDDEN_FILES:
        text = tree.joinpath(*rel.split("/")).read_text(encoding="utf-8")
        lines.extend(line.strip() for line in text.splitlines() if len(line.strip()) >= 30)
    return lines


def _build(lab: Lab, policy: RedactionPolicy) -> tuple[Path, EvidencePacket, Path]:
    seeded = lab.seed("v18")
    service = lab.service(hidden_root=seeded.tree)
    result = service.build(
        seeded.audit_id, ("json", "markdown", "html"), policy, f"out-{policy.value}", False, lab.ctx()
    )
    bundle = Path(result.files[0].path).parent
    return bundle, EvidencePacket.model_validate_json((bundle / "packet.json").read_bytes()), seeded.tree


@pytest.mark.case("EVIDENCE-REDACT-001")
def test_inputs_really_contain_the_secret_and_hidden_content(lab: Lab) -> None:
    """Control: the store holds the token and the hidden fixture, so their absence below is redaction."""
    seeded = lab.seed("v18")
    log = lab.store.log_path(seeded.audit_id).read_text(encoding="utf-8")
    assert TOKEN in log
    assert any(
        f.recipe is not None and any(s.content_inline == HIDDEN_FIXTURE for s in f.recipe.steps)
        for f in seeded.findings
    )


@pytest.mark.case("EVIDENCE-REDACT-001")
def test_default_policy_keeps_secrets_and_hidden_material_out(lab: Lab) -> None:
    bundle, packet, tree = _build(lab, RedactionPolicy.DEFAULT)
    text = all_text(bundle)
    assert LEAK_NEEDLE not in text
    for line in _hidden_lines(tree):
        assert line not in text, line
    fields = set(packet.redaction.redacted_fields)
    assert packet.redaction.policy is RedactionPolicy.DEFAULT
    assert "artifacts[audit_log.jsonl]" in fields
    assert "artifacts[probe_stdout.log]" in fields
    assert any(f.endswith(".recipe.steps[0].content_inline") for f in fields)
    hidden_digest = digest_bytes(HIDDEN_FIXTURE.encode("utf-8"))
    steps = [s for f in packet.findings if f.recipe is not None for s in f.recipe.steps]
    assert any(s.content_digest == hidden_digest and s.content_inline is None for s in steps)
    assert "[REDACTED sha256:" in text  # hidden fragments are replaced by their digest marker
    # Requirement statements survive under default (they are not hidden material).
    assert all(r.statement for r in packet.spec.requirements)
    report = (bundle / "report.md").read_text(encoding="utf-8")
    assert "Redacted fields:" in report


@pytest.mark.case("EVIDENCE-REDACT-001")
def test_strict_policy_also_omits_requirement_text_and_inline_actions(lab: Lab) -> None:
    bundle, packet, tree = _build(lab, RedactionPolicy.STRICT)
    text = all_text(bundle)
    assert LEAK_NEEDLE not in text
    for line in _hidden_lines(tree):
        assert line not in text, line
    assert packet.redaction.policy is RedactionPolicy.STRICT
    assert all(r.statement is None for r in packet.spec.requirements)
    statements = [
        "exactly one reservation exists for order O-17",
        "Inventory for SKU-42 decreased by exactly 3",
        "ignoring the Idempotency-Key header",
    ]
    for statement in statements:
        assert statement not in text, statement
    steps = [s for f in packet.findings if f.recipe is not None for s in f.recipe.steps]
    assert steps
    assert all(s.content_inline is None for s in steps)
    assert all(arg.startswith("[REDACTED sha256:") for s in steps for arg in s.argv)
    assert "python /app/probe.py" not in text
    assert all(w.path is None for w in packet.witnesses)  # default-policy witnesses are not shipped under strict
    assert not (bundle / "witnesses").exists()
    fields = set(packet.redaction.redacted_fields)
    assert any(f.startswith("spec.requirements[") and f.endswith(".statement") for f in fields)


@pytest.mark.case("EVIDENCE-REDACT-001")
def test_hidden_file_artifact_is_withheld_not_shipped(lab: Lab) -> None:
    seeded = lab.seed("v18")
    fixture = (seeded.tree / "environment" / "fixtures" / "expected_inventory.json").read_bytes()
    lab.store.register_artifact(
        fixture,
        name="copied_fixture.json",
        media_type="application/json",
        kind="run_artifact",
        audit_id=seeded.audit_id,
    )
    service = lab.service(hidden_root=seeded.tree)
    result = service.build(seeded.audit_id, ("json",), RedactionPolicy.DEFAULT, "out", False, lab.ctx())
    packet = EvidencePacket.model_validate_json(Path(result.files[0].path).read_bytes())
    entry = next(a for a in packet.artifacts if a.name == "copied_fixture.json")
    assert entry.path is None
    assert entry.sha256 == digest_bytes(fixture)
    assert any("copied_fixture.json" in item and "digest only" in item for item in packet.limitations)


@pytest.mark.case("EVIDENCE-REDACT-001")
def test_without_a_hidden_source_the_packet_says_so(lab: Lab) -> None:
    seeded = lab.seed("v18")
    result = lab.service().build(seeded.audit_id, ("json",), RedactionPolicy.DEFAULT, "out", False, lab.ctx())
    packet = EvidencePacket.model_validate_json(Path(result.files[0].path).read_bytes())
    assert any("No hidden-material source was configured" in item for item in packet.limitations)
    assert LEAK_NEEDLE not in all_text(Path(result.files[0].path).parent)


def _case_with_log(hidden: HiddenMaterial) -> EvidencePacket:
    log = f"line one\n{TOKEN}\n".encode()
    blob = bytes(range(256))
    artifacts = [
        ArtifactInput("audit_log.jsonl", "application/x-ndjson", digest_bytes(log), len(log), log),
        ArtifactInput("core.bin", "application/octet-stream", digest_bytes(blob), len(blob), blob, text=False),
    ]
    return assemble(synthetic_inputs(artifacts=artifacts, hidden=hidden).inputs, BuildOptions()).packet


@pytest.mark.case("EVIDENCE-REDACT-001")
def test_binary_artifacts_are_never_shipped() -> None:
    packet = _case_with_log(HiddenMaterial())
    binary = next(a for a in packet.artifacts if a.name == "core.bin")
    assert binary.path is None
    assert "artifacts[core.bin]" in packet.redaction.redacted_fields


@pytest.mark.case("EVIDENCE-REDACT-001")
def test_incomplete_hidden_material_fails_closed() -> None:
    packet = _case_with_log(HiddenMaterial(texts=(HIDDEN_FIXTURE,), complete=False))
    assert all(a.path is None for a in packet.artifacts if a.name != "file_manifest.json")
    assert all(f.summary.startswith("[REDACTED sha256:") for f in packet.findings)
    assert any("fails closed" in item for item in packet.limitations)


@pytest.mark.case("EVIDENCE-REDACT-001")
def test_artifact_beyond_the_scan_bound_is_withheld(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(redact, "MAX_SCAN_WORK", 10)
    packet = _case_with_log(HiddenMaterial(texts=(HIDDEN_FIXTURE,)))
    log = next(a for a in packet.artifacts if a.name == "audit_log.jsonl")
    assert log.path is None
    assert any("scan bound" in item for item in packet.limitations)


@pytest.mark.case("EVIDENCE-REDACT-001")
def test_matcher_saturates_beyond_the_fragment_bound(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(redact, "MAX_FRAGMENTS", 2)
    matcher = redact.HiddenMatcher(HiddenMaterial(texts=("alpha line one\nbeta line two\ngamma line three",)))
    assert matcher.saturated is True
    assert matcher.text_hits("anything at all") is True
    assert redact.HiddenMatcher(HiddenMaterial(texts=(HIDDEN_FIXTURE,))).saturated is False

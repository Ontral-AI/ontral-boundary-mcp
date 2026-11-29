"""Packet build: concise schema-valid result, determinism and version provenance.

Cases: MCP-TOOL-EVIDENCE-001, EVIDENCE-CANON-001, EVIDENCE-PROVENANCE-001.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import bm13_golden
import jsonschema
import pytest
from bm13_lab import SCHEMAS, Lab, audit_result, fixed_id, lab_v18_properties, synthetic_inputs, synthetic_subject

from ontral_boundary.contracts.canonical import canonical_json, digest_bytes, integrity_digest
from ontral_boundary.contracts.enums import AuditMode, AuditStatus, RedactionPolicy
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import derive_content_id, mint_handle
from ontral_boundary.contracts.records import AuditResult, EvidencePacket, Limits
from ontral_boundary.evidence.build import assemble
from ontral_boundary.evidence.model import BuildOptions, EvidenceInputs
from ontral_boundary.evidence.service import EvidenceService

GOLDEN = Path(__file__).resolve().parent / "golden"
OPTIONS = BuildOptions(producer_version="0.1.0", protocol_version="2026-07-28")


def _schema(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((SCHEMAS / name).read_text(encoding="utf-8"))
    return data


def _validator(name: str) -> jsonschema.protocols.Validator:
    schema = _schema(name)
    cls = jsonschema.validators.validator_for(schema)
    return cls(schema)


@pytest.mark.case("MCP-TOOL-EVIDENCE-001")
def test_build_result_is_concise_schema_valid_and_complete(lab: Lab) -> None:
    seeded = lab.seed("v18")
    service = lab.service()
    result = service.build(
        seeded.audit_id, ("json", "markdown", "html"), RedactionPolicy.DEFAULT, None, False, lab.ctx()
    )
    payload = result.model_dump(mode="json")
    _validator("tools/boundary_evidence.output.schema.json").validate(payload)
    size = len(json.dumps(payload).encode("utf-8"))
    assert size < 4096, size
    assert result.completeness.status == "COMPLETE", result.completeness.missing
    assert result.packet_id.startswith("evp_")
    assert {f.format for f in result.files} == {"json", "markdown", "html"}
    for exported in result.files:
        data = Path(exported.path).read_bytes()
        assert exported.sha256 == digest_bytes(data)
        assert exported.bytes == len(data)
    assert result.resources == (
        f"boundary://evidence/{result.packet_id}",
        f"boundary://evidence/{result.packet_id}/report",
    )
    packet = EvidencePacket.model_validate_json(Path(result.files[0].path).read_bytes())
    assert len([f for f in packet.findings if f.evidence_level.value == "CONFIRMED"]) == 2
    assert len(packet.witnesses) == 2
    assert all(w.path for w in packet.witnesses)
    assert packet.file_manifest is not None
    assert lab.store.packets.get(result.packet_id).packet_id == result.packet_id


@pytest.mark.case("MCP-TOOL-EVIDENCE-001")
def test_packet_validates_against_the_public_schema(lab: Lab) -> None:
    seeded = lab.seed("v18")
    result = lab.service().build(seeded.audit_id, ("json",), RedactionPolicy.DEFAULT, None, False, lab.ctx())
    raw = json.loads(Path(result.files[0].path).read_bytes())
    _validator("evidence_packet.schema.json").validate(raw)


@pytest.mark.case("MCP-TOOL-EVIDENCE-001")
def test_running_audit_is_evidence_incomplete_with_status_next_action(lab: Lab) -> None:
    audit_id = mint_handle("aud")
    done = audit_result(
        audit_id,
        synthetic_subject(),
        status=AuditStatus.COMPLETED,
        mode=AuditMode.STANDARD,
        properties=lab_v18_properties(),
    )
    running = AuditResult(
        audit_id=audit_id,
        status=AuditStatus.RUNNING,
        subject=done.subject,
        profile=done.profile,
        limits=Limits(tested=(), untested=(), may_claim=False, statement="The audit is running."),
        poll_after_ms=2000,
        next_actions=(),
    )
    lab.store.audits.create(running)
    with pytest.raises(BoundaryError) as info:
        lab.service().build(audit_id, ("json",), RedactionPolicy.DEFAULT, None, False, lab.ctx())
    assert info.value.code is ErrorCode.EVIDENCE_INCOMPLETE
    assert [a.tool for a in info.value.next_actions] == ["boundary_status"]


@pytest.mark.case("MCP-TOOL-EVIDENCE-001")
def test_output_dir_outside_roots_is_scope_violation(lab: Lab, tmp_path: Path) -> None:
    seeded = lab.seed("v18")
    outside = tmp_path / "outside"
    with pytest.raises(BoundaryError) as info:
        lab.service().build(seeded.audit_id, ("json",), RedactionPolicy.DEFAULT, str(outside), False, lab.ctx())
    assert info.value.code is ErrorCode.SCOPE_VIOLATION
    assert not outside.exists()


@pytest.mark.case("MCP-TOOL-EVIDENCE-001")
def test_output_dir_inside_root_receives_the_bundle(lab: Lab) -> None:
    seeded = lab.seed("v18")
    result = lab.service().build(seeded.audit_id, ("json",), RedactionPolicy.DEFAULT, "out", False, lab.ctx())
    assert Path(result.files[0].path).parent == (lab.root / "out" / result.packet_id).resolve()


@pytest.mark.case("EVIDENCE-CANON-001")
def test_store_builds_are_byte_identical(lab: Lab) -> None:
    seeded = lab.seed("v18")
    service = lab.service()
    first = service.build(seeded.audit_id, ("json", "markdown"), RedactionPolicy.DEFAULT, None, False, lab.ctx())
    raw_first = Path(first.files[0].path).read_bytes()
    second = lab.service(evidence_dir=lab.base / "evidence-2").build(
        seeded.audit_id, ("json", "markdown"), RedactionPolicy.DEFAULT, None, False, lab.ctx()
    )
    raw_second = Path(second.files[0].path).read_bytes()
    assert raw_first == raw_second
    assert (first.packet_id, first.content_digest) == (second.packet_id, second.content_digest)
    assert Path(first.files[1].path).read_bytes() == Path(second.files[1].path).read_bytes()
    # Rebuilding into the same directory is idempotent.
    again = service.build(seeded.audit_id, ("json", "markdown"), RedactionPolicy.DEFAULT, None, False, lab.ctx())
    assert again.packet_id == first.packet_id


@pytest.mark.case("EVIDENCE-CANON-001")
def test_packet_bytes_are_canonical_and_self_identifying() -> None:
    assembled = assemble(synthetic_inputs().inputs, OPTIONS)
    data = json.loads(assembled.packet_bytes)
    assert canonical_json(data) == assembled.packet_bytes
    assert integrity_digest(data) == assembled.content_digest
    assert derive_content_id("evp", data, "packet_id") == assembled.packet_id


@pytest.mark.case("EVIDENCE-CANON-001")
def test_golden_packet_digest_is_identical_on_every_platform() -> None:
    """The pinned digest was computed once; Linux, macOS and Windows CI jobs must reproduce it."""
    golden = json.loads((GOLDEN / "synthetic_v18_packet.json").read_text(encoding="utf-8"))
    assembled, md, html = bm13_golden.build()
    assert bm13_golden.summary(assembled, md, html) == golden
    assert assembled.packet_bytes == (GOLDEN / "synthetic_v18.packet.json").read_bytes()
    assert md == (GOLDEN / "synthetic_v18.report.md").read_bytes()
    assert html == (GOLDEN / "synthetic_v18.report.html").read_bytes()


@pytest.mark.case("EVIDENCE-CANON-001")
def test_rebuilds_differ_only_when_inputs_differ() -> None:
    base = assemble(synthetic_inputs().inputs, OPTIONS)
    assert assemble(synthetic_inputs().inputs, OPTIONS).packet_bytes == base.packet_bytes
    strict = assemble(
        synthetic_inputs().inputs, BuildOptions(redaction=RedactionPolicy.STRICT, producer_version="0.1.0")
    )
    assert strict.packet_id != base.packet_id
    other = assemble(synthetic_inputs(summary_extra="changed").inputs, OPTIONS)
    assert other.packet_id != base.packet_id


@pytest.mark.case("EVIDENCE-PROVENANCE-001")
def test_deep_model_assisted_packet_carries_full_provenance(lab: Lab) -> None:
    seeded = lab.seed("v18", mode=AuditMode.DEEP, model=True)
    result = lab.service().build(seeded.audit_id, ("json", "markdown"), RedactionPolicy.DEFAULT, None, False, lab.ctx())
    packet = EvidencePacket.model_validate_json(Path(result.files[0].path).read_bytes())
    subject = packet.subject
    assert packet.producer.version == "0.1.0"
    assert packet.producer.protocol_version == "2026-07-28"
    assert subject.adapter == "harbor"
    assert subject.adapter_version
    assert subject.format_version
    assert subject.backend is not None
    assert subject.backend.name == "docker"
    assert subject.backend.version
    assert subject.backend.runtime
    assert subject.image_digests
    assert subject.image_digests[0].digest.startswith("sha256:")
    assert subject.model is not None
    assert (subject.model.provider, subject.model.model_id) == ("fake", "fake-model-1")
    assert subject.model.prompt_digest is not None
    assert subject.seeds == (7,)
    assert subject.spec_id == seeded.spec_id
    assert subject.spec_status.value == "APPROVED"
    assert subject.component_digests == {c: d.digest for c, d in seeded.manifest.components.items()}
    assert packet.audit.mode is AuditMode.DEEP
    consumption = packet.audit.consumption
    assert (consumption.executions, consumption.model_calls, consumption.tokens) == (40, 6, 12000)
    assert consumption.cost_status.value == "UNKNOWN"
    assert packet.audit.budget is not None
    assert packet.audit.budget.max_model_calls == 10
    report = Path(result.files[1].path).read_text(encoding="utf-8")
    for needle in ("fake-model-1", "prompt", "Seeds: 7", "6 model calls", "12000 tokens", "Producer:"):
        assert needle in report, needle


class _BrokenSource:
    def load(self, audit_id: str) -> EvidenceInputs:
        raise RuntimeError("secret detail that must not reach the caller")


@pytest.mark.case("MCP-TOOL-EVIDENCE-001")
def test_unexpected_failures_become_internal_errors_without_detail(lab: Lab) -> None:
    service = EvidenceService(_BrokenSource(), evidence_dir=lab.base / "ev")
    with pytest.raises(BoundaryError) as info:
        service.build(fixed_id("aud", "Z9"), ("json",), RedactionPolicy.DEFAULT, None, False, lab.ctx())
    assert info.value.code is ErrorCode.INTERNAL_ERROR
    assert info.value.correlation_id is not None
    assert "secret detail" not in info.value.message


@pytest.mark.case("EVIDENCE-CANON-001")
def test_rebuild_with_another_format_completes_the_same_bundle(lab: Lab) -> None:
    seeded = lab.seed("v18")
    service = lab.service()
    first = service.build(seeded.audit_id, ("json", "markdown"), RedactionPolicy.DEFAULT, None, False, lab.ctx())
    bundle = Path(first.files[0].path).parent
    packet_bytes = (bundle / "packet.json").read_bytes()
    second = service.build(seeded.audit_id, ("json", "html"), RedactionPolicy.DEFAULT, None, False, lab.ctx())
    assert second.packet_id == first.packet_id
    assert (bundle / "report.html").is_file()
    assert (bundle / "report.md").is_file()
    assert (bundle / "packet.json").read_bytes() == packet_bytes


@pytest.mark.case("EVIDENCE-CANON-001")
def test_a_different_bundle_under_the_same_id_is_a_conflict(lab: Lab) -> None:
    seeded = lab.seed("v18")
    service = lab.service()
    first = service.build(seeded.audit_id, ("json",), RedactionPolicy.DEFAULT, None, False, lab.ctx())
    packet = Path(first.files[0].path)
    packet.write_bytes(packet.read_bytes() + b" ")
    with pytest.raises(BoundaryError) as info:
        service.build(seeded.audit_id, ("json",), RedactionPolicy.DEFAULT, None, False, lab.ctx())
    assert info.value.code is ErrorCode.CONFLICT

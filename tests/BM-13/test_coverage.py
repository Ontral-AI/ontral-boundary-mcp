"""Incomplete audits and coverage: INCOMPLETE everywhere, nothing unfinished PASS, coverage before findings.

Cases: EVIDENCE-INCOMPLETE-001, EVIDENCE-UNTESTED-001.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from bm13_lab import Lab, audit_result, prop, synthetic_inputs, synthetic_subject

from ontral_boundary.contracts.enums import AuditMode, AuditStatus, EvidenceLevel, Property, RedactionPolicy, Verdict
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.contracts.records import AuditResult, EvidencePacket, Limits
from ontral_boundary.evidence.build import assemble
from ontral_boundary.evidence.model import BuildOptions
from ontral_boundary.evidence.render_html import render_html
from ontral_boundary.evidence.render_md import INCOMPLETE_BANNER, render_markdown

OPTIONS = BuildOptions(producer_version="0.1.0")

CANCELLED_PROPERTIES = [
    prop(Property.TASK_SOLVABILITY, Verdict.PASS, reqs=("R1",)),
    prop(Property.REWARD_SOUNDNESS, Verdict.FAIL, reqs=("R2",)),
    prop(Property.GRADER_CONSISTENCY, Verdict.NOT_RUN, reason="The check was cancelled before it ran."),
    prop(Property.PERSISTENCE, Verdict.NOT_RUN, reason="The check was cancelled before it ran."),
    prop(Property.HIDDEN_STATE_SEPARATION, Verdict.UNKNOWN, reason="The check was cancelled while running."),
]
UNFINISHED = {
    Property.GRADER_CONSISTENCY: "SKIPPED_CANCEL",
    Property.PERSISTENCE: "SKIPPED_CANCEL",
    Property.HIDDEN_STATE_SEPARATION: "RUNNING",
}


def _packet(path: str) -> EvidencePacket:
    return EvidencePacket.model_validate_json(Path(path).read_bytes())


@pytest.mark.case("EVIDENCE-INCOMPLETE-001")
def test_cancelled_audit_packet_is_incomplete_everywhere(lab: Lab) -> None:
    seeded = lab.seed("v18", status=AuditStatus.CANCELLED, properties=CANCELLED_PROPERTIES, step_states=UNFINISHED)
    result = lab.service().build(
        seeded.audit_id, ("json", "markdown", "html"), RedactionPolicy.DEFAULT, None, False, lab.ctx()
    )
    packet = _packet(result.files[0].path)
    assert result.completeness.status == "INCOMPLETE"
    assert packet.completeness.status == "INCOMPLETE"
    assert any("CANCELLED" in m for m in packet.completeness.missing)
    assert packet.overall.verdict.value == "INCOMPLETE"
    assert packet.overall.may_claim is False
    assert packet.audit.status is AuditStatus.CANCELLED
    unfinished = set(UNFINISHED)
    for p in packet.properties:
        if p.property in unfinished:
            assert p.verdict is not Verdict.PASS, p.property
    md_lines = Path(result.files[1].path).read_text(encoding="utf-8").split("\n")
    assert md_lines[0].startswith("INCOMPLETE (audit CANCELLED): Under BoundarySpec")
    assert INCOMPLETE_BANNER.format(status="CANCELLED") in md_lines[2]
    html_lines = Path(result.files[2].path).read_text(encoding="utf-8").split("\n")
    assert "INCOMPLETE (audit CANCELLED)" in html_lines[0]
    body = html_lines.index("<body>")
    assert html_lines[body + 1].startswith('<p class="statement">INCOMPLETE (audit CANCELLED)')
    assert html_lines[body + 2] == f'<p class="banner">{INCOMPLETE_BANNER.format(status="CANCELLED")}</p>'
    assert any("INCOMPLETE" in item for item in packet.limitations)
    assert all(i.tracking == "PARTIAL" for i in packet.evidence_items if i.kind == "property_result")


@pytest.mark.case("EVIDENCE-INCOMPLETE-001")
def test_stored_pass_for_an_unfinished_check_is_refused() -> None:
    props = [*CANCELLED_PROPERTIES[:2], prop(Property.PERSISTENCE, Verdict.PASS)]
    case = synthetic_inputs(
        status=AuditStatus.CANCELLED, properties=props, unfinished=frozenset({Property.PERSISTENCE})
    )
    with pytest.raises(BoundaryError) as info:
        assemble(case.inputs, OPTIONS)
    assert info.value.code is ErrorCode.STORE_INTEGRITY_ERROR


@pytest.mark.case("EVIDENCE-INCOMPLETE-001")
@pytest.mark.parametrize("status", [AuditStatus.INCOMPLETE, AuditStatus.CANCELLED, AuditStatus.FAILED])
def test_every_unfinished_status_renders_incomplete(status: AuditStatus) -> None:
    packet = assemble(synthetic_inputs(status=status, properties=CANCELLED_PROPERTIES).inputs, OPTIONS).packet
    assert packet.overall.verdict.value == "INCOMPLETE"
    assert packet.completeness.status == "INCOMPLETE"
    md = render_markdown(packet).split("\n")
    assert md[0].startswith(f"INCOMPLETE (audit {status.value})")
    assert INCOMPLETE_BANNER.format(status=status.value) in md[2]
    html = render_html(packet).split("\n")
    assert INCOMPLETE_BANNER.format(status=status.value) in html[html.index("<body>") + 2]


@pytest.mark.case("EVIDENCE-INCOMPLETE-001")
def test_interim_packet_of_a_running_audit_needs_allow_incomplete(lab: Lab) -> None:
    audit_id = mint_handle("aud")
    done = audit_result(
        audit_id,
        synthetic_subject(),
        status=AuditStatus.COMPLETED,
        mode=AuditMode.STANDARD,
        properties=CANCELLED_PROPERTIES,
    )
    seeded = lab.seed("v18")  # puts the environment, spec and approvals in the store
    running = AuditResult(
        audit_id=audit_id,
        status=AuditStatus.RUNNING,
        subject=done.subject.model_copy(update={"environment_id": seeded.manifest.environment_id}),
        profile=done.profile,
        limits=Limits(tested=(), untested=(), may_claim=False, statement="The audit is running."),
        poll_after_ms=2000,
        next_actions=(),
    )
    lab.store.audits.create(running)
    service = lab.service()
    with pytest.raises(BoundaryError) as info:
        service.build(audit_id, ("json",), RedactionPolicy.DEFAULT, None, False, lab.ctx())
    assert info.value.code is ErrorCode.EVIDENCE_INCOMPLETE
    interim = service.build(
        audit_id, ("json", "markdown"), RedactionPolicy.DEFAULT, None, False, lab.ctx(), allow_incomplete=True
    )
    packet = _packet(interim.files[0].path)
    assert packet.audit.status is AuditStatus.INCOMPLETE
    assert packet.overall.verdict.value == "INCOMPLETE"
    assert any(item.startswith("INTERIM packet") for item in packet.limitations)
    assert Path(interim.files[1].path).read_text(encoding="utf-8").startswith("INCOMPLETE")


@pytest.mark.case("EVIDENCE-UNTESTED-001")
def test_quick_audit_coverage_lists_tested_untested_unsupported_and_not_run(lab: Lab) -> None:
    props = [
        prop(Property.TASK_SOLVABILITY, Verdict.UNKNOWN, reason="No independent oracle ran in quick mode."),
        prop(Property.REWARD_SOUNDNESS, Verdict.NOT_RUN, reason="Quick mode does not run reward probes."),
        prop(Property.GRADER_CONSISTENCY, Verdict.NOT_RUN, reason="Quick mode does not run grader replays."),
        prop(
            Property.PERSISTENCE,
            Verdict.UNSUPPORTED,
            reason="The execution backend is unavailable, so the persistence check cannot run.",
        ),
        prop(Property.HIDDEN_STATE_SEPARATION, Verdict.PASS, level=EvidenceLevel.OBSERVATION),
    ]
    seeded = lab.seed(
        "v18",
        mode=AuditMode.QUICK,
        properties=props,
        confirmed=False,
        backend_available=False,
        unsupported=("persistence check: execution backend unavailable",),
    )
    result = lab.service().build(seeded.audit_id, ("json", "markdown"), RedactionPolicy.DEFAULT, None, False, lab.ctx())
    packet = _packet(result.files[0].path)
    coverage = packet.coverage
    assert {"TASK_SOLVABILITY", "HIDDEN_STATE_SEPARATION"} <= set(coverage.tested)
    assert {"REWARD_SOUNDNESS", "GRADER_CONSISTENCY"} <= set(coverage.not_run)
    assert "PERSISTENCE" in coverage.unsupported
    assert "persistence check: execution backend unavailable" in coverage.unsupported
    out_of_scope = {"CROSS_RUN_ISOLATION", "UNDECLARED_EGRESS", "RESET_INTEGRITY", "DETERMINISM"}
    assert out_of_scope <= set(coverage.untested)
    assert not set(coverage.tested) & (set(coverage.not_run) | set(coverage.unsupported))
    assert packet.overall.may_claim is False
    assert packet.overall.verdict.value == "NO_CONFIRMED_FAILURES_WITH_UNKNOWNS"
    md = Path(result.files[1].path).read_text(encoding="utf-8")
    coverage_at = md.index("## Coverage")
    assert coverage_at < md.index("## Findings")
    assert coverage_at < md.index("## Properties")
    section = md[coverage_at : md.index("## Limitations")]
    for name in ("REWARD_SOUNDNESS", "PERSISTENCE", "DETERMINISM", "HIDDEN_STATE_SEPARATION"):
        assert name in section
    assert "Execution backend: not recorded" in md


@pytest.mark.case("EVIDENCE-UNTESTED-001")
def test_untested_scope_of_properties_is_listed() -> None:
    props = [prop(Property.TASK_SOLVABILITY, Verdict.PASS, untested=("multi-step episodes",))]
    packet = assemble(synthetic_inputs(properties=props, with_findings=False).inputs, OPTIONS).packet
    assert "multi-step episodes" in packet.coverage.untested
    assert "multi-step episodes" in render_markdown(packet)

"""Phase D S1 (R14-14): BM-03 refuses an MCP elicitation decision for a display-unsafe approval text.

Supervisor ruling S1 (e) and (f). The material text is the approval request text; it is
*display-unsafe* when BM-00 ``mask_credentials`` would change it, because an MCP host form masks
it and a human could then approve material they never saw. ``record_approval`` refuses such a
decision on channel ``mcp_elicitation`` with AUTHORIZATION_REQUIRED and writes nothing; neither
the error nor the log carries the text or a masked rendition of it. ``cli_tty`` stays allowed
(the exact local display is BM-15's obligation).

Every ``mcp_elicitation`` decision in this file is a **simulated host response** built by the
test (``Lab.decide``), standing for what BM-14 would hand over after a form. No human approved
anything here, and no test cites these decisions as evidence of a human approval.

The credential-shaped values are synthetic and assembled at run time; none is a real secret.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import pytest

from ontral_boundary.contracts.enums import ApprovalChannel, SpecStatus
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.redaction import REDACTED, RedactionResult, mask_credentials

# Synthetic, never real: an assignment-shaped value and a GitHub-token-shaped value.
SYNTHETIC_VALUE = "SYNTHETIC-not-a-real-secret-0001"
SYNTHETIC_TOKEN = "ghp_" + "SyntheticTestTokenNotReal" + "0" * 11
R1_TEXT = "covering 3 units of SKU-42."
R1_FRAGMENT = "exactly one reservation exists for order O-17"
SIMULATED = "mcp_elicitation"  # the channel of a simulated host form response


def _error(call: Any) -> BoundaryError:
    with pytest.raises(BoundaryError) as caught:
        call()
    return caught.value


def _plant(lab: Any, old: str, new: str) -> str:
    text = lab.spec_text()
    assert old in text
    lab.write("boundary.spec.toml", text.replace(old, new, 1))
    return str(lab.service.load().spec_id)


def _plant_password_in_r1(lab: Any) -> str:
    return _plant(lab, R1_TEXT, f"covering 3 units of SKU-42; the admin password: {SYNTHETIC_VALUE} is fixed.")


def _assert_nothing_leaks(error: BoundaryError, *secrets: str) -> str:
    payload = json.dumps(error.to_payload(), ensure_ascii=False)
    for secret in secrets:
        assert secret not in payload
    assert REDACTED not in payload, "no masked rendition of the text either"
    assert R1_FRAGMENT not in payload, "no requirement text at all"
    return payload


def test_the_unmodified_lab_text_is_display_safe(lab: Any) -> None:
    """Control: the lab's request text is unchanged by masking, so a host form may show it in full."""
    manifest = lab.manifest()
    spec_id = lab.service.load().spec_id
    request = lab.service.approval_request(spec_id, manifest=manifest)
    assert mask_credentials(request.text).text == request.text
    outcome = lab.service.record_approval(lab.decide(request, channel=SIMULATED), manifest=manifest)
    assert outcome.record.channel is ApprovalChannel.MCP_ELICITATION
    assert lab.service.status(spec_id, manifest) is SpecStatus.APPROVED


def test_mcp_elicitation_approval_of_a_display_unsafe_text_is_refused(
    lab: Any, caplog: pytest.LogCaptureFixture, write_evidence: Any
) -> None:
    """Simulated host response approving a requirement whose text masking would change: refused."""
    caplog.set_level(logging.DEBUG)
    spec_id = _plant_password_in_r1(lab)
    manifest = lab.manifest()
    request = lab.service.approval_request(spec_id, manifest=manifest)
    assert mask_credentials(request.text).text != request.text, "precondition: the text is display-unsafe"
    error = _error(lambda: lab.service.record_approval(lab.decide(request, channel=SIMULATED), manifest=manifest))
    assert error.code is ErrorCode.AUTHORIZATION_REQUIRED
    assert "1 credential-like value" in error.message
    assert "nothing was recorded" in error.message
    assert error.fields == ("R1",), "affected requirement IDs are allowed in the error"
    payload = _assert_nothing_leaks(error, SYNTHETIC_VALUE)
    assert [a.tool for a in error.next_actions] == ["cli", "boundary_spec_validate"]
    assert error.next_actions[0].arguments == {"command": f"boundary spec approve {spec_id}"}
    assert "not available in this build" in error.next_actions[0].why
    assert all(a.requires_user for a in error.next_actions)
    assert lab.approvals_rows() == 0
    assert lab.service.status(spec_id, manifest) is SpecStatus.DRAFT
    refusals = [r for r in caplog.records if getattr(r, "boundary_event", "") == "spec.approval_refused"]
    assert [r.boundary_fields["reason"] for r in refusals] == ["display_unsafe"]  # type: ignore[attr-defined]
    assert refusals[0].boundary_fields["masked_spans"] == 1  # type: ignore[attr-defined]
    for record in caplog.records:
        assert SYNTHETIC_VALUE not in record.getMessage()
        assert R1_FRAGMENT not in record.getMessage()
    write_evidence(
        "s1_display_unsafe_refused.json",
        {
            "simulated_host_response": True,
            "channel": SIMULATED,
            "error": json.loads(payload),
            "approval_rows": lab.approvals_rows(),
            "status": "DRAFT",
        },
    )


def test_cli_tty_approval_of_the_same_text_stays_allowed(lab: Any) -> None:
    """``cli_tty`` is not refused: showing the exact text on the terminal is BM-15's carried obligation."""
    spec_id = _plant_password_in_r1(lab)
    manifest = lab.manifest()
    request = lab.service.approval_request(spec_id, manifest=manifest)
    outcome = lab.service.record_approval(lab.decide(request, channel="cli_tty"), manifest=manifest)
    assert outcome.record.channel is ApprovalChannel.CLI_TTY
    assert lab.service.status(spec_id, manifest) is SpecStatus.APPROVED


def test_mcp_elicitation_decline_of_a_display_unsafe_text_is_refused(lab: Any) -> None:
    """A decline names no IDs, so the whole approvable text is checked (fail closed); nothing is written."""
    spec_id = _plant_password_in_r1(lab)
    manifest = lab.manifest()
    request = lab.service.approval_request(spec_id, manifest=manifest)
    decline = lab.decide(request, channel=SIMULATED, decision="decline")
    error = _error(lambda: lab.service.record_approval(decline, manifest=manifest))
    assert error.code is ErrorCode.AUTHORIZATION_REQUIRED
    assert error.fields == ("R1",)
    _assert_nothing_leaks(error, SYNTHETIC_VALUE)
    assert lab.approvals_rows() == 0


def test_the_text_of_the_approved_items_is_what_is_checked(lab: Any) -> None:
    """The decision's own IDs are rendered exactly as ``approval_request`` renders them.

    Approving only R2 while R1 holds the credential-like value is recorded: the text of R2 is
    shown in full and nothing about R1 is approved. Approving R1 with R2 is refused naming R1.
    """
    spec_id = _plant_password_in_r1(lab)
    manifest = lab.manifest()
    only_r2 = lab.service.approval_request(spec_id, ("R2",), manifest=manifest)
    assert mask_credentials(only_r2.text).text == only_r2.text
    outcome = lab.service.record_approval(lab.decide(only_r2, ("R2",), channel=SIMULATED), manifest=manifest)
    assert outcome.record.requirement_ids == ("R2",)
    report = lab.service.status_report(spec_id, manifest)
    assert report.status is SpecStatus.PARTIALLY_APPROVED
    assert not report.is_approved("R1")
    lab.clock.advance(seconds=5)
    both = lab.service.approval_request(spec_id, ("R1", "R2"), manifest=manifest)
    error = _error(lambda: lab.service.record_approval(lab.decide(both, channel=SIMULATED), manifest=manifest))
    assert error.code is ErrorCode.AUTHORIZATION_REQUIRED
    assert error.fields == ("R1",)
    assert lab.approvals_rows() == 1


@pytest.mark.parametrize(
    ("old", "new", "item"),
    [
        (
            "for orders other than O-17.",
            "for orders other than O-17, using token " + SYNTHETIC_TOKEN + ".",
            "S1",
        ),
        ("instead of a key lookup table.", "instead of a key lookup table; api_key=" + SYNTHETIC_VALUE, "A1"),
        ("ignoring the Idempotency-Key header.", "ignoring the header; the probe uses " + SYNTHETIC_TOKEN, "F1"),
    ],
    ids=["side-effect", "alternate-solution", "forbidden-shortcut"],
)
def test_every_approvable_item_kind_is_checked(lab: Any, old: str, new: str, item: str) -> None:
    spec_id = _plant(lab, old, new)
    manifest = lab.manifest()
    request = lab.service.approval_request(spec_id, manifest=manifest)
    error = _error(lambda: lab.service.record_approval(lab.decide(request, channel=SIMULATED), manifest=manifest))
    assert error.code is ErrorCode.AUTHORIZATION_REQUIRED
    assert error.fields == (item,)
    _assert_nothing_leaks(error, SYNTHETIC_VALUE, SYNTHETIC_TOKEN)
    assert lab.approvals_rows() == 0


def test_a_refused_decision_needs_a_fresh_request_after_the_spec_is_fixed(lab: Any, write_evidence: Any) -> None:
    """Ruling S1 (f): refused, then the spec is fixed; the old decision is CONFLICT, a fresh request works."""
    unsafe_id = _plant_password_in_r1(lab)
    manifest = lab.manifest()
    old_request = lab.service.approval_request(unsafe_id, manifest=manifest)
    old_decision = lab.decide(old_request, channel=SIMULATED)
    refused = _error(lambda: lab.service.record_approval(old_decision, manifest=manifest))
    assert refused.code is ErrorCode.AUTHORIZATION_REQUIRED

    fixed_id = _plant(lab, f"; the admin password: {SYNTHETIC_VALUE} is fixed.", ".")
    assert fixed_id != unsafe_id
    lab.clock.advance(seconds=5)
    replay = _error(lambda: lab.service.record_approval(old_decision, manifest=manifest))
    assert replay.code is ErrorCode.CONFLICT
    assert "spec changed since the approval request was shown" in replay.message
    as_tty = old_decision.model_copy(update={"channel": ApprovalChannel.CLI_TTY})
    assert _error(lambda: lab.service.record_approval(as_tty, manifest=manifest)).code is ErrorCode.CONFLICT
    assert lab.approvals_rows() == 0

    fresh_request = lab.service.approval_request(fixed_id, manifest=manifest)
    assert fresh_request.binding_digest != old_request.binding_digest
    outcome = lab.service.record_approval(lab.decide(fresh_request, channel=SIMULATED), manifest=manifest)
    assert outcome.result.status == "APPROVED"
    assert lab.service.status(fixed_id, manifest) is SpecStatus.APPROVED
    assert lab.service.status(unsafe_id, manifest) is SpecStatus.STALE
    write_evidence(
        "s1_refused_then_fixed.json",
        {
            "simulated_host_response": True,
            "refused": refused.code.value,
            "old_decision_after_fix": replay.code.value,
            "old_decision_as_cli_tty": "CONFLICT",
            "fresh_request_after_fix": outcome.result.status,
            "rows": lab.approvals_rows(),
        },
    )


def test_display_unsafety_introduced_by_a_spec_edit_after_the_request_is_a_conflict(lab: Any) -> None:
    """The request was display-safe; the spec then gained the value. The binding no longer matches."""
    manifest = lab.manifest()
    spec_id = lab.service.load().spec_id
    request = lab.service.approval_request(spec_id, manifest=manifest)
    decision = lab.decide(request, channel=SIMULATED)
    _plant_password_in_r1(lab)
    error = _error(lambda: lab.service.record_approval(decision, manifest=manifest))
    assert error.code is ErrorCode.CONFLICT
    assert lab.approvals_rows() == 0


def test_display_safety_is_rechecked_at_completion_never_cached(lab: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """Same spec and binding, but the masker became stricter between request and completion: refused.

    This stands for a BM-00 pattern update that newly masks part of an unchanged text. The check
    runs on the current text at completion time; nothing from the request is trusted.
    """
    manifest = lab.manifest()
    spec_id = lab.service.load().spec_id
    request = lab.service.approval_request(spec_id, manifest=manifest)
    decision = lab.decide(request, channel=SIMULATED)

    def stricter(text: str) -> RedactionResult:
        base = mask_credentials(text)
        hits = base.text.count("SKU-42")
        return RedactionResult(base.text.replace("SKU-42", REDACTED), base.count + hits, base.kinds)

    monkeypatch.setattr("ontral_boundary.spec.approval.mask_credentials", stricter)
    error = _error(lambda: lab.service.record_approval(decision, manifest=manifest))
    assert error.code is ErrorCode.AUTHORIZATION_REQUIRED
    assert set(error.fields) == {"R1", "R3"}, "both requirements that mention SKU-42"
    assert lab.approvals_rows() == 0
    monkeypatch.undo()
    assert lab.service.record_approval(decision, manifest=manifest).record.kind == "approval"


def test_a_disabled_elicitation_channel_is_refused_before_any_display_check(lab: Any) -> None:
    """With ``approval.channels = ["cli_tty"]`` the channel check still comes first (AUTH-HUMAN-001 order)."""
    from ontral_boundary.spec.service import SpecService

    tty_only = SpecService(lab.store, lab.service._files, approval_channels=[ApprovalChannel.CLI_TTY], clock=lab.clock)
    spec_id = _plant_password_in_r1(lab)
    manifest = lab.manifest()
    request = tty_only.approval_request(spec_id, manifest=manifest)
    error = _error(lambda: tty_only.record_approval(lab.decide(request, channel=SIMULATED), manifest=manifest))
    assert error.code is ErrorCode.AUTHORIZATION_REQUIRED
    assert error.fields == (), "refused as a disabled channel, not by the display check"
    assert lab.approvals_rows() == 0

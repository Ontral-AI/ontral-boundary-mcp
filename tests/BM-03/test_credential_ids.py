"""Phase D A3 and A7: credential-shaped IDs and display-unsafe text on BM-03's outward surfaces.

A3 (R-S1-1, R-S1-2): requirement and clause IDs are repository text, and the ID grammar admits an
AWS-access-key-ID-shaped requirement ID and a GitHub-token-shaped clause ID. Their identity is
unchanged (binding, records and lookups use them exactly), but no error field, error detail, log
event or listed ID in a status or validation result carries one raw: such an ID is counted, never
listed, and free text is masked before any clip.

A7: ``status()``/``status_report()`` never count an ``mcp_elicitation`` approval for an item whose
current rendered text is display-unsafe, however the record was written. The records below are
planted MAC-valid through BM-02's public ``Store.approvals.put`` with the test key. The
``mcp_elicitation`` decisions are **simulated host responses** built by the test; no human approved
anything here. Adapted from R's probe ``_ops/logs/SEC-D/R/probes/early_cf17faf/``.

Every credential-shaped value is synthetic, assembled at run time, and is not a real secret.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import pytest

from ontral_boundary.contracts.enums import ApprovalChannel, SpecStatus
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.redaction import REDACTED
from ontral_boundary.spec.approval import record_id_for
from ontral_boundary.spec.parse import parse_spec_bytes

AWS_ID = "AKIA" + "SYNTHETICTEST000"  # a SpecRequirementId
GH_ID = "ghp_" + "SyntheticClauseIdNotReal" + "0" * 12  # a ClauseId
SYNTHETIC_VALUE = "SYNTHETIC-not-a-real-secret-0002"
R1_TEXT = "covering 3 units of SKU-42."
SIMULATED = "mcp_elicitation"  # a simulated host form response
NOT_LISTED = "1 credential-like ID(s) not listed"


def _error(call: Any) -> BoundaryError:
    with pytest.raises(BoundaryError) as caught:
        call()
    return caught.value


def _rename(lab: Any, old_id: str, new_id: str) -> str:
    text = lab.spec_text()
    assert f'id = "{old_id}"' in text
    lab.write("boundary.spec.toml", text.replace(f'id = "{old_id}"', f'id = "{new_id}"', 1))
    return str(lab.service.load().spec_id)


def _plant_value_in_r1(lab: Any) -> str:
    text = lab.spec_text()
    lab.write("boundary.spec.toml", text.replace(R1_TEXT, f"covering 3 units of SKU-42; token: {SYNTHETIC_VALUE}.", 1))
    return str(lab.service.load().spec_id)


def _outward(lab: Any, spec_id: str) -> str:
    """Everything a status or validation caller can render, joined (R's blob, plus the reason)."""
    manifest = lab.manifest()
    report = lab.service.status_report(spec_id, manifest)
    validated = lab.service.validate(lab.service.load(), manifest)
    return "\n".join(
        [
            repr(report),
            report.scoped_statement(),
            report.reason,
            json.dumps([a.model_dump(mode="json") for a in report.next_actions]),
            validated.model_dump_json(),
        ]
    )


def _assert_absent(secret: str, *texts: str) -> None:
    for text in texts:
        assert secret not in text


# --------------------------------------------------------------------------------------------- A3
@pytest.mark.parametrize(("old", "new"), [("R1", AWS_ID), ("S1", GH_ID)], ids=["requirement-aws", "clause-github"])
def test_a_credential_shaped_id_never_reaches_an_error_or_a_log_raw(
    lab: Any, caplog: pytest.LogCaptureFixture, old: str, new: str
) -> None:
    caplog.set_level(logging.DEBUG)
    spec_id = _rename(lab, old, new)
    manifest = lab.manifest()
    request = lab.service.approval_request(spec_id, manifest=manifest)
    assert new in request.requirement_ids, "identity is unchanged: the request a human reviews names it exactly"

    refused = _error(lambda: lab.service.record_approval(lab.decide(request, channel=SIMULATED), manifest=manifest))
    assert refused.code is ErrorCode.AUTHORIZATION_REQUIRED
    assert NOT_LISTED in refused.message, "counted"
    assert new not in refused.fields, "never listed"

    outcome = lab.service.record_approval(lab.decide(request, channel="cli_tty"), manifest=manifest)
    assert new in outcome.record.requirement_ids, "the stored record keeps the exact ID"
    assert new not in outcome.result.approved_requirements
    lab.clock.advance(seconds=5)
    lab.service.record_approval(lab.decide(request, channel="cli_tty", decision="decline"), manifest=manifest)

    events = {getattr(r, "boundary_event", "") for r in caplog.records}
    assert {"spec.approval_requested", "spec.approved", "spec.declined", "spec.approval_refused"} <= events
    approved = [r for r in caplog.records if getattr(r, "boundary_event", "") == "spec.approved"]
    assert REDACTED in approved[0].boundary_fields["requirement_ids"]  # type: ignore[attr-defined]
    _assert_absent(
        new,
        json.dumps(refused.to_payload()),
        repr(outcome),
        outcome.result.model_dump_json(),
        *(r.getMessage() for r in caplog.records),
    )


def test_credential_shaped_unknown_and_duplicate_ids_are_counted_not_listed(lab: Any) -> None:
    manifest = lab.manifest()
    spec_id = lab.service.load().spec_id
    unknown = _error(lambda: lab.service.approval_request(spec_id, ["R1", GH_ID], manifest=manifest))
    assert unknown.code is ErrorCode.INVALID_ARGUMENT
    assert unknown.fields == ()
    assert NOT_LISTED in unknown.message
    request = lab.service.approval_request(spec_id, manifest=manifest)
    decision = lab.decide(request, ("R1", AWS_ID))
    unknown_in_decision = _error(lambda: lab.service.record_approval(decision, manifest=manifest))
    assert unknown_in_decision.code is ErrorCode.INVALID_ARGUMENT
    assert unknown_in_decision.fields == ()
    renamed_id = _rename(lab, "R1", AWS_ID)
    renamed = lab.service.approval_request(renamed_id, manifest=manifest)
    duplicate = _error(lambda: lab.service.record_approval(lab.decide(renamed, (AWS_ID, AWS_ID)), manifest=manifest))
    assert duplicate.code is ErrorCode.INVALID_ARGUMENT
    assert "duplicate" in duplicate.message
    assert duplicate.fields == ()
    assert NOT_LISTED in duplicate.message
    for error in (unknown, unknown_in_decision, duplicate):
        _assert_absent(GH_ID, json.dumps(error.to_payload()))
        _assert_absent(AWS_ID, json.dumps(error.to_payload()))
    assert lab.approvals_rows() == 0


def test_a_refused_channel_event_masks_a_credential_shaped_spec_id(lab: Any, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    error = _error(lambda: lab.service.record_approval({"spec_id": GH_ID, "channel": "model"}, manifest=lab.manifest()))
    assert error.code is ErrorCode.AUTHORIZATION_REQUIRED
    _assert_absent(GH_ID, *(r.getMessage() for r in caplog.records))


def test_validation_and_parse_messages_mask_credential_shaped_ids(lab: Any) -> None:
    text = lab.spec_text()
    duplicated = text.replace('id = "R3"', f'id = "{AWS_ID}"', 1).replace('id = "R2"', f'id = "{AWS_ID}"', 1)
    duplicate = _error(lambda: parse_spec_bytes(duplicated.encode("utf-8")))
    assert duplicate.code is ErrorCode.INVALID_SPEC
    _assert_absent(AWS_ID, json.dumps(duplicate.to_payload()))

    no_oracle = text.replace('id = "R1"', f'id = "{AWS_ID}"', 1).replace(
        'oracle = { type = "api_postcondition", path = "boundary/oracles/check_reservation.py", timeout_s = 60 }\n',
        "",
        1,
    )
    lab.write("boundary.spec.toml", no_oracle)
    result = lab.service.validate(lab.service.load(), lab.manifest())
    assert any(i.code == "ORACLE-MISSING" and REDACTED in i.message for i in result.issues)
    assert [i.code for i in result.issues].count("IDS-NOT-LISTED") == 1
    assert {c.requirement_id for c in result.oracle_coverage} == {"R2", "R3"}, "the credential-like ID is left out"
    _assert_absent(AWS_ID, result.model_dump_json())

    service_name = "ghp_" + "SyntheticServiceNotReal0" + "0" * 12
    destination = text.replace("allowed_destinations = []", f'allowed_destinations = ["service:{service_name}:8080"]')
    lab.write("boundary.spec.toml", destination.replace('egress = "deny"', 'egress = "declared"'))
    result = lab.service.validate(lab.service.load(), lab.manifest())
    assert any(i.code == "NET-DEST-UNKNOWN" for i in result.issues)
    _assert_absent(service_name, result.model_dump_json())


# --------------------------------------------------------------------------------------------- A7
def _plant_record(lab: Any, spec_id: str, channel: str, approved: tuple[str, ...] | None = None) -> None:
    """A MAC-valid approval written through the public store API, as a buggy or old surface could."""
    manifest = lab.manifest()
    request = lab.service.approval_request(spec_id, manifest=manifest)
    decision = lab.decide(request, approved, channel=channel)
    lab.store.approvals.put(decision, record_id=record_id_for("apr", decision))


@pytest.mark.parametrize("unsafe", ["statement", "id"])
def test_a7_a_planted_mcp_approval_of_display_unsafe_text_is_not_counted(lab: Any, unsafe: str) -> None:
    spec_id = _plant_value_in_r1(lab) if unsafe == "statement" else _rename(lab, "R1", AWS_ID)
    affected = "R1" if unsafe == "statement" else AWS_ID
    _plant_record(lab, spec_id, SIMULATED)
    assert lab.approvals_rows() == 1, "precondition: the MAC-valid record is in the store"
    manifest = lab.manifest()
    report = lab.service.status_report(spec_id, manifest)
    assert not report.is_approved(affected)
    assert report.status is SpecStatus.PARTIALLY_APPROVED, "every other item is still approved"
    assert report.display_discounted == 1
    assert report.next_actions[0].tool == "cli"
    assert report.next_actions[0].arguments == {"command": f"boundary spec approve {spec_id}"}
    assert "1 item(s) approved through an MCP form are not counted" in report.reason
    validated = lab.service.validate(lab.service.load(), manifest)
    warnings = [i for i in validated.issues if i.code == "APPROVAL-DISPLAY-UNSAFE"]
    assert len(warnings) == 1
    assert warnings[0].message.startswith("1 item(s)")
    assert validated.approval is not None
    assert affected not in validated.approval.approved_requirements
    blob = _outward(lab, spec_id)
    _assert_absent(SYNTHETIC_VALUE, blob)
    _assert_absent(AWS_ID, blob)


def test_a7_control_a_cli_tty_record_of_the_same_text_counts(lab: Any) -> None:
    spec_id = _plant_value_in_r1(lab)
    _plant_record(lab, spec_id, "cli_tty")
    report = lab.service.status_report(spec_id, lab.manifest())
    assert report.is_approved("R1")
    assert report.status is SpecStatus.APPROVED
    assert report.display_discounted == 0


def test_a7_control_an_mcp_record_of_display_safe_text_counts(lab: Any) -> None:
    spec_id = lab.service.load().spec_id
    _plant_record(lab, spec_id, SIMULATED)
    report = lab.service.status_report(spec_id, lab.manifest())
    assert report.status is SpecStatus.APPROVED
    assert report.display_discounted == 0
    assert all(
        i.code != "APPROVAL-DISPLAY-UNSAFE" for i in lab.service.validate(lab.service.load(), lab.manifest()).issues
    )


def test_a7_an_mcp_record_for_safe_items_only_still_counts(lab: Any) -> None:
    spec_id = _plant_value_in_r1(lab)
    _plant_record(lab, spec_id, SIMULATED, ("R2", "R3"))
    report = lab.service.status_report(spec_id, lab.manifest())
    assert report.is_approved("R2")
    assert report.is_approved("R3")
    assert report.display_discounted == 0, "R1 was never approved through the form, so nothing was discounted"
    assert report.items[0].state == "UNAPPROVED"
    assert report.approval is not None
    assert report.approval.channel is ApprovalChannel.MCP_ELICITATION

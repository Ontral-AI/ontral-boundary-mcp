"""``DiffService`` behaviour around the cases: errors, cancellation, logs, sources, budgets, next actions."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from typing import Any

import pytest
from bm12_lab import AUDIT_V18, AUDIT_V19, Lab, decisions, schema
from jsonschema import Draft202012Validator

from ontral_boundary.contracts.engine import CallContext, CancelToken, DiffBaseRef, DiffRequest
from ontral_boundary.contracts.enums import AuditMode, CheckFamily
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import Budget
from ontral_boundary.diff.service import DiffService, sources_for
from ontral_boundary.diff.sources import (
    PacketFile,
    SourceLimits,
    StoreAudit,
    StoreEnvironment,
    TargetPath,
)

AUDIT_INPUT = Draft202012Validator(schema("tools/boundary_audit.input.schema.json"))


def _stored_v18(lab: Lab, *, audit_id: str = AUDIT_V18, mode: AuditMode = AuditMode.STANDARD) -> str:
    tree = lab.copy("lab-v18", f"v18-{audit_id[-2:]}")
    packet, artifacts = lab.packet(tree, audit_id=audit_id, mode=mode)
    lab.store_packet(packet, artifacts)
    return packet.subject.environment_id


def _code(fn: Callable[[], Any]) -> ErrorCode:
    with pytest.raises(BoundaryError) as caught:
        fn()
    return caught.value.code


# ------------------------------------------------------------------------------ errors
def test_a_target_outside_the_approved_roots_is_a_scope_violation(lab: Lab) -> None:
    _stored_v18(lab)
    assert _code(lambda: lab.service().diff(StoreAudit(AUDIT_V18), TargetPath("../outside"), lab.ctx())) is (
        ErrorCode.SCOPE_VIOLATION
    )
    assert lab.store.diffs.count() == 0


def test_unknown_and_malformed_ids(lab: Lab) -> None:
    lab.copy("lab-v19", "v19")
    service = lab.service()
    ctx = lab.ctx()
    assert _code(lambda: service.diff(StoreAudit("aud_01JD7N5W0000000000000000ZZ"), TargetPath("v19"), ctx)) is (
        ErrorCode.NOT_FOUND
    )
    assert _code(lambda: service.diff(StoreEnvironment("env_0000000000000000"), TargetPath("v19"), ctx)) is (
        ErrorCode.NOT_FOUND
    )
    assert _code(lambda: service.diff(StoreEnvironment("not-an-id"), TargetPath("v19"), ctx)) is (
        ErrorCode.INVALID_ARGUMENT
    )
    assert _code(lambda: service.diff(StoreAudit("aud_x"), TargetPath("v19"), ctx)) is ErrorCode.INVALID_ARGUMENT


def test_invalid_source_combinations(lab: Lab) -> None:
    _stored_v18(lab)
    lab.copy("lab-v19", "v19")
    service = lab.service()
    ctx = lab.ctx()
    assert _code(lambda: service.diff(TargetPath("v19"), TargetPath("v19"), ctx)) is ErrorCode.INVALID_ARGUMENT
    assert _code(lambda: service.diff(StoreAudit(AUDIT_V18), StoreAudit(AUDIT_V18), ctx)) is ErrorCode.INVALID_ARGUMENT
    assert (
        _code(lambda: DiffService().diff(StoreAudit(AUDIT_V18), TargetPath("v19"), ctx)) is ErrorCode.INVALID_ARGUMENT
    )
    no_target = DiffRequest(base=DiffBaseRef(audit_id=AUDIT_V18))
    assert _code(lambda: sources_for(no_target)) is ErrorCode.INVALID_ARGUMENT


def test_a_cancelled_call_decides_nothing(lab: Lab) -> None:
    _stored_v18(lab)
    lab.copy("lab-v19", "v19")
    token = CancelToken()
    token.cancel("user")
    assert _code(lambda: lab.service().diff(StoreAudit(AUDIT_V18), TargetPath("v19"), lab.ctx(cancel=token))) is (
        ErrorCode.AUDIT_CANCELLED
    )
    assert lab.store.diffs.count() == 0


class _ExplodingReader:
    def is_file(self, path: str, ctx: CallContext) -> bool:
        raise RuntimeError("SYNTHETIC unexpected failure with a path /secret/ghp_SYNTHETIC0000000000000000000000000007")

    def read(self, path: str, ctx: CallContext, *, max_bytes: int) -> bytes:  # pragma: no cover - never reached
        raise AssertionError

    def read_beside(self, path: str, relative: str, ctx: CallContext, *, max_bytes: int) -> bytes | None:
        raise AssertionError  # pragma: no cover - never reached


def test_unexpected_failures_become_internal_error_without_their_text(
    lab: Lab, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="ontral_boundary.diff")
    with pytest.raises(BoundaryError) as caught:
        DiffService(reader=_ExplodingReader()).diff(TargetPath("a.json"), TargetPath("b.json"), lab.ctx())
    error = caught.value
    assert error.code is ErrorCode.INTERNAL_ERROR
    assert error.correlation_id is not None
    payload = json.dumps(error.to_payload())
    assert "SYNTHETIC" not in payload
    assert "ghp_" not in payload
    failed = [r for r in caplog.records if getattr(r, "boundary_event", "") == "diff.failed"]
    assert len(failed) == 1
    fields = failed[0].boundary_fields  # type: ignore[attr-defined]
    assert fields == {"code": "INTERNAL_ERROR", "correlation_id": error.correlation_id, "exception": "RuntimeError"}


# ------------------------------------------------------------------------------ logs
def test_diff_computed_logs_counts_and_the_estimate_but_no_paths(lab: Lab, caplog: pytest.LogCaptureFixture) -> None:
    _stored_v18(lab)
    lab.copy("lab-v19", "v19")
    caplog.set_level(logging.DEBUG, logger="ontral_boundary.diff")
    budgets = {AuditMode.STANDARD: Budget(max_executions=40)}
    outcome = lab.service().run(StoreAudit(AUDIT_V18), TargetPath("v19"), lab.ctx(budgets=budgets))
    events = [r for r in caplog.records if r.name == "ontral_boundary.diff"]
    computed = [r for r in events if getattr(r, "boundary_event", "") == "diff.computed"]
    assert len(computed) == 1
    assert computed[0].levelno == logging.INFO
    fields = computed[0].boundary_fields  # type: ignore[attr-defined]
    assert fields["diff_id"] == outcome.record.diff_id
    assert (fields["reuse"], fields["rerun"], fields["invalid"], fields["unknown"]) == (4, 0, 9, 0)
    assert fields["estimated_executions"] == 40
    assert fields["checks"] == 9
    assert fields["changed"] == len(outcome.record.changed)
    text = " ".join(r.getMessage() for r in events)
    for change in outcome.record.changed:
        assert change.path not in text
    assert json.loads(computed[0].getMessage())["module"] == "BM-12"


# ------------------------------------------------------------------------------ sources
def test_an_environment_id_base_uses_its_stored_packets(lab: Lab) -> None:
    env = _stored_v18(lab)
    lab.copy("lab-v19", "v19")
    by_env = lab.service().diff(StoreEnvironment(env), TargetPath("v19"), lab.ctx())
    by_audit = lab.service().diff(StoreAudit(AUDIT_V18), TargetPath("v19"), lab.ctx())
    assert decisions(by_env) == decisions(by_audit)


def test_a_base_without_stored_evidence_decides_nothing_and_says_so(lab: Lab) -> None:
    manifest, _ = lab.inspect(lab.copy("lab-v18", "v18"))
    lab.copy("lab-v19", "v19")
    outcome = lab.service().run(StoreEnvironment(manifest.environment_id), TargetPath("v19"), lab.ctx())
    assert outcome.result.evidence == ()
    assert outcome.result.rerun_plan.checks == ()
    assert any("no evidence packet is stored" in item for item in outcome.record.limitations)


def test_the_bounded_packet_scan_makes_every_item_unknown_when_it_hits_its_bound(lab: Lab) -> None:
    """A5: when the environment has more packets than the bound, the evidence may be incomplete."""
    env = _stored_v18(lab)
    tree = lab.root / "v18-V8"
    packet, artifacts = lab.packet(tree, audit_id=AUDIT_V19)  # a second packet for the same environment
    lab.store_packet(packet, artifacts)
    lab.copy("lab-v18", "same")
    service = DiffService(lab.store, limits=SourceLimits(max_env_packets=1))
    outcome = service.run(StoreEnvironment(env), TargetPath("same"), lab.ctx())
    assert set(decisions(outcome.result).values()) == {"UNKNOWN"}
    assert all("base evidence may be incomplete" in d.reason for d in outcome.result.evidence)
    assert any("bounded scan used the oldest 1" in item for item in outcome.record.limitations)
    unbounded = lab.service().diff(StoreEnvironment(env), TargetPath("same"), lab.ctx())
    assert set(decisions(unbounded).values()) == {"REUSE"}  # control: within the bound, same inputs reuse


def test_a_store_with_too_many_packets_refuses_an_environment_scan(lab: Lab) -> None:
    env = _stored_v18(lab)
    lab.copy("lab-v19", "v19")
    service = DiffService(lab.store, limits=SourceLimits(max_store_packets=0))
    assert _code(lambda: service.diff(StoreEnvironment(env), TargetPath("v19"), lab.ctx())) is ErrorCode.INPUT_TOO_LARGE


# ------------------------------------------------------------------------------ plans and next actions
def test_budgets_come_from_the_authority_or_injection_only(lab: Lab) -> None:
    _stored_v18(lab)
    lab.copy("lab-v19", "v19")
    configured = {AuditMode.STANDARD: Budget(max_executions=40)}
    from_ctx = lab.service().run(StoreAudit(AUDIT_V18), TargetPath("v19"), lab.ctx(budgets=configured))
    assert from_ctx.result.rerun_plan.estimated_executions == 40
    injected = lab.service(budgets={AuditMode.STANDARD: Budget(max_executions=12)})
    assert (
        injected.diff(
            StoreAudit(AUDIT_V18), TargetPath("v19"), lab.ctx(budgets=configured)
        ).rerun_plan.estimated_executions
        == 12
    )
    none = lab.service().run(StoreAudit(AUDIT_V18), TargetPath("v19"), lab.ctx())
    assert none.result.rerun_plan.estimated_executions == 0
    assert any("NOT ESTIMATED" in item for item in none.record.limitations)
    audit = next(a for a in none.result.next_actions if a.tool == "boundary_audit")
    assert "0, which means NOT ESTIMATED because no mode budget is configured" in audit.why


def test_the_audit_next_action_is_a_valid_boundary_audit_request_in_the_base_mode(lab: Lab) -> None:
    _stored_v18(lab, mode=AuditMode.QUICK)
    lab.copy("lab-v19", "v19")
    result = lab.service().diff(StoreAudit(AUDIT_V18), TargetPath("v19"), lab.ctx())
    audit = next(a for a in result.next_actions if a.tool == "boundary_audit")
    assert audit.requires_user is False
    assert audit.arguments is not None
    request = {k: list(v) if isinstance(v, tuple) else v for k, v in audit.arguments.items()}
    assert request["mode"] == "quick"
    assert request["checks"] == [c.value for c in result.rerun_plan.checks]
    assert not list(AUDIT_INPUT.iter_errors(request))
    assert len(result.next_actions) <= 5


def test_a_spec_change_asks_for_validation_and_human_approval(lab: Lab) -> None:
    v18 = lab.copy("lab-v18", "v18")
    edited = lab.copy("lab-v18", "v18-spec")
    lab.overlay(edited, "class-edits/SPEC")
    a = lab.write_bundle("a", *lab.packet(v18))
    b = lab.write_bundle("b", *lab.packet(edited, audit_id=AUDIT_V19))
    outcome = DiffService().run(PacketFile(a), PacketFile(b), lab.ctx())
    tools = [a.tool for a in outcome.result.next_actions]
    assert "boundary_spec_validate" in tools
    approve = next(a for a in outcome.result.next_actions if a.tool == "boundary_spec_approve")
    assert approve.requires_user is True
    assert any("new spec_id needs approval" in item for item in outcome.record.limitations)
    assert CheckFamily.PERSISTENCE in outcome.result.rerun_plan.checks  # SPEC determines isolation evidence

"""Requester consent for deep mode (``contracts.consent``, BM-00 correction 3b).

These tests pin the frozen contract BM-08, BM-14, BM-15 and BM-16 implement: what a consent binds
to, its lifetime, who may give it, and that every failure (missing, declined, cancelled, invalid,
stale, consumed, mismatched, unsupported) refuses with AUTHORIZATION_REQUIRED or records nothing.
"""

from __future__ import annotations

import inspect
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePath, PurePosixPath
from typing import Any

import pytest
from pydantic import ValidationError

from ontral_boundary.contracts.consent import (
    DEEP_CONSENT_METHODS,
    DEEP_CONSENT_REQUEST_TTL_S,
    DEEP_CONSENT_UNSUPPORTED,
    DEEP_CONSENT_USE_TTL_S,
    DEEP_CONSENT_VERSION,
    DeepConsent,
    DeepConsentAPI,
    DeepConsentLedger,
    DeepConsentRecord,
    DeepConsentRequest,
    DeepConsentResult,
    DeepConsentSubject,
    check_deep_consent,
    consent_api,
    deep_consent_binding_digest,
    deep_consent_channels,
    deep_consent_refusal,
    deep_consent_request_for,
    deep_consent_required,
    deep_consent_subject,
    deep_consent_text,
    is_deep_consent_refusal,
    record_deep_consent,
)
from ontral_boundary.contracts.engine import (
    ENGINE_METHODS,
    AuditRequest,
    AuthorityConfig,
    CallContext,
    ClientInfo,
    EngineAPI,
    Principal,
    parse_tool_arguments,
)
from ontral_boundary.contracts.enums import ApprovalChannel, AuditMode, CheckFamily, SpecStatus, Surface
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.fakes import FakeEngine, InMemoryDeepConsentLedger
from ontral_boundary.contracts.records import Budget
from ontral_boundary.contracts.redaction import mask_credentials

EXAMPLE = Path(__file__).resolve().parent / "examples" / "records" / "deep_consent.json"
ISSUED = datetime(2026, 11, 27, 12, 0, tzinfo=UTC)
DECIDED = ISSUED + timedelta(seconds=30)
ALICE = Principal(kind="remote", subject="alice", issuer="https://issuer.test/realms/a")
BOB = Principal(kind="remote", subject="bob", issuer="https://issuer.test/realms/a")
ALICE_OTHER_ISSUER = Principal(kind="remote", subject="alice", issuer="https://other-issuer.test")
OPERATOR = Principal(kind="local", subject="operator")
ELICIT = ApprovalChannel.MCP_ELICITATION
TTY = ApprovalChannel.CLI_TTY
BUDGET = Budget(wall_time_s=5400, max_executions=80, max_model_calls=300, max_tokens=2_000_000, max_cost_usd="5.00")
REQUEST = AuditRequest(environment_id="env_3f9c0a11b2c4d5e6", spec_id="spec_8a1d22c3b4e5f607", mode=AuditMode.DEEP)


class _Roots:
    def __init__(self, *roots: str) -> None:
        self._roots = tuple(PurePosixPath(r) for r in roots)

    @property
    def roots(self) -> tuple[PurePath, ...]:
        return self._roots


def _ctx(
    principal: Principal = ALICE,
    *,
    consent: str = "per_audit",
    channels: tuple[ApprovalChannel, ...] = (ELICIT, TTY),
    roots: tuple[str, ...] = ("/srv/alice",),
    surface: Surface = Surface.MCP,
    client: ClientInfo | None = None,
) -> CallContext:
    authority = AuthorityConfig(
        model_audit_enabled=True,
        model_provider="fake",
        model_consent=consent,  # type: ignore[arg-type]
        approval_channels=channels,
    )
    return CallContext(principal=principal, roots=_Roots(*roots), authority=authority, surface=surface, client=client)


def _subject(ctx: CallContext, **overrides: Any) -> DeepConsentSubject:
    values: dict[str, Any] = {
        "spec_status": SpecStatus.APPROVED,
        "boundary_version": "0.1.0",
        "checks": (CheckFamily.SOLVABILITY, CheckFamily.REWARD_INTEGRITY),
        "provider": "fake",
        "model_id": "model-1",
        "model_parameters": {"max_output_tokens": 4096},
        "budget": BUDGET,
        "channel": ELICIT if ctx.principal.kind == "remote" else TTY,
    }
    values.update(overrides)
    req = values.pop("req", REQUEST)
    return deep_consent_subject(req, ctx, **values)


def _granted(
    ctx: CallContext,
    subject: DeepConsentSubject | None = None,
    *,
    decision: str = "consent",
    record_id: str = "dcr_1",
) -> DeepConsentRecord:
    subject = subject or _subject(ctx)
    request = deep_consent_request_for(subject, ISSUED)
    consent = DeepConsent(
        binding_digest=request.binding_digest,
        decision=decision,  # type: ignore[arg-type]
        channel=subject.channel,
        principal=ctx.principal,
        decided_at=DECIDED,
    )
    return record_deep_consent(request, consent, ctx, now=DECIDED, record_id=record_id)


def _forged(record: DeepConsentRecord, **changes: Any) -> DeepConsentRecord:
    """A record that bypassed validation (a corrupted or hand-written store row)."""
    data = dict(record)
    data.update(changes)
    return DeepConsentRecord.model_construct(**data)


# --------------------------------------------------------------------------------------------
# Rule 1: who must consent (a local operator waiver never substitutes for a remote requester)
# --------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("principal", "consent", "required"),
    [(OPERATOR, "per_audit", True), (OPERATOR, "waived", False), (ALICE, "per_audit", True), (ALICE, "waived", True)],
)
def test_consent_is_required_for_every_remote_principal_whatever_model_consent_says(
    principal: Principal, consent: str, required: bool
) -> None:
    assert deep_consent_required(_ctx(principal, consent=consent)) is required


def test_a_remote_ctx_is_not_admitted_under_the_operators_waiver() -> None:
    ctx = _ctx(ALICE, consent="waived")
    check = check_deep_consent(_subject(ctx), None, ctx, now=DECIDED)
    assert check.status == "MISSING"
    assert not check.allowed


def test_a_local_operator_under_waived_needs_no_recorded_consent() -> None:
    ctx = _ctx(OPERATOR, consent="waived")
    check = check_deep_consent(_subject(ctx), None, ctx, now=DECIDED)
    assert (check.status, check.allowed) == ("NOT_REQUIRED", True)


def test_an_operator_consent_never_authorizes_a_remote_requesters_audit() -> None:
    operator_ctx = _ctx(OPERATOR, roots=("/srv/alice",))
    operator_record = _granted(operator_ctx)
    remote_ctx = _ctx(ALICE)
    check = check_deep_consent(_subject(remote_ctx), operator_record, remote_ctx, now=DECIDED)
    assert check.status == "MISMATCHED"
    assert not check.allowed


# --------------------------------------------------------------------------------------------
# Rule 2: binding
# --------------------------------------------------------------------------------------------
def test_a_matching_recorded_consent_is_granted_once() -> None:
    ctx = _ctx()
    record = _granted(ctx)
    check = check_deep_consent(_subject(ctx), record, ctx, now=DECIDED + timedelta(seconds=1))
    assert (check.status, check.allowed, check.consent_record_id) == ("GRANTED", True, "dcr_1")
    used = record.model_copy(update={"consumed_by": "aud_01JABCDEFGHJKMNPQRSTVWXYZ0"})
    assert check_deep_consent(_subject(ctx), used, ctx, now=DECIDED).status == "CONSUMED"


BOUND_CHANGES: dict[str, dict[str, Any]] = {
    "environment": {"req": REQUEST.model_copy(update={"environment_id": "env_00000000000000aa"})},
    "spec": {"req": REQUEST.model_copy(update={"spec_id": "spec_00000000000000aa"})},
    "spec status": {"spec_status": SpecStatus.DRAFT},
    "boundary version": {"boundary_version": "0.1.1"},
    "checks": {"checks": (CheckFamily.SOLVABILITY,)},
    "provider": {"provider": "other"},
    "model": {"model_id": "model-2"},
    "model parameters": {"model_parameters": {"max_output_tokens": 8192}},
    "model calls": {"budget": BUDGET.model_copy(update={"max_model_calls": 301})},
    "tokens": {"budget": BUDGET.model_copy(update={"max_tokens": 2_000_001})},
    "cost": {"budget": BUDGET.model_copy(update={"max_cost_usd": "5.01"})},
    "wall time": {"budget": BUDGET.model_copy(update={"wall_time_s": 5401})},
    "executions": {"budget": BUDGET.model_copy(update={"max_executions": 81})},
}


@pytest.mark.parametrize("change", sorted(BOUND_CHANGES))
def test_a_consent_for_a_different_audit_request_is_mismatched(change: str) -> None:
    ctx = _ctx()
    record = _granted(ctx)
    expected = _subject(ctx, **BOUND_CHANGES[change])
    assert deep_consent_binding_digest(expected) != record.binding_digest
    check = check_deep_consent(expected, record, ctx, now=DECIDED)
    assert check.status == "MISMATCHED"
    assert not check.allowed


@pytest.mark.parametrize(
    "ctx_change",
    [
        {"roots": ("/srv/alice", "/srv/extra")},
        {"surface": Surface.API},
        {"client": ClientInfo(name="other-host", version="2")},
    ],
    ids=["roots", "surface", "client"],
)
def test_the_approval_context_and_roots_are_bound(ctx_change: dict[str, Any]) -> None:
    ctx = _ctx()
    record = _granted(ctx)
    changed = _ctx(**ctx_change)
    check = check_deep_consent(_subject(changed), record, changed, now=DECIDED)
    assert check.status == "MISMATCHED"


def test_the_channel_is_bound() -> None:
    ctx = _ctx(OPERATOR)
    record = _granted(ctx)
    assert record.channel is TTY
    expected = _subject(ctx, channel=ELICIT)
    assert check_deep_consent(expected, record, ctx, now=DECIDED).status == "MISMATCHED"


def test_the_binding_digest_and_text_are_deterministic_and_exact() -> None:
    ctx = _ctx()
    first, second = _subject(ctx), _subject(ctx)
    assert deep_consent_binding_digest(first) == deep_consent_binding_digest(second)
    request = deep_consent_request_for(first, ISSUED)
    assert request.text == deep_consent_text(first)
    for needle in ("alice", "https://issuer.test/realms/a", "env_3f9c0a11b2c4d5e6", "spec_8a1d22c3b4e5f607"):
        assert needle in request.text
    for needle in ("fake", "model-1", "300 model calls", "2000000 tokens", "USD 5.00", "5400 s", "mcp_elicitation"):
        assert needle in request.text
    assert "/srv/alice" in request.text
    assert request.expires_at - request.issued_at == timedelta(seconds=DEEP_CONSENT_REQUEST_TTL_S)
    data = request.model_dump()
    with pytest.raises(ValidationError):
        DeepConsentRequest.model_validate({**data, "text": request.text + " "})
    with pytest.raises(ValidationError):
        DeepConsentRequest.model_validate({**data, "binding_digest": "sha256:" + "0" * 64})
    with pytest.raises(ValidationError):
        DeepConsentRequest.model_validate({**data, "expires_at": ISSUED + timedelta(seconds=601)})
    with pytest.raises(ValidationError):
        DeepConsentRequest.model_validate({**data, "expires_at": ISSUED})


def test_the_subject_comes_from_the_call_context_and_is_bounded() -> None:
    ctx = _ctx(roots=("/srv/b", "/srv/a", "/srv/b"), client=ClientInfo(name="host"))
    subject = _subject(ctx)
    assert subject.principal == ALICE
    assert subject.roots == ("/srv/a", "/srv/b")
    assert subject.surface is Surface.MCP
    assert subject.client == ClientInfo(name="host")
    assert subject.checks == (CheckFamily.REWARD_INTEGRITY, CheckFamily.SOLVABILITY)
    data = subject.model_dump()
    for broken in (
        {"checks": ("solvability", "reward_integrity")},
        {"roots": ("/srv/b", "/srv/a")},
        {"budget": {"wall_time_s": 60, "max_model_calls": 1}},
        {"channel": "cli_tty"},
        {"spec_status": "ABSENT"},
    ):
        with pytest.raises(ValidationError):
            DeepConsentSubject.model_validate({**data, **broken})
    with pytest.raises(BoundaryError) as refused:
        _subject(ctx, req=REQUEST.model_copy(update={"mode": AuditMode.STANDARD}))
    assert refused.value.code is ErrorCode.INVALID_ARGUMENT


# --------------------------------------------------------------------------------------------
# Rule 3: who decides
# --------------------------------------------------------------------------------------------
def test_a_consent_given_by_another_principal_is_refused() -> None:
    bob_ctx = _ctx(BOB)
    alice_record = _granted(_ctx(ALICE))
    assert check_deep_consent(_subject(bob_ctx), alice_record, bob_ctx, now=DECIDED).status == "MISMATCHED"
    # Same issuer-and-subject binding even when only the issuer differs.
    other_ctx = _ctx(ALICE_OTHER_ISSUER)
    assert check_deep_consent(_subject(other_ctx), alice_record, other_ctx, now=DECIDED).status == "MISMATCHED"
    # A row whose subject is bob's but whose decider is alice (bypassing the record validator).
    bob_record = _granted(bob_ctx)
    forged = _forged(bob_record, principal=ALICE)
    assert check_deep_consent(_subject(bob_ctx), forged, bob_ctx, now=DECIDED).status == "MISMATCHED"
    # An expected audit built for another principal than the caller.
    assert check_deep_consent(_subject(bob_ctx), bob_record, _ctx(ALICE), now=DECIDED).status == "MISMATCHED"
    # With no record at all, an expected audit of another principal is still reported as MISMATCHED.
    assert check_deep_consent(_subject(bob_ctx), None, _ctx(ALICE), now=DECIDED).status == "MISMATCHED"


def test_a_remote_requester_never_consents_through_the_operators_terminal() -> None:
    ctx = _ctx()
    record = _granted(ctx)
    forged = _forged(
        record, channel=TTY, subject=record.subject.model_construct(**{**dict(record.subject), "channel": TTY})
    )
    forged = _forged(forged, binding_digest=deep_consent_binding_digest(forged.subject))
    check = check_deep_consent(forged.subject, forged, ctx, now=DECIDED)
    assert check.status == "INVALID"
    assert not check.allowed


def test_a_channel_the_user_config_no_longer_allows_is_invalid() -> None:
    record = _granted(_ctx())
    ctx = _ctx(channels=(TTY,))
    assert check_deep_consent(_subject(ctx), record, ctx, now=DECIDED).status == "INVALID"


# --------------------------------------------------------------------------------------------
# Rule 4: lifetime
# --------------------------------------------------------------------------------------------
def test_a_stale_consent_is_refused() -> None:
    ctx = _ctx()
    record = _granted(ctx)
    limit = DECIDED + timedelta(seconds=DEEP_CONSENT_USE_TTL_S)
    assert check_deep_consent(_subject(ctx), record, ctx, now=limit).status == "GRANTED"
    stale = check_deep_consent(_subject(ctx), record, ctx, now=limit + timedelta(seconds=1))
    assert stale.status == "STALE"
    assert not stale.allowed


def test_a_decision_outside_the_request_lifetime_is_never_recorded() -> None:
    ctx = _ctx()
    request = deep_consent_request_for(_subject(ctx), ISSUED)
    late = DeepConsent(
        binding_digest=request.binding_digest,
        decision="consent",
        channel=ELICIT,
        principal=ALICE,
        decided_at=request.expires_at + timedelta(seconds=1),
    )
    for now in (request.expires_at + timedelta(seconds=1), request.expires_at):
        with pytest.raises(BoundaryError) as refused:
            record_deep_consent(request, late, ctx, now=now, record_id="dcr_x")
        assert refused.value.code is ErrorCode.INVALID_ARGUMENT
    early = late.model_copy(update={"decided_at": ISSUED - timedelta(seconds=1)})
    with pytest.raises(BoundaryError):
        record_deep_consent(request, early, ctx, now=ISSUED, record_id="dcr_x")
    in_time = late.model_copy(update={"decided_at": ISSUED + timedelta(seconds=1)})
    with pytest.raises(BoundaryError) as expired:
        record_deep_consent(request, in_time, ctx, now=request.expires_at + timedelta(seconds=1), record_id="dcr_x")
    assert expired.value.code is ErrorCode.INVALID_ARGUMENT


def test_a_record_dated_outside_its_request_or_in_the_future_is_invalid() -> None:
    ctx = _ctx()
    record = _granted(ctx)
    outside = _forged(record, decided_at=record.expires_at + timedelta(seconds=1))
    assert check_deep_consent(_subject(ctx), outside, ctx, now=DECIDED).status == "INVALID"
    future = _forged(record, issued_at=ISSUED + timedelta(hours=1), decided_at=ISSUED + timedelta(hours=1, seconds=1))
    future = _forged(future, expires_at=ISSUED + timedelta(hours=1, seconds=600))
    assert check_deep_consent(_subject(ctx), future, ctx, now=ISSUED).status == "INVALID"


# --------------------------------------------------------------------------------------------
# Rule 5: fail closed
# --------------------------------------------------------------------------------------------
def test_a_declined_consent_is_refused() -> None:
    ctx = _ctx()
    declined = _granted(ctx, decision="decline")
    check = check_deep_consent(_subject(ctx), declined, ctx, now=DECIDED)
    assert check.status == "DECLINED"
    assert not check.allowed


def test_a_record_that_does_not_match_its_own_subject_is_invalid() -> None:
    ctx = _ctx()
    record = _granted(ctx)
    expected = _subject(ctx, budget=BUDGET.model_copy(update={"max_model_calls": 9999}))
    tampered = _forged(record, subject=expected)
    check = check_deep_consent(expected, tampered, ctx, now=DECIDED)
    assert check.status == "INVALID"
    wrong_version = _forged(record, schema_version="boundary.deep_consent.v0")
    assert check_deep_consent(_subject(ctx), wrong_version, ctx, now=DECIDED).status == "INVALID"


def test_the_record_model_is_self_consistent() -> None:
    ctx = _ctx()
    data = _granted(ctx).model_dump(mode="json")
    DeepConsentRecord.model_validate(data)
    for broken in (
        {"binding_digest": "sha256:" + "1" * 64},
        {"principal": BOB.model_dump()},
        {"channel": "cli_tty"},
        {"decided_at": "2026-11-27T12:10:01Z"},
        {"expires_at": "2026-11-27T12:20:00Z"},
        {"decision": "decline", "consumed_by": "aud_01JABCDEFGHJKMNPQRSTVWXYZ0"},
        {"schema_version": "boundary.deep_consent.v2"},
    ):
        with pytest.raises(ValidationError):
            DeepConsentRecord.model_validate({**data, **broken})


def test_every_refusal_is_authorization_required_with_a_user_step() -> None:
    ctx = _ctx()
    check = check_deep_consent(_subject(ctx), None, ctx, now=DECIDED)
    error = deep_consent_refusal(check, REQUEST)
    assert error.code is ErrorCode.AUTHORIZATION_REQUIRED
    assert "MISSING" in error.message
    assert is_deep_consent_refusal(error)
    assert not is_deep_consent_refusal(
        BoundaryError(ErrorCode.AUTHORIZATION_REQUIRED, "deep mode needs model_audit.enabled")
    )
    assert not is_deep_consent_refusal(BoundaryError(ErrorCode.INVALID_ARGUMENT, error.detail))
    assert [a.requires_user for a in error.next_actions] == [True]
    assert error.next_actions[0].tool == "boundary_audit"
    granted = check_deep_consent(_subject(ctx), _granted(ctx), ctx, now=DECIDED)
    with pytest.raises(ValueError, match="only for refused checks"):
        deep_consent_refusal(granted, REQUEST)


def test_record_deep_consent_refuses_and_records_nothing() -> None:
    ctx = _ctx()
    request = deep_consent_request_for(_subject(ctx), ISSUED)
    good = DeepConsent(
        binding_digest=request.binding_digest, decision="consent", channel=ELICIT, principal=ALICE, decided_at=DECIDED
    )
    cases: list[tuple[DeepConsentRequest | None, DeepConsent, CallContext, ErrorCode]] = [
        (None, good, ctx, ErrorCode.INVALID_ARGUMENT),
        (request, good.model_copy(update={"binding_digest": "sha256:" + "2" * 64}), ctx, ErrorCode.INVALID_ARGUMENT),
        (request, good.model_copy(update={"principal": BOB}), ctx, ErrorCode.INVALID_ARGUMENT),
        (request, good, _ctx(BOB), ErrorCode.INVALID_ARGUMENT),
        (request, good.model_copy(update={"channel": TTY}), ctx, ErrorCode.INVALID_ARGUMENT),
        (request, good, _ctx(channels=(TTY,)), ErrorCode.AUTHORIZATION_REQUIRED),
        (
            request,
            good.model_copy(update={"decided_at": DECIDED + timedelta(seconds=120)}),
            ctx,
            ErrorCode.INVALID_ARGUMENT,
        ),
    ]
    for pending, consent, call, code in cases:
        with pytest.raises(BoundaryError) as refused:
            record_deep_consent(pending, consent, call, now=DECIDED, record_id="dcr_x")
        assert refused.value.code is code, (consent, code)
    record = record_deep_consent(request, good, ctx, now=DECIDED, record_id="dcr_ok")
    assert (record.schema_version, record.decision, record.consumed_by) == (DEEP_CONSENT_VERSION, "consent", None)


def test_nothing_in_a_tool_argument_can_carry_a_consent() -> None:
    for field in ("consent", "binding_digest", "model_consent", "deep_consent"):
        with pytest.raises(BoundaryError) as refused:
            parse_tool_arguments(
                "boundary_audit", {"environment_id": REQUEST.environment_id, "mode": "deep", field: "x"}
            )
        assert refused.value.code is ErrorCode.INVALID_ARGUMENT


# --------------------------------------------------------------------------------------------
# Rule 6 and the additive form: an engine without the operations never reads as consent
# --------------------------------------------------------------------------------------------
class _ConsentEngine:
    def deep_consent_request(self, req: AuditRequest, channel: ApprovalChannel, ctx: CallContext) -> DeepConsentRequest:
        return deep_consent_request_for(_subject(ctx, channel=channel, req=req), ISSUED)

    def deep_consent(self, consent: DeepConsent, ctx: CallContext) -> DeepConsentResult:
        return DeepConsentResult(
            binding_digest=consent.binding_digest,
            status="CONSENTED",
            consent_record_id="dcr_1",
            channel=consent.channel,
            valid_until=consent.decided_at + timedelta(seconds=DEEP_CONSENT_USE_TTL_S),
        )


def test_an_engine_without_the_consent_operations_gets_authorization_required() -> None:
    engine = FakeEngine()
    assert isinstance(engine, EngineAPI)
    assert not isinstance(engine, DeepConsentAPI)
    with pytest.raises(BoundaryError) as refused:
        consent_api(engine)
    assert refused.value.code is ErrorCode.AUTHORIZATION_REQUIRED
    assert refused.value.message.endswith(DEEP_CONSENT_UNSUPPORTED)
    implemented = _ConsentEngine()
    assert consent_api(implemented) is implemented


def test_the_consent_protocol_is_additive_and_exact() -> None:
    assert DEEP_CONSENT_METHODS == ("deep_consent_request", "deep_consent")
    assert not set(DEEP_CONSENT_METHODS) & set(ENGINE_METHODS)
    assert not hasattr(EngineAPI, "deep_consent")
    assert not hasattr(EngineAPI, "deep_consent_request")
    members = {name for name in vars(DeepConsentAPI) if not name.startswith("_")}
    assert members == set(DEEP_CONSENT_METHODS)
    assert list(inspect.signature(DeepConsentAPI.deep_consent_request).parameters) == ["self", "req", "channel", "ctx"]
    assert list(inspect.signature(DeepConsentAPI.deep_consent).parameters) == ["self", "consent", "ctx"]
    for name in DEEP_CONSENT_METHODS:
        assert (getattr(DeepConsentAPI, name).__doc__ or "").strip(), name


def test_the_result_names_a_validity_only_for_a_consent() -> None:
    result = _ConsentEngine().deep_consent(
        DeepConsent(
            binding_digest="sha256:" + "3" * 64, decision="consent", channel=ELICIT, principal=ALICE, decided_at=DECIDED
        ),
        _ctx(),
    )
    assert result.valid_until == DECIDED + timedelta(seconds=DEEP_CONSENT_USE_TTL_S)
    with pytest.raises(ValidationError):
        DeepConsentResult.model_validate({**result.model_dump(), "status": "DECLINED"})
    with pytest.raises(ValidationError):
        DeepConsentResult.model_validate({**result.model_dump(), "valid_until": None})


# --------------------------------------------------------------------------------------------
# The ledger port
# --------------------------------------------------------------------------------------------
def test_the_ledger_is_keyed_by_principal_supersedes_and_consumes_once() -> None:
    ledger = InMemoryDeepConsentLedger()
    assert isinstance(ledger, DeepConsentLedger)
    ctx = _ctx()
    request = deep_consent_request_for(_subject(ctx), ISSUED)
    ledger.remember(request)
    assert ledger.pending(ALICE, request.binding_digest) == request
    assert ledger.pending(BOB, request.binding_digest) is None
    assert ledger.pending(ALICE_OTHER_ISSUER, request.binding_digest) is None
    record = _granted(ctx)
    ledger.record(record)
    assert ledger.latest(ALICE, record.binding_digest) == record
    assert ledger.latest(BOB, record.binding_digest) is None
    assert ledger.consume("dcr_unknown", "aud_01JABCDEFGHJKMNPQRSTVWXYZ0") is False
    assert ledger.consume("dcr_1", "aud_01JABCDEFGHJKMNPQRSTVWXYZ0") is True
    assert ledger.consume("dcr_1", "aud_01JABCDEFGHJKMNPQRSTVWXYZ1") is False
    used = ledger.latest(ALICE, record.binding_digest)
    assert used is not None
    assert check_deep_consent(_subject(ctx), used, ctx, now=DECIDED).status == "CONSUMED"
    ledger.record(_granted(ctx, decision="decline", record_id="dcr_2"))
    declined = ledger.latest(ALICE, record.binding_digest)
    assert declined is not None
    assert check_deep_consent(_subject(ctx), declined, ctx, now=DECIDED).status == "DECLINED"
    assert ledger.consume("dcr_1", "aud_01JABCDEFGHJKMNPQRSTVWXYZ2") is False


def test_a_decline_supersedes_an_unconsumed_consent() -> None:
    """Rule 4: a later decline wins even before the consent was used; the consent can no longer start."""
    ledger = InMemoryDeepConsentLedger()
    ctx = _ctx()
    consent = _granted(ctx)
    ledger.record(consent)
    assert check_deep_consent(_subject(ctx), ledger.latest(ALICE, consent.binding_digest), ctx, now=DECIDED).status == (
        "GRANTED"
    )
    ledger.record(_granted(ctx, decision="decline", record_id="dcr_2"))
    latest = ledger.latest(ALICE, consent.binding_digest)
    assert latest is not None
    assert latest.consent_record_id == "dcr_2"
    assert check_deep_consent(_subject(ctx), latest, ctx, now=DECIDED).status == "DECLINED"
    assert ledger.consume("dcr_2", "aud_01JABCDEFGHJKMNPQRSTVWXYZ0") is False
    # c3d review finding 2: the superseded consent itself is never consumed, even by its own ID (the
    # revocation race: BM-08 read it as GRANTED before the decline was recorded).
    assert ledger.consume("dcr_1", "aud_01JABCDEFGHJKMNPQRSTVWXYZ0") is False


def test_a_consent_is_consumed_once_and_only_for_its_own_principal_with_duplicate_ids_refused() -> None:
    """Consent once, per principal: record IDs are unique, so consume never reaches another principal."""
    ledger = InMemoryDeepConsentLedger()
    alice, bob = _ctx(ALICE), _ctx(BOB)
    alices = _granted(alice, record_id="same")
    bobs = _granted(bob, record_id="same")
    ledger.record(alices)
    with pytest.raises(ValueError, match="unique"):
        ledger.record(bobs)
    assert ledger.latest(BOB, bobs.binding_digest) is None, "the duplicate was not stored"
    assert ledger.consume("same", "aud_01JABCDEFGHJKMNPQRSTVWXYZ0") is True
    assert ledger.consume("same", "aud_01JABCDEFGHJKMNPQRSTVWXYZ1") is False
    used = ledger.latest(ALICE, alices.binding_digest)
    assert used is not None
    assert check_deep_consent(_subject(alice), used, alice, now=DECIDED).status == "CONSUMED"
    ledger.record(_granted(bob, record_id="bob_own"))
    bob_record = ledger.latest(BOB, bobs.binding_digest)
    assert bob_record is not None
    assert check_deep_consent(_subject(bob), bob_record, bob, now=DECIDED).status == "GRANTED"


def test_check_deep_consent_rechecks_the_request_lifetime_bound() -> None:
    """A forged row whose request lived longer than the request TTL is INVALID, never GRANTED."""
    ctx = _ctx()
    record = _granted(ctx)
    long_lived = _forged(record, expires_at=ISSUED + timedelta(days=1), decided_at=ISSUED + timedelta(hours=5))
    now = ISSUED + timedelta(hours=5, seconds=10)
    assert check_deep_consent(_subject(ctx), long_lived, ctx, now=now).status == "INVALID"
    edge = _forged(record, expires_at=ISSUED + timedelta(seconds=DEEP_CONSENT_REQUEST_TTL_S + 1))
    assert check_deep_consent(_subject(ctx), edge, ctx, now=DECIDED).status == "INVALID"
    empty = _forged(record, expires_at=ISSUED, decided_at=ISSUED)
    assert check_deep_consent(_subject(ctx), empty, ctx, now=DECIDED).status == "INVALID"
    assert check_deep_consent(_subject(ctx), record, ctx, now=DECIDED).status == "GRANTED"


def test_bm08_evaluates_every_channel_the_principal_may_use() -> None:
    """Flow step 5: the channels BM-08 builds a subject for, in the user config's order."""
    assert deep_consent_channels(_ctx(OPERATOR)) == (ELICIT, TTY)
    assert deep_consent_channels(_ctx(OPERATOR, channels=(TTY, ELICIT, TTY))) == (TTY, ELICIT)
    assert deep_consent_channels(_ctx(ALICE)) == (ELICIT,)
    assert deep_consent_channels(_ctx(ALICE, channels=(TTY,))) == ()
    local = _ctx(OPERATOR)
    for channel in deep_consent_channels(local):
        assert _subject(local, channel=channel).channel is channel
    remote = _ctx(ALICE)
    assert [_subject(remote, channel=c).channel for c in deep_consent_channels(remote)] == [ELICIT]


def test_model_parameters_render_display_safe_and_a_secret_stays_masked() -> None:
    """BM-14 OCR-6: BM-00's own detectors leave a legitimate name unchanged and still mask a secret."""
    ctx = _ctx()
    text = deep_consent_text(_subject(ctx, model_parameters={"max_output_tokens": 4096, "stream": True}))
    assert "parameters: max_output_tokens 4096, stream true" in text
    assert mask_credentials(text).text == text
    assert mask_credentials(text).count == 0
    plain = deep_consent_text(_subject(ctx, model_parameters={"api": "messages", "endpoint_host": "h.example"}))
    assert "parameters: api=messages, endpoint_host=h.example" in plain
    assert mask_credentials(plain).text == plain
    shaped = deep_consent_text(_subject(ctx, model_parameters={"region": "sk-ant-" + "A" * 24}))
    assert mask_credentials(shaped).count >= 1, "a secret-shaped value under any name stays masked"
    assert "sk-ant-" + "A" * 24 not in mask_credentials(shaped).text


@pytest.mark.parametrize(
    ("name", "value", "refused"),
    [
        ("api_key", 123456789012345678, True),
        ("password", 1234, True),
        ("secret_token", True, True),
        ("api_key", "hunter2-not-a-real-key", True),
        ("password", 7, False),
        ("client_secret", "ab", False),
    ],
)
def test_a_secret_shaped_parameter_name_is_masked_whatever_the_value_type(name: str, value: Any, refused: bool) -> None:
    """c3d review finding 4: ``api_key 1234...`` and ``password 1234`` are masked, whatever the value type.

    A value the assignment detector masks makes the text display-unsafe, so BM-14 refuses the form; a value
    too short for it is rendered ``[REDACTED]``. Either way the value is never shown.
    """
    text = deep_consent_text(_subject(_ctx(), model_parameters={name: value, "max_output_tokens": 4096}))
    masked = mask_credentials(text)
    shown = str(value).lower() if isinstance(value, bool) else str(value)
    line = next(row for row in masked.text.splitlines() if row.startswith("Provider: "))
    assert f"{name}=[REDACTED]" in line
    assert shown not in line.split("parameters: ", 1)[1].replace("max_output_tokens 4096", "")
    assert "max_output_tokens 4096" in line, "a legitimate count stays shown"
    assert (masked.count >= 1) is refused
    if not refused:
        assert f"{name}=[REDACTED]" in text, "a short value is never in the text at all"


def test_the_committed_example_record_is_a_valid_self_consistent_record() -> None:
    record = DeepConsentRecord.model_validate(json.loads(EXAMPLE.read_text(encoding="utf-8")))
    assert record.binding_digest == deep_consent_binding_digest(record.subject)
    assert record.principal.kind == "remote"
    assert record.channel is ELICIT

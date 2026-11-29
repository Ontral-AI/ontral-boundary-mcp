"""AUDIT-DEEP-AUTH-001: BM-08 enforces BM-00's deep-mode requester-consent contract (OCR-BM00-7).

The hook table's BM-08 column (``docs/modules/BM-00.md``, correction 3b), on the real engine and a
real BM-02 store:

* the consent subject comes from the **one shared resolution**, BM-15's
  ``ontral_boundary.app.consent.DeepConsentSubjects`` (the object compose builds), injected as
  ``consent_subjects``; the ledger is BM-00's ``InMemoryDeepConsentLedger`` (with a call spy);
* the provider double counts model calls (``FakeProvider.turns``): every refusal makes none, and
  leaves no audit row and no run;
* the consent clock is a fake wall clock (epoch seconds), so "stale" is the clock moved past 600 s.
"""

from __future__ import annotations

import dataclasses
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from bm08_fakes import FakeGate, FakeProvider, lab_manifest, lab_strategies, model_search_strategy

import ontral_boundary.audit as audit_package
from ontral_boundary.app.consent import DeepConsentSubjects
from ontral_boundary.audit import lifecycle
from ontral_boundary.audit.authorization import RACED_CONSENT, UNWIRED_CONSENT, ConsentSubjects
from ontral_boundary.contracts.consent import (
    DeepConsent,
    DeepConsentRecord,
    DeepConsentSubject,
    deep_consent_request_for,
    is_deep_consent_refusal,
    record_deep_consent,
)
from ontral_boundary.contracts.engine import AuditRequest, AuthorityConfig, CallContext, ClientInfo, Principal
from ontral_boundary.contracts.enums import ApprovalChannel, AuditMode, AuditStatus, CheckFamily, Surface
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.fakes import FAKE_SPEC_ID, InMemoryDeepConsentLedger
from ontral_boundary.contracts.ports import ProviderIdentity
from ontral_boundary.contracts.records import Budget
from ontral_boundary.workspace.scope import RootScope

CASE = "AUDIT-DEEP-AUTH-001"
T0 = 1_800_000_000.0
MCP, TTY = ApprovalChannel.MCP_ELICITATION, ApprovalChannel.CLI_TTY
ENABLED: dict[str, Any] = {"model_audit_enabled": True, "model_provider": "fake-provider"}
ISSUER = "https://issuer.example"


class WallClock:
    """``consent_clock`` double: epoch seconds the test moves."""

    def __init__(self, t: float = T0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


class SpyLedger(InMemoryDeepConsentLedger):
    """BM-00's in-memory ledger that records every ``latest`` and ``consume`` call."""

    def __init__(self, *, consume_answer: bool | None = None) -> None:
        super().__init__()
        self.latest_calls: list[str] = []
        self.consume_calls: list[tuple[str, str]] = []
        self.consume_answer = consume_answer

    def latest(self, principal: Principal, binding_digest: str) -> DeepConsentRecord | None:
        self.latest_calls.append(binding_digest)
        return super().latest(principal, binding_digest)

    def consume(self, consent_record_id: str, audit_id: str) -> bool:
        self.consume_calls.append((consent_record_id, audit_id))
        if self.consume_answer is not None:
            return self.consume_answer
        return super().consume(consent_record_id, audit_id)


class PlantedLedger(SpyLedger):
    """A ledger that answers every ``latest`` with one planted record (a lying or corrupted store)."""

    def __init__(self, planted: DeepConsentRecord) -> None:
        super().__init__()
        self.planted = planted

    def latest(self, principal: Principal, binding_digest: str) -> DeepConsentRecord | None:
        self.latest_calls.append(binding_digest)
        return self.planted


class OtherModel(FakeProvider):
    def describe(self) -> ProviderIdentity:
        return ProviderIdentity(provider="fake-provider", model_id="fake-model-2", parameters={"temperature": 0})


class Lab:
    """One BM-08 engine wired with the shared subject resolution, a spy ledger and a fake wall clock."""

    def __init__(
        self,
        harness: Any,
        *,
        provider: FakeProvider | None = None,
        gate: Any = None,
        ledger: SpyLedger | None = None,
        clock: WallClock | None = None,
        version: str = "0.1.0-bm08c3",
        wired: bool = True,
    ) -> None:
        self.harness = harness
        self.provider = provider or FakeProvider()
        self.ledger = ledger if ledger is not None else SpyLedger()
        self.clock = clock or WallClock()
        self.subjects = DeepConsentSubjects(
            verifier=harness.verifier, specs=None, provider=self.provider, boundary_version=version
        )
        self.engine = harness.engine(
            strategies=[*lab_strategies(), model_search_strategy()],
            provider=self.provider,
            consent=gate,
            consent_subjects=self.subjects if wired else None,
            consent_ledger=self.ledger if wired else None,
            consent_clock=self.clock,
        )

    def consent(
        self,
        request: AuditRequest,
        ctx: CallContext,
        *,
        decision: str = "consent",
        channel: ApprovalChannel = MCP,
        record_id: str = "dcn_1",
        ledger: SpyLedger | None = None,
    ) -> DeepConsentRecord:
        """Record ``decision`` for ``request`` as BM-15's ``deep_consent_request``/``deep_consent`` do."""
        subject = self.subjects.subject(request, channel, ctx)
        issued = datetime.fromtimestamp(self.clock.t, UTC)
        pending = deep_consent_request_for(subject, issued)
        target = ledger if ledger is not None else self.ledger
        target.remember(pending)
        consent = DeepConsent(
            binding_digest=pending.binding_digest,
            decision=decision,  # type: ignore[arg-type]
            channel=channel,
            principal=ctx.principal,
            client=ctx.client,
            decided_at=issued,
        )
        record = record_deep_consent(pending, consent, ctx, now=issued, record_id=record_id)
        target.record(record)
        return record

    def refused(self, request: AuditRequest, ctx: CallContext, status: str) -> BoundaryError:
        """``start`` refuses with ``deep_consent_refusal(status)``: no model call, no audit row, no run."""
        turns = len(self.provider.turns)
        audits = len(self.harness.store.audits.query())
        with pytest.raises(BoundaryError) as caught:
            self.engine.start(request, ctx)
        error = caught.value
        assert error.code is ErrorCode.AUTHORIZATION_REQUIRED
        assert is_deep_consent_refusal(error), error.detail
        assert f"({status})" in error.detail, error.detail
        assert error.next_actions[0].requires_user
        assert len(self.provider.turns) == turns, "no model call before the refusal"
        assert len(self.harness.store.audits.query()) == audits, "no audit row"
        if audits == 0:
            assert self.harness.runs() == []
        return error

    def started(self, request: AuditRequest, ctx: CallContext) -> str:
        handle = self.engine.start(request, ctx)
        assert handle.created
        assert self.engine.join(handle.audit_id, 30)
        assert self.engine.status(handle.audit_id, ctx).status is AuditStatus.COMPLETED
        audit_id: str = handle.audit_id
        return audit_id


def _deep(harness: Any, **fields: Any) -> AuditRequest:
    return AuditRequest(environment_id=harness.manifest.environment_id, mode=AuditMode.DEEP, **fields)


def _local(harness: Any, **authority: Any) -> CallContext:
    ctx: CallContext = harness.ctx(**{**ENABLED, **authority})
    return ctx


def _remote(harness: Any, subject: str = "alice", **authority: Any) -> CallContext:
    """A remote principal on a server whose operator config says ``waived``."""
    return CallContext(
        principal=Principal(kind="remote", issuer=ISSUER, subject=subject),
        roots=RootScope.from_settings([harness.root]),
        authority=AuthorityConfig(**{**ENABLED, "model_consent": "waived", **authority}),
        surface=Surface.MCP,
        client=ClientInfo(name="remote-host", version="1.0"),
    )


# ------------------------------------------------------------------------------------------ refusals
@pytest.mark.case(CASE)
def test_a_missing_consent_is_refused_before_any_model_call(harness: Any) -> None:
    lab = Lab(harness)
    for ctx in (_remote(harness), _local(harness)):
        lab.refused(_deep(harness), ctx, "MISSING")
    assert lab.ledger.consume_calls == []


@pytest.mark.case(CASE)
def test_a_declined_consent_is_refused(harness: Any) -> None:
    lab = Lab(harness)
    ctx = _remote(harness)
    lab.consent(_deep(harness), ctx, decision="decline")
    lab.refused(_deep(harness), ctx, "DECLINED")
    # A later decline supersedes a consent.
    local = _local(harness)
    lab.consent(_deep(harness), local, record_id="dcn_2")
    lab.consent(_deep(harness), local, decision="decline", record_id="dcn_3")
    lab.refused(_deep(harness), local, "DECLINED")
    assert lab.ledger.consume_calls == []


@pytest.mark.case(CASE)
def test_a_stale_consent_is_refused_once_the_clock_is_past_600_s(harness: Any) -> None:
    lab = Lab(harness)
    ctx = _remote(harness)
    record = lab.consent(_deep(harness), ctx)
    lab.clock.t = T0 + 601
    lab.refused(_deep(harness), ctx, "STALE")
    assert lab.ledger.latest(ctx.principal, record.binding_digest) == record, "nothing consumed"
    lab.clock.t = T0 + 599  # inside the window the same record starts the audit
    assert lab.started(_deep(harness), ctx)


@pytest.mark.case(CASE)
def test_a_consumed_consent_is_refused_for_a_second_start_with_a_new_idempotency_key(harness: Any) -> None:
    lab = Lab(harness)
    ctx = _remote(harness)
    record = lab.consent(_deep(harness), ctx)
    first = lab.started(_deep(harness, idempotency_key="k-1"), ctx)
    turns = len(lab.provider.turns)
    assert turns == 3
    lab.refused(_deep(harness, idempotency_key="k-2"), ctx, "CONSUMED")
    lab.refused(_deep(harness), ctx, "CONSUMED")
    assert len(lab.provider.turns) == turns
    consumed = lab.ledger.latest(ctx.principal, record.binding_digest)
    assert consumed is not None
    assert consumed.consumed_by == first
    assert lab.ledger.consume_calls == [(record.consent_record_id, first)]


@pytest.mark.case(CASE)
def test_a_consent_for_another_request_never_starts_one_that_differs_in_one_bound_element(
    harness: Any, tmp_path: Path
) -> None:
    """Every element an engine call can change, changed alone (the honest ledger keys by digest: MISSING)."""
    other_env = lab_manifest(environment_id="env_00000000000000ff")
    harness.add_manifest(other_env)
    other_root = tmp_path / "root-2"
    other_root.mkdir()
    lab = Lab(harness)
    base, ctx = _deep(harness), _remote(harness)
    record = lab.consent(base, ctx)
    variants: dict[str, tuple[AuditRequest, CallContext]] = {
        "environment": (base.model_copy(update={"environment_id": other_env.environment_id}), ctx),
        "spec": (base.model_copy(update={"spec_id": FAKE_SPEC_ID}), ctx),
        "checks": (base.model_copy(update={"checks": (CheckFamily.REWARD_INTEGRITY, CheckFamily.SOLVABILITY)}), ctx),
        "budget": (base.model_copy(update={"budget": Budget(max_model_calls=299)}), ctx),
        "roots": (base, dataclasses.replace(ctx, roots=RootScope.from_settings([other_root]))),
        "surface": (base, dataclasses.replace(ctx, surface=Surface.API)),
        "client": (base, dataclasses.replace(ctx, client=ClientInfo(name="another-host"))),
    }
    for name, (request, variant_ctx) in variants.items():
        error = lab.refused(request, variant_ctx, "MISSING")
        assert "MISSING" in error.detail, name
    # The provider's identity and Boundary's version are bound too: the same ledger, another engine.
    for other in (
        Lab(harness, provider=OtherModel(), ledger=lab.ledger, clock=lab.clock),
        Lab(harness, ledger=lab.ledger, clock=lab.clock, version="9.9.9"),
    ):
        other.refused(base, ctx, "MISSING")
    assert lab.ledger.consume_calls == []
    audit_id = lab.started(base, ctx)  # the unchanged request still starts with the untouched consent
    assert lab.ledger.consume_calls == [(record.consent_record_id, audit_id)]


def _changed(subject: DeepConsentSubject, field: str) -> tuple[DeepConsentSubject, Principal]:
    data = subject.model_dump(mode="json")
    principal = subject.principal
    replacement: dict[str, Any] = {
        "environment_id": "env_00000000000000ee",
        "spec_id": FAKE_SPEC_ID,
        "spec_status": "DRAFT",
        "boundary_version": "9.9.9",
        "checks": ["reward_integrity"],
        "roots": ["/elsewhere"],
        "provider": "another-provider",
        "model_id": "another-model",
        "model_parameters": {"temperature": 1},
        "budget": {**data["budget"], "max_model_calls": 1},
        "surface": "api",
        "client": {"name": "another-host"},
    }
    if field == "principal":
        principal = Principal(kind="remote", issuer=ISSUER, subject="bob")
        data["principal"] = principal.model_dump(mode="json")
    elif field == "spec_id":
        data.update(spec_id=FAKE_SPEC_ID, spec_status="DRAFT")
    else:
        data[field] = replacement[field]
    return DeepConsentSubject.model_validate(data), principal


BOUND_FIELDS = [
    "principal",
    "environment_id",
    "spec_id",
    "boundary_version",
    "checks",
    "roots",
    "provider",
    "model_id",
    "model_parameters",
    "budget",
    "surface",
    "client",
]


@pytest.mark.case(CASE)
@pytest.mark.parametrize("field", BOUND_FIELDS)
def test_a_planted_record_for_a_subject_that_differs_in_one_bound_element_is_mismatched(
    harness: Any, field: str
) -> None:
    probe = Lab(harness)
    ctx = _remote(harness)
    expected = probe.subjects.subject(_deep(harness), MCP, ctx)
    changed, decider = _changed(expected, field)
    issued = datetime.fromtimestamp(T0, UTC)
    pending = deep_consent_request_for(changed, issued)
    decider_ctx = dataclasses.replace(ctx, principal=decider)
    planted = record_deep_consent(
        pending,
        DeepConsent(
            binding_digest=pending.binding_digest,
            decision="consent",
            channel=MCP,
            principal=decider,
            decided_at=issued,
        ),
        decider_ctx,
        now=issued,
        record_id="dcn_planted",
    )
    lab = Lab(harness, ledger=PlantedLedger(planted))
    lab.refused(_deep(harness), ctx, "MISMATCHED")
    assert lab.ledger.consume_calls == []


@pytest.mark.case(CASE)
def test_another_principals_consent_never_starts_the_audit(harness: Any) -> None:
    lab = Lab(harness)
    bob, alice = _remote(harness, "bob"), _remote(harness, "alice")
    record = lab.consent(_deep(harness), bob)
    lab.refused(_deep(harness), alice, "MISSING")
    assert lab.ledger.latest(bob.principal, record.binding_digest) == record, "bob's consent is untouched"
    # The local operator's own consent for the same roots does not start a remote requester's audit.
    lab.consent(_deep(harness), _local(harness), channel=TTY, record_id="dcn_operator")
    lab.refused(_deep(harness), alice, "MISSING")
    assert lab.ledger.consume_calls == []


@pytest.mark.case(CASE)
def test_a_channel_the_user_config_does_not_allow_is_refused(harness: Any) -> None:
    lab = Lab(harness)
    allowing = _local(harness)
    lab.consent(_deep(harness), allowing, channel=TTY)
    restricted = _local(harness, approval_channels=(MCP,))
    lab.refused(_deep(harness), restricted, "INVALID")
    assert lab.ledger.consume_calls == []


# ------------------------------------------------------------------------------------------ starts
@pytest.mark.case(CASE)
def test_a_matching_consent_starts_the_audit_once_and_is_consumed_with_its_creation(harness: Any) -> None:
    lab = Lab(harness)
    ctx = _remote(harness)
    record = lab.consent(_deep(harness), ctx)
    audit_id = lab.started(_deep(harness), ctx)
    assert lab.ledger.consume_calls == [(record.consent_record_id, audit_id)]
    consumed = lab.ledger.latest(ctx.principal, record.binding_digest)
    assert consumed is not None
    assert consumed.consumed_by == audit_id
    assert [a.result.audit_id for a in harness.store.audits.query()] == [audit_id]
    assert len(lab.provider.turns) == 3
    record_of = lab.engine.record(audit_id, ctx)
    assert record_of.subject.model is not None
    assert record_of.subject.model.model_id == "fake-model-1"


@pytest.mark.case(CASE)
def test_a_local_consent_through_either_channel_starts_the_audit(harness: Any) -> None:
    for channel in (MCP, TTY):
        lab = Lab(harness)
        ctx = _local(harness)
        record = lab.consent(_deep(harness), ctx, channel=channel, record_id=f"dcn_{channel.value}")
        audit_id = lab.started(_deep(harness), ctx)
        assert lab.ledger.consume_calls == [(record.consent_record_id, audit_id)]


@pytest.mark.case(CASE)
def test_an_idempotent_replay_returns_the_same_audit_and_neither_rechecks_nor_consumes(harness: Any) -> None:
    lab = Lab(harness)
    ctx = _remote(harness)
    record = lab.consent(_deep(harness), ctx)
    request = _deep(harness, idempotency_key="replay-1")
    first = lab.started(request, ctx)
    lab.ledger.latest_calls.clear()
    lab.ledger.consume_calls.clear()
    turns = len(lab.provider.turns)
    replay = lab.engine.start(request.model_copy(update={"wait_s": 5}), ctx)
    assert (replay.audit_id, replay.created) == (first, False)
    assert lab.ledger.latest_calls == [], "a replay never re-checks"
    assert lab.ledger.consume_calls == [], "a replay never consumes"
    # Even after a later decline, the replay still answers with the audit it started.
    lab.consent(_deep(harness), ctx, decision="decline", record_id="dcn_later")
    again = lab.engine.start(request, ctx)
    assert (again.audit_id, again.created) == (first, False)
    assert lab.ledger.consume_calls == []
    assert len(lab.provider.turns) == turns
    consumed = lab.ledger.latest(ctx.principal, record.binding_digest)
    assert consumed is not None
    assert consumed.decision == "decline"
    # The same key with other arguments is still CONFLICT, and consumes nothing.
    with pytest.raises(BoundaryError) as conflict:
        lab.engine.start(request.model_copy(update={"checks": (CheckFamily.REWARD_INTEGRITY,)}), ctx)
    assert conflict.value.code is ErrorCode.CONFLICT
    assert lab.ledger.consume_calls == []


@pytest.mark.case(CASE)
def test_a_lost_consume_race_refuses_the_start(harness: Any) -> None:
    lab = Lab(harness, ledger=SpyLedger(consume_answer=False))
    ctx = _remote(harness)
    lab.consent(_deep(harness), ctx)
    error = lab.refused(_deep(harness), ctx, "CONSUMED")
    assert RACED_CONSENT in error.detail
    assert len(lab.ledger.consume_calls) == 1


def _orphaned(lab: Lab, request: AuditRequest, ctx: CallContext) -> BoundaryError:
    """A same-key retry whose reserved audit never existed: CONFLICT naming a new key, never a phantom handle."""
    latest, consumed, turns = len(lab.ledger.latest_calls), len(lab.ledger.consume_calls), len(lab.provider.turns)
    with pytest.raises(BoundaryError) as caught:
        lab.engine.start(request, ctx)
    error = caught.value
    assert error.code is ErrorCode.CONFLICT
    assert error.detail == lifecycle.ORPHANED_KEY
    assert "new idempotency_key" in error.detail
    assert error.fields == ("idempotency_key",)
    assert error.next_actions[0].tool == "boundary_audit"
    assert (len(lab.ledger.latest_calls), len(lab.ledger.consume_calls)) == (latest, consumed), "no check, no consume"
    assert len(lab.provider.turns) == turns
    assert lab.harness.store.audits.query() == []
    return error


@pytest.mark.case(CASE)
def test_a_same_key_retry_after_a_lost_consume_race_is_conflict_never_a_phantom_handle(
    harness: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(lifecycle, "IDEMPOTENT_ROW_WAIT_S", 0.2)
    lab = Lab(harness, ledger=SpyLedger(consume_answer=False))
    ctx = _remote(harness)
    lab.consent(_deep(harness), ctx)
    request = _deep(harness, idempotency_key="ghost-1")
    lab.refused(request, ctx, "CONSUMED")
    _orphaned(lab, request, ctx)
    _orphaned(lab, request, ctx)  # every same-key retry answers the same, and still runs nothing


@pytest.mark.case(CASE)
def test_a_same_key_retry_after_the_row_write_failed_is_conflict_never_a_phantom_handle(
    harness: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(lifecycle, "IDEMPOTENT_ROW_WAIT_S", 0.2)
    lab = Lab(harness)
    ctx = _remote(harness)
    record = lab.consent(_deep(harness), ctx)
    request = _deep(harness, idempotency_key="ghost-2")

    def unwritable(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("the store refused the audit row")

    with monkeypatch.context() as broken:
        broken.setattr(harness.store.audits, "create", unwritable)
        with pytest.raises(BoundaryError) as failed:
            lab.engine.start(request, ctx)
    assert failed.value.code is ErrorCode.INTERNAL_ERROR
    spent = lab.ledger.latest(ctx.principal, record.binding_digest)
    assert spent is not None
    assert spent.consumed_by is not None, "the consent was consumed for the audit that was never written"
    _orphaned(lab, request, ctx)
    assert lab.provider.turns == []


# ------------------------------------------------------------------------------------------ rule 1
@pytest.mark.case(CASE)
def test_a_remote_principal_under_the_operators_waiver_still_needs_its_own_consent(harness: Any) -> None:
    gate = FakeGate(True)
    lab = Lab(harness, gate=gate)
    ctx = _remote(harness)
    assert ctx.authority.model_consent == "waived"
    lab.refused(_deep(harness), ctx, "MISSING")
    assert gate.requests == [], "the CLI's ConsentGate is never consulted for a remote principal"
    lab.consent(_deep(harness), ctx)
    assert lab.started(_deep(harness), ctx)
    assert gate.requests == []


@pytest.mark.case(CASE)
def test_without_the_injected_subjects_and_ledger_a_remote_principal_is_always_refused(harness: Any) -> None:
    gate = FakeGate(True)
    lab = Lab(harness, gate=gate, wired=False)
    error = lab.refused(_deep(harness), _remote(harness), "MISSING")
    assert UNWIRED_CONSENT in error.detail
    assert gate.requests == []
    assert lab.ledger.latest_calls == []


@pytest.mark.case(CASE)
def test_local_waived_behaviour_is_unchanged(harness: Any) -> None:
    lab = Lab(harness)
    ctx = _local(harness, model_consent="waived")
    assert lab.started(_deep(harness), ctx)
    assert len(lab.provider.turns) == 3
    assert lab.ledger.latest_calls == [], "a waived local principal reads no consent"
    assert lab.ledger.consume_calls == []
    unwired = Lab(harness, wired=False)
    assert unwired.started(_deep(harness), ctx)


@pytest.mark.case(CASE)
def test_the_terminal_gate_stays_an_alternative_for_local_principals_only(harness: Any) -> None:
    yes = Lab(harness, gate=FakeGate(True))
    ctx = _local(harness)
    assert yes.started(_deep(harness), ctx), "a local yes on the TTY starts the audit"
    assert yes.ledger.consume_calls == [], "and consumes no recorded consent"
    no = Lab(harness, gate=FakeGate(False))
    no.refused(_deep(harness), ctx, "MISSING")


# ------------------------------------------------------------------------------------------ structure
def test_bm08_takes_the_shared_subject_resolution_and_never_imports_the_composition() -> None:
    assert isinstance(
        DeepConsentSubjects(verifier=None, specs=None, provider=None, boundary_version="x"), ConsentSubjects
    )
    package = Path(audit_package.__file__).parent
    pattern = re.compile(r"^\s*(from|import)\s+ontral_boundary\.app\b", re.MULTILINE)
    offenders = [p.name for p in sorted(package.glob("*.py")) if pattern.search(p.read_text(encoding="utf-8"))]
    assert offenders == []

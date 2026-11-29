"""OCR-BM00-6: BM-15's wiring of BM-00's deep-mode consent contract, at the engine level (BM15C7 section 2).

Through the real composition (``compose`` over a layout with explicit config and state
directories) and a provider double that records every call and never reaches a network:

* ``deep_consent_request`` binds the subject BM-08 itself resolves: its digest equals
  ``deep_consent_binding_digest`` of the subject rebuilt from what BM-08 bound into a deep audit it
  started for the same request (spec, status, effective checks, effective budget, provider);
* ``deep_consent`` records the decision in the store-backed ledger, which a second ledger on the
  same state directory (a replica) reads; a planted row is ignored; a consent is consumed once;
* a foreign principal's digest reads exactly as an unknown one, and nothing is recorded;
* a remote principal's deep audit starts only on its own recorded consent, once (BM15C8: BM-08's
  enforcement, OCR-BM00-7, is wired and ``REMOTE_DEEP_REFUSAL`` lifted);
* ``boundary mcp serve`` gives BM-14 the engine's own clock.

The composed proof through BM-14's MRTR form over ``serve --http`` is
``test_remote_deep_consent_http.py`` (BM15C8).
"""

from __future__ import annotations

import contextlib
import dataclasses
import secrets
import sqlite3
from collections.abc import Iterator
from typing import Any

import pytest
from bm15_env import Layout

from ontral_boundary.app.compose import Composition, compose
from ontral_boundary.contracts.consent import (
    DeepConsent,
    DeepConsentAPI,
    consent_api,
    deep_consent_binding_digest,
    deep_consent_subject,
)
from ontral_boundary.contracts.engine import AuditRequest, CallContext, InspectRequest
from ontral_boundary.contracts.enums import ApprovalChannel, AuditMode, Surface
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.store.handles import NOT_FOUND_DETAIL

ISSUER = "https://issuer.example"
DEEP_TOML = (
    'schema_version = "boundary.config.v1"\n\n'
    "[model_audit]\n"
    "enabled = true\n"
    'provider = "openai_compatible"\n'
    'model = "lab-model"\n\n'
    "[providers.openai_compatible]\n"
    'base_url = "http://127.0.0.1:9/v1"\n'
)
WAIVED_TOML = DEEP_TOML.replace('model = "lab-model"\n', 'model = "lab-model"\nrequire_consent = "waived"\n')


class _StubProvider:
    """BM-00 ``ModelProvider`` double that records every call and never reaches a network."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def describe(self) -> Any:
        from ontral_boundary.contracts.ports import ProviderIdentity

        self.calls.append("describe")
        return ProviderIdentity(provider="stub", model_id="stub-model", parameters={"api": "stub"})

    def capabilities(self) -> Any:
        from ontral_boundary.contracts.ports import ProviderCapabilities

        self.calls.append("capabilities")
        return ProviderCapabilities()

    def turn(self, messages: Any, tools: Any, params: Any, limits: Any) -> Any:
        self.calls.append("turn")
        raise RuntimeError("stub provider: no model behind it")


@dataclasses.dataclass
class World:
    composition: Composition
    layout: Layout
    stub: _StubProvider
    environment_id: str

    @property
    def engine(self) -> Any:
        return self.composition.engine

    def local(self) -> CallContext:
        return self.composition.context(Surface.MCP)

    def remote(self, subject: str) -> CallContext:
        from ontral_boundary.cli.serve import remote_authority
        from ontral_boundary.remote.principals import policy_for
        from ontral_boundary.remote.settings import PrincipalConfig

        root = str(self.composition.scope.roots[0])
        policy = policy_for(
            PrincipalConfig(subject=subject, roots=(root,)), ISSUER, remote_authority(self.composition.config.authority)
        )
        return dataclasses.replace(
            self.local(), principal=policy.principal, roots=policy.roots, authority=policy.authority
        )

    def deep(self, ctx: CallContext) -> AuditRequest:
        return AuditRequest(environment_id=self.environment_id, mode=AuditMode.DEEP, wait_s=0)

    def decide(self, ctx: CallContext, digest: str, decision: str = "consent") -> DeepConsent:
        return DeepConsent(
            binding_digest=digest,
            decision=decision,  # type: ignore[arg-type]
            channel=ApprovalChannel.MCP_ELICITATION,
            principal=ctx.principal,
            decided_at=self.engine._now(),
        )


def _world(layout: Layout, monkeypatch: pytest.MonkeyPatch, config: str) -> Iterator[World]:
    from ontral_boundary.app import compose as compose_module

    layout.write_config(config)
    stub = _StubProvider()
    monkeypatch.setattr(compose_module, "_provider", lambda _config: stub)
    composition = compose(layout.settings())
    try:
        inspected = composition.engine.inspect(InspectRequest(path=str(layout.env_dir())), composition.context())
        yield World(composition, layout, stub, inspected.environment_id)
    finally:
        composition.engine.close()


@pytest.fixture
def world(layout: Layout, monkeypatch: pytest.MonkeyPatch) -> Iterator[World]:
    yield from _world(layout, monkeypatch, DEEP_TOML)


@pytest.fixture
def waived(layout: Layout, monkeypatch: pytest.MonkeyPatch) -> Iterator[World]:
    yield from _world(layout, monkeypatch, WAIVED_TOML)


def _error(call: Any) -> BoundaryError:
    with pytest.raises(BoundaryError) as caught:
        call()
    return caught.value


def test_the_engine_implements_bm00s_consent_protocol(world: World) -> None:
    assert isinstance(world.engine, DeepConsentAPI)
    assert consent_api(world.engine) is world.engine


def test_the_request_binds_the_subject_bm08_resolves_for_the_same_audit(waived: World) -> None:
    """The consent digest equals the digest of the subject rebuilt from what BM-08 bound into the audit."""
    engine, local = waived.engine, waived.local()
    req = waived.deep(local)
    request = engine.deep_consent_request(req, ApprovalChannel.MCP_ELICITATION, local)
    assert request.binding_digest == deep_consent_binding_digest(request.subject)
    assert "turn" not in waived.stub.calls, "asking for consent calls no model"
    handle = engine.audit_start(req, local)  # the local operator's waiver lets BM-08 start it
    try:
        started = engine.audit_status(handle.audit_id, local)
    finally:
        engine.cancel(handle.audit_id, "consent test over", local)
    assert started.profile is not None
    assert started.profile.budget is not None
    bound = deep_consent_subject(
        req.model_copy(update={"spec_id": started.subject.spec_id}),
        local,
        spec_status=started.subject.spec_status,
        boundary_version=started.subject.boundary_version,
        checks=started.profile.checks,
        provider="stub",
        model_id="stub-model",
        model_parameters={"api": "stub"},
        budget=started.profile.budget,
        channel=ApprovalChannel.MCP_ELICITATION,
    )
    assert request.subject == bound, (request.subject, bound)
    assert request.binding_digest == deep_consent_binding_digest(bound)


def test_a_decision_is_recorded_in_the_store_backed_ledger_shared_by_replicas(world: World) -> None:
    from ontral_boundary.app.consent import StateDeepConsentLedger, consent_ledger_key

    engine, local = world.engine, world.local()
    request = engine.deep_consent_request(world.deep(local), ApprovalChannel.MCP_ELICITATION, local)
    result = engine.deep_consent(world.decide(local, request.binding_digest), local)
    assert result.status == "CONSENTED"
    assert result.valid_until is not None
    replica = StateDeepConsentLedger(
        world.composition.state_dir, consent_ledger_key(world.composition.config_dir, world.composition.state_dir)
    )
    for ledger in (engine.consent_ledger, replica):
        record = ledger.latest(local.principal, request.binding_digest)
        assert record is not None
        assert (record.consent_record_id, record.decision, record.subject) == (
            result.consent_record_id,
            "consent",
            request.subject,
        )
    assert replica.consume(result.consent_record_id, "aud_01JDT1QF8E7PNZ0000000000AA") is True
    assert engine.consent_ledger.consume(result.consent_record_id, "aud_01JDT1QF8E7PNZ0000000000AB") is False
    latest = engine.consent_ledger.latest(local.principal, request.binding_digest)
    assert latest is not None
    assert latest.consumed_by == "aud_01JDT1QF8E7PNZ0000000000AA", "consumed exactly once"
    # A later decline supersedes the consent.
    declined = engine.deep_consent(world.decide(local, request.binding_digest, "decline"), local)
    assert declined.status == "DECLINED"
    assert declined.valid_until is None
    latest = engine.consent_ledger.latest(local.principal, request.binding_digest)
    assert latest is not None
    assert latest.decision == "decline"


def _replica(world: World) -> Any:
    from ontral_boundary.app.consent import StateDeepConsentLedger, consent_ledger_key

    return StateDeepConsentLedger(
        world.composition.state_dir, consent_ledger_key(world.composition.config_dir, world.composition.state_dir)
    )


def test_a_consent_superseded_by_a_later_decline_is_never_consumed(world: World) -> None:
    """Review 8 NON_BLOCKING (made mandatory): consent R1, decline R2, then consume(R1) is False."""
    engine, local = world.engine, world.local()
    request = engine.deep_consent_request(world.deep(local), ApprovalChannel.MCP_ELICITATION, local)
    first = engine.deep_consent(world.decide(local, request.binding_digest), local)
    declined = engine.deep_consent(world.decide(local, request.binding_digest, "decline"), local)
    assert (first.status, declined.status) == ("CONSENTED", "DECLINED")
    for ledger in (engine.consent_ledger, _replica(world)):
        assert ledger.consume(first.consent_record_id, "aud_01JDT1QF8E7PNZ0000000000AC") is False
    assert engine.consent_ledger.consume(declined.consent_record_id, "aud_01JDT1QF8E7PNZ0000000000AD") is False
    again = engine.deep_consent(world.decide(local, request.binding_digest), local)
    assert engine.consent_ledger.consume(first.consent_record_id, "aud_01JDT1QF8E7PNZ0000000000AE") is False
    assert engine.consent_ledger.consume(again.consent_record_id, "aud_01JDT1QF8E7PNZ0000000000AF") is True
    latest = engine.consent_ledger.latest(local.principal, request.binding_digest)
    assert latest is not None
    assert (latest.consent_record_id, latest.consumed_by) == (again.consent_record_id, "aud_01JDT1QF8E7PNZ0000000000AF")


def test_concurrent_consumes_of_one_consent_have_exactly_one_winner(world: World) -> None:
    """Sixteen consumes race for one consent across two ledgers on one state directory (replicas)."""
    import threading

    engine, local = world.engine, world.local()
    request = engine.deep_consent_request(world.deep(local), ApprovalChannel.MCP_ELICITATION, local)
    consent = engine.deep_consent(world.decide(local, request.binding_digest), local)
    ledgers = (engine.consent_ledger, _replica(world))
    gate = threading.Barrier(16)
    wins: list[str] = []

    def race(n: int) -> None:
        audit_id = f"aud_01JDT1QF8E7PNZ00000000{n:04d}"
        gate.wait(timeout=60)
        if ledgers[n % 2].consume(consent.consent_record_id, audit_id):
            wins.append(audit_id)

    threads = [threading.Thread(target=race, args=(n,)) for n in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=120)
    assert len(wins) == 1, wins
    latest = engine.consent_ledger.latest(local.principal, request.binding_digest)
    assert latest is not None
    assert latest.consumed_by == wins[0]


def test_nothing_is_recorded_without_a_pending_request(world: World) -> None:
    engine, local = world.engine, world.local()
    digest = "sha256:" + secrets.token_hex(32)
    refused = _error(lambda: engine.deep_consent(world.decide(local, digest), local))
    assert refused.code is ErrorCode.INVALID_ARGUMENT
    assert engine.consent_ledger.latest(local.principal, digest) is None


def test_a_planted_ledger_row_reads_as_absent(world: World) -> None:
    """Rows carry a MAC under a key derived from BM-02's store key: a forged or moved row is ignored."""
    engine, local = world.engine, world.local()
    request = engine.deep_consent_request(world.deep(local), ApprovalChannel.MCP_ELICITATION, local)
    engine.deep_consent(world.decide(local, request.binding_digest), local)
    # closing() closes the connection (Python 3.13 warns on an unclosed one); the inner ``conn`` commits.
    with contextlib.closing(sqlite3.connect(engine.consent_ledger.path)) as conn, conn:
        conn.execute("UPDATE decisions SET mac = ? WHERE digest = ?", ("0" * 64, request.binding_digest))
        conn.execute("UPDATE pending SET mac = ? WHERE digest = ?", ("0" * 64, request.binding_digest))
    assert engine.consent_ledger.latest(local.principal, request.binding_digest) is None
    assert engine.consent_ledger.pending(local.principal, request.binding_digest) is None


def test_a_foreign_principals_digest_reads_as_an_unknown_one(world: World) -> None:
    engine = world.engine
    bob, carol = world.remote("bob"), world.remote("carol")
    engine.inspect(InspectRequest(path=str(world.layout.env_dir())), bob)
    request = engine.deep_consent_request(world.deep(bob), ApprovalChannel.MCP_ELICITATION, bob)
    assert request.subject.principal == bob.principal
    engine.inspect(InspectRequest(path=str(world.layout.env_dir())), carol)
    foreign = _error(lambda: engine.deep_consent(world.decide(carol, request.binding_digest), carol))
    unknown = _error(lambda: engine.deep_consent(world.decide(carol, "sha256:" + secrets.token_hex(32)), carol))
    assert foreign.code is unknown.code is ErrorCode.INVALID_ARGUMENT
    assert foreign.message == unknown.message
    assert engine.consent_ledger.pending(carol.principal, request.binding_digest) is None
    assert engine.consent_ledger.latest(bob.principal, request.binding_digest) is None, "nothing was recorded"
    # bob's own decision is recorded for bob only.
    assert engine.deep_consent(world.decide(bob, request.binding_digest), bob).status == "CONSENTED"
    assert engine.consent_ledger.latest(carol.principal, request.binding_digest) is None


def test_a_remote_request_needs_its_own_handles_and_never_the_operators_terminal(world: World) -> None:
    from ontral_boundary.app.engine import REMOTE_TTY_CONSENT_REFUSAL

    engine, bob = world.engine, world.remote("bob")
    foreign = _error(lambda: engine.deep_consent_request(world.deep(bob), ApprovalChannel.MCP_ELICITATION, bob))
    unknown_req = AuditRequest(environment_id=f"env_{secrets.token_hex(8)}", mode=AuditMode.DEEP, wait_s=0)
    unknown = _error(lambda: engine.deep_consent_request(unknown_req, ApprovalChannel.MCP_ELICITATION, bob))
    assert foreign.code is unknown.code is ErrorCode.NOT_FOUND
    assert NOT_FOUND_DETAIL in foreign.message
    assert foreign.message == unknown.message, "bob never inspected it: the operator's environment is unknown to him"
    engine.inspect(InspectRequest(path=str(world.layout.env_dir())), bob)
    tty = _error(lambda: engine.deep_consent_request(world.deep(bob), ApprovalChannel.CLI_TTY, bob))
    assert tty.code is ErrorCode.AUTHORIZATION_REQUIRED
    assert REMOTE_TTY_CONSENT_REFUSAL in tty.message
    narrowed = dataclasses.replace(
        bob, authority=bob.authority.model_copy(update={"approval_channels": (ApprovalChannel.CLI_TTY,)})
    )
    disallowed = _error(lambda: engine.deep_consent_request(world.deep(bob), ApprovalChannel.MCP_ELICITATION, narrowed))
    assert disallowed.code is ErrorCode.AUTHORIZATION_REQUIRED
    assert "approval.channels" in disallowed.message
    shallow = AuditRequest(environment_id=world.environment_id, mode=AuditMode.QUICK, wait_s=0)
    assert _error(lambda: engine.deep_consent_request(shallow, ApprovalChannel.MCP_ELICITATION, bob)).code is (
        ErrorCode.INVALID_ARGUMENT
    )


def test_a_remote_principal_starts_deep_mode_once_on_its_own_consent(world: World) -> None:
    """BM15C8: REMOTE_DEEP_REFUSAL is lifted; BM-08 enforces the requester's recorded consent (OCR-BM00-7).

    Before the consent: refused, no model turn, no audit. After it: started once, the consent consumed
    by that audit. A second start is CONSUMED.
    """
    engine, bob = world.engine, world.remote("bob")
    engine.inspect(InspectRequest(path=str(world.layout.env_dir())), bob)
    before = _error(lambda: engine.audit_start(world.deep(bob), bob))
    assert before.code is ErrorCode.AUTHORIZATION_REQUIRED
    assert "MISSING" in before.message, before.message
    assert "turn" not in world.stub.calls
    assert engine._owned == {}, "no audit was created"
    request = engine.deep_consent_request(world.deep(bob), ApprovalChannel.MCP_ELICITATION, bob)
    assert engine.deep_consent(world.decide(bob, request.binding_digest), bob).status == "CONSENTED"
    handle = engine.audit_start(world.deep(bob), bob)
    try:
        assert set(engine._owned) == {handle.audit_id}, "started once"
        latest = engine.consent_ledger.latest(bob.principal, request.binding_digest)
        assert latest is not None
        assert latest.consumed_by == handle.audit_id
        again = _error(lambda: engine.audit_start(world.deep(bob), bob))
        assert again.code is ErrorCode.AUTHORIZATION_REQUIRED
        assert "CONSUMED" in again.message, again.message
        assert set(engine._owned) == {handle.audit_id}
    finally:
        engine.cancel(handle.audit_id, "test over", bob)


def test_boundary_mcp_serve_gives_bm14_the_engines_clock(world: World) -> None:
    from ontral_boundary.cli.serve import server_settings

    assert server_settings(world.composition).clock is world.engine.clock

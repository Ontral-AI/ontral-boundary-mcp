"""Remote deep mode on the real ``serve --http`` stack exactly as shipped (BM15C8 section 3; OCR-BM16-7).

With ``REMOTE_DEEP_REFUSAL`` lifted, BM-08 enforces the requester's own recorded consent, and BM-16's
``principal_engine`` forwards BM-00's ``DeepConsentAPI`` (OCR-BM15-16, delivered by BM-16 c2). So a
remote principal's deep ``boundary_audit`` is first answered with BM-14's MRTR consent form: no
audit, no model turn and no consent record before the requester decides. A consent recorded for that
principal in the shared state directory (here by replica 2, a second composition over the same
directories) is enforced by the HTTP start exactly as BM-00 defines: used once, never another
principal's. The provider is a recording double (no network).
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from bm15_deep_http import Served, call, deep_rounds, error_code, is_form, record, serve, settle, structured

from ontral_boundary.contracts.engine import InspectRequest
from ontral_boundary.contracts.enums import ApprovalChannel


@pytest.fixture(scope="module")
def shipped(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Served]:
    yield from serve(tmp_path_factory, "deep-consent-http-shipped")


def _deep_args(w: Served) -> dict[str, object]:
    return {"environment_id": w.env, "mode": "deep", "wait_s": 0}


def test_as_shipped_remote_deep_mode_asks_for_consent_first_with_no_model_turn(shipped: Served) -> None:
    """The inverted pin (OCR-BM16-7): BM-14's consent form first, 0 model turns, nothing started or recorded.

    This test was ``test_as_shipped_remote_deep_mode_fails_closed_with_no_model_turn``. It asserted
    AUTHORIZATION_REQUIRED on the MRTR round, which held only while BM-16's ``PrincipalEngine`` did
    not forward ``DeepConsentAPI`` (BM-14's rule 6: no consent operation, so refuse). BM-16 c2
    forwards it (OCR-BM15-16), so the shipped contract is now the consent form. The safety property
    the old pin protected is unchanged and still asserted: no audit and no model turn before consent.
    A host without form elicitation cannot show the form, so its plain call is still refused.
    """
    w, bob = shipped, shipped.token("bob")
    turns, owned = w.provider.turns(), w.owned()
    request = w.engine.deep_consent_request(w.deep(), ApprovalChannel.MCP_ELICITATION, w.ctxs["bob"])
    first = deep_rounds(w.server.url, bob, w.env, [None])
    assert len(first) == 1, first
    assert is_form(first[0]), first
    assert error_code(first[0]) is None, "a consent form, not a refusal"
    plain = call(w.server.url, bob, "boundary_audit", _deep_args(w))
    assert error_code(plain) == "AUTHORIZATION_REQUIRED", plain
    assert (w.provider.turns(), w.owned()) == (turns, owned), "nothing started and no model turn"
    assert turns == 0
    assert w.engine.consent_ledger.latest(w.ctxs["bob"].principal, request.binding_digest) is None, "nothing recorded"


def test_a_consent_recorded_on_one_replica_is_used_on_the_other(shipped: Served) -> None:
    """Replica 2 records bob's consent in the shared state directory; replica 1 (HTTP) starts on it, once."""
    w, bob = shipped, shipped.token("bob")
    replica, ctx = w.replica.engine, w.ctxs["bob"]  # the same principal, served by the other replica
    replica.inspect(InspectRequest(path=str(w.roots["bob"])), ctx)
    request, consent = record(replica, ctx, w.deep())
    assert consent.status == "CONSENTED"
    owned = w.owned()
    audit_id = structured(call(w.server.url, bob, "boundary_audit", _deep_args(w)))["audit_id"]
    assert w.owned() - owned == {audit_id}
    found = replica.consent_ledger.latest(ctx.principal, request.binding_digest)
    assert found is not None
    assert (found.consent_record_id, found.consumed_by) == (consent.consent_record_id, audit_id)
    settle(w.engine, audit_id, ctx)
    again = call(w.server.url, bob, "boundary_audit", _deep_args(w))
    assert error_code(again) == "AUTHORIZATION_REQUIRED", "a second start finds the consent CONSUMED"
    assert w.owned() - owned == {audit_id}


def test_another_principals_consent_never_starts_the_audit(shipped: Served) -> None:
    """Alice's copy is byte-identical to bob's (one env_ ID); her consent never starts his audit."""
    w, bob = shipped, shipped.token("bob")
    alice = w.ctxs["alice"]
    w.engine.inspect(InspectRequest(path=str(w.roots["alice"])), alice)
    request, consent = record(w.engine, alice, w.deep())
    theirs = w.engine.deep_consent_request(w.deep(), ApprovalChannel.MCP_ELICITATION, w.ctxs["bob"])
    assert request.binding_digest != theirs.binding_digest, "the principal is part of the subject"
    owned, turns = w.owned(), w.provider.turns()
    answer = call(w.server.url, bob, "boundary_audit", _deep_args(w))
    assert error_code(answer) == "AUTHORIZATION_REQUIRED", answer
    assert (w.owned(), w.provider.turns()) == (owned, turns)
    found = w.engine.consent_ledger.latest(alice.principal, request.binding_digest)
    assert found is not None
    assert (found.consent_record_id, found.consumed_by) == (consent.consent_record_id, None), "alice's is unused"

"""Remote deep mode through BM-14's MRTR consent form, over the real ``serve --http`` stack (BM15C8 section 3).

OCR-BM08-2 and OCR-BM00-6 item 6: BM-15 lifts ``REMOTE_DEEP_REFUSAL`` in the same commit as the
composition hands BM-08 its consent enforcement (``consent_subjects``, ``consent_ledger``,
``consent_clock``). The stack is BM-15's real ``boundary mcp serve --http`` over the real
composition (BM-16's composed harness, read and never edited), with a recording provider double.

The stack is as shipped, with no substitution: BM-16's ``principal_engine`` forwards BM-00's
``DeepConsentAPI`` (OCR-BM15-16, delivered by BM-16 c2), so BM-14's form reaches the composed
engine. The test-process passthrough these tests used before that delivery is retired (OCR-BM16-7).

Every elicitation answer is a **simulated host response**: no human consented to anything.
"""

from __future__ import annotations

from collections.abc import Iterator

import anyio
import pytest
from bm15_deep_http import (
    CONSENT_KEY,
    Served,
    call,
    deep_rounds,
    error_code,
    is_form,
    mcp_session,
    record,
    refused,
    serve,
    settle,
    structured,
)

from ontral_boundary.contracts.enums import ApprovalChannel
from ontral_boundary.contracts.errors import ErrorCode


@pytest.fixture(scope="module")
def served(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Served]:
    yield from serve(tmp_path_factory, "deep-consent-http-mrtr")


def test_remote_deep_mode_starts_once_on_the_requesters_own_consent(served: Served) -> None:
    """No consent: a form, nothing started, 0 model turns. The consent starts the audit once; then CONSUMED."""
    w, bob = served, served.token("bob")
    turns, owned = w.provider.turns(), w.owned()
    first = deep_rounds(w.server.url, bob, w.env, [None])
    assert len(first) == 1, first
    assert is_form(first[0]), first
    assert (w.provider.turns(), w.owned()) == (turns, owned), "the form starts nothing and calls no model"
    request = w.engine.deep_consent_request(w.deep(), ApprovalChannel.MCP_ELICITATION, w.ctxs["bob"])
    assert w.engine.consent_ledger.latest(w.ctxs["bob"].principal, request.binding_digest) is None, "nothing recorded"

    rounds = deep_rounds(w.server.url, bob, w.env, ["consent"])
    assert len(rounds) == 2, rounds
    assert is_form(rounds[0]), rounds
    audit_id = structured(rounds[1])["audit_id"]
    assert w.owned() - owned == {audit_id}, "the audit started exactly once"
    assert turns == 0, "no model turn happened before the requester's consent"
    found = w.engine.consent_ledger.latest(w.ctxs["bob"].principal, request.binding_digest)
    assert found is not None
    assert (found.decision, found.consumed_by) == ("consent", audit_id)
    settle(w.engine, audit_id, w.ctxs["bob"])

    again = deep_rounds(w.server.url, bob, w.env, [None])
    assert is_form(again[0]), "the consent was used: BM-14 asks again"
    assert w.owned() - owned == {audit_id}, "no second audit"
    second = refused(lambda: w.engine.audit_start(w.deep(), w.ctxs["bob"]))
    assert second.code is ErrorCode.AUTHORIZATION_REQUIRED
    assert "CONSUMED" in second.message, second.message


def test_a_decline_after_a_consent_refuses_and_the_consent_is_never_used(served: Served) -> None:
    w, bob = served, served.token("bob")
    owned, turns = w.owned(), w.provider.turns()
    first = deep_rounds(w.server.url, bob, w.env, [None])[0]
    assert is_form(first)
    _, consent = record(w.engine, w.ctxs["bob"], w.deep())  # a consent, then the host relays a decline
    assert consent.status == "CONSENTED"

    async def decline() -> object:
        import mcp_types as types

        async with mcp_session(w.server.url, bob, elicitation=True) as session_client:
            return await session_client.session.call_tool(
                "boundary_audit",
                {"environment_id": w.env, "mode": "deep", "wait_s": 0},
                allow_input_required=True,
                input_responses={CONSENT_KEY: types.ElicitResult(action="accept", content={"decision": "decline"})},
                request_state=first.request_state,
            )

    declined = anyio.run(decline)
    assert error_code(declined) == "AUTHORIZATION_REQUIRED", declined
    assert (w.owned(), w.provider.turns()) == (owned, turns), "nothing started, no model turn"
    assert w.engine.consent_ledger.consume(consent.consent_record_id, "aud_01JDT1QF8E7PNZ0000000000ZZ") is False
    after = refused(lambda: w.engine.audit_start(w.deep(), w.ctxs["bob"]))
    assert after.code is ErrorCode.AUTHORIZATION_REQUIRED
    assert "DECLINED" in after.message, after.message


def test_two_starts_racing_for_one_consent_start_one_audit(served: Served) -> None:
    """Scope amendment item 5: one recorded consent, two concurrent HTTP starts, exactly one audit."""
    from concurrent.futures import ThreadPoolExecutor

    w, bob = served, served.token("bob")
    _, consent = record(w.engine, w.ctxs["bob"], w.deep())
    assert consent.status == "CONSENTED"
    owned = w.owned()
    arguments = {"environment_id": w.env, "mode": "deep", "wait_s": 0}
    with ThreadPoolExecutor(max_workers=2) as pool:
        answers = list(pool.map(lambda _n: call(w.server.url, bob, "boundary_audit", arguments), range(2)))
    started = [structured(a)["audit_id"] for a in answers if not a.is_error]
    assert len(started) == 1, answers
    assert w.owned() - owned == set(started)
    loser = next(a for a in answers if a.is_error)
    assert error_code(loser) == "AUTHORIZATION_REQUIRED", loser
    settle(w.engine, started[0], w.ctxs["bob"])

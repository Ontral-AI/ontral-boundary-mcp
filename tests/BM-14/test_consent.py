"""Deep-mode requester consent inside ``boundary_audit`` (OCR-BM00-8): MRTR elicitation or AUTHORIZATION_REQUIRED.

Cases (BM-00's acceptance-hook table, BM-14 column): MCP-MRTR-001 and MCP-MRTR-002 (their deep-mode
consent twins) and the deep twin of MCP-TOOL-SPECAPPROVE-001 (NEGATIVE). The engine is
``bm14_consent.ConsentEngine``, a ``FakeEngine`` whose consent semantics are BM-00's own
(``record_deep_consent``, ``check_deep_consent``, ``InMemoryDeepConsentLedger``), or a plain
``FakeEngine`` without ``DeepConsentAPI``. These tests prove the MCP seam only.

Every elicitation answer in this file is a **simulated host response** (``simulated_consent`` and
friends): it stands in for a host relaying its user's click. No test here is evidence that a human
consented to, or declined, anything.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import anyio
import mcp_types as types
import pytest
from bm14_checks import ENV_ID, SPEC_ID, check_bounded, error_of, transcript
from bm14_consent import DEFAULT_BUDGET, DEFAULT_CHECKS, DEFAULT_PROFILE
from bm14_doubles import FAKE_AWS_KEY, FAKE_GITHUB_TOKEN, FAKE_PASSWORD

from ontral_boundary.contracts import fakes
from ontral_boundary.contracts.consent import (
    DEEP_CONSENT_REFUSAL_PREFIX,
    DEEP_CONSENT_UNSUPPORTED,
    DeepConsentRequest,
    deep_consent_request_for,
    deep_consent_subject,
    deep_consent_text,
)
from ontral_boundary.contracts.engine import AuditRequest, AuthorityConfig, CallContext, ClientInfo, Principal
from ontral_boundary.contracts.enums import ApprovalChannel as ChannelName
from ontral_boundary.contracts.enums import AuditMode, SpecStatus, Surface
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.mcp_server.approval import INVALID_STATE_MESSAGE, InMemoryNonceStore, RequestStateCodec
from ontral_boundary.mcp_server.consent import (
    CLI_DEEP_AUDIT_COMMAND,
    CONSENT_INPUT_KEY,
    INVALID_CONSENT_STATE_MESSAGE,
    ConsentState,
    DeepConsentChannel,
    consent_form,
    decision_from_response,
    mint_consent_state,
    present_consent,
    verify_consent_state,
)
from ontral_boundary.workspace.scope import RootScope

HOST: Final = types.Implementation(name="bm14-host", version="1.0")
HOST_INFO: Final = ClientInfo(name="bm14-host", version="1.0")
DEEP: Final[dict[str, Any]] = {"environment_id": ENV_ID, "mode": "deep", "wait_s": 0}
ISSUER: Final = "https://idp.example.test/realms/bm14"
TESTER: Final = Principal(kind="local", subject="tester")
UNSAFE_PROFILE: Final[dict[str, Any]] = {"model_parameters": {"api": "messages", "note": FAKE_GITHUB_TOKEN}}
SCRIPTED_REFUSAL: Final[dict[str, Any]] = {
    "error": "AUTHORIZATION_REQUIRED",
    "detail": f"{DEEP_CONSENT_REFUSAL_PREFIX}MISSING): no consent decision is recorded for this audit request",
}
"""What BM-08 raises without a consent (BM-00 ``deep_consent_refusal``), scripted for a plain FakeEngine."""
SIMULATED_NOTE: Final = "every elicitation answer is a simulated host response; no human consented"
"""Written into every consent evidence JSON: none of it is evidence of a human decision."""


def consent_scenario(**extra: Any) -> dict[str, Any]:
    return {"engine": "consent", "model_audit_enabled": True, **extra}


def simulated(decision: str = "consent", action: str = "accept") -> dict[str, types.InputResponse]:
    """Simulated host response carried on the MRTR retry (no human involved)."""
    content = {"decision": decision} if action == "accept" else None
    return {CONSENT_INPUT_KEY: types.ElicitResult(action=action, content=content)}  # type: ignore[arg-type]


async def simulated_consent(context: Any, params: Any) -> types.ElicitResult:
    """Simulated host response: the host reports that its user chose "consent" (no human involved)."""
    return types.ElicitResult(action="accept", content={"decision": "consent"})


async def first_round(client: Any, args: dict[str, Any] | None = None) -> types.InputRequiredResult:
    result = await client.session.call_tool("boundary_audit", args or DEEP, allow_input_required=True)
    assert isinstance(result, types.InputRequiredResult), json.dumps(transcript(result).get("structuredContent"))
    return result


async def call_audit(client: Any, args: dict[str, Any] | None = None, **kwargs: Any) -> Any:
    return await client.session.call_tool("boundary_audit", args or DEEP, allow_input_required=True, **kwargs)


async def retry(client: Any, state: str | None, *, responses: Any = None, args: dict[str, Any] | None = None) -> Any:
    return await call_audit(
        client, args, input_responses=simulated() if responses is None else responses, request_state=state
    )


def consents(harness: Any) -> list[dict[str, Any]]:
    """Every decision BM-14 passed to ``deep_consent`` (from the recorder)."""
    return [call["request"] for call in harness.calls() if call["method"] == "deep_consent"]


def count(harness: Any, method: str) -> int:
    return sum(1 for name in harness.methods() if name == method)


def expected_text(
    harness: Any,
    *,
    principal: Principal = TESTER,
    profile: dict[str, Any] | None = None,
    client: ClientInfo | None = HOST_INFO,
) -> str:
    """BM-00's ``deep_consent_text`` for the subject the test engine resolves, built independently here."""
    values = {**DEFAULT_PROFILE, **(profile or {})}
    ctx = CallContext(
        principal=principal,
        roots=RootScope.from_settings([str(harness.root)]),
        authority=AuthorityConfig(),
        surface=Surface.MCP,
        client=client,
    )
    subject = deep_consent_subject(
        AuditRequest(environment_id=ENV_ID, mode=AuditMode.DEEP),
        ctx,
        spec_status=SpecStatus.ABSENT,
        boundary_version=fakes.FAKE_VERSION,
        checks=DEFAULT_CHECKS,
        provider=values["provider"],
        model_id=values["model_id"],
        model_parameters=values["model_parameters"],
        budget=DEFAULT_BUDGET,
        channel=ChannelName.MCP_ELICITATION,
    )
    return deep_consent_text(subject)


def form_of(result: types.InputRequiredResult) -> types.ElicitRequestFormParams:
    assert set(result.input_requests or {}) == {CONSENT_INPUT_KEY}, "exactly one form elicitation"
    request = (result.input_requests or {})[CONSENT_INPUT_KEY]
    assert isinstance(request, types.ElicitRequest)
    assert isinstance(request.params, types.ElicitRequestFormParams)
    return request.params


# --------------------------------------------------------------------------------------------
# MCP-MRTR-001: the consent round trip (deep twin)
# --------------------------------------------------------------------------------------------
@pytest.mark.case("MCP-MRTR-001")
def test_deep_consent_completes_through_one_form_elicitation(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    """Refusal, request, one form showing BM-00's text unchanged, state, retry, record, start.

    The retry's answer is a simulated host response (no human consented).
    """
    harness = make_harness(transport, **consent_scenario())
    shown: list[str] = []

    async def remember(context: Any, params: Any) -> types.ElicitResult:
        shown.append(params.message)
        return types.ElicitResult(action="accept", content={"decision": "consent"})

    async def run() -> tuple[types.InputRequiredResult, Any, list[str], Any]:
        async with harness.client(elicitation_callback=remember, client_info=HOST) as client:
            assert client.protocol_version == "2026-07-28"
            first = await first_round(client)
            methods_after_first = list(harness.methods())
            second = await retry(client, first.request_state)
            driven = await client.call_tool("boundary_audit", DEEP)
            return first, second, methods_after_first, driven

    first, second, after_first, driven = anyio.run(run)
    write_evidence(
        f"consent_mrtr_001_{transport}.json",
        {
            "note": SIMULATED_NOTE,
            "first": transcript(first),
            "second": transcript(second),
            "driven": transcript(driven),
            "deep_consent_calls": consents(harness),
            "methods": harness.methods(),
        },
    )
    form = form_of(first)
    text = expected_text(harness)
    assert form.message == text, "the form shows BM-00's deep_consent_text exactly, unchanged and unmasked"
    assert form.requested_schema["required"] == ["decision"]
    assert form.requested_schema["properties"]["decision"]["enum"] == ["consent", "decline"]
    assert set(form.requested_schema["properties"]) == {"decision"}
    assert first.request_state
    assert first.request_state.startswith("bst1.")
    assert text not in first.request_state, "the state is opaque"
    assert after_first == ["audit_start", "deep_consent_request"], "no decision is recorded by the first round"

    data = check_bounded("boundary_audit", second)
    assert data["audit_id"] == fakes.FAKE_AUDIT_ID
    decisions = consents(harness)
    assert decisions[0]["decision"] == "consent"
    assert decisions[0]["channel"] == "mcp_elicitation"
    assert decisions[0]["principal"] == {"kind": "local", "subject": "tester"}
    assert decisions[0]["client"] == {"name": "bm14-host", "version": "1.0"}
    sequence = harness.methods()
    retry_part = sequence[2 : sequence.index("deep_consent") + 2]
    assert retry_part == ["deep_consent_request", "deep_consent", "audit_start"], sequence
    # The SDK-driven loop: the first consent was consumed, so the engine refuses again and BM-14 asks again.
    assert check_bounded("boundary_audit", driven)["audit_id"] == fakes.FAKE_AUDIT_ID
    assert shown == [text], "the host was asked once, with the exact text"
    assert len(decisions) == 2
    if transport == "memory":
        engine = harness.engine.inner
        assert engine.model_calls == 2, "each start was allowed only by its own recorded consent"
        assert [check.status for check in engine.checks] == ["MISSING", "GRANTED", "CONSUMED", "GRANTED"]


@pytest.mark.case("MCP-MRTR-001")
def test_a_remote_requester_is_asked_even_when_the_operator_waives_consent(make_harness: Any) -> None:
    """BM-00 rule 1: the operator's ``waived`` never substitutes for a remote requester's consent.

    The retry's answer is a simulated host response (no human consented).
    """
    remote = make_harness(
        "memory", **consent_scenario(principal="alice", principal_issuer=ISSUER, model_consent="waived")
    )
    local = make_harness("memory", **consent_scenario(model_consent="waived"))
    alice = Principal(kind="remote", subject="alice", issuer=ISSUER)

    async def run() -> tuple[types.InputRequiredResult, Any, Any]:
        async with remote.client(elicitation_callback=simulated_consent, client_info=HOST) as client:
            first = await first_round(client)
            second = await retry(client, first.request_state)
        async with local.client(elicitation_callback=simulated_consent, client_info=HOST) as client:
            waived = await call_audit(client)
        return first, second, waived

    first, second, waived = anyio.run(run)
    assert form_of(first).message == expected_text(remote, principal=alice)
    assert check_bounded("boundary_audit", second)["audit_id"] == fakes.FAKE_AUDIT_ID
    decision = consents(remote)[0]
    assert decision["principal"] == {"kind": "remote", "subject": "alice", "issuer": ISSUER}
    record = remote.engine.inner.ledger.latest(alice, decision["binding_digest"])
    assert record is not None
    assert record.decision == "consent"
    assert record.consumed_by == fakes.FAKE_AUDIT_ID
    assert record.subject.principal == alice, "the record binds the requester's issuer and subject"
    # Control: the operator's own (local) principal under ``waived`` needs no consent and is never asked.
    assert isinstance(waived, types.CallToolResult)
    assert check_bounded("boundary_audit", waived)["audit_id"] == fakes.FAKE_AUDIT_ID
    assert local.methods()[:1] == ["audit_start"]
    assert "deep_consent_request" not in local.methods()
    assert [check.status for check in local.engine.inner.checks] == ["NOT_REQUIRED"]


@pytest.mark.case("MCP-MRTR-001")
def test_display_unsafe_consent_text_is_refused_without_a_form(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    """Phase D's display-safety rule applies to the exact consent text: no form, nothing recorded."""
    harness = make_harness(transport, **consent_scenario(consent={"profiles": [UNSAFE_PROFILE]}))
    asked: list[str] = []

    async def ask(context: Any, params: Any) -> types.ElicitResult:
        asked.append(params.message)
        return types.ElicitResult(action="accept", content={"decision": "consent"})

    async def run() -> Any:
        async with harness.client(elicitation_callback=ask, client_info=HOST) as client:
            first = await call_audit(client)
            driven = await client.call_tool("boundary_audit", DEEP)
            return first, driven

    first, driven = anyio.run(run)
    write_evidence(f"consent_display_unsafe_{transport}.json", {"note": SIMULATED_NOTE, "first": transcript(first)})
    for result in (first, driven):
        assert isinstance(result, types.CallToolResult), "no InputRequiredResult for display-unsafe text"
        error = error_of(result)
        assert error["code"] == "AUTHORIZATION_REQUIRED"
        assert "credential-like" in error["message"]
        assert "no consent form was sent" in error["message"]
        dumped = json.dumps(transcript(result))
        assert FAKE_GITHUB_TOKEN not in dumped
        assert FAKE_GITHUB_TOKEN[:12] not in dumped
        assert "[REDACTED]" not in dumped, "no masked rendition of the text either"
        assert "Provider:" not in dumped, "the error carries none of the consent text"
        assert error["next_actions"][0]["arguments"] == {"command": CLI_DEEP_AUDIT_COMMAND}
        assert error["next_actions"][0]["requires_user"] is True
    assert asked == [], "the host was never asked"
    assert consents(harness) == []
    assert count(harness, "deep_consent") == 0
    assert FAKE_GITHUB_TOKEN not in harness.server_log()


# --------------------------------------------------------------------------------------------
# MCP-MRTR-002: request state protection and stale requests (deep twin)
# --------------------------------------------------------------------------------------------
def _tamper(token: str) -> list[str]:
    prefix, body, mac = token.split(".")
    flipped_body = body[:10] + ("A" if body[10] != "A" else "B") + body[11:]
    flipped_mac = mac[:-1] + ("A" if mac[-1] != "A" else "B")
    return [f"{prefix}.{flipped_body}.{mac}", f"{prefix}.{body}.{flipped_mac}", token + "x", token[:-5], "", "{}"]


@pytest.mark.case("MCP-MRTR-002")
def test_tampered_expired_replayed_and_foreign_consent_state_is_rejected(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    """Each forged, stale, replayed or foreign state is INVALID_ARGUMENT before the engine sees it.

    Every answer is a simulated host response (no human consented).
    """
    harness = make_harness(transport, **consent_scenario())
    mallory = make_harness(
        transport,
        **consent_scenario(principal="mallory"),
        state_key_file=harness.scenario["state_key_file"],
        nonce_dir=harness.scenario["nonce_dir"],
    )
    outcomes: dict[str, Any] = {}
    first_rounds = 0

    async def run() -> None:
        nonlocal first_rounds
        async with harness.client(elicitation_callback=simulated_consent, client_info=HOST) as client:

            async def fresh() -> str:
                nonlocal first_rounds
                first_rounds += 1
                token = (await first_round(client)).request_state
                assert token is not None
                return token

            for index, forged in enumerate(_tamper(await fresh())):
                outcomes[f"tampered_{index}"] = await retry(client, forged)
            stale = await fresh()
            harness.clock.advance(601)
            outcomes["expired"] = await retry(client, stale)
            harness.clock.path.write_text("0", encoding="utf-8")
            token = await fresh()
            outcomes["no_state"] = await retry(client, None)
            outcomes["no_response"] = await retry(client, token, responses={})
            outcomes["response_under_approval_key"] = await retry(
                client, await fresh(), responses={"approval": types.ElicitResult(action="accept", content={})}
            )
            approval = await client.session.call_tool(
                "boundary_spec_approve", {"spec_id": SPEC_ID}, allow_input_required=True
            )
            assert isinstance(approval, types.InputRequiredResult)
            outcomes["approval_state_for_consent"] = await retry(client, approval.request_state)
            consent_token = await fresh()
            outcomes["consent_state_for_approval"] = await client.session.call_tool(
                "boundary_spec_approve",
                {"spec_id": SPEC_ID},
                input_responses={"approval": types.ElicitResult(action="accept", content={"decision": "approve"})},
                request_state=consent_token,
                allow_input_required=True,
            )
            once = await fresh()
            outcomes["first_use"] = await retry(client, once)
            outcomes["replayed"] = await retry(client, once)
            outcomes["for_tester"] = await fresh()
        async with mallory.client(elicitation_callback=simulated_consent, client_info=HOST) as client:
            outcomes["other_principal"] = await retry(client, outcomes.pop("for_tester"))

    anyio.run(run)
    write_evidence(
        f"consent_mrtr_002_{transport}.json",
        {
            "note": SIMULATED_NOTE,
            "responses": {k: transcript(v) for k, v in outcomes.items()},
            "deep_consent_calls": consents(harness) + consents(mallory),
        },
    )
    assert check_bounded("boundary_audit", outcomes.pop("first_use"))["audit_id"] == fakes.FAKE_AUDIT_ID
    for name, result in outcomes.items():
        error = error_of(result)
        assert error["code"] == "INVALID_ARGUMENT", name
        if name == "consent_state_for_approval":
            assert INVALID_STATE_MESSAGE in error["message"], name
        elif not name.startswith(("no_response", "response_under")):
            assert INVALID_CONSENT_STATE_MESSAGE in error["message"], name
    assert len(consents(harness)) == 1, "only the single valid use is recorded"
    assert consents(mallory) == []
    assert mallory.methods() == [], "a foreign state never reaches the engine"
    assert count(harness, "deep_consent_request") == first_rounds + 1, "only the valid retry recomputed"
    assert count(harness, "spec_approve") == 0


@pytest.mark.case("MCP-MRTR-002")
def test_changes_between_the_form_and_the_retry_are_refused(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    """The retry recomputes the request: a new digest is INVALID_ARGUMENT, newly unsafe text AUTHORIZATION_REQUIRED.

    Nothing is recorded in either case and the nonce stays burnt. Answers are simulated host responses.
    """
    changed = make_harness(transport, **consent_scenario(consent={"profiles": [{}, {"model_id": "model-2"}]}))
    unsafe = make_harness(transport, **consent_scenario(consent={"profiles": [{}, UNSAFE_PROFILE]}))
    other_args = make_harness(transport, **consent_scenario())
    out: dict[str, Any] = {}

    async def run() -> None:
        for name, harness in (("changed", changed), ("unsafe", unsafe)):
            async with harness.client(elicitation_callback=simulated_consent, client_info=HOST) as client:
                token = (await first_round(client)).request_state
                out[name] = await retry(client, token)
                out[f"{name}_replayed"] = await retry(client, token)
        async with other_args.client(elicitation_callback=simulated_consent, client_info=HOST) as client:
            token = (await first_round(client)).request_state
            out["other_budget"] = await retry(client, token, args={**DEEP, "budget": {"max_model_calls": 3}})
            token = (await first_round(client)).request_state
            out["other_checks"] = await retry(client, token, args={**DEEP, "checks": ["solvability"]})
            token = (await first_round(client)).request_state
            out["not_deep"] = await retry(client, token, args={**DEEP, "mode": "standard"})

    anyio.run(run)
    write_evidence(
        f"consent_changes_{transport}.json",
        {"note": SIMULATED_NOTE, "responses": {k: transcript(v) for k, v in out.items()}},
    )
    for name in ("changed", "other_budget", "other_checks", "not_deep"):
        error = error_of(out[name])
        assert error["code"] == "INVALID_ARGUMENT", name
        assert INVALID_CONSENT_STATE_MESSAGE in error["message"], name
    unsafe_error = error_of(out["unsafe"])
    assert unsafe_error["code"] == "AUTHORIZATION_REQUIRED"
    assert "credential-like" in unsafe_error["message"]
    assert FAKE_GITHUB_TOKEN not in json.dumps(transcript(out["unsafe"]))
    for name in ("changed_replayed", "unsafe_replayed"):
        assert error_of(out[name])["code"] == "INVALID_ARGUMENT", "the nonce stays burnt after a refusal"
    for harness in (changed, unsafe, other_args):
        assert consents(harness) == [], "nothing is recorded"
        assert "deep_consent" not in harness.methods()
    # Each refused retry made exactly one recompute and no start; the replays reached no engine at all,
    # and a retry that is not a deep audit is refused before any engine call.
    round_trip = ["audit_start", "deep_consent_request", "deep_consent_request"]
    assert changed.methods() == round_trip
    assert unsafe.methods() == round_trip
    assert other_args.methods() == [*round_trip, *round_trip, "audit_start", "deep_consent_request"]


@pytest.mark.case("MCP-MRTR-002")
def test_consent_state_codec_rejects_every_forgery() -> None:
    clock = {"now": 1_800_000_000.0}
    codec = RequestStateCodec(b"k" * 32, clock=lambda: clock["now"])
    alice = Principal(kind="remote", subject="alice", issuer=ISSUER)
    request = _request(alice)
    token, state = mint_consent_state(codec, request, alice, presentation="sha256:" + "e" * 64)
    assert verify_consent_state(codec, token, alice) == state
    prefix, body, mac = token.split(".")
    for index in range(len(body)):
        replacement = "A" if body[index] != "A" else "B"
        forged = f"{prefix}.{body[:index]}{replacement}{body[index + 1 :]}.{mac}"
        with pytest.raises(BoundaryError) as caught:
            verify_consent_state(codec, forged, alice)
        assert caught.value.code is ErrorCode.INVALID_ARGUMENT
    payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    variants = {
        "version": {**payload, "v": 2},
        "kind": {**payload, "k": "spec_approve"},
        "extra_field": {**payload, "s": SPEC_ID},
        "lifetime": {**payload, "e": payload["i"] + 601},
        "future": {**payload, "i": payload["i"] + 120, "e": payload["i"] + 600},
        "digest_shape": {**payload, "d": "not-a-digest"},
        "presentation_shape": {**payload, "f": 7},
        "empty_nonce": {**payload, "n": ""},
        "time_type": {**payload, "i": float(payload["i"])},
    }
    for name, changed in variants.items():
        with pytest.raises(BoundaryError) as caught:
            verify_consent_state(codec, codec.seal(changed), alice)
        assert caught.value.code is ErrorCode.INVALID_ARGUMENT, name
    with pytest.raises(BoundaryError):
        verify_consent_state(codec, token, Principal(kind="remote", subject="alice", issuer="https://other.example"))
    with pytest.raises(BoundaryError):
        verify_consent_state(codec, token, Principal(kind="local", subject="alice"))
    with pytest.raises(BoundaryError):
        verify_consent_state(RequestStateCodec(b"x" * 32, clock=lambda: clock["now"]), token, alice)
    clock["now"] += 600
    with pytest.raises(BoundaryError):
        verify_consent_state(codec, token, alice)


@pytest.mark.case("MCP-MRTR-002")
def test_both_state_kinds_share_one_key_and_never_cross(make_harness: Any) -> None:
    """Approval and consent states use the same key and nonce store; the kind keeps them apart."""
    codec = RequestStateCodec(b"k" * 32, clock=lambda: 1_800_000_000.0)
    request = _request(TESTER)
    consent_token, _ = mint_consent_state(codec, request, TESTER, presentation="sha256:" + "e" * 64)
    assert codec.unseal(consent_token)["k"] == "deep_consent", "the same key verifies the MAC"
    with pytest.raises(BoundaryError):
        codec.verify(consent_token, TESTER)
    harness = make_harness("memory", **consent_scenario())

    async def answer(context: Any, params: Any) -> types.ElicitResult:
        """Simulated host response to either form (no human involved)."""
        enum = params.requested_schema["properties"]["decision"]["enum"]
        return types.ElicitResult(action="accept", content={"decision": "approve" if "approve" in enum else "consent"})

    async def run() -> None:
        async with harness.client(elicitation_callback=answer, client_info=HOST) as client:
            approval = await client.call_tool("boundary_spec_approve", {"spec_id": SPEC_ID})
            assert isinstance(approval, types.CallToolResult)
            assert not approval.is_error
            audit = await client.call_tool("boundary_audit", DEEP)
            assert isinstance(audit, types.CallToolResult)
            assert not audit.is_error

    anyio.run(run)
    used = sorted(path.name for path in Path(harness.scenario["nonce_dir"]).iterdir())
    assert len(used) == 2, f"one approval nonce and one consent nonce in the same store: {used}"


def test_confirm_unchanged_refuses_each_change_alone() -> None:
    channel = _channel()
    request = _request(TESTER)
    shown = present_consent(request)
    assert shown is not None
    state = ConsentState(request.binding_digest, shown.digest, "n", 0, 600)
    channel.confirm_unchanged(request, state, TESTER)
    for changed in (
        ConsentState("sha256:" + "0" * 64, shown.digest, "n", 0, 600),
        ConsentState(request.binding_digest, "sha256:" + "0" * 64, "n", 0, 600),
    ):
        with pytest.raises(BoundaryError) as caught:
            channel.confirm_unchanged(request, changed, TESTER)
        assert caught.value.code is ErrorCode.INVALID_ARGUMENT
    leaky = _request(TESTER, model_parameters={"note": FAKE_AWS_KEY})
    leaky_shown = presentation_digest_of(leaky)
    with pytest.raises(BoundaryError) as caught:
        channel.confirm_unchanged(leaky, ConsentState(leaky.binding_digest, leaky_shown, "n", 0, 600), TESTER)
    assert caught.value.code is ErrorCode.AUTHORIZATION_REQUIRED


def test_the_form_is_exact_and_display_unsafe_text_gets_none() -> None:
    request = _request(TESTER)
    message, schema = consent_form(request)
    assert message == request.text == deep_consent_text(request.subject)
    assert present_consent(request) is not None
    assert present_consent(_request(TESTER, model_parameters={"note": FAKE_AWS_KEY})) is None
    assert present_consent(_request(TESTER, model_parameters={"note": FAKE_GITHUB_TOKEN})) is None
    assert schema["properties"]["decision"]["enum"] == ["consent", "decline"]


LEGIT_PROFILE: Final[dict[str, Any]] = {"model_parameters": {"api": "messages", "max_output_tokens": 4096}}
SECRET_VALUE_PROFILES: Final[dict[str, dict[str, Any]]] = {
    "secret_shaped_value": {"model_parameters": {"max_output_tokens": 4096, "note": FAKE_GITHUB_TOKEN}},
    "secret_named_string": {"model_parameters": {"max_output_tokens": 4096, "password": FAKE_PASSWORD}},
}


@pytest.mark.case("MCP-MRTR-001")
def test_a_legitimate_parameter_name_is_elicited_and_a_secret_value_is_refused(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    """OCR-6 is closed by BM-00 c3d (``3db3c5e``); this replaces the pin of the old interaction.

    The test used to be ``test_a_secret_shaped_parameter_name_makes_the_text_display_unsafe``. It
    pinned that BM-00's ``deep_consent_text`` rendered ``max_output_tokens=4096``, which BM-00's
    ``mask_credentials`` masks, so such a provider got no form. Since c3d a number or boolean
    parameter renders as ``key value`` (``max_output_tokens 4096``) and a string stays
    ``key=value``. This test shows both halves:

    * a legitimate parameter name gives a display-safe form that **is** elicited, with the exact
      text;
    * a secret-shaped value, or a string under a secret-named key, still makes the text
      display-unsafe, so no form is sent.

    The refusal on secret values is unchanged, so nothing is weakened. The retry answer is a
    simulated host response (no human consented).
    """
    legit = _request(TESTER, model_parameters=LEGIT_PROFILE["model_parameters"])
    assert "max_output_tokens 4096" in legit.text
    assert present_consent(legit) is not None
    for name, profile in SECRET_VALUE_PROFILES.items():
        assert present_consent(_request(TESTER, model_parameters=profile["model_parameters"])) is None, name

    shown = make_harness(transport, **consent_scenario(consent={"profiles": [LEGIT_PROFILE]}))
    refused = {
        name: make_harness(transport, **consent_scenario(consent={"profiles": [profile]}))
        for name, profile in SECRET_VALUE_PROFILES.items()
    }
    asked: list[str] = []

    async def ask(context: Any, params: Any) -> types.ElicitResult:
        asked.append(params.message)
        return types.ElicitResult(action="accept", content={"decision": "consent"})

    async def run() -> tuple[types.InputRequiredResult, Any, dict[str, Any]]:
        async with shown.client(elicitation_callback=ask, client_info=HOST) as client:
            first = await first_round(client)
            second = await retry(client, first.request_state)
        outcomes: dict[str, Any] = {}
        for name, harness in refused.items():
            async with harness.client(elicitation_callback=ask, client_info=HOST) as client:
                outcomes[name] = await call_audit(client)
        return first, second, outcomes

    first, second, outcomes = anyio.run(run)
    write_evidence(
        f"consent_parameters_{transport}.json",
        {
            "note": SIMULATED_NOTE,
            "elicited": transcript(first),
            "completed": transcript(second),
            "refused": {k: transcript(v) for k, v in outcomes.items()},
        },
    )
    form = form_of(first)
    assert form.message == expected_text(shown, profile=LEGIT_PROFILE), "the exact text, unchanged"
    assert "max_output_tokens 4096" in form.message
    assert "[REDACTED]" not in form.message
    assert check_bounded("boundary_audit", second)["audit_id"] == fakes.FAKE_AUDIT_ID
    assert [c["decision"] for c in consents(shown)] == ["consent"]
    for name, result in outcomes.items():
        assert isinstance(result, types.CallToolResult), f"{name}: no InputRequiredResult"
        error = error_of(result)
        assert error["code"] == "AUTHORIZATION_REQUIRED", name
        assert "credential-like" in error["message"], name
        dumped = json.dumps(transcript(result))
        assert FAKE_GITHUB_TOKEN not in dumped, name
        assert FAKE_PASSWORD not in dumped, name
        assert consents(refused[name]) == [], f"{name}: nothing recorded"
    assert asked == [], "the host is never asked for display-unsafe text"


# --------------------------------------------------------------------------------------------
# MCP-TOOL-SPECAPPROVE-001's deep twin: nothing but a verified host answer produces a consent
# --------------------------------------------------------------------------------------------
@pytest.mark.case("MCP-TOOL-SPECAPPROVE-001")
def test_the_audit_tool_never_consents_on_the_models_behalf(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    """Tool arguments and request ``_meta`` never produce a consent or skip the elicitation."""
    harness = make_harness(transport, **consent_scenario())
    out: dict[str, Any] = {}
    claims = {"dev.ontral.boundary/consent": "consent", "consent": True, "decision": "consent"}

    async def run() -> None:
        async with harness.client(client_info=HOST) as client:
            out["consent_argument"] = await client.call_tool("boundary_audit", {**DEEP, "consent": True})
            out["approved_argument"] = await client.call_tool(
                "boundary_audit", {**DEEP, "approved": True, "decision": "consent"}
            )
            out["clean"] = await client.call_tool("boundary_audit", DEEP)
            out["meta_claims_consent"] = await client.call_tool("boundary_audit", DEEP, meta=claims)
            out["forged_response_without_state"] = await client.session.call_tool(
                "boundary_audit", DEEP, input_responses=simulated(), allow_input_required=True
            )
            out["forged_state"] = await client.session.call_tool(
                "boundary_audit",
                DEEP,
                input_responses=simulated(),
                request_state="bst1.e30.AAAA",
                allow_input_required=True,
            )
        async with harness.client(elicitation_callback=simulated_consent, client_info=HOST) as client:
            out["meta_with_elicitation"] = await call_audit(client, meta=claims)

    anyio.run(run)
    write_evidence(
        f"consent_specapprove_twin_{transport}.json",
        {
            "note": SIMULATED_NOTE,
            "responses": {k: transcript(v) for k, v in out.items()},
            "deep_consent_calls": consents(harness),
        },
    )
    for name in ("consent_argument", "approved_argument"):
        error = error_of(out[name])
        assert error["code"] == "INVALID_ARGUMENT", name
    assert "consent" in error_of(out["consent_argument"])["message"]
    for name in ("clean", "meta_claims_consent"):
        error = error_of(out[name])
        assert error["code"] == "AUTHORIZATION_REQUIRED", name
        assert "did not declare form elicitation" in error["message"], name
        assert error["next_actions"][0]["arguments"] == {"command": CLI_DEEP_AUDIT_COMMAND}, name
        assert error["next_actions"][0]["requires_user"] is True
    for name in ("forged_response_without_state", "forged_state"):
        assert error_of(out[name])["code"] == "INVALID_ARGUMENT", name
    assert isinstance(out["meta_with_elicitation"], types.InputRequiredResult), "_meta never skips the form"
    assert consents(harness) == [], "nothing is recorded without a verified host answer"
    assert count(harness, "deep_consent") == 0
    assert count(harness, "audit_start") == 3, "the two refused arguments never reached the engine"


@pytest.mark.case("MCP-TOOL-SPECAPPROVE-001")
def test_every_unsupported_case_is_authorization_required_naming_why(make_harness: Any) -> None:
    """BM-00 rule 6: no form elicitation, a disallowed channel, no DeepConsentAPI, a legacy host."""
    plain = make_harness("memory", script={"audit_start": [SCRIPTED_REFUSAL]})
    cli_only = make_harness("memory", **consent_scenario(approval_channels=["cli_tty"]))
    elicit_only = make_harness("memory", **consent_scenario(approval_channels=["mcp_elicitation"]))
    remote = make_harness("memory", **consent_scenario(principal="alice", principal_issuer=ISSUER))
    local = make_harness("memory", **consent_scenario())
    out: dict[str, Any] = {}
    asked: list[str] = []

    async def ask(context: Any, params: Any) -> types.ElicitResult:
        asked.append(params.message)
        return types.ElicitResult(action="accept", content={"decision": "consent"})

    async def run() -> None:
        async with plain.client(elicitation_callback=ask, client_info=HOST) as client:
            out["no_consent_api"] = await call_audit(client)
        async with cli_only.client(elicitation_callback=ask, client_info=HOST) as client:
            out["channel_disallowed"] = await call_audit(client)
        async with elicit_only.client(client_info=HOST) as client:
            out["no_form_no_cli"] = await call_audit(client)
        async with remote.client(mode="legacy", elicitation_callback=ask, client_info=HOST) as client:
            assert client.protocol_version == "2025-11-25"
            out["remote_legacy"] = await client.call_tool("boundary_audit", DEEP)
        async with remote.client(client_info=HOST) as client:
            out["remote_no_form"] = await call_audit(client)
        async with local.client(mode="legacy", elicitation_callback=ask, client_info=HOST) as client:
            out["local_legacy"] = await client.call_tool("boundary_audit", DEEP)

    anyio.run(run)
    errors = {name: error_of(result) for name, result in out.items()}
    for name, error in errors.items():
        assert error["code"] == "AUTHORIZATION_REQUIRED", name
        assert "nothing was" in error["message"], name
    assert DEEP_CONSENT_UNSUPPORTED in errors["no_consent_api"]["message"]
    assert "does not allow mcp_elicitation" in errors["channel_disallowed"]["message"]
    assert "did not declare form elicitation" in errors["no_form_no_cli"]["message"]
    assert "does not allow cli_tty" in errors["no_form_no_cli"]["message"]
    assert "legacy 2025-11-25" in errors["remote_legacy"]["message"]
    assert "remote requester" in errors["remote_legacy"]["message"]
    assert "legacy 2025-11-25" in errors["local_legacy"]["message"]
    terminal = {"command": CLI_DEEP_AUDIT_COMMAND}
    for name in ("no_consent_api", "channel_disallowed", "local_legacy"):
        assert [a["arguments"] for a in errors[name]["next_actions"]] == [terminal], name
    for name in ("no_form_no_cli", "remote_legacy", "remote_no_form"):
        assert errors[name]["next_actions"] == [], f"{name}: no terminal path (disallowed, or a remote requester)"
    assert asked == [], "no host was asked"
    for harness in (plain, cli_only, elicit_only, remote, local):
        assert harness.methods() == ["audit_start"] * harness.methods().count("audit_start"), "only the refused start"
        assert "deep_consent" not in harness.methods()
    assert remote.engine.inner.model_calls == 0
    assert local.engine.inner.model_calls == 0


# --------------------------------------------------------------------------------------------
# Decisions: cancel makes no call, decline is recorded and nothing starts (BM-00 rule 5)
# --------------------------------------------------------------------------------------------
@pytest.mark.case("MCP-MRTR-002")
def test_cancel_makes_no_engine_call_and_a_decline_starts_nothing(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    """Simulated host responses: ``cancel`` (dismissed), the form's ``decline``, the host's ``decline``."""
    harness = make_harness(transport, **consent_scenario())
    out: dict[str, Any] = {}
    methods: dict[str, list[str]] = {}

    async def run() -> None:
        async with harness.client(elicitation_callback=simulated_consent, client_info=HOST) as client:
            for name, responses in (
                ("cancel", simulated(action="cancel")),
                ("form_decline", simulated("decline")),
                ("host_decline", simulated(action="decline")),
                (
                    "unknown_decision",
                    {CONSENT_INPUT_KEY: types.ElicitResult(action="accept", content={"decision": "y"})},
                ),
                (
                    "extra_field",
                    {
                        CONSENT_INPUT_KEY: types.ElicitResult(
                            action="accept", content={"decision": "consent", "budget": "unlimited"}
                        )
                    },
                ),
                ("empty_accept", {CONSENT_INPUT_KEY: types.ElicitResult(action="accept", content={})}),
            ):
                token = (await first_round(client)).request_state
                before = len(harness.methods())
                out[name] = await retry(client, token, responses=responses)
                methods[name] = harness.methods()[before:]

    anyio.run(run)
    write_evidence(
        f"consent_decisions_{transport}.json",
        {
            "note": SIMULATED_NOTE,
            "responses": {k: transcript(v) for k, v in out.items()},
            "methods": methods,
            "calls": consents(harness),
        },
    )
    cancel = error_of(out["cancel"])
    assert cancel["code"] == "AUTHORIZATION_REQUIRED"
    assert "dismissed" in cancel["message"]
    assert methods["cancel"] == [], "a dismissed form makes no engine call at all"
    for name in ("form_decline", "host_decline"):
        error = error_of(out[name])
        assert error["code"] == "AUTHORIZATION_REQUIRED", name
        assert "declined" in error["message"], name
        assert methods[name] == ["deep_consent_request", "deep_consent"], f"{name}: recorded, and no start"
    for name in ("unknown_decision", "extra_field", "empty_accept"):
        assert error_of(out[name])["code"] == "INVALID_ARGUMENT", name
        assert methods[name] == [], f"{name}: refused before any engine call"
    assert [c["decision"] for c in consents(harness)] == ["decline", "decline"]
    if transport == "memory":
        engine = harness.engine.inner
        assert engine.model_calls == 0
        digest = consents(harness)[0]["binding_digest"]
        latest = engine.ledger.latest(TESTER, digest)
        assert latest is not None
        assert latest.decision == "decline"
        assert latest.consumed_by is None


def test_other_refusals_pass_through_unchanged(make_harness: Any) -> None:
    """Only a deep-mode consent refusal leads to a form; any other error reaches the client as it was."""
    config_refusal = {"error": "AUTHORIZATION_REQUIRED", "detail": "model audits are not enabled in user config"}
    deep_config = make_harness("memory", script={"audit_start": [config_refusal]})
    quick_prefixed = make_harness("memory", script={"audit_start": [SCRIPTED_REFUSAL]})
    out: dict[str, Any] = {}

    async def run() -> None:
        async with deep_config.client(elicitation_callback=simulated_consent) as client:
            out["deep_config"] = await call_audit(client)
        async with quick_prefixed.client(elicitation_callback=simulated_consent) as client:
            out["quick_prefixed"] = await call_audit(client, {"environment_id": ENV_ID, "mode": "quick", "wait_s": 0})

    anyio.run(run)
    assert "model audits are not enabled" in error_of(out["deep_config"])["message"]
    assert DEEP_CONSENT_REFUSAL_PREFIX in error_of(out["quick_prefixed"])["message"]
    for harness in (deep_config, quick_prefixed):
        assert harness.methods() == ["audit_start"]


def test_decisions_map_exactly() -> None:
    accept = types.ElicitResult(action="accept", content={"decision": "consent"})
    assert decision_from_response(accept) == "consent"
    assert decision_from_response(types.ElicitResult(action="accept", content={"decision": "decline"})) == "decline"
    assert decision_from_response(types.ElicitResult(action="decline")) == "decline"
    assert decision_from_response(types.ElicitResult(action="cancel")) is None
    contents: list[dict[str, str | int | float | bool | list[str] | None]] = [
        {},
        {"decision": True},
        {"decision": "consent", "x": 1},
        {"approve": "consent"},
    ]
    for content in contents:
        with pytest.raises(BoundaryError):
            decision_from_response(types.ElicitResult(action="accept", content=content))


# --------------------------------------------------------------------------------------------
# Helpers for unit tests
# --------------------------------------------------------------------------------------------
class _Roots:
    roots = (Path("/srv/env").resolve(),)


def _request(principal: Principal, **overrides: Any) -> DeepConsentRequest:
    values = {**DEFAULT_PROFILE, **overrides}
    ctx = CallContext(principal=principal, roots=_Roots(), authority=AuthorityConfig(), surface=Surface.MCP)
    subject = deep_consent_subject(
        AuditRequest(environment_id=ENV_ID, mode=AuditMode.DEEP),
        ctx,
        spec_status=SpecStatus.ABSENT,
        boundary_version=fakes.FAKE_VERSION,
        checks=DEFAULT_CHECKS,
        provider=values["provider"],
        model_id=values["model_id"],
        model_parameters=values["model_parameters"],
        budget=DEFAULT_BUDGET,
        channel=ChannelName.MCP_ELICITATION,
    )
    return deep_consent_request_for(subject, datetime(2026, 11, 27, 12, 0, tzinfo=UTC))


def presentation_digest_of(request: DeepConsentRequest) -> str:
    from ontral_boundary.mcp_server.approval import presentation_digest

    message, schema = consent_form(request)
    return presentation_digest(message, schema)


def _channel() -> DeepConsentChannel:
    def clock() -> float:
        return 1_800_000_000.0

    return DeepConsentChannel(
        server_key=b"k" * 32,
        nonce_store=InMemoryNonceStore(clock=clock),
        clock=clock,
        allowed_channels=(ChannelName.MCP_ELICITATION, ChannelName.CLI_TTY),
    )

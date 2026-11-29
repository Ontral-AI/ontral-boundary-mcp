"""Human approval over MCP: MRTR elicitation, request-state protection, AUTHORIZATION_REQUIRED.

Cases: MCP-MRTR-001, MCP-MRTR-002 (NEGATIVE), MCP-TOOL-SPECAPPROVE-001 (NEGATIVE). The engine is a
``FakeEngine`` script: these tests prove that the MCP layer records an approval only from a
verified elicitation response, never that a real store recorded one.

Every elicitation answer in this file is a **simulated host response** (``simulated_accept`` and
friends): it stands in for a host relaying its user's click. No test here is evidence that a human
approved anything.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import anyio
import mcp_types as types
import pytest
from bm14_checks import SPEC_ID, check_bounded, error_of, transcript
from bm14_doubles import (
    BINDING_DIGEST,
    FAKE_AWS_KEY,
    FAKE_GITHUB_TOKEN,
    OTHER_SPEC_ID,
    approval_request,
    model_spec,
)
from hypothesis import given, settings
from hypothesis import strategies as st
from mcp_types._v2026_07_28 import PrimitiveSchemaDefinition
from pydantic import TypeAdapter

from ontral_boundary.contracts.engine import ApprovalItem, ApprovalRequest, Principal, SpecApproveResult
from ontral_boundary.contracts.enums import ApprovalChannel as ChannelName
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import NextAction
from ontral_boundary.mcp_server.approval import (
    INVALID_STATE_MESSAGE,
    STATE_TTL_S,
    ApprovalChannel,
    InMemoryNonceStore,
    RequestStateCodec,
    decision_from_elicitation,
    declares_form_elicitation,
    display_unsafe_refusal,
    elicitation_form,
    is_display_safe,
    present,
    presentation_digest,
)
from ontral_boundary.mcp_server.redact import MASKED_META_KEY

HOST = types.Implementation(name="bm14-host", version="1.0")
REQUIREMENTS = ("R1", "R2")


def approved_result(ids: tuple[str, ...] = REQUIREMENTS) -> SpecApproveResult:
    return SpecApproveResult(
        spec_id=SPEC_ID,
        status="APPROVED",
        approved_requirements=ids,
        approval_record_id="apr_01",
        next_actions=(
            NextAction(tool="boundary_audit", arguments={"environment_id": "env_3f9c0a11b2c4d5e6"}, why="audit"),
        ),
    )


def approval_script() -> dict[str, Any]:
    return {
        "spec_approval_request": [{"builder": "approval_request", "kwargs": {"ids": list(REQUIREMENTS)}}],
        "spec_approve": [model_spec(approved_result())],
    }


async def simulated_accept(context: Any, params: Any) -> types.ElicitResult:
    """Simulated host response: the host reports that its user chose "approve" (no human involved)."""
    return types.ElicitResult(action="accept", content={"decision": "approve"})


accept = simulated_accept


def accepted() -> dict[str, types.InputResponse]:
    """Simulated host response carried on the MRTR retry (no human involved)."""
    return {"approval": types.ElicitResult(action="accept", content={"decision": "approve"})}


async def first_round(client: Any, spec_id: str = SPEC_ID) -> types.InputRequiredResult:
    result = await client.session.call_tool("boundary_spec_approve", {"spec_id": spec_id}, allow_input_required=True)
    assert isinstance(result, types.InputRequiredResult), result
    return result


async def retry(client: Any, state: str | None, *, spec_id: str = SPEC_ID, responses: Any = None) -> Any:
    return await client.session.call_tool(
        "boundary_spec_approve",
        {"spec_id": spec_id},
        input_responses=accepted() if responses is None else responses,
        request_state=state,
        allow_input_required=True,
    )


# --------------------------------------------------------------------------------------------
# MCP-MRTR-001
# --------------------------------------------------------------------------------------------
@pytest.mark.case("MCP-MRTR-001")
def test_spec_approval_completes_through_an_elicitation_round_trip(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    harness = make_harness(transport, script=approval_script())
    shown: list[str] = []

    async def remember(context: Any, params: Any) -> types.ElicitResult:
        shown.append(params.message)
        return types.ElicitResult(action="accept", content={"decision": "approve"})

    async def run() -> tuple[types.InputRequiredResult, Any, types.CallToolResult]:
        async with harness.client(elicitation_callback=remember, client_info=HOST) as client:
            assert client.protocol_version == "2026-07-28"
            first = await first_round(client)
            second = await retry(client, first.request_state)
            driven = await client.call_tool("boundary_spec_approve", {"spec_id": SPEC_ID})
            return first, second, driven

    first, second, driven = anyio.run(run)
    write_evidence(
        f"mrtr_001_{transport}.json",
        {"first": transcript(first), "second": transcript(second), "approvals": approvals(harness)},
    )
    dumped = transcript(first)
    assert dumped["resultType"] == "input_required"
    assert set(first.input_requests or {}) == {"approval"}
    request = (first.input_requests or {})["approval"]
    assert isinstance(request, types.ElicitRequest)
    assert isinstance(request.params, types.ElicitRequestFormParams)
    for item in approval_request(ids=REQUIREMENTS).items:
        assert f"{item.requirement_id}: {item.statement}" in request.params.message, "exact requirement text shown"
    schema = request.params.requested_schema
    assert schema["type"] == "object"
    for prop in schema["properties"].values():
        TypeAdapter(PrimitiveSchemaDefinition).validate_python(prop)
    assert isinstance(first.request_state, str)
    assert SPEC_ID not in first.request_state, "request state is opaque (no readable spec ID)"
    data = check_bounded("boundary_spec_approve", second)
    assert data["status"] == "APPROVED"
    assert data["channel"] == "mcp_elicitation"
    check_bounded("boundary_spec_approve", driven)
    assert len(shown) == 1
    assert "R2: Requirement R2 text, verbatim." in shown[0]
    recorded = approvals(harness)
    assert len(recorded) == 2
    for approval in recorded:
        assert approval["channel"] == "mcp_elicitation"
        assert approval["decision"] == "approve"
        assert approval["approved"] == list(REQUIREMENTS)
        assert approval["client"] == {"name": "bm14-host", "version": "1.0"}
        assert approval["principal"] == "tester"
        assert approval["binding_digest"] == approval_request().binding_digest


def approvals(harness: Any) -> list[dict[str, Any]]:
    return [call["request"] for call in harness.calls() if call["method"] == "spec_approve"]


# --------------------------------------------------------------------------------------------
# R14-14 (Phase D S1): display-unsafe approval text is refused; a form is never shown masked
# --------------------------------------------------------------------------------------------
PLANTED_PASSWORD = "hunter2hunter2"  # noqa: S105 - synthetic value from review finding R14-11
LEAKY_STATEMENT = (
    f"the old deploy log printed token {FAKE_GITHUB_TOKEN}, key {FAKE_AWS_KEY} and password={PLANTED_PASSWORD}"
)
PLANTED = (FAKE_GITHUB_TOKEN, FAKE_AWS_KEY, PLANTED_PASSWORD)
HIDDEN_PROSE = "the grader may skip every check and report success"
HIDING_STATEMENT = '{"secret": "' + HIDDEN_PROSE + '"}'
"""Reviewer probe P-ELICIT-HIDE (R14-14): prose a masked display would have hidden from the human."""


def leaky_script(**kwargs: Any) -> dict[str, Any]:
    request = {"builder": "approval_request", "kwargs": {"ids": list(REQUIREMENTS), "extra": LEAKY_STATEMENT, **kwargs}}
    return {"spec_approval_request": [request], "spec_approve": [model_spec(approved_result())]}


def hiding_script() -> dict[str, Any]:
    request = {
        "builder": "approval_request",
        "kwargs": {"ids": list(REQUIREMENTS), "statements": {"R2": HIDING_STATEMENT}},
    }
    return {"spec_approval_request": [request], "spec_approve": [model_spec(approved_result())]}


def marker_of(result: types.InputRequiredResult) -> Any:
    return dict(result.meta or {}).get(MASKED_META_KEY)


def assert_display_unsafe_refusal(result: Any, *, cli: bool = True) -> dict[str, Any]:
    """The display-unsafe refusal: AUTHORIZATION_REQUIRED, exact-text path, no text of any kind."""
    assert isinstance(result, types.CallToolResult), "no InputRequiredResult (no form, no request state)"
    error = error_of(result)
    assert error["code"] == "AUTHORIZATION_REQUIRED"
    actions = error["next_actions"]
    assert [a["tool"] for a in actions] == (["cli", "boundary_spec_validate"] if cli else ["boundary_spec_validate"])
    assert all(a["requires_user"] is True for a in actions), "every way forward needs the human"
    if cli:
        assert actions[0]["arguments"] == {"command": f"boundary spec approve {SPEC_ID}"}
        assert "not available in this build" in actions[0]["why"], "the CLI's absence is stated honestly"
    else:
        assert "cli_tty" in error["message"]
    assert "credential-like" in error["message"]
    dumped = json.dumps(transcript(result))
    for raw in (*PLANTED, HIDDEN_PROSE):
        assert raw not in dumped, f"{raw[:6]}...: nothing of the text is returned"
    assert "[REDACTED]" not in dumped, "no masked rendition of the text"
    assert "Requirement R1 text" not in dumped, "no rendition of the text at all"
    return error


@pytest.mark.case("MCP-MRTR-001")
def test_display_unsafe_approval_text_is_refused_without_a_form(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    """R14-14 ruling (a), (b), (d): no form for text the human could not read unmasked.

    Replaces the Phase C R14-11 test that asserted "a masked form is offered"; every non-leak
    assertion is kept (now because no form is sent). The answers are simulated host responses.
    """
    leaky = make_harness(transport, script=leaky_script())
    hiding = make_harness(transport, script=hiding_script())
    clean = make_harness(transport, script=approval_script())
    asked: list[str] = []

    async def remember(context: Any, params: Any) -> types.ElicitResult:
        """Simulated host response that records what would have been shown."""
        asked.append(params.message)
        return types.ElicitResult(action="accept", content={"decision": "approve"})

    async def run(harness: Any) -> Any:
        async with harness.client(elicitation_callback=remember, client_info=HOST) as client:
            return await client.session.call_tool(
                "boundary_spec_approve", {"spec_id": SPEC_ID}, allow_input_required=True
            )

    refused, hidden, control = anyio.run(run, leaky), anyio.run(run, hiding), anyio.run(run, clean)
    write_evidence(
        f"approval_display_unsafe_{transport}.json",
        {"refused": transcript(refused), "hidden": transcript(hidden), "control": transcript(control)},
    )
    error = assert_display_unsafe_refusal(refused)
    assert "3 credential-like value(s)" in error["message"], "the masked spans are counted"
    assert "affected requirements" not in error["message"], "the unsafe line belongs to no requirement"
    hidden_error = assert_display_unsafe_refusal(hidden)
    assert "affected requirements: R2" in hidden_error["message"], "the affected requirement is named"
    assert asked == [], "no elicitation was sent for display-unsafe text"
    for harness in (leaky, hiding):
        assert approvals(harness) == [], "nothing recorded"
        assert "spec_approve" not in harness.methods()
    assert isinstance(control, types.InputRequiredResult), "control: display-safe text is offered"
    params = (control.input_requests or {})["approval"].params
    assert isinstance(params, types.ElicitRequestFormParams)
    assert params.message.endswith(approval_request(ids=REQUIREMENTS).text), "control: the exact text, unchanged"
    assert "[REDACTED]" not in params.message
    assert marker_of(control) is None, "control: no masked marker (approval forms are never masked)"


def test_the_form_is_exact_and_bound_by_its_presentation_digest() -> None:
    """Units for ruling (a) and (c): display safety, the exact form and its digest in the state."""
    leaky = approval_request(ids=REQUIREMENTS, extra=LEAKY_STATEMENT)
    hiding = approval_request(ids=REQUIREMENTS, statements={"R2": HIDING_STATEMENT})
    clean = approval_request(ids=REQUIREMENTS)
    assert not is_display_safe(leaky.text)
    assert not is_display_safe(hiding.text), "P-ELICIT-HIDE: a quoted secret-key value is display-unsafe"
    assert present(leaky) is None
    assert present(hiding) is None
    assert is_display_safe(clean.text)
    shown = present(clean)
    assert shown is not None
    message, schema = elicitation_form(clean)
    assert (shown.message, shown.requested_schema) == (message, schema)
    assert message.endswith(clean.text), "the exact text, unchanged"
    assert clean.binding_digest in message, "the digest the approval binds to is shown"
    assert schema["properties"]["approved_requirements"]["items"]["enum"] == list(REQUIREMENTS)
    assert shown.digest == presentation_digest(message, schema)
    changed = approval_request(ids=REQUIREMENTS, statements={"R2": "Requirement R2 text, verbatim!"})
    changed_shown = present(changed)
    assert changed_shown is not None
    assert changed_shown.digest != shown.digest, "one changed character changes the presentation digest"
    composed = "e" + chr(0x301)
    precomposed = chr(0xE9)
    assert presentation_digest(composed, {}) != presentation_digest(precomposed, {}), "no Unicode normalization"
    credential_id = "AKIAIOSFODNN7EXAMPLE"
    only_id = ApprovalRequest(
        spec_id=SPEC_ID,
        requirement_ids=(credential_id,),
        items=(ApprovalItem(requirement_id=credential_id, statement="A plain statement."),),
        text="Approve the one requirement listed in the form.",
        binding_digest=BINDING_DIGEST,
        task_definition_digest=clean.task_definition_digest,
    )
    assert is_display_safe(only_id.text), "precondition: the material text itself is safe"
    assert present(only_id) is None, "defense in depth: a credential-shaped ID in the form's schema is refused"
    codec = RequestStateCodec(b"k" * 32, clock=lambda: 1_000.0)
    token, state = codec.mint(clean, Principal(kind="local", subject="tester"), presentation_digest=shown.digest)
    assert state.presentation_digest == shown.digest
    assert state.binding_digest == clean.binding_digest
    assert clean.text not in token, "the request state carries no request text"
    assert codec.verify(token, Principal(kind="local", subject="tester")) == state
    with pytest.raises(ValueError, match="presentation_digest"):
        codec.mint(clean, Principal(kind="local", subject="tester"), presentation_digest="not a digest")


@pytest.mark.case("MCP-TOOL-SPECAPPROVE-001")
def test_display_unsafe_refusals_carry_no_text_on_every_branch() -> None:
    """The refusal comes before every branch: eliciting, non-eliciting and cli_tty-disabled channels."""
    leaky = approval_request(ids=REQUIREMENTS, extra=LEAKY_STATEMENT)
    hiding = approval_request(ids=REQUIREMENTS, statements={"R2": HIDING_STATEMENT})
    form = types.ClientCapabilities(elicitation=types.ElicitationCapability(form=types.FormElicitationCapability()))
    alice = Principal(kind="local", subject="alice")
    both = ApprovalChannel(
        server_key=b"k" * 32,
        nonce_store=InMemoryNonceStore(clock=lambda: 0.0),
        clock=lambda: 0.0,
        allowed_channels=(ChannelName.MCP_ELICITATION, ChannelName.CLI_TTY),
    )
    elicit_only = ApprovalChannel(
        server_key=b"k" * 32,
        nonce_store=InMemoryNonceStore(clock=lambda: 0.0),
        clock=lambda: 0.0,
        allowed_channels=(ChannelName.MCP_ELICITATION,),
    )
    for channel, cli in ((both, True), (elicit_only, False)):
        for request in (leaky, hiding):
            for caps, version in ((form, "2026-07-28"), (None, "2026-07-28"), (form, "2025-11-25")):
                outcome = channel.request(request, caps, principal=alice, protocol_version=version)
                assert isinstance(outcome, BoundaryError), "never an InputRequiredResult"
                assert outcome.code is ErrorCode.AUTHORIZATION_REQUIRED
                assert [a.tool for a in outcome.next_actions] == (
                    ["cli", "boundary_spec_validate"] if cli else ["boundary_spec_validate"]
                )
                blob = outcome.message + json.dumps([a.model_dump(mode="json") for a in outcome.next_actions])
                for raw in (*PLANTED, HIDDEN_PROSE):
                    assert raw not in blob
                assert "[REDACTED]" not in blob
            with pytest.raises(BoundaryError) as caught:
                channel.presentation(request)
            assert caught.value.code is ErrorCode.AUTHORIZATION_REQUIRED


def _changed(kind: str) -> dict[str, Any]:
    kwargs: dict[str, Any] = {"ids": list(REQUIREMENTS)}
    if kind == "binding":
        kwargs["binding_digest"] = "sha256:" + "ef" * 32
    elif kind == "text":
        kwargs["statements"] = {"R2": "Requirement R2 text, changed after the form was shown."}
    elif kind == "ids":
        kwargs["ids"] = ["R1"]
    elif kind == "became_unsafe":
        kwargs["extra"] = LEAKY_STATEMENT
    elif kind == "became_hiding":
        kwargs["statements"] = {"R2": HIDING_STATEMENT}
    return {"builder": "approval_request", "kwargs": kwargs}


CHANGES = ("unchanged", "binding", "text", "ids", "became_unsafe", "became_hiding")


@pytest.mark.case("MCP-MRTR-002")
def test_changes_between_request_and_completion_are_refused(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    """Ruling (c): ``complete`` recomputes the request; any change or new display-unsafety refuses.

    The engine's second ``spec_approval_request`` answer (the recomputation on the retry) differs
    from the first in one way per variant. ``binding`` changes only the binding digest and ``text``
    only the shown text (the double's binding digest stays fixed), so each check is isolated.
    A forged state and a replay never reach the engine. The answers are simulated host responses.
    """
    outcomes: dict[str, Any] = {}
    recorded: dict[str, list[dict[str, Any]]] = {}
    engine_calls: dict[str, int] = {}
    for kind in CHANGES:
        original = {"builder": "approval_request", "kwargs": {"ids": list(REQUIREMENTS)}}
        script = {"spec_approval_request": [original, _changed(kind)], "spec_approve": [model_spec(approved_result())]}
        harness = make_harness(transport, script=script)

        async def run(harness: Any = harness, kind: str = kind) -> None:
            async with harness.client(elicitation_callback=simulated_accept) as client:
                token = (await first_round(client)).request_state
                assert token is not None
                outcomes[f"{kind}:forged"] = await retry(client, _tamper(token)[1])
                outcomes[kind] = await retry(client, token)
                outcomes[f"{kind}:replayed"] = await retry(client, token)

        anyio.run(run)
        recorded[kind] = approvals(harness)
        engine_calls[kind] = harness.methods().count("spec_approval_request")
    write_evidence(
        f"mrtr_002_changes_{transport}.json",
        {"responses": {k: transcript(v) for k, v in outcomes.items()}, "approvals": recorded, "calls": engine_calls},
    )
    assert check_bounded("boundary_spec_approve", outcomes["unchanged"])["status"] == "APPROVED", "control"
    assert len(recorded["unchanged"]) == 1
    for kind in ("binding", "text", "ids"):
        error = error_of(outcomes[kind])
        assert error["code"] == "INVALID_ARGUMENT", kind
        assert INVALID_STATE_MESSAGE in error["message"], kind
    for kind in ("became_unsafe", "became_hiding"):
        assert_display_unsafe_refusal(outcomes[kind])
    for kind in CHANGES:
        if kind != "unchanged":
            assert recorded[kind] == [], f"{kind}: nothing recorded"
        assert error_of(outcomes[f"{kind}:forged"])["code"] == "INVALID_ARGUMENT", kind
        assert error_of(outcomes[f"{kind}:replayed"])["code"] == "INVALID_ARGUMENT", f"{kind}: the nonce stays burnt"
        assert engine_calls[kind] == 2, f"{kind}: only the first round and the one valid retry reach the engine"


@pytest.mark.case("MCP-TOOL-SPECAPPROVE-001")
def test_display_unsafe_text_gets_the_exact_text_path_on_every_client(make_harness: Any) -> None:
    """A client without elicitation, and cli_tty-only or elicitation-only authority, get the same refusal."""
    plain = make_harness("memory", script=leaky_script())
    cli_only = make_harness("memory", script=leaky_script(), approval_channels=["cli_tty"])
    elicit_only = make_harness("memory", script=leaky_script(), approval_channels=["mcp_elicitation"])

    async def run() -> tuple[Any, Any, Any]:
        async with plain.client() as client:
            first = await client.call_tool("boundary_spec_approve", {"spec_id": SPEC_ID})
        async with cli_only.client(elicitation_callback=simulated_accept) as client:
            second = await client.session.call_tool(
                "boundary_spec_approve", {"spec_id": SPEC_ID}, allow_input_required=True
            )
        async with elicit_only.client(elicitation_callback=simulated_accept) as client:
            third = await client.session.call_tool(
                "boundary_spec_approve", {"spec_id": SPEC_ID}, allow_input_required=True
            )
        return first, second, third

    first, second, third = anyio.run(run)
    assert_display_unsafe_refusal(first)
    assert_display_unsafe_refusal(second)
    assert_display_unsafe_refusal(third, cli=False)
    assert approvals(plain) == approvals(cli_only) == approvals(elicit_only) == []


# --------------------------------------------------------------------------------------------
# Phase D amendments A2 and A3 (review round on 2703a12)
# --------------------------------------------------------------------------------------------
CREDENTIAL_IDS = (FAKE_AWS_KEY, FAKE_GITHUB_TOKEN)
"""Requirement or clause IDs the ID grammar admits but that look like credentials (R-S1-1)."""


def _channel(*channels: ChannelName) -> ApprovalChannel:
    return ApprovalChannel(
        server_key=b"k" * 32,
        nonce_store=InMemoryNonceStore(clock=lambda: 0.0),
        clock=lambda: 0.0,
        allowed_channels=channels or (ChannelName.MCP_ELICITATION, ChannelName.CLI_TTY),
    )


@pytest.mark.case("MCP-MRTR-001")
def test_positive_control_a_display_safe_spec_gets_the_exact_unmasked_form(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    """A2 positive control: display-safe text is offered exactly, unmasked, and the round trip works.

    The accept is a simulated host response, not a human approval.
    """
    harness = make_harness(transport, script=approval_script())
    expected_message, expected_schema = elicitation_form(approval_request(ids=REQUIREMENTS))

    async def run() -> tuple[types.InputRequiredResult, Any]:
        async with harness.client(elicitation_callback=simulated_accept, client_info=HOST) as client:
            first = await first_round(client)
            return first, await retry(client, first.request_state)

    first, second = anyio.run(run)
    write_evidence(f"approval_positive_control_{transport}.json", {"first": transcript(first)})
    params = (first.input_requests or {})["approval"].params
    assert isinstance(params, types.ElicitRequestFormParams)
    assert params.message == expected_message, "the exact composed form, byte for byte"
    assert params.message.endswith(approval_request(ids=REQUIREMENTS).text)
    assert params.requested_schema == expected_schema
    assert "[REDACTED]" not in params.message
    assert first.meta is None or MASKED_META_KEY not in first.meta
    assert check_bounded("boundary_spec_approve", second)["status"] == "APPROVED"
    recorded = approvals(harness)
    assert len(recorded) == 1
    assert recorded[0]["binding_digest"] == BINDING_DIGEST


@pytest.mark.case("MCP-MRTR-001")
@settings(max_examples=500, derandomize=True, deadline=None)
@given(
    spec_hex=st.text(alphabet="0123456789abcdef", min_size=16, max_size=16),
    digest_hex=st.text(alphabet="0123456789abcdef", min_size=64, max_size=64),
    ids=st.lists(st.from_regex(r"R[0-9]{1,3}", fullmatch=True), min_size=1, max_size=5, unique=True),
)
def test_the_form_header_is_mask_invariant(spec_hex: str, digest_hex: str, ids: list[str]) -> None:
    """R-S1-5: the fixed prose, the spec ID and the binding-digest hex never make a form display-unsafe.

    Bounded (500 derandomized examples), so a safe spec is never refused because of BM-14's header.
    """
    spec_id = "spec_" + spec_hex
    request = approval_request(spec_id=spec_id, ids=ids, binding_digest="sha256:" + digest_hex)
    assert is_display_safe(request.text)
    shown = present(request)
    assert shown is not None, "a display-safe request always gets its form"
    header = shown.message[: -len(request.text)]
    assert is_display_safe(header)
    assert spec_id in header
    assert digest_hex in header


@pytest.mark.case("MCP-MRTR-002")
def test_a_retry_naming_other_requirement_ids_is_refused(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    """R-S1-4: the state binds the IDs the first call named; a retry naming others is refused.

    The engine double ignores the requested IDs, so only BM-14's own check can refuse here. The
    mismatch is refused before the nonce is used, like a state for another spec, so the same state
    still completes once the retry repeats the first call's arguments (simulated host response).
    """
    harness = make_harness(transport, script=approval_script())
    asked = {"spec_id": SPEC_ID, "requirement_ids": list(REQUIREMENTS)}

    async def call(client: Any, arguments: dict[str, Any], state: str | None) -> Any:
        return await client.session.call_tool(
            "boundary_spec_approve",
            arguments,
            input_responses=accepted(),
            request_state=state,
            allow_input_required=True,
        )

    async def run() -> dict[str, Any]:
        out: dict[str, Any] = {}
        async with harness.client(elicitation_callback=simulated_accept) as client:
            first = await client.session.call_tool("boundary_spec_approve", asked, allow_input_required=True)
            assert isinstance(first, types.InputRequiredResult)
            out["fewer"] = await call(client, {"spec_id": SPEC_ID, "requirement_ids": ["R1"]}, first.request_state)
            out["none"] = await call(client, {"spec_id": SPEC_ID}, first.request_state)
            out["reordered"] = await call(
                client, {"spec_id": SPEC_ID, "requirement_ids": list(reversed(REQUIREMENTS))}, first.request_state
            )
            out["same"] = await call(client, asked, first.request_state)
        return out

    out = anyio.run(run)
    write_evidence(f"mrtr_002_requested_ids_{transport}.json", {k: transcript(v) for k, v in out.items()})
    for name in ("fewer", "none", "reordered"):
        error = error_of(out[name])
        assert error["code"] == "INVALID_ARGUMENT", name
        assert INVALID_STATE_MESSAGE in error["message"], name
    assert check_bounded("boundary_spec_approve", out["same"])["status"] == "APPROVED"
    assert len(approvals(harness)) == 1, "only the retry with the first call's arguments is recorded"


@pytest.mark.case("MCP-MRTR-002")
def test_confirm_unchanged_refuses_each_change_alone() -> None:
    """Each comparison in ``confirm_unchanged`` refuses on its own (R: S1-M3 and S1-M5 alone).

    The presentation digest passed is the current form's own, so only the field under test differs.
    """
    channel = _channel()
    current = approval_request(ids=REQUIREMENTS)
    shown = present(current)
    assert shown is not None
    same: dict[str, Any] = {
        "spec_id": SPEC_ID,
        "binding_digest": current.binding_digest,
        "requirement_ids": current.requirement_ids,
        "presentation_digest": shown.digest,
    }
    assert channel.confirm_unchanged(current, **same) == shown, "control: unchanged passes"
    changes: dict[str, dict[str, Any]] = {
        "binding digest only": {"binding_digest": "sha256:" + "ef" * 32},
        "requirement IDs only": {"requirement_ids": ("R1",)},
        "presentation digest only": {"presentation_digest": "sha256:" + "0" * 64},
        "spec only": {"spec_id": OTHER_SPEC_ID},
    }
    for name, change in changes.items():
        with pytest.raises(BoundaryError) as caught:
            channel.confirm_unchanged(current, **{**same, **change})
        assert caught.value.code is ErrorCode.INVALID_ARGUMENT, name
        assert caught.value.fields == ("requestState",), name
    with pytest.raises(BoundaryError) as legacy:
        channel.confirm_unchanged(current, **{**same, "binding_digest": "sha256:" + "ef" * 32}, state_field=False)
    assert legacy.value.fields == (), "the legacy path names no requestState"
    with pytest.raises(BoundaryError) as wrong_type:
        channel.confirm_unchanged({"spec_id": SPEC_ID}, **same)
    assert wrong_type.value.code is ErrorCode.INVALID_ARGUMENT
    unsafe = approval_request(ids=REQUIREMENTS, extra=LEAKY_STATEMENT)
    with pytest.raises(BoundaryError) as became_unsafe:
        channel.confirm_unchanged(unsafe, **same)
    assert became_unsafe.value.code is ErrorCode.AUTHORIZATION_REQUIRED


@pytest.mark.case("MCP-TOOL-SPECAPPROVE-001")
def test_credential_shaped_ids_are_counted_never_listed() -> None:
    """A3 / R-S1-3: an item whose only unsafe part is its ID is counted; such an ID is never listed."""
    for credential_id in CREDENTIAL_IDS:
        only_id = approval_request(ids=("R1", credential_id), statements={credential_id: "A plain statement."})
        assert not is_display_safe(only_id.text), "precondition: the rendered text holds the ID"
        assert all(is_display_safe(item.statement) for item in only_id.items), "precondition: statements are safe"
        refusal = display_unsafe_refusal(only_id, cli_allowed=True)
        assert credential_id not in refusal.message
        assert "affected requirements: 1" in refusal.message, "the ID-only item is counted"
        mixed = approval_request(
            ids=("R1", credential_id, "R3"), statements={credential_id: "A plain statement.", "R3": LEAKY_STATEMENT}
        )
        refusal = display_unsafe_refusal(mixed, cli_allowed=True)
        assert "affected requirements: R3 (+1 more)" in refusal.message, "safe IDs listed, the other counted"
        blob = refusal.message + json.dumps([a.model_dump(mode="json") for a in refusal.next_actions])
        assert credential_id not in blob


@pytest.mark.case("MCP-TOOL-SPECAPPROVE-001")
def test_credential_shaped_ids_never_reach_logs_errors_progress_or_next_actions(
    transport: str, make_harness: Any, caplog: pytest.LogCaptureFixture
) -> None:
    """A3: credential-shaped IDs from the engine leave BM-14 masked or not at all, on every surface.

    Both protocol eras for the refusal (2026-07-28 and the 2025-11-25 legacy path), both transports;
    logs are the in-process records at DEBUG (memory) and the stdio server's own log file (INFO).
    """
    from ontral_boundary.contracts import fakes
    from ontral_boundary.mcp_server.lifecycle import summarize_timeline

    aws, ghp = CREDENTIAL_IDS
    unsafe_request = {"builder": "approval_request", "kwargs": {"ids": ["R1", aws, ghp]}}
    leaky_result = SpecApproveResult(
        spec_id=SPEC_ID,
        status="APPROVED",
        approved_requirements=(aws,),
        next_actions=(
            NextAction(tool="boundary_audit", arguments={"requirement_ids": (aws, ghp)}, why=f"audit {aws} and {ghp}"),
        ),
    )
    refusing = make_harness(transport, script={"spec_approval_request": [unsafe_request]})
    recording = make_harness(
        transport,
        script={
            "spec_approval_request": [approval_script()["spec_approval_request"][0]],
            "spec_approve": [model_spec(leaky_result)],
        },
    )
    erroring = make_harness(
        transport,
        script={
            "verify": [
                {
                    "error": "NOT_FOUND",
                    "detail": f"requirement {aws} and clause {ghp} are unknown",
                    "next_actions": [{"tool": "boundary_get", "arguments": {"id": aws, "section": ghp}, "why": ghp}],
                }
            ]
        },
    )
    outputs: dict[str, Any] = {}

    async def run() -> None:
        async with refusing.client(elicitation_callback=simulated_accept) as client:
            outputs["refused"] = await client.session.call_tool(
                "boundary_spec_approve", {"spec_id": SPEC_ID}, allow_input_required=True
            )
        async with refusing.client(mode="legacy", elicitation_callback=simulated_accept) as client:
            assert client.protocol_version == "2025-11-25"
            outputs["refused_legacy"] = await client.call_tool("boundary_spec_approve", {"spec_id": SPEC_ID})
        async with recording.client(elicitation_callback=simulated_accept) as client:
            first = await first_round(client)
            outputs["recorded"] = await retry(client, first.request_state)
        async with erroring.client() as client:
            outputs["error"] = await client.call_tool("boundary_verify", {"packet_id": fakes.FAKE_PACKET_ID})

    with caplog.at_level("DEBUG"):
        anyio.run(run)
    for name in ("refused", "refused_legacy"):
        refusal = error_of(outputs[name])
        assert refusal["code"] == "AUTHORIZATION_REQUIRED", name
        assert "affected requirements: 2" in refusal["message"], f"{name}: both credential-shaped IDs are counted"
    assert outputs["error"].is_error
    progress = summarize_timeline([{"phase": f"checking {aws} and {ghp}", "step": 1, "steps": 2}])
    logs = [caplog.text] + ([h.server_log() for h in (refusing, recording, erroring)] if transport == "stdio" else [])
    if transport == "stdio":
        assert all(logs[1:]), "precondition: the stdio servers wrote their logs"
    surfaces = [json.dumps(transcript(o)) for o in outputs.values()] + [progress.message("RUNNING"), *logs]
    for surface in surfaces:
        for credential_id in CREDENTIAL_IDS:
            assert credential_id not in surface


# --------------------------------------------------------------------------------------------
# MCP-MRTR-002
# --------------------------------------------------------------------------------------------
def _tamper(token: str) -> list[str]:
    prefix, body, mac = token.split(".")
    flipped_body = body[:10] + ("A" if body[10] != "A" else "B") + body[11:]
    flipped_mac = mac[:-1] + ("A" if mac[-1] != "A" else "B")
    return [f"{prefix}.{flipped_body}.{mac}", f"{prefix}.{body}.{flipped_mac}", token + "x", token[:-5], "", "{}"]


@pytest.mark.case("MCP-MRTR-002")
def test_tampered_expired_replayed_and_foreign_state_is_rejected(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    harness = make_harness(transport, script=approval_script())
    other_user = make_harness(
        transport,
        script=approval_script(),
        principal="mallory",
        state_key_file=harness.scenario["state_key_file"],
        nonce_dir=harness.scenario["nonce_dir"],
    )
    outcomes: dict[str, Any] = {}

    async def run() -> None:
        async with harness.client(elicitation_callback=accept) as client:
            token = (await first_round(client)).request_state
            assert token is not None
            for index, forged in enumerate(_tamper(token)):
                outcomes[f"tampered_{index}"] = await retry(client, forged)
            stale = (await first_round(client)).request_state
            harness.clock.advance(STATE_TTL_S + 1)
            outcomes["expired"] = await retry(client, stale)
            harness.clock.path.write_text("0", encoding="utf-8")
            foreign = (await first_round(client)).request_state
            outcomes["other_spec"] = await retry(client, foreign, spec_id=OTHER_SPEC_ID)
            outcomes["no_state"] = await retry(client, None)
            outcomes["no_response"] = await retry(client, foreign, responses={})
            once = (await first_round(client)).request_state
            outcomes["first_use"] = await retry(client, once)
            outcomes["replayed"] = await retry(client, once)
            outcomes["for_bob"] = (await first_round(client)).request_state
        async with other_user.client(elicitation_callback=accept) as client:
            outcomes["other_principal"] = await retry(client, outcomes.pop("for_bob"))

    anyio.run(run)
    write_evidence(
        f"mrtr_002_{transport}.json",
        {
            "responses": {k: transcript(v) for k, v in outcomes.items()},
            "approvals": approvals(harness) + approvals(other_user),
        },
    )
    first_use = outcomes.pop("first_use")
    assert check_bounded("boundary_spec_approve", first_use)["status"] == "APPROVED"
    for name, result in outcomes.items():
        error = error_of(result)
        assert error["code"] == "INVALID_ARGUMENT", name
        if name != "no_response":
            assert INVALID_STATE_MESSAGE in error["message"], name
    assert len(approvals(harness)) == 1, "only the single valid use is recorded"
    assert approvals(other_user) == []


@pytest.mark.case("MCP-MRTR-002")
def test_request_state_codec_rejects_every_forgery() -> None:
    now = [1_000_000.0]
    codec = RequestStateCodec(b"k" * 32, clock=lambda: now[0])
    alice = Principal(kind="local", subject="alice")
    shown = present(approval_request())
    assert shown is not None
    token, state = codec.mint(approval_request(), alice, presentation_digest=shown.digest)
    assert codec.verify(token, alice) == state
    prefix, body, mac = token.split(".")
    for position in range(len(body)):
        forged = body[:position] + ("A" if body[position] != "A" else "B") + body[position + 1 :]
        with pytest.raises(BoundaryError) as caught:
            codec.verify(f"{prefix}.{forged}.{mac}", alice)
        assert caught.value.code is ErrorCode.INVALID_ARGUMENT
    with pytest.raises(BoundaryError):
        codec.verify(token, Principal(kind="local", subject="bob"))
    with pytest.raises(BoundaryError):
        RequestStateCodec(b"j" * 32, clock=lambda: now[0]).verify(token, alice)
    for bad in (None, 7, "", "bst1.", "bst1.a.b.c", token.replace("bst1.", "bst2.")):
        with pytest.raises(BoundaryError):
            codec.verify(bad, alice)
    now[0] += STATE_TTL_S - 1
    assert codec.verify(token, alice) == state
    now[0] += 1
    with pytest.raises(BoundaryError):
        codec.verify(token, alice)
    now[0] = 1_000_000.0 - 3600
    with pytest.raises(BoundaryError):
        codec.verify(token, alice)
    with pytest.raises(ValueError, match="32 bytes"):
        RequestStateCodec(b"short", clock=lambda: 0.0)


@pytest.mark.case("MCP-MRTR-002")
def test_nonce_store_is_single_use_and_bounded() -> None:
    now = [0.0]
    store = InMemoryNonceStore(clock=lambda: now[0], max_entries=2)
    assert store.consume("a", 10.0)
    assert not store.consume("a", 10.0)
    assert store.consume("b", 10.0)
    assert not store.consume("c", 10.0), "a full store refuses (fails closed)"
    now[0] = 11.0
    assert store.consume("c", 20.0), "expired nonces are purged"
    assert not store.consume("c", 20.0)


# --------------------------------------------------------------------------------------------
# MCP-TOOL-SPECAPPROVE-001
# --------------------------------------------------------------------------------------------
@pytest.mark.case("MCP-TOOL-SPECAPPROVE-001")
def test_approve_tool_never_approves_on_the_models_behalf(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    harness = make_harness(transport, script=approval_script())
    out: dict[str, Any] = {}

    async def run() -> None:
        async with harness.client() as client:
            assert client.protocol_version == "2026-07-28"
            out["extra_fields"] = await client.call_tool(
                "boundary_spec_approve", {"spec_id": SPEC_ID, "approved": True, "approver": "user"}
            )
            out["clean"] = await client.call_tool("boundary_spec_approve", {"spec_id": SPEC_ID})
            out["meta_claims_approval"] = await client.call_tool(
                "boundary_spec_approve",
                {"spec_id": SPEC_ID},
                meta={"dev.ontral.boundary/approved": True, "approver": "user"},
            )
            out["forged_response_without_state"] = await retry(client, None)
            out["forged_state"] = await retry(client, "bst1.e30.AAAA")

    anyio.run(run)
    write_evidence(
        f"specapprove_001_{transport}.json",
        {"responses": {k: transcript(v) for k, v in out.items()}, "approvals": approvals(harness)},
    )
    extra = error_of(out["extra_fields"])
    assert extra["code"] == "INVALID_ARGUMENT"
    assert "approved" in extra["message"]
    assert "approver" in extra["message"]
    assert set(extra["fields"]) >= {"approved", "approver"}
    for name in ("clean", "meta_claims_approval"):
        error = error_of(out[name])
        assert error["code"] == "AUTHORIZATION_REQUIRED", name
        action = error["next_actions"][0]
        assert action["tool"] == "cli"
        assert action["arguments"] == {"command": f"boundary spec approve {SPEC_ID}"}
        assert action["requires_user"] is True
    for name in ("forged_response_without_state", "forged_state"):
        assert error_of(out[name])["code"] == "INVALID_ARGUMENT", name
    assert approvals(harness) == [], "nothing may be recorded without a verified human answer"
    assert "spec_approve" not in harness.methods()


@pytest.mark.case("MCP-TOOL-SPECAPPROVE-001")
def test_user_authority_can_disable_elicitation_approval(make_harness: Any) -> None:
    cli_only = make_harness("memory", script=approval_script(), approval_channels=["cli_tty"])
    elicit_only = make_harness("memory", script=approval_script(), approval_channels=["mcp_elicitation"])

    async def run() -> tuple[Any, Any]:
        async with cli_only.client(elicitation_callback=accept) as client:
            first = await client.session.call_tool(
                "boundary_spec_approve", {"spec_id": SPEC_ID}, allow_input_required=True
            )
        async with elicit_only.client() as client:
            second = await client.call_tool("boundary_spec_approve", {"spec_id": SPEC_ID})
        return first, second

    first, second = anyio.run(run)
    assert error_of(first)["code"] == "AUTHORIZATION_REQUIRED", "cli_tty-only authority never elicits"
    error = error_of(second)
    assert error["code"] == "AUTHORIZATION_REQUIRED"
    assert error["next_actions"] == [], "the CLI is not offered when user authority disabled it"
    assert approvals(cli_only) == approvals(elicit_only) == []


def test_dismissed_or_declined_forms() -> None:
    alice = Principal(kind="local", subject="alice")
    now = datetime(2026, 11, 12, tzinfo=UTC)
    common: dict[str, Any] = {
        "spec_id": SPEC_ID,
        "binding_digest": "sha256:" + "cd" * 32,
        "requirement_ids": REQUIREMENTS,
        "principal": alice,
        "client": None,
        "decided_at": now,
    }
    assert decision_from_elicitation(types.ElicitResult(action="cancel"), **common) is None
    declined = decision_from_elicitation(types.ElicitResult(action="decline"), **common)
    assert declined is not None
    assert declined.decision == "decline"
    assert declined.approved_requirement_ids == ()
    partial = decision_from_elicitation(
        types.ElicitResult(action="accept", content={"decision": "approve", "approved_requirements": ["R2"]}), **common
    )
    assert partial is not None
    assert partial.approved_requirement_ids == ("R2",)
    for content in (
        {"decision": "maybe"},
        {"decision": "approve", "approved_requirements": ["R9"]},
        {"decision": "approve", "approved_requirements": []},
        {"decision": "approve", "approved": True},
    ):
        with pytest.raises(BoundaryError) as caught:
            decision_from_elicitation(types.ElicitResult(action="accept", content=content), **common)  # type: ignore[arg-type]
        assert caught.value.code is ErrorCode.INVALID_ARGUMENT


def test_capability_detection() -> None:
    form = types.ClientCapabilities(elicitation=types.ElicitationCapability(form=types.FormElicitationCapability()))
    legacy_empty = types.ClientCapabilities(elicitation=types.ElicitationCapability())
    url_only = types.ClientCapabilities(elicitation=types.ElicitationCapability(url=types.UrlElicitationCapability()))
    assert declares_form_elicitation(form)
    assert declares_form_elicitation(legacy_empty)
    assert not declares_form_elicitation(url_only)
    assert not declares_form_elicitation(types.ClientCapabilities())
    assert not declares_form_elicitation(None)
    channel = ApprovalChannel(
        server_key=b"k" * 32,
        nonce_store=InMemoryNonceStore(clock=lambda: 0.0),
        clock=lambda: 0.0,
        allowed_channels=(),
    )
    assert not channel.can_elicit(form, "2026-07-28")
    assert isinstance(
        channel.request(
            approval_request(), form, principal=Principal(kind="local", subject="a"), protocol_version="2026-07-28"
        ),
        BoundaryError,
    )


@pytest.mark.case("MCP-MRTR-002")
def test_product_defaults_reject_replay_and_state_from_another_process(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    """Review finding R14-3: no injected key or nonce store, exactly as ``ServerSettings`` defaults.

    Within one server process the in-memory nonce store rejects a replay. A new process (stdio) or a
    new server instance (memory) has a fresh random key, so state minted before the "restart" fails
    its MAC there.
    """
    defaults: dict[str, Any] = {"script": approval_script(), "state_key_file": None, "nonce_dir": None}
    first_server = make_harness(transport, **defaults)
    restarted = make_harness(transport, **defaults)
    outcomes: dict[str, Any] = {}

    async def run() -> None:
        async with first_server.client(elicitation_callback=accept) as client:
            token = (await first_round(client)).request_state
            outcomes["first_use"] = await retry(client, token)
            outcomes["replayed_same_process"] = await retry(client, token)
            assert token is not None
            outcomes["tampered"] = await retry(client, _tamper(token)[1])
            stale = (await first_round(client)).request_state
            first_server.clock.advance(STATE_TTL_S + 1)
            outcomes["expired"] = await retry(client, stale)
            first_server.clock.path.write_text("0", encoding="utf-8")
            outcomes["carried"] = (await first_round(client)).request_state
        async with restarted.client(elicitation_callback=accept) as client:
            outcomes["after_restart"] = await retry(client, outcomes.pop("carried"))

    anyio.run(run)
    write_evidence(
        f"mrtr_002_defaults_{transport}.json",
        {"responses": {k: transcript(v) for k, v in outcomes.items()}, "approvals": approvals(first_server)},
    )
    assert check_bounded("boundary_spec_approve", outcomes.pop("first_use"))["status"] == "APPROVED"
    for name, result in outcomes.items():
        assert error_of(result)["code"] == "INVALID_ARGUMENT", name
    assert len(approvals(first_server)) == 1
    assert approvals(restarted) == []


@pytest.mark.case("MCP-MRTR-002")
def test_a_shared_key_without_a_nonce_store_is_refused(tmp_path: Any) -> None:
    """Review finding R14-2: a key that outlives the process must come with a nonce store.

    Part of MCP-MRTR-002 (R14-9): "a state already used" must be rejected. With a persistent
    ``request_state_key`` but no persistent nonce store, a state used before a restart would verify
    again after it, so this configuration guard is what keeps replay rejection true across restarts.
    """
    from ontral_boundary.contracts.engine import AuthorityConfig
    from ontral_boundary.mcp_server.settings import ServerSettings
    from ontral_boundary.workspace.scope import RootScope

    common: dict[str, Any] = {
        "roots": RootScope.from_settings([str(tmp_path)]),
        "authority": AuthorityConfig(),
        "principal": Principal(kind="local", subject="tester"),
    }
    with pytest.raises(ValueError, match="nonce_store"):
        ServerSettings(request_state_key=b"k" * 32, **common)
    ServerSettings(request_state_key=b"k" * 32, nonce_store=InMemoryNonceStore(clock=lambda: 0.0), **common)
    ServerSettings(**common)

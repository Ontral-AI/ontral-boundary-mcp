"""Principal isolation over real HTTP: handles, roots, quotas, cancellation and token passthrough.

Seam tests of REMOTE-HANDLE-001, REMOTE-ROOTS-001, REMOTE-QUOTA-001, REMOTE-CANCEL-001 and
REMOTE-PASSTHRU-001 over the lab facade (``bm16_lab.LabEngine``, a FakeEngine subclass, with real
BM-08 audits over a real BM-02 store); the principals are the verified ``iss`` + ``sub`` of tokens
from the loopback issuer stand-in. They are bound to **no case**: those cases pass only through
their composition tests in ``test_composed_http.py`` (``bm16_cases``, review 2, finding 6).
"""

from __future__ import annotations

import json
import logging
import os
import time
from typing import Any

import anyio
import httpx2
import mcp_types as types
import pytest
from bm16_http import http_client, post_rpc
from bm16_remote import Remote, mcp_client
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError

from ontral_boundary.contracts.ids import mint_handle

ALL = "boundary.read boundary.audit boundary.approve"
RW = "boundary.read boundary.audit"


def _payload(result: Any) -> dict[str, Any]:
    content = result.structured_content
    assert isinstance(content, dict), result
    return content


def _error(result: Any) -> dict[str, Any]:
    assert result.is_error, result
    error = _payload(result)["error"]
    assert isinstance(error, dict)
    return error


async def _call(remote: Remote, token: str, tool: str, arguments: dict[str, Any]) -> Any:
    async with mcp_client(remote.url, token) as client:
        return await client.call_tool(tool, arguments)


async def _read(remote: Remote, token: str, uri: str) -> tuple[str, Any]:
    async with mcp_client(remote.url, token) as client:
        try:
            result = await client.read_resource(uri)
        except MCPError as exc:
            return "error", {"code": exc.error.code, "message": exc.error.message}
        return "ok", result


def _rpc_result(response: Any) -> dict[str, Any]:
    """The JSON-RPC ``result`` of a raw response (JSON, or the last SSE ``data:`` event)."""
    if response.headers.get("content-type", "").startswith("text/event-stream"):
        events = [line[5:].strip() for line in response.text.splitlines() if line.startswith("data:")]
        message = json.loads(events[-1])
    else:
        message = response.json()
    result = message["result"]
    assert isinstance(result, dict)
    return result


def _wait_status(remote: Remote, token: str, audit_id: str, wanted: set[str], timeout_s: float = 60.0) -> str:
    deadline = time.monotonic() + timeout_s
    while True:
        result = anyio.run(_call, remote, token, "boundary_status", {"audit_id": audit_id})
        status = str(_payload(result).get("status"))
        if status in wanted or time.monotonic() > deadline:
            return status
        time.sleep(0.1)


def _start(remote: Remote, token: str, env: str, **extra: Any) -> Any:
    arguments = {"environment_id": remote.lab.environment_id(env), "wait_s": 0, **extra}
    return anyio.run(_call, remote, token, "boundary_audit", arguments)


# --------------------------------------------------------------------------------------------- REMOTE-HANDLE-001
def test_principal_b_gets_not_found_for_everything_of_principal_a(remote: Remote) -> None:
    lab = remote.lab
    alice, bob = remote.token(sub="alice", scope=ALL), remote.token(sub="bob", scope=ALL)

    # A: one completed audit with a finding and an evidence packet, and one audit still RUNNING.
    lab.gate.release()
    done = _payload(_start(remote, alice, "a"))
    audit1 = done["audit_id"]
    assert _wait_status(remote, alice, audit1, {"COMPLETED"}) == "COMPLETED"
    final = _payload(anyio.run(_call, remote, alice, "boundary_status", {"audit_id": audit1}))
    finding = final["findings"][0]["finding_id"]
    packet = _payload(anyio.run(_call, remote, alice, "boundary_evidence", {"audit_id": audit1}))["packet_id"]
    lab.gate.rearm()
    audit2 = _payload(_start(remote, alice, "a"))["audit_id"]
    assert _wait_status(remote, alice, audit2, {"RUNNING"}) == "RUNNING"

    random_audit, random_finding = mint_handle("aud"), mint_handle("fnd")
    random_packet = "evp_" + "0123456789abcdef"

    def tool_error(token: str, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        error = _error(anyio.run(_call, remote, token, tool, arguments))
        return {"code": error["code"], "message": error["message"]}

    # B cancels A's running audit: NOT_FOUND, and the audit keeps RUNNING.
    cancel_foreign = tool_error(bob, "boundary_cancel", {"audit_id": audit2})
    cancel_random = tool_error(bob, "boundary_cancel", {"audit_id": random_audit})
    assert cancel_foreign == cancel_random
    assert cancel_foreign["code"] == "NOT_FOUND"
    assert _wait_status(remote, alice, audit2, {"RUNNING"}) == "RUNNING"
    lab.gate.release()
    assert _wait_status(remote, alice, audit2, {"COMPLETED"}) == "COMPLETED"

    before_rows = lab.store_rows()
    before_a = {
        aid: _payload(anyio.run(_call, remote, alice, "boundary_status", {"audit_id": aid})) for aid in (audit1, audit2)
    }
    probes = {
        "status": ("boundary_status", {"audit_id": audit1}, {"audit_id": random_audit}),
        "get-audit": ("boundary_get", {"id": audit1}, {"id": random_audit}),
        "get-finding": ("boundary_get", {"id": finding}, {"id": random_finding}),
        "get-packet": ("boundary_get", {"id": packet}, {"id": random_packet}),
        "cancel": ("boundary_cancel", {"audit_id": audit1}, {"audit_id": random_audit}),
        "confirm": ("boundary_confirm", {"finding_id": finding}, {"finding_id": random_finding}),
        "evidence": ("boundary_evidence", {"audit_id": audit1}, {"audit_id": random_audit}),
    }
    outcomes: dict[str, Any] = {}
    for label, (tool, foreign, control) in probes.items():
        got, expected = tool_error(bob, tool, foreign), tool_error(bob, tool, control)
        outcomes[label] = {"foreign": got, "random": expected}
        assert got == expected, label
        assert got["code"] == "NOT_FOUND", label
    for label, (uri, control_uri) in {
        "audit-resource": (f"boundary://audit/{audit1}", f"boundary://audit/{random_audit}"),
        "finding-resource": (f"boundary://finding/{finding}", f"boundary://finding/{random_finding}"),
        "evidence-resource": (f"boundary://evidence/{packet}", f"boundary://evidence/{random_packet}"),
    }.items():
        read_foreign, read_random = anyio.run(_read, remote, bob, uri), anyio.run(_read, remote, bob, control_uri)
        outcomes[label] = {"foreign": read_foreign, "random": read_random}
        assert read_foreign[0] == "error", label
        assert read_foreign == read_random, label
    remote.transcript.note("REMOTE-HANDLE-001 B's probes", outcomes)

    # A's records are unchanged and the store holds exactly the rows it held before B's probes.
    after_a = {
        aid: _payload(anyio.run(_call, remote, alice, "boundary_status", {"audit_id": aid})) for aid in (audit1, audit2)
    }
    for aid in (audit1, audit2):
        for key in ("status", "findings", "subject", "counts"):
            assert after_a[aid].get(key) == before_a[aid].get(key)
    after_rows = lab.store_rows()
    assert after_rows == before_rows
    remote.transcript.note("store diff after B's probes", {"tables": sorted(before_rows), "changed": []})
    assert anyio.run(_read, remote, alice, f"boundary://evidence/{packet}")[0] == "ok"

    # B's own handles keep working.
    own = _payload(_start(remote, bob, "b"))["audit_id"]
    assert _wait_status(remote, bob, own, {"COMPLETED"}) == "COMPLETED"
    state, content = anyio.run(_read, remote, bob, f"boundary://audit/{own}")
    assert state == "ok"
    assert own in json.dumps(content.model_dump(mode="json"))


# --------------------------------------------------------------------------------------------- REMOTE-ROOTS-001
def test_roots_come_only_from_server_config(remote: Remote) -> None:
    lab = remote.lab
    alice = remote.token(sub="alice", scope=ALL)
    bob = remote.token(sub="bob", scope=ALL)
    env_a, env_b = str(lab.env["a"]), str(lab.env["b"])

    own = anyio.run(_call, remote, alice, "boundary_inspect", {"path": env_a})
    assert not own.is_error  # control: A's configured root works
    attempts: dict[str, tuple[str, dict[str, Any]]] = {
        "other root": (alice, {"path": env_b}),
        "relative escape": (alice, {"path": "../b"}),
        "bob into a": (bob, {"path": env_a}),
        "root smuggled in arguments": (alice, {"path": env_b, "roots": [env_b]}),
    }
    outcomes = {}
    for label, (token, arguments) in attempts.items():
        result = anyio.run(_call, remote, token, "boundary_inspect", arguments)
        error = _error(result)
        outcomes[label] = error["code"]
    # Request _meta (params level) and the MCP roots vocabulary cannot add a root either.
    with http_client() as client:
        smuggled = post_rpc(
            client,
            remote.url,
            alice,
            "tools/call",
            {"name": "boundary_inspect", "arguments": {"path": env_b}, "_meta": {"roots": [env_b], "root": env_b}},
        )
        remote.transcript.add("root smuggled in _meta", smuggled)
    assert smuggled.status_code == 200
    outcomes["root smuggled in _meta"] = _rpc_result(smuggled)["structuredContent"]["error"]["code"]
    remote.transcript.note("REMOTE-ROOTS-001 outcomes", outcomes)
    assert outcomes["other root"] == "SCOPE_VIOLATION"
    assert outcomes["relative escape"] == "SCOPE_VIOLATION"
    assert outcomes["bob into a"] == "SCOPE_VIOLATION"
    assert outcomes["root smuggled in arguments"] in ("INVALID_ARGUMENT", "SCOPE_VIOLATION")
    assert outcomes["root smuggled in _meta"] == "SCOPE_VIOLATION"
    inspected = [c for c in lab.engine.calls if c.method == "inspect"]
    assert len(inspected) == 1  # only A's own root ever reached the engine
    for ctx in lab.engine.contexts:
        roots = [str(root) for root in ctx.roots.roots]
        assert roots == [os.path.realpath(env_a if ctx.principal.subject == "alice" else env_b)]


# --------------------------------------------------------------------------------------------- REMOTE-QUOTA-001
def test_concurrency_quota_is_per_principal(remote: Remote) -> None:
    alice = remote.token(sub="alice", scope=RW)  # max_concurrency = 1
    bob = remote.token(sub="bob", scope=RW)  # max_concurrency = 2
    first = _payload(_start(remote, alice, "a"))
    assert _wait_status(remote, alice, first["audit_id"], {"RUNNING"}) == "RUNNING"
    second = _start(remote, alice, "a")
    error = _error(second)
    assert error["code"] == "CONFLICT"
    assert "concurrency" in error["message"]
    other = _start(remote, bob, "b")
    assert not other.is_error
    other_id = _payload(other)["audit_id"]
    assert _wait_status(remote, bob, other_id, {"RUNNING"}) == "RUNNING"
    remote.transcript.note(
        "REMOTE-QUOTA-001 responses",
        {"alice_first": first, "alice_second": error, "bob": _payload(other)},
    )
    started = [subject for subject, _ in remote.lab.engine.handles]
    assert started == ["alice", "bob"]  # A's second audit never reached the engine
    # Control: once A's audit finishes, A may start again.
    remote.lab.gate.release()
    assert _wait_status(remote, alice, first["audit_id"], {"COMPLETED"}) == "COMPLETED"
    again = _start(remote, alice, "a")
    assert not again.is_error


# --------------------------------------------------------------------------------------------- REMOTE-CANCEL-001
def test_closing_the_response_stream_stops_waiting_not_the_audit(
    remote: Remote, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    alice = remote.token(sub="alice", scope=RW)
    started = time.monotonic()

    async def start_and_abandon() -> bool:
        async with mcp_client(remote.url, alice) as client:
            await client.list_tools()  # the session is up before the 2 s window starts
            abandoned = False

            async def call() -> None:
                await client.call_tool(
                    "boundary_audit", {"environment_id": remote.lab.environment_id("a"), "wait_s": 60}
                )

            async with anyio.create_task_group() as group:
                group.start_soon(call)
                opened = time.monotonic()
                # Observed state, generous bound: the audit has started and the request is waiting.
                with anyio.fail_after(60):
                    while not remote.lab.engine.handles:
                        await anyio.sleep(0.05)
                await anyio.sleep(max(0.0, 2.0 - (time.monotonic() - opened)))
                group.cancel_scope.cancel()  # closes the response stream of the waiting request
                abandoned = True
            return abandoned

    abandoned = anyio.run(start_and_abandon)
    elapsed = time.monotonic() - started
    assert abandoned
    assert elapsed < 50  # the client did not wait for the 60 s audit wait
    assert len(remote.lab.engine.handles) == 1
    _, audit_id = remote.lab.engine.handles[0]
    # The server treated the closed stream as cancellation of that request ...
    deadline = time.monotonic() + 30
    waits: list[Any] = []
    while time.monotonic() < deadline:
        waits = [
            ctx
            for call, ctx in zip(remote.lab.engine.calls, remote.lab.engine.contexts, strict=True)
            if call.method == "audit_wait"
        ]
        if waits and all(ctx.cancel.cancelled for ctx in waits):
            break
        time.sleep(0.05)
    assert waits
    assert all(ctx.cancel.cancelled for ctx in waits)
    reasons = {ctx.cancel.reason for ctx in waits}
    # ... and the audit continues RUNNING, reachable by ID.
    status = _payload(anyio.run(_call, remote, alice, "boundary_status", {"audit_id": audit_id}))
    remote.transcript.note(
        "REMOTE-CANCEL-001",
        {
            "client_gave_up_after_s": round(elapsed, 2),
            "wait_cancel_reasons": sorted(str(r) for r in reasons),
            "status_after": status["status"],
            "server_log": [r.getMessage() for r in caplog.records if r.name.startswith("ontral_boundary.remote")],
        },
    )
    assert status["status"] == "RUNNING"
    remote.lab.gate.release()
    assert _wait_status(remote, alice, audit_id, {"COMPLETED"}) == "COMPLETED"


# --------------------------------------------------------------------------------------------- REMOTE-PASSTHRU-001
async def _deep_with_consent(remote: Remote, token: str, arguments: dict[str, Any]) -> Any:
    """The requester's own consent through BM-14's MRTR form, then the deep audit (BM-00's remote rule).

    The retry's answer is a simulated host response: the host reports that its user consented.
    """

    async def host(context: Any, params: Any) -> types.ElicitResult:  # declares form elicitation only
        return types.ElicitResult(action="decline")

    async with (
        httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, trust_env=False, timeout=150) as http,
        Client(
            streamable_http_client(remote.url, http_client=http),
            elicitation_callback=host,
            client_info=types.Implementation(name="bm16-host", version="1.0"),
        ) as client,
    ):
        first = await client.session.call_tool("boundary_audit", arguments, allow_input_required=True)
        assert isinstance(first, types.InputRequiredResult), first
        assert set(first.input_requests or {}) == {"deep_consent"}, "BM-14's one consent form"
        consent = {"deep_consent": types.ElicitResult(action="accept", content={"decision": "consent"})}
        return await client.session.call_tool(
            "boundary_audit",
            arguments,
            input_responses=consent,  # type: ignore[arg-type]
            request_state=first.request_state,
            allow_input_required=True,
        )


def test_client_tokens_are_never_passed_through(remote: Remote, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    lab = remote.lab
    lab.gate.release()
    token = remote.token(sub="alice", scope=ALL)
    result = anyio.run(
        _deep_with_consent,
        remote,
        token,
        {"environment_id": lab.environment_id("a"), "mode": "deep", "wait_s": 60},
    )
    assert not isinstance(result, types.InputRequiredResult), "the recorded consent started the audit"
    payload = _payload(result)
    assert not result.is_error, payload
    audit_id = payload["audit_id"]
    assert _wait_status(remote, token, audit_id, {"COMPLETED"}) == "COMPLETED"
    packet = _payload(anyio.run(_call, remote, token, "boundary_evidence", {"audit_id": audit_id}))
    packet_text = json.dumps(lab.engine.packets[packet["packet_id"]], sort_keys=True)

    # The deep audit really used the provider and the backend, with consent from this principal.
    assert len(lab.transport.requests) >= 3
    assert all(r["headers"].get("Authorization") == f"Bearer {lab.provider_key}" for r in lab.transport.requests)
    assert any(call["call"] == "run" for call in lab.backend.calls)
    assert lab.consent.requests
    assert all(principal.subject == "alice" for _, principal in lab.consent.requests)

    # 401 and 403 responses for tokens of the same client.
    read_only = remote.token(sub="alice", scope="boundary.read")
    expired = remote.token(sub="alice", scope=ALL, exp_in=-600)
    with http_client() as client:
        denied = post_rpc(client, remote.url, read_only, "tools/call", {"name": "boundary_audit", "arguments": {}})
        rejected = post_rpc(client, remote.url, expired, "tools/call", {"name": "boundary_status", "arguments": {}})
        remote.transcript.add("403 for the client token", denied)
        remote.transcript.add("401 for the client token", rejected)
        # A misbehaving client that puts the token in the query string (header-only bearer method).
        in_query = client.get(remote.url, params={"access_token": token})
        remote.transcript.add("token in the query string", in_query)
    assert denied.status_code == 403
    assert rejected.status_code == 401
    assert in_query.status_code == 400
    assert in_query.json()["error"] == "invalid_request"
    client_side = ("httpx2", "httpcore2", "mcp.client")  # the test's own client logs its URLs
    server_logs = "\n".join(
        f"{r.name} {r.getMessage()} {r.args!r}" for r in caplog.records if not r.name.startswith(client_side)
    )

    surfaces = {
        "provider requests (url, headers, body)": lab.transport.dump(),
        "execution backend calls and inherited environment": lab.backend.dump(),
        "process environment": json.dumps(dict(os.environ), sort_keys=True),
        "engine call contexts and requests": repr(lab.engine.contexts) + repr(lab.engine.calls),
        "server logs (every logger except the test's own HTTP client)": server_logs,
        "store (all bytes under the state directory)": lab.store_bytes().decode("utf-8", "replace"),
        "evidence packet": packet_text,
        "403 body and WWW-Authenticate": denied.text + denied.headers.get("www-authenticate", ""),
        "401 body and WWW-Authenticate": rejected.text + rejected.headers.get("www-authenticate", ""),
        "transcript (Authorization redacted)": remote.transcript.text(),
    }
    report = {}
    for label, text in surfaces.items():
        hits = [
            name for name, value in (("deep", token), ("read-only", read_only), ("expired", expired)) if value in text
        ]
        signature_hits = [
            name for name, value in (("deep", token), ("read-only", read_only)) if value.split(".")[2] in text
        ]
        report[label] = {"bytes": len(text), "token_hits": hits + signature_hits}
    remote.transcript.note("REMOTE-PASSTHRU-001 grep report", report)
    assert all(not entry["token_hits"] for entry in report.values()), report

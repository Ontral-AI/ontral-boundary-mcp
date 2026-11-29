"""REMOTE-SCOPE-001 seam tests: missing scopes produce insufficient_scope challenges (real HTTP, SDK stack).

The HTTP tests here serve the lab facade (``bm16_lab.LabEngine``), so they are bound to no case;
REMOTE-SCOPE-001 passes only through its composition tests in ``test_composed_http.py``
(``bm16_cases``, review 2, finding 6). The scope-map unit test, which needs no engine, stays bound.
"""

from __future__ import annotations

import json
from typing import Any

import anyio
import pytest
from bm16_http import http_client, post_rpc
from bm16_remote import Remote, mcp_client

from ontral_boundary.remote.scopes import ALL_SCOPES, TOOL_SCOPES, required_scopes


def _challenge(response: Any, scope: str) -> None:
    assert response.status_code == 403, response.text
    header = response.headers["www-authenticate"]
    assert 'error="insufficient_scope"' in header
    assert f'scope="{scope}"' in header
    assert "resource_metadata=" in header
    body = response.json()
    assert body["error"] == "insufficient_scope"
    assert body["scope"] == scope


def test_read_only_token_cannot_start_an_audit(remote: Remote) -> None:
    token = remote.token(scope="boundary.read")
    before = remote.lab.store_rows()
    with http_client() as client:
        response = post_rpc(
            client,
            remote.url,
            token,
            "tools/call",
            {"name": "boundary_audit", "arguments": {"environment_id": remote.lab.environment_id("a")}},
        )
        remote.transcript.add("read-only token calls boundary_audit", response)
    _challenge(response, "boundary.audit")
    assert token not in response.text + json.dumps(dict(response.headers))
    assert remote.lab.engine.calls == []
    assert remote.lab.engine.handles == []
    assert remote.lab.store_rows() == before  # no audit record was created


def test_audit_token_cannot_approve_a_spec(remote: Remote) -> None:
    token = remote.token(scope="boundary.read boundary.audit")
    with http_client() as client:
        response = post_rpc(
            client,
            remote.url,
            token,
            "tools/call",
            {"name": "boundary_spec_approve", "arguments": {"spec_id": "spec_0123456789abcdef"}},
        )
        remote.transcript.add("audit token calls boundary_spec_approve", response)
    _challenge(response, "boundary.approve")
    methods = [call.method for call in remote.lab.engine.calls]
    assert "spec_approval_request" not in methods
    assert "spec_approve" not in methods
    assert methods == []


def test_read_tools_resources_and_prompts_succeed_with_read_only_token(remote: Remote) -> None:
    token = remote.token(scope="boundary.read")

    async def go() -> dict[str, Any]:
        async with mcp_client(remote.url, token) as client:
            tools = await client.list_tools()
            inspected = await client.call_tool("boundary_inspect", {"path": str(remote.lab.env["a"])})
            status = await client.call_tool("boundary_status", {"audit_id": "aud_01M8DKRCQS13W7B7W6J0603RFQ"})
            templates = await client.list_resource_templates()
            prompts = await client.list_prompts()
            guide = await client.read_resource("boundary://guide/audit-modes")
            return {
                "tools": sorted(tool.name for tool in tools.tools),
                "inspect_error": inspected.is_error,
                "status": status.structured_content,
                "templates": len(templates.resource_templates),
                "prompts": sorted(prompt.name for prompt in prompts.prompts),
                "guide": len(guide.contents),
            }

    seen = anyio.run(go)
    remote.transcript.note("read-only token: read surface", seen)
    assert seen["inspect_error"] is False
    assert seen["status"]["error"]["code"] == "NOT_FOUND"  # authorized; the handle just does not exist
    assert seen["templates"] >= 1
    assert seen["prompts"]
    assert seen["guide"] == 1
    # The scope map covers BM-14's catalog exactly: a new tool without a scope entry fails here.
    assert seen["tools"] == sorted(TOOL_SCOPES)


def test_audit_scope_does_not_imply_read(remote: Remote) -> None:
    token = remote.token(scope="boundary.audit")
    with http_client() as client:
        response = post_rpc(client, remote.url, token, "resources/read", {"uri": "boundary://guide/audit-modes"})
        remote.transcript.add("audit-only token reads a resource", response)
    _challenge(response, "boundary.read")


@pytest.mark.case("REMOTE-SCOPE-001")
def test_unknown_methods_and_tools_require_every_scope() -> None:
    every = frozenset(ALL_SCOPES)
    assert (
        required_scopes({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "boundary_new"}})
        == every
    )
    assert required_scopes({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}}) == every
    assert required_scopes({"jsonrpc": "2.0", "id": 1, "method": "tasks/get", "params": {}}) == every
    assert required_scopes({"jsonrpc": "2.0", "id": 1, "method": 7}) == every
    assert (
        required_scopes({"jsonrpc": "2.0", "id": 1, "method": "notifications/x"}) == every
    )  # a request, not a notification
    assert required_scopes({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {}}) == frozenset()
    assert required_scopes({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) == frozenset()


@pytest.mark.parametrize(
    "body",
    [
        b'[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]',
        b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"boundary_status","name":"boundary_audit"}}',
        b"\xff\xfe{}",
        b"not json",
    ],
    ids=["batch", "duplicate-key", "not-utf8", "not-json"],
)
def test_ambiguous_bodies_are_refused_before_dispatch(remote: Remote, body: bytes) -> None:
    token = remote.token(scope="boundary.read")
    with http_client() as client:
        response = client.post(
            remote.url,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            content=body,
        )
        remote.transcript.add("ambiguous body", response)
    assert response.status_code == 400
    assert remote.lab.engine.calls == []

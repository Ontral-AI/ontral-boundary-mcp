"""REMOTE-PRM-001: unauthenticated requests are challenged with Protected Resource Metadata."""

from __future__ import annotations

import re

import pytest
from bm16_http import http_client, post_rpc
from bm16_remote import Remote

from ontral_boundary.remote.scopes import ALL_SCOPES

pytestmark = pytest.mark.case("REMOTE-PRM-001")


def _resource_metadata(header: str) -> str:
    match = re.search(r'resource_metadata="([^"]+)"', header)
    assert match is not None, header
    return match.group(1)


def test_unauthenticated_request_gets_401_with_prm_pointer_and_prm_lists_resource(remote: Remote) -> None:
    with http_client() as client:
        challenged = post_rpc(client, remote.url, None, "tools/call", {"name": "boundary_status", "arguments": {}})
        remote.transcript.add("no token", challenged)
        assert challenged.status_code == 401
        header = challenged.headers["www-authenticate"]
        assert header.startswith("Bearer ")
        assert 'error="invalid_token"' in header
        metadata_url = _resource_metadata(header)
        assert metadata_url == remote.prm_url

        prm = client.get(metadata_url)
        remote.transcript.add("PRM (RFC 9728 location)", prm)
        assert prm.status_code == 200
        document = prm.json()
        assert document["resource"] == remote.url
        assert document["authorization_servers"] == [remote.issuer.issuer]
        assert document["scopes_supported"] == list(ALL_SCOPES)
        assert document["bearer_methods_supported"] == ["header"]

        root = client.get(remote.url.replace("/mcp", "/.well-known/oauth-protected-resource"))
        remote.transcript.add("PRM (root location)", root)
        assert root.status_code == 200
        assert root.json() == document

    # No tool, resource or prompt ran for the unauthenticated request.
    assert remote.lab.engine.calls == []


@pytest.mark.parametrize(
    "authorization",
    ["", "Basic dXNlcjpwYXNz", "Bearer", "Bearer not-a-jwt", "bearer a.b.c"],
    ids=["empty", "basic", "empty-bearer", "opaque", "garbage-jws"],
)
def test_missing_or_unusable_credentials_are_challenged(remote: Remote, authorization: str) -> None:
    with http_client() as client:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Authorization": authorization,
        }
        response = client.post(remote.url, headers=headers, content=b'{"jsonrpc":"2.0","id":1,"method":"ping"}')
        remote.transcript.add(f"credential {authorization[:6]!r}", response)
    assert response.status_code == 401
    assert _resource_metadata(response.headers["www-authenticate"]) == remote.prm_url
    assert remote.lab.engine.calls == []

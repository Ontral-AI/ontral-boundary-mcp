"""Protected Resource Metadata (RFC 9728) and the ``WWW-Authenticate`` challenges Boundary sends.

The metadata document lists ``resource`` (the canonical URI), ``authorization_servers`` (the one
trusted issuer), ``scopes_supported`` (``boundary.read``, ``boundary.audit``,
``boundary.approve``) and ``bearer_methods_supported = ["header"]``. It is served by the SDK's own
handler at the RFC 9728 location for the canonical URI (``/.well-known/oauth-protected-resource``
inserted before the endpoint path, for example ``/.well-known/oauth-protected-resource/mcp``) and
also at the root ``/.well-known/oauth-protected-resource`` for clients that probe the root.

Every challenge names ``resource_metadata`` and carries only fixed text and scope names: never a
token, a claim or a verifier detail beyond a reason the caller already knows.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Final

from mcp.server.auth.routes import build_resource_metadata_url, create_protected_resource_routes
from pydantic import AnyHttpUrl
from starlette.responses import Response
from starlette.routing import Route

from .scopes import ALL_SCOPES
from .settings import RemoteSettings, build_auth_settings

PRM_ROOT_PATH: Final = "/.well-known/oauth-protected-resource"
RESOURCE_NAME: Final = "Ontral Boundary"


def resource_metadata_url(settings: RemoteSettings) -> str:
    """The RFC 9728 metadata URL for ``settings.canonical_uri`` (what challenges point to)."""
    return str(build_resource_metadata_url(AnyHttpUrl(settings.canonical_uri)))


def prm_routes(settings: RemoteSettings) -> list[Route]:
    """Routes serving the metadata document at the RFC 9728 location and at the root location."""
    auth = build_auth_settings(settings)  # one source for the PRM, the SDK check and the verifier
    if auth.resource_server_url is None:  # pragma: no cover - build_auth_settings always sets it
        raise ValueError("resource_server_url is required")
    routes = create_protected_resource_routes(
        resource_url=auth.resource_server_url,
        authorization_servers=[auth.issuer_url],
        scopes_supported=list(ALL_SCOPES),
        resource_name=RESOURCE_NAME,
    )
    paths = {route.path for route in routes}
    if PRM_ROOT_PATH not in paths:
        first = routes[0]
        routes.append(Route(PRM_ROOT_PATH, endpoint=first.endpoint, methods=["GET", "OPTIONS"]))
    return routes


def _quoted(value: str) -> str:
    # Challenge parameters are fixed vocabulary or configured URLs; strip anything that could end
    # the quoted-string or start a new header line.
    return value.replace("\\", "").replace('"', "").replace("\r", " ").replace("\n", " ")


def bearer_challenge(
    settings: RemoteSettings,
    *,
    error: str | None = None,
    description: str | None = None,
    scopes: Iterable[str] = (),
) -> str:
    """A ``WWW-Authenticate: Bearer`` value naming ``resource_metadata`` (RFC 6750 / RFC 9728)."""
    parts: list[str] = []
    if error:
        parts.append(f'error="{_quoted(error)}"')
    if description:
        parts.append(f'error_description="{_quoted(description)}"')
    scope_list = " ".join(_quoted(scope) for scope in scopes)
    if scope_list:
        parts.append(f'scope="{scope_list}"')
    parts.append(f'resource_metadata="{_quoted(resource_metadata_url(settings))}"')
    return "Bearer " + ", ".join(parts)


def insufficient_scope_response(settings: RemoteSettings, required: Iterable[str]) -> Response:
    """403 ``insufficient_scope`` listing the scopes the operation requires."""
    scopes = tuple(required)
    description = "this operation requires the scope " + " ".join(scopes)
    body = {"error": "insufficient_scope", "error_description": description, "scope": " ".join(scopes)}
    return Response(
        json.dumps(body),
        status_code=403,
        media_type="application/json",
        headers={
            "WWW-Authenticate": bearer_challenge(
                settings, error="insufficient_scope", description=description, scopes=scopes
            ),
            "Cache-Control": "no-store",
        },
    )


def forbidden_principal_response(settings: RemoteSettings) -> Response:
    """403 for a valid token whose subject has no ``[remote.principals]`` entry on this server."""
    body = {"error": "access_denied", "error_description": "this principal has no authority on this server"}
    return Response(
        json.dumps(body),
        status_code=403,
        media_type="application/json",
        headers={"WWW-Authenticate": bearer_challenge(settings), "Cache-Control": "no-store"},
    )


def keys_unavailable_response() -> Response:
    """503 when a token names a signing key Boundary cannot obtain (the token is never accepted)."""
    body = {
        "error": "temporarily_unavailable",
        "error_description": "the authorization server's signing keys are unavailable; retry later",
    }
    return Response(
        json.dumps(body),
        status_code=503,
        media_type="application/json",
        headers={"Retry-After": "30", "Cache-Control": "no-store"},
    )


def bad_request_response(reason: str) -> Response:
    """400 for a body that is not one strictly parseable JSON-RPC message (fixed reason text)."""
    return Response(
        json.dumps({"error": "invalid_request", "error_description": reason}),
        status_code=400,
        media_type="application/json",
        headers={"Cache-Control": "no-store"},
    )


__all__ = [
    "PRM_ROOT_PATH",
    "bad_request_response",
    "bearer_challenge",
    "forbidden_principal_response",
    "insufficient_scope_response",
    "keys_unavailable_response",
    "prm_routes",
    "resource_metadata_url",
]

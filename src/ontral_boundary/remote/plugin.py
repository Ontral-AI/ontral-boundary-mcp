"""Transport plugin ``http`` (entry point group ``ontral_boundary.transports``): the remote ASGI app.

:func:`build_app` composes the SDK's own HTTP transport and auth hooks around BM-14's server; no
custom framing. The request path, outermost first:

1. :class:`~.accesslog.AccessLogMiddleware`: one secret-free log line per request.
2. Starlette ``AuthenticationMiddleware`` with the SDK's ``BearerAuthBackend``: it calls
   :class:`~.tokens.BoundaryTokenVerifier` (the authoritative check of signature, issuer, ``aud``,
   ``exp``, ``nbf``) and then, because ``AuthSettings.validate_token_resource`` is ``True``,
   compares ``AccessToken.resource`` with ``resource_server_url`` (a consistency check of the
   verifier's output). An unavailable key set answers 503.
3. The SDK's ``AuthContextMiddleware`` (the verified token for the request's handlers).
4. The SDK's ``RequireAuthMiddleware``: 401 ``invalid_token`` with ``resource_metadata`` for any
   request without a valid token. No global scopes.
5. The SDK's ``RequestBodyLimitMiddleware`` (``max_request_body_bytes``, 413 beyond it).
6. :class:`PrincipalGate`: maps the verified ``iss`` + ``sub`` to a configured principal (403 when
   the subject has no ``[remote.principals]`` entry), parses the body strictly and answers 403
   ``insufficient_scope`` when the token lacks the tool's scope (:mod:`.scopes`).
7. That principal's SDK ``StreamableHTTPSessionManager`` in stateless mode (no session IDs, so any
   replica serves any request), over a BM-14 server built for that principal only: its roots, its
   authority, its principal, and a ``principal_provider`` that re-derives the principal from the
   verified token on every engine call.

The metadata document is served by the SDK's handler (:mod:`.prm`). :func:`serve` re-checks the
startup refusal rules and runs uvicorn with TLS when configured. Tokens are never forwarded: no
part of this module passes the token, its claims or the ``Authorization`` header to the engine,
the execution backend, a model provider, a log or a response.
"""

from __future__ import annotations

import contextlib
import importlib.metadata
import logging
import socket
from collections import deque
from collections.abc import AsyncIterator, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, Final
from urllib.parse import urlsplit

import uvicorn
from mcp.server.auth.middleware.auth_context import AuthContextMiddleware
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser, BearerAuthBackend, RequireAuthMiddleware
from mcp.server.auth.settings import AuthSettings
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import RequestBodyLimitMiddleware, TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.authentication import AuthenticationError
from starlette.middleware import Middleware
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.requests import HTTPConnection
from starlette.responses import Response
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ontral_boundary.contracts.engine import EngineAPI
from ontral_boundary.mcp_server import ServerSettings, build_server

from .accesslog import AccessLogMiddleware, DropRecords, record_rpc
from .principals import (
    PrincipalEngine,
    PrincipalPolicy,
    bound_principal_provider,
    build_policies,
    principal_engine,
    principal_from_access_token,
    principal_hash,
)
from .prm import (
    bad_request_response,
    forbidden_principal_response,
    insufficient_scope_response,
    keys_unavailable_response,
    prm_routes,
    resource_metadata_url,
)
from .scopes import ALL_SCOPES, MessageRejected, missing_scopes, parse_message, required_scopes, rpc_target
from .settings import RemoteConfigError, RemoteSettings, build_auth_settings, check_startup, describe_auth_settings
from .tokens import BoundaryTokenVerifier, KeySetUnavailable

_LOG = logging.getLogger("ontral_boundary.remote")
TRANSPORT_NAME: Final = "http"
LOOPBACK_HOST_PATTERNS: Final = ("127.0.0.1:*", "localhost:*", "[::1]:*")


def sdk_version() -> str:
    """The installed ``mcp`` SDK version (recorded at startup and in every test report)."""
    return importlib.metadata.version("mcp")


# --------------------------------------------------------------------------------------------- gate
class PrincipalGate:
    """Principal binding, strict body parsing and per-tool scope enforcement (see the module docstring)."""

    def __init__(self, targets: Mapping[str, ASGIApp], settings: RemoteSettings) -> None:
        self._targets = dict(targets)
        self._settings = settings

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        user = scope.get("user")
        principal = principal_from_access_token(user.access_token) if isinstance(user, AuthenticatedUser) else None
        if principal is None or principal.issuer != self._settings.issuer:
            # RequireAuthMiddleware runs first, so this means a verifier/configuration defect.
            await forbidden_principal_response(self._settings)(scope, receive, send)
            return
        label = principal_hash(principal)
        target = self._targets.get(principal.subject)
        if target is None:
            record_rpc(None, None, label)
            await forbidden_principal_response(self._settings)(scope, receive, send)
            return
        body, trailing = await _read_body(receive)
        try:
            message = parse_message(body)
        except MessageRejected as rejected:
            record_rpc(None, None, label)
            await bad_request_response(str(rejected))(scope, receive, send)
            return
        method, tool = rpc_target(message)
        record_rpc(method, tool, label)
        required = required_scopes(message)
        auth = scope.get("auth")
        granted = list(getattr(auth, "scopes", ()) or ())
        if missing_scopes(required, granted):
            ordered = tuple(name for name in ALL_SCOPES if name in required)
            await insufficient_scope_response(self._settings, ordered)(scope, receive, send)
            return
        await target(scope, _replay(body, trailing, receive), send)


async def _read_body(receive: Receive) -> tuple[bytes, Message | None]:
    """The (already size-limited) request body and a non-body message that arrived instead, if any."""
    body = bytearray()
    while True:
        message = await receive()
        if message["type"] != "http.request":
            return bytes(body), message
        body.extend(message.get("body", b""))
        if not message.get("more_body", False):
            return bytes(body), None


def _replay(body: bytes, trailing: Message | None, receive: Receive) -> Receive:
    pending: deque[Message] = deque([{"type": "http.request", "body": body, "more_body": False}])
    if trailing is not None:
        pending.append(trailing)

    async def replay() -> Message:
        # After the body, disconnects come from the real channel, so closing the response stream
        # still cancels the request (REMOTE-CANCEL-001).
        return pending.popleft() if pending else await receive()

    return replay


def _on_auth_error(conn: HTTPConnection, exc: AuthenticationError) -> Response:
    if isinstance(exc, KeySetUnavailable):
        return keys_unavailable_response()
    return Response(status_code=401)  # pragma: no cover - the SDK backend raises no other errors


# --------------------------------------------------------------------------------------------- app
@dataclass(frozen=True, slots=True)
class RemoteApp:
    """The built ASGI app and the effective configuration it enforces (secret-free)."""

    app: Starlette
    settings: RemoteSettings
    auth: AuthSettings
    verifier: BoundaryTokenVerifier
    policies: Mapping[str, PrincipalPolicy]

    def describe(self) -> dict[str, Any]:
        """Effective settings for startup logs and test reports (no secrets, no subjects)."""
        return {
            "mcp_version": sdk_version(),
            "auth_settings": describe_auth_settings(self.auth),
            "canonical_uri": self.settings.canonical_uri,
            "resource_metadata": resource_metadata_url(self.settings),
            "principals": len(self.policies),
            "tls": self.settings.tls_enabled,
            "trusted_proxy_tls": self.settings.trusted_proxy_tls,
            "stateless": True,
            "max_request_body_bytes": self.settings.max_request_body_bytes,
        }


def require_production_auth(auth: AuthSettings, settings: RemoteSettings) -> None:
    """Refuse any ``AuthSettings`` that is not the production configuration for ``settings``.

    ``validate_token_resource`` must be exactly ``True`` and ``resource_server_url`` must be the
    canonical URI; anything else raises :class:`RemoteConfigError` (fail closed).
    """
    if auth.validate_token_resource is not True:
        raise RemoteConfigError("refusing to start: AuthSettings.validate_token_resource must be True")
    if auth.resource_server_url is None or str(auth.resource_server_url) != str(AnyHttpUrl(settings.canonical_uri)):
        raise RemoteConfigError("refusing to start: AuthSettings.resource_server_url must be [remote].canonical_uri")


def transport_security(settings: RemoteSettings) -> TransportSecuritySettings:
    """DNS-rebinding protection: the canonical host (and loopback for loopback binds) only."""
    parts = urlsplit(settings.canonical_uri)
    hosts = [parts.netloc]
    origins = [f"{parts.scheme}://{parts.netloc}"]
    if settings.bind_is_loopback:
        hosts.extend(LOOPBACK_HOST_PATTERNS)
        origins.extend(f"{scheme}://{pattern}" for scheme in ("http", "https") for pattern in LOOPBACK_HOST_PATTERNS)
    return TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=hosts, allowed_origins=origins)


def build_app(
    engine: EngineAPI,
    settings: RemoteSettings,
    template: ServerSettings,
    *,
    verifier: BoundaryTokenVerifier | None = None,
) -> RemoteApp:
    """The remote ASGI app for ``engine`` (see the module docstring).

    ``template`` is the BM-14 ``ServerSettings`` the composition root built from user config and
    flags; its authority is the base each principal's authority is derived from, its roots are
    **not** used (each principal gets only its own). ``verifier`` defaults to a
    :class:`~.tokens.BoundaryTokenVerifier` for ``settings``.

    Raises :class:`RemoteConfigError` for a non-production auth configuration or no principals,
    ``BoundaryError(INVALID_ARGUMENT)`` for a bad principal root and ``TypeError`` for wrong types.
    """
    if not isinstance(engine, EngineAPI):
        raise TypeError("engine must implement EngineAPI")
    if not isinstance(settings, RemoteSettings):
        raise TypeError("settings must be RemoteSettings")
    if not isinstance(template, ServerSettings):
        raise TypeError("template must be BM-14 ServerSettings")
    if not settings.principals:
        raise RemoteConfigError("refusing to start: no [remote.principals] are configured")
    auth = build_auth_settings(settings)
    require_production_auth(auth, settings)
    token_verifier = verifier if verifier is not None else BoundaryTokenVerifier(settings)
    if not isinstance(token_verifier, BoundaryTokenVerifier):
        raise TypeError("verifier must be a BoundaryTokenVerifier")

    policies = build_policies(settings, template.authority)
    security = transport_security(settings)
    managers: list[StreamableHTTPSessionManager] = []
    targets: dict[str, ASGIApp] = {}
    for subject, policy in policies.items():
        server_settings = replace(
            template,
            roots=policy.roots,
            authority=policy.authority,
            principal=policy.principal,
            principal_provider=bound_principal_provider(policy.principal),
        )
        server = build_server(principal_engine(engine, policy), server_settings)
        manager = StreamableHTTPSessionManager(
            app=server,
            stateless=True,
            json_response=False,
            security_settings=security,
            max_request_body_size=settings.max_request_body_bytes,
        )
        managers.append(manager)
        targets[subject] = manager.handle_request

    gate = PrincipalGate(targets, settings)
    endpoint = RequireAuthMiddleware(
        RequestBodyLimitMiddleware(gate, settings.max_request_body_bytes),
        required_scopes=[],
        resource_metadata_url=AnyHttpUrl(resource_metadata_url(settings)),
    )
    backend = BearerAuthBackend(
        token_verifier,
        # The SDK's own wiring of the flag (as in Server.streamable_http_app).
        resource_server_url=auth.resource_server_url if auth.validate_token_resource else None,
    )

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        async with contextlib.AsyncExitStack() as stack:
            for manager in managers:
                await stack.enter_async_context(manager.run())
            yield

    app = Starlette(
        routes=[Route(settings.mcp_path, endpoint=endpoint), *prm_routes(settings)],
        middleware=[
            Middleware(AccessLogMiddleware),
            Middleware(AuthenticationMiddleware, backend=backend, on_error=_on_auth_error),
            Middleware(AuthContextMiddleware),
        ],
        lifespan=lifespan,
    )
    remote = RemoteApp(app=app, settings=settings, auth=auth, verifier=token_verifier, policies=policies)
    _LOG.info("remote.app_built %s", remote.describe())
    return remote


# --------------------------------------------------------------------------------------------- serve
def uvicorn_config(remote: RemoteApp) -> uvicorn.Config:
    """The uvicorn configuration for ``remote`` after the startup refusal rules (REMOTE-TLS-001).

    Raises :class:`RemoteConfigError` with an explanation for a non-loopback bind without TLS (and
    without ``trusted_proxy_tls``), missing TLS files or no principals. Forwarded headers are never
    trusted (``proxy_headers`` off): nothing is derived from them.
    """
    if not isinstance(remote, RemoteApp):
        raise TypeError("remote must be a RemoteApp from build_app")
    check_startup(remote.settings)
    require_production_auth(remote.auth, remote.settings)
    settings = remote.settings
    return uvicorn.Config(
        remote.app,
        host=settings.bind_host,
        port=settings.bind_port,
        ssl_certfile=settings.tls_cert,
        ssl_keyfile=settings.tls_key,
        log_config=None,
        access_log=False,
        server_header=False,
        proxy_headers=False,
        ws="none",
        http="h11",
        loop="asyncio",
        lifespan="on",
        timeout_keep_alive=5,
        timeout_graceful_shutdown=10,
        h11_max_incomplete_event_size=16 * 1024,
    )


def serve(
    remote: RemoteApp, settings: RemoteSettings | None = None, *, sockets: Sequence[socket.socket] | None = None
) -> None:
    """Serve ``remote`` until interrupted; refuses to start on a rule violation (see :func:`uvicorn_config`).

    ``settings`` (optional) must be the settings ``remote`` was built with. ``sockets`` are
    pre-bound listening sockets (for socket activation and tests); without them uvicorn binds
    ``[remote].bind``.
    """
    if settings is not None and settings != remote.settings:
        raise RemoteConfigError("serve() settings differ from the settings the app was built with")
    server = server_for(remote)
    _LOG.info("remote.serving bind=%s tls=%s", remote.settings.bind, remote.settings.tls_enabled)
    server.run(sockets=list(sockets) if sockets is not None else None)


def server_for(remote: RemoteApp) -> uvicorn.Server:
    """The uvicorn server :func:`serve` runs (refusal rules applied; see :func:`uvicorn_config`).

    uvicorn's own access log (which would include query strings) is dropped by a filter, whatever
    logging configuration the process has; Boundary writes its own secret-free access log.
    """
    config = uvicorn_config(remote)
    access = logging.getLogger("uvicorn.access")
    if not any(isinstance(existing, DropRecords) for existing in access.filters):
        access.addFilter(DropRecords())
    return uvicorn.Server(config)


@dataclass(frozen=True, slots=True)
class HttpTransport:
    """The ``ontral_boundary.transports`` entry point object for ``boundary mcp serve --http``."""

    name: str = TRANSPORT_NAME

    def build(self, engine: EngineAPI, remote_table: Mapping[str, Any], template: ServerSettings) -> RemoteApp:
        """Parse the ``[remote]`` table and build the app (raises :class:`RemoteConfigError`)."""
        return build_app(engine, RemoteSettings.from_mapping(remote_table), template)

    def serve(self, remote: RemoteApp) -> None:
        """Serve a built app (see :func:`serve`)."""
        serve(remote)


TRANSPORT: Final = HttpTransport()

__all__ = [
    "TRANSPORT",
    "HttpTransport",
    "PrincipalEngine",  # stays importable from here: consumers reference plugin.PrincipalEngine
    "PrincipalGate",
    "RemoteApp",
    "build_app",
    "require_production_auth",
    "sdk_version",
    "serve",
    "server_for",
    "transport_security",
    "uvicorn_config",
]

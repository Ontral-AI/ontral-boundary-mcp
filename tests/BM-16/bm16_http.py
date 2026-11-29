"""BM-16 HTTP harness: a loopback authorization-server stand-in, server threads and transcripts.

* :class:`TestIssuer` is a test-only, in-process authorization-server stand-in on 127.0.0.1. It
  generates RSA keys at test time (nothing is committed), serves its JWKS over real HTTP, can be
  switched to "unreachable" (HTTP 503), and signs access tokens with exactly the claims a test
  asks for. It is not an authorization server: there is no user store and no login.
* :class:`ServerThread` runs an ASGI app under uvicorn on a pre-bound loopback socket (dynamic
  port), with an explicit start/stop handshake.
* :class:`Transcript` records HTTP exchanges with the ``Authorization`` value redacted, so a
  transcript is safe to keep as evidence and can be grepped for token values.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import secrets
import socket
import sys
import threading
import time
import weakref
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

import httpx2
import jwt
import uvicorn
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

START_TIMEOUT_S: Final = 30.0
STOP_TIMEOUT_S: Final = 30.0
DRAIN_TIMEOUT_S: Final = 10.0
DRAIN_TURNS: Final = 5
PROTOCOL: Final = "2026-07-28"


def reserve_socket() -> tuple[socket.socket, int]:
    """A listening TCP socket on 127.0.0.1 with a kernel-chosen port."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(64)
    sock.set_inheritable(False)
    return sock, int(sock.getsockname()[1])


def run_and_drain(server: uvicorn.Server, sockets: Sequence[socket.socket] | None) -> None:
    """``server.run(sockets)``, then a drain step before the loop closes (see :class:`ServerThread`).

    It runs the loop as ``uvicorn.Server.run`` does: an ``asyncio.Runner`` with the config's loop
    factory.
    """

    async def serve() -> None:
        try:
            await server.serve(sockets=list(sockets) if sockets is not None else None)
        finally:
            await _drain(server)

    with asyncio.Runner(loop_factory=closing_late_accepts(server.config.get_loop_factory())) as runner:
        runner.run(serve())


def closing_late_accepts(
    factory: Callable[[], asyncio.AbstractEventLoop] | None,
) -> Callable[[], asyncio.AbstractEventLoop] | None:
    """The loop factory, except that Windows' proactor loop closes a connection accepted too late.

    The proactor completes an ``AcceptEx`` in its poll and builds the transport in a later loop
    callback. When that callback runs after uvicorn has closed the asyncio ``Server`` (during
    shutdown, or in the drain's final turns), the new transport cannot attach to the closed server,
    and the accepted socket, allocated in ``IocpProactor.accept`` and connected to a client, is never
    closed. That is tracemalloc's allocation site of the whole-suite "unclosed socket" (BM16C1,
    ``asyncio/windows_events.py`` ``s = socket.socket(family)`` under ``proactor.accept``). Here such a
    socket is closed at once instead. Other loops (POSIX selectors accept synchronously) are
    returned unchanged.
    """
    if sys.platform == "win32" and factory is not None:
        make_loop = factory

        def make() -> asyncio.AbstractEventLoop:
            loop = make_loop()
            if isinstance(loop, asyncio.ProactorEventLoop):
                _close_late_accepts(loop)
            return loop

        return make
    return factory


_TRACKED: Final[weakref.WeakKeyDictionary[Any, weakref.WeakSet[Any]]] = weakref.WeakKeyDictionary()
"""Per loop: every socket transport the loop built (``_close_late_accepts``), for ``close_stragglers``."""


def _close_late_accepts(loop: Any) -> None:
    original = loop._make_socket_transport
    tracked = _TRACKED.setdefault(loop, weakref.WeakSet())

    def make_socket_transport(
        sock: socket.socket, protocol: Any, waiter: Any = None, extra: Any = None, server: Any = None
    ) -> Any:
        if server is not None and not server.is_serving():
            sock.close()  # accepted after the server closed: no transport, no unclosed socket
            return None
        transport = original(sock, protocol, waiter, extra, server)
        tracked.add(transport)
        return transport

    loop._make_socket_transport = make_socket_transport


def _socket_open(transport: Any) -> bool:
    """A proactor transport drops its socket (``_sock = None``) in ``_call_connection_lost``."""
    return getattr(transport, "_sock", None) is not None


async def close_stragglers(loop: Any, timeout_s: float = DRAIN_TIMEOUT_S) -> list[str]:
    """Abort every transport ``loop`` built whose socket is still open, and wait until each is closed.

    A transport closed while a write is pending stays "closing" and keeps its socket until that write
    completes, which never happens when the peer stops reading or the loop ends first; uvicorn's
    ``server_state.connections`` may not hold it either. That was the whole-suite "unclosed
    transport <_ProactorSocketTransport closing>" + "unclosed socket" pair (BM16C2, after
    ``test_control_handshake_era_client_is_served_under_the_same_principal``). ``abort()`` cancels
    the pending read and write and closes the socket on the next loop turn. Observed state, bounded
    by ``timeout_s``; returns what was aborted (for diagnostics). Loops not built through
    :func:`closing_late_accepts` (POSIX selectors) track nothing.
    """
    tracked = _TRACKED.get(loop)
    if not tracked:
        return []
    aborted: dict[int, str] = {}
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        still_open = [transport for transport in list(tracked) if _socket_open(transport)]
        if not still_open:
            break
        for transport in still_open:
            if id(transport) not in aborted:
                aborted[id(transport)] = repr(transport)
                transport.abort()
        await asyncio.sleep(0.02)
    return list(aborted.values())


async def _drain(server: uvicorn.Server) -> None:
    """Close every connection still open after shutdown, and let the loop finish closing them.

    This waits on observed state: uvicorn removes a connection from ``server_state.connections``
    in ``connection_lost``, and the transport closes its socket in the same callback. The wait is
    bounded by ``DRAIN_TIMEOUT_S``.
    """
    deadline = time.monotonic() + DRAIN_TIMEOUT_S
    connections = server.server_state.connections
    while connections and time.monotonic() < deadline:
        for protocol in list(connections):
            transport = getattr(protocol, "transport", None)
            if transport is not None and not transport.is_closing():
                transport.close()
        await asyncio.sleep(0.02)
    await close_stragglers(asyncio.get_running_loop())
    for _ in range(DRAIN_TURNS):  # pending accept and close completions on the proactor
        await asyncio.sleep(0)


class ServerThread:
    """uvicorn serving ``server`` (a ``uvicorn.Server``) on ``sock`` in a daemon thread.

    The loop is run like ``uvicorn.Server.run`` runs it (an ``asyncio.Runner`` with the config's
    loop factory), plus one drain step before the loop closes (:func:`run_and_drain`). Without it, a
    connection the server accepted while it was shutting down could outlive the loop on Windows'
    proactor loop. Its socket was then garbage-collected unclosed in some later test, which failed
    under pytest's unraisable hook. tracemalloc traced that socket to this loop's ``accept`` (BM15C5
    whole suite; BM16C1 focused gate).
    """

    def __init__(self, server: uvicorn.Server, sock: socket.socket) -> None:
        self.server = server
        self.sock = sock
        self.error: BaseException | None = None
        self.thread = threading.Thread(target=self._run, name="bm16-uvicorn", daemon=True)

    def _run(self) -> None:
        try:
            run_and_drain(self.server, [self.sock])
        except BaseException as exc:  # noqa: BLE001 - surfaced by start()/stop()
            self.error = exc

    def start(self) -> ServerThread:
        self.thread.start()
        deadline = time.monotonic() + START_TIMEOUT_S
        while not self.server.started:
            if self.error is not None or not self.thread.is_alive():
                raise RuntimeError(f"server failed to start: {self.error!r}")
            if time.monotonic() > deadline:
                raise RuntimeError("server did not start in time")
            time.sleep(0.02)
        return self

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(STOP_TIMEOUT_S)
        with contextlib.suppress(OSError):
            self.sock.close()
        if self.thread.is_alive():
            raise RuntimeError("server did not stop in time")


def plain_server(app: Any, sock: socket.socket) -> ServerThread:
    """A ServerThread for a plain ASGI app (the test issuer)."""
    config = uvicorn.Config(
        app, log_config=None, access_log=False, lifespan="off", ws="none", http="h11", loop="asyncio"
    )
    return ServerThread(uvicorn.Server(config), sock).start()


# --------------------------------------------------------------------------------------------- issuer
def _rsa() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _public_jwk(key: rsa.RSAPrivateKey, kid: str) -> dict[str, Any]:
    jwk: dict[str, Any] = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    jwk.update({"kid": kid, "use": "sig", "alg": "RS256"})
    return jwk


@dataclass
class TestIssuer:
    """Loopback authorization-server stand-in (see the module docstring)."""

    __test__ = False  # not a pytest test class

    signing: rsa.RSAPrivateKey = field(default_factory=_rsa)
    rogue: rsa.RSAPrivateKey = field(default_factory=_rsa)
    foreign: rsa.RSAPrivateKey = field(default_factory=_rsa)
    kid: str = field(default_factory=lambda: "k-" + secrets.token_hex(4))
    available: bool = True
    jwks_requests: int = 0

    def __post_init__(self) -> None:
        self.sock, self.port = reserve_socket()
        self.base = f"http://127.0.0.1:{self.port}"
        self.issuer = f"{self.base}/realms/bm16"
        self.jwks_uri = f"{self.issuer}/protocol/openid-connect/certs"
        self.minted: list[str] = []
        routes = [
            Route("/realms/bm16/protocol/openid-connect/certs", self._jwks),
            Route("/realms/bm16/.well-known/oauth-authorization-server", self._metadata),
        ]
        self.thread = plain_server(Starlette(routes=routes), self.sock)

    async def _jwks(self, request: Request) -> Response:
        self.jwks_requests += 1
        if not self.available:
            return Response("unavailable", status_code=503)
        return JSONResponse({"keys": [_public_jwk(self.signing, self.kid)]})

    async def _metadata(self, request: Request) -> Response:
        return JSONResponse(
            {
                "issuer": self.issuer,
                "token_endpoint": f"{self.issuer}/protocol/openid-connect/token",
                "jwks_uri": self.jwks_uri,
                "response_types_supported": ["code"],
            }
        )

    def stop(self) -> None:
        self.thread.stop()

    def mint(
        self,
        *,
        sub: str = "alice",
        aud: str | Sequence[str] | None,
        scope: str | None = "boundary.read",
        exp_in: int | None = 300,
        nbf_in: int | None = None,
        iss: str | None = None,
        key: rsa.RSAPrivateKey | None = None,
        kid: str | None = None,
        extra: Mapping[str, Any] | None = None,
    ) -> str:
        """A signed RS256 token with exactly these claims (``None`` omits a claim)."""
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": self.issuer if iss is None else iss,
            "sub": sub,
            "iat": now,
            "jti": secrets.token_hex(8),
            "azp": "bm16-test-client",
        }
        if aud is not None:
            claims["aud"] = aud if isinstance(aud, str) else list(aud)
        if scope is not None:
            claims["scope"] = scope
        if exp_in is not None:
            claims["exp"] = now + exp_in
        if nbf_in is not None:
            claims["nbf"] = now + nbf_in
        claims.update(extra or {})
        token = jwt.encode(claims, key or self.signing, algorithm="RS256", headers={"kid": kid or self.kid})
        self.minted.append(token)
        return token


# --------------------------------------------------------------------------------------------- transcripts
@dataclass
class Transcript:
    """HTTP exchanges with the Authorization value redacted (safe to keep as evidence)."""

    path: Path
    entries: list[dict[str, Any]] = field(default_factory=list)

    def add(self, label: str, response: httpx2.Response, *, body: bytes | None = None) -> None:
        request = response.request
        headers = {k: ("<redacted>" if k.lower() == "authorization" else v) for k, v in request.headers.items()}
        url = str(request.url.copy_with(query=None)) + ("?<query redacted>" if request.url.query else "")
        try:
            text = response.text if body is None else body.decode("utf-8", "replace")
        except httpx2.ResponseNotRead:
            text = "<stream>"
        self.entries.append(
            {
                "label": label,
                "request": {
                    "method": request.method,
                    "url": url,
                    "headers": headers,
                    "body": request.content.decode("utf-8", "replace")[:4000] if request.content else "",
                },
                "response": {"status": response.status_code, "headers": dict(response.headers), "body": text[:8000]},
            }
        )
        self.flush()

    def note(self, label: str, data: Any) -> None:
        self.entries.append({"label": label, "data": data})
        self.flush()

    def flush(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_bytes(json.dumps(self.entries, indent=2, sort_keys=True, default=str).encode())

    def text(self) -> str:
        return json.dumps(self.entries, sort_keys=True, default=str)


def rpc(method: str, params: Mapping[str, Any] | None = None, *, rid: int = 1) -> dict[str, Any]:
    """A JSON-RPC request body (2026-07-28 envelope metadata in ``_meta``)."""
    body: dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
    merged = dict(params or {})
    meta = dict(merged.pop("_meta", {}) or {})
    meta.setdefault("io.modelcontextprotocol/protocolVersion", PROTOCOL)
    meta.setdefault("io.modelcontextprotocol/clientInfo", {"name": "bm16-raw", "version": "0"})
    meta.setdefault("io.modelcontextprotocol/clientCapabilities", {})
    merged["_meta"] = meta
    body["params"] = merged
    return body


def rpc_headers(token: str | None, method: str, name: str | None = None) -> dict[str, str]:
    """Modern-revision request headers (``Mcp-Method``/``Mcp-Name`` mirror the body)."""
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": PROTOCOL,
        "Mcp-Method": method,
    }
    if name is not None:
        headers["Mcp-Name"] = name
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def post_rpc(
    client: httpx2.Client, url: str, token: str | None, method: str, params: Mapping[str, Any] | None = None
) -> httpx2.Response:
    """POST one JSON-RPC request with modern-revision headers; the response body is read fully."""
    name = None
    if method == "tools/call" and params is not None:
        name = str(params.get("name"))
    elif method in ("resources/read",) and params is not None:
        name = str(params.get("uri"))
    elif method == "prompts/get" and params is not None:
        name = str(params.get("name"))
    return client.post(url, headers=rpc_headers(token, method, name), content=json.dumps(rpc(method, params)))


@contextlib.contextmanager
def http_client() -> Iterator[httpx2.Client]:
    """A synchronous loopback client that ignores proxy environment variables."""
    with httpx2.Client(timeout=httpx2.Timeout(60.0), trust_env=False) as client:
        yield client


__all__ = [
    "PROTOCOL",
    "ServerThread",
    "TestIssuer",
    "Transcript",
    "http_client",
    "plain_server",
    "post_rpc",
    "reserve_socket",
    "rpc",
    "rpc_headers",
]


# --------------------------------------------------------------------------------------------- TLS
def make_tls(directory: Path, hosts: Sequence[str] = ("localhost", "127.0.0.1")) -> tuple[Path, Path]:
    """A self-signed certificate and key generated now (never committed), written to ``directory``."""
    import datetime
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    key = _rsa()
    names: list[x509.GeneralName] = []
    for host in hosts:
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(host)))
        except ValueError:
            names.append(x509.DNSName(host))
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hosts[0])])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=2))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    directory.mkdir(parents=True, exist_ok=True)
    cert_path, key_path = directory / "tls-cert.pem", directory / "tls-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return cert_path, key_path

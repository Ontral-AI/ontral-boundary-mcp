"""Access log for remote mode: one line per HTTP request, never a token, a claim or an argument.

Each line records the HTTP method and path (never the query string), the response status, the
hashed principal (when the token was valid), the JSON-RPC method and tool name, the token rejection
reason code (when it was rejected) and the duration. The outermost middleware opens a per-request
record; inner layers (the verifier, the scope gate) add to it through :func:`record_rejection` and
:func:`record_rpc`.

Bearer tokens are accepted only in the ``Authorization`` header. A request carrying an
``access_token`` query parameter is refused (400) by the outermost layer, which also clears the
query string in place, so neither Boundary nor the HTTP server's own logging ever sees it.
"""

from __future__ import annotations

import contextvars
import json
import logging
import re
import time
from dataclasses import dataclass
from typing import Final
from urllib.parse import unquote_plus

from starlette.types import ASGIApp, Message, Receive, Scope, Send

_LOG = logging.getLogger("ontral_boundary.remote.access")
MAX_FIELD: Final = 64
TOKEN_QUERY_PARAMS: Final = frozenset({"access_token"})
_QUERY_SEPARATORS: Final = re.compile(r"[&;]")
_QUERY_TOKEN_BODY: Final = json.dumps(
    {"error": "invalid_request", "error_description": "access tokens are accepted only in the Authorization header"}
).encode()


def carries_query_token(query_string: bytes) -> bool:
    """True when the raw query string has an ``access_token`` parameter (RFC 6750 query method).

    Both ``&`` and ``;`` separate parameters here (some servers and frameworks split on ``;``), and
    names are percent-decoded, so ``a=1;access_token=...`` and ``%61ccess_token=...`` are refused too.
    """
    if not query_string:
        return False
    try:
        text = query_string.decode("latin-1")
    except UnicodeDecodeError:  # pragma: no cover - latin-1 decodes every byte
        return True
    names = (unquote_plus(part.split("=", 1)[0], encoding="latin-1") for part in _QUERY_SEPARATORS.split(text))
    return any(name.strip().lower() in TOKEN_QUERY_PARAMS for name in names)


@dataclass
class AccessRecord:
    """Fields gathered while one request is handled (all fixed vocabulary or hashes)."""

    status: int = 0
    principal: str | None = None
    rpc_method: str | None = None
    tool: str | None = None
    reason: str | None = None


_CURRENT: contextvars.ContextVar[AccessRecord | None] = contextvars.ContextVar("boundary_remote_access", default=None)


def record_rejection(reason: str) -> None:
    """Attach a token rejection reason code to the current request's log line (if any)."""
    record = _CURRENT.get()
    if record is not None:
        record.reason = reason[:MAX_FIELD]


def record_rpc(method: str | None, tool: str | None, principal: str | None) -> None:
    """Attach the JSON-RPC method, the tool name and the hashed principal to the log line."""
    record = _CURRENT.get()
    if record is not None:
        record.rpc_method = None if method is None else method[:MAX_FIELD]
        record.tool = None if tool is None else tool[:MAX_FIELD]
        record.principal = principal


class AccessLogMiddleware:
    """Outermost ASGI middleware writing the access log line after each HTTP request."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        if carries_query_token(scope.get("query_string", b"")):
            scope["query_string"] = b""  # nothing downstream (including server logging) sees it
            await send(
                {
                    "type": "http.response.start",
                    "status": 400,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(_QUERY_TOKEN_BODY)).encode()),
                        (b"cache-control", b"no-store"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": _QUERY_TOKEN_BODY})
            _LOG.info("remote.request method=%s status=400 reason=token_in_query", str(scope.get("method", ""))[:16])
            return
        record = AccessRecord()
        token = _CURRENT.set(record)
        started = time.monotonic()

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                record.status = int(message["status"])
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            _CURRENT.reset(token)
            path = str(scope.get("path", ""))[:128]
            _LOG.info(
                "remote.request method=%s path=%s status=%d principal=%s rpc=%s tool=%s reason=%s duration_ms=%d",
                str(scope.get("method", ""))[:16],
                path,
                record.status,
                record.principal or "-",
                record.rpc_method or "-",
                record.tool or "-",
                record.reason or "-",
                int((time.monotonic() - started) * 1000),
            )


class DropRecords(logging.Filter):
    """Logging filter that drops every record (installed on the HTTP server's own access logger)."""

    def filter(self, record: logging.LogRecord) -> bool:
        return False


__all__ = [
    "AccessLogMiddleware",
    "AccessRecord",
    "DropRecords",
    "carries_query_token",
    "record_rejection",
    "record_rpc",
]

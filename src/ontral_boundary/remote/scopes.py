"""Per-tool scope map and the ``insufficient_scope`` decision for one JSON-RPC message.

The SDK's ``RequireAuthMiddleware`` applies one global ``required_scopes`` list to every request,
so Boundary enforces its three scopes itself, after authentication and before any handler runs:

* ``boundary.read``: inspect, spec_validate, status, diff, verify, get, every resource and prompt;
* ``boundary.audit``: spec_draft, audit, cancel, confirm, evidence;
* ``boundary.approve``: spec_approve (which still needs the human elicitation round trip).

Protocol plumbing (``initialize``, ``server/discover``, ``ping``, ``tools/list``, notifications
and JSON-RPC responses) needs a valid token but no scope: it executes nothing and reveals only the
static catalog. Everything else fails closed: an unknown method, an unknown tool name or a
malformed ``tools/call`` requires **all** scopes, so a tool added to BM-14 without a scope entry
here is never callable with a narrower token (a BM-16 test pins the map to BM-14's catalog).

The decision is computed from the request body, which is what the server executes; the body is
parsed strictly (UTF-8, no duplicate keys) so that this parser and the SDK's cannot disagree about
which method or tool a request names.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any, Final

READ: Final = "boundary.read"
AUDIT: Final = "boundary.audit"
APPROVE: Final = "boundary.approve"
ALL_SCOPES: Final = (READ, AUDIT, APPROVE)
"""Every scope Boundary understands, in the order the PRM document lists them."""

TOOL_SCOPES: Final[Mapping[str, frozenset[str]]] = {
    "boundary_inspect": frozenset({READ}),
    "boundary_spec_validate": frozenset({READ}),
    "boundary_status": frozenset({READ}),
    "boundary_diff": frozenset({READ}),
    "boundary_verify": frozenset({READ}),
    "boundary_get": frozenset({READ}),
    "boundary_spec_draft": frozenset({AUDIT}),
    "boundary_audit": frozenset({AUDIT}),
    "boundary_cancel": frozenset({AUDIT}),
    "boundary_confirm": frozenset({AUDIT}),
    "boundary_evidence": frozenset({AUDIT}),
    "boundary_spec_approve": frozenset({APPROVE}),
}
READ_METHODS: Final = frozenset(
    {"resources/list", "resources/templates/list", "resources/read", "prompts/list", "prompts/get"}
)
OPEN_METHODS: Final = frozenset({"initialize", "server/discover", "ping", "tools/list"})
EVERYTHING: Final = frozenset(ALL_SCOPES)
MAX_TOOL_NAME: Final = 128


class MessageRejected(ValueError):  # noqa: N818 - an outcome answered with 400
    """The body is not one strictly parseable JSON-RPC message (answered with HTTP 400)."""


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise MessageRejected("duplicate key in JSON object")
        out[key] = value
    return out


def parse_message(body: bytes) -> Mapping[str, Any] | None:
    """The JSON-RPC message in ``body``, or ``None`` for an empty body (GET/DELETE requests).

    Raises :class:`MessageRejected` for invalid UTF-8, invalid JSON, duplicate object keys, a
    batch (JSON array) or any other non-object value. Never echoes the body in the error.
    """
    if not body.strip():
        return None
    try:
        text = body.decode("utf-8", errors="strict")
        decoded = json.loads(text, object_pairs_hook=_no_duplicates)
    except MessageRejected:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise MessageRejected("the request body is not valid UTF-8 JSON") from None
    if isinstance(decoded, list):
        raise MessageRejected("JSON-RPC batches are not supported")
    if not isinstance(decoded, dict):
        raise MessageRejected("the request body is not a JSON-RPC object")
    return decoded


def rpc_target(message: Mapping[str, Any] | None) -> tuple[str | None, str | None]:
    """``(method, tool_name)`` of a message for the access log (``None`` when absent)."""
    if message is None:
        return None, None
    method = message.get("method")
    if not isinstance(method, str):
        return None, None
    name: str | None = None
    if method == "tools/call":
        params = message.get("params")
        raw = params.get("name") if isinstance(params, Mapping) else None
        name = raw if isinstance(raw, str) and len(raw) <= MAX_TOOL_NAME else None
    return method[:64], name


def required_scopes(message: Mapping[str, Any] | None) -> frozenset[str]:
    """The scopes a token needs for ``message`` (empty: authentication alone suffices).

    Fails closed: unknown methods, unknown or missing tool names and non-string methods on a
    request require every scope.
    """
    if message is None:
        return frozenset()
    method = message.get("method")
    if method is None:
        # A JSON-RPC response or error the client posts back: executes nothing.
        return frozenset() if ("result" in message or "error" in message) else EVERYTHING
    if not isinstance(method, str):
        return EVERYTHING
    if method.startswith("notifications/") and "id" not in message:
        return frozenset()
    if method in OPEN_METHODS:
        return frozenset()
    if method in READ_METHODS:
        return frozenset({READ})
    if method == "tools/call":
        params = message.get("params")
        name = params.get("name") if isinstance(params, Mapping) else None
        if isinstance(name, str) and name in TOOL_SCOPES:
            return TOOL_SCOPES[name]
        return EVERYTHING
    return EVERYTHING


def missing_scopes(required: frozenset[str], granted: object) -> tuple[str, ...]:
    """The required scopes ``granted`` (an iterable of scope strings) lacks, in PRM order."""
    have = {scope for scope in granted if isinstance(scope, str)} if isinstance(granted, list | tuple | set) else set()
    return tuple(scope for scope in ALL_SCOPES if scope in required and scope not in have)


__all__ = [
    "ALL_SCOPES",
    "APPROVE",
    "AUDIT",
    "READ",
    "TOOL_SCOPES",
    "MessageRejected",
    "missing_scopes",
    "parse_message",
    "required_scopes",
    "rpc_target",
]

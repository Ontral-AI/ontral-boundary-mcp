"""Optional provider for OpenAI-compatible chat-completions endpoints (standard library only).

``OpenAICompatibleProvider(config, model=...)`` POSTs one JSON request to
``{config.base_url}/chat/completions`` per turn and maps the response to a ``ModelTurn``:

* request: ``model``, ``messages`` (``system``/``user``/``assistant``/``tool`` with
  ``tool_call_id``), ``tools`` as OpenAI function tools, ``max_tokens`` =
  ``min(params.max_output_tokens, limits.max_output_tokens)``, ``temperature``/``seed``/``stop``
  when set; ``Authorization: Bearer`` only when ``config.api_key`` is set; timeout
  ``limits.timeout_s``. Tool calls this instance returned earlier are re-attached to the
  assistant message that precedes their tool results (the endpoint requires that pairing).
* response (untrusted): parsed with the strict bounded JSON parser, at most
  ``max_response_bytes`` (default 4 MiB). ``choices[0].message.content`` and ``tool_calls`` are
  read; tool-call ``arguments`` that are not one JSON object become
  ``{"_malformed": "<first 200 chars>"}`` so the agent loop rejects the call.
  ``usage.prompt_tokens``/``completion_tokens`` become ``Usage``; missing usage counts as 0/0
  and is noted in :attr:`OpenAICompatibleProvider.last_notes`. ``cost_usd`` is always ``None``.

Errors are ``BoundaryError`` with an existing code (:func:`provider_status_error` for HTTP
statuses; malformed bodies are UNSUPPORTED_CAPABILITY, oversized ones INPUT_TOO_LARGE). No detail,
repr or ``describe()`` ever contains the API key or response body text.

The base URL must use ``https`` unless its host is loopback (``localhost``, ``127.0.0.0/8``,
``::1``); credentials, query strings and fragments in it are refused. The default transport
(:class:`UrllibTransport`) re-checks that rule, never follows redirects (a redirect could carry
the key elsewhere), bypasses proxies for loopback hosts, and bounds both the bytes read and
the wall time of the read.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import ssl
import threading
import time
import urllib.error
import urllib.request
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from decimal import Decimal
from http.client import HTTPException
from typing import Any, Final
from urllib.parse import SplitResult, urlsplit

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import (
    Message,
    ModelParams,
    ModelTurn,
    ProviderCapabilities,
    ProviderConfig,
    ProviderIdentity,
    ToolCall,
    ToolSpec,
    TurnLimits,
    Usage,
)
from ontral_boundary.oracle.protocol import MalformedJsonError, load_bounded_json

from .registry import validate_model_id

Transport = Callable[[str, bytes, Mapping[str, str], float], tuple[int, bytes]]
"""``(url, body, headers, timeout_s) -> (http_status, response_body)``; bounded by the implementer."""

PROVIDER_NAME: Final = "openai_compatible"
DEFAULT_MAX_RESPONSE_BYTES: Final = 4 * 1024 * 1024
MAX_REQUEST_BYTES: Final = 32 * 1024 * 1024
MAX_MESSAGES: Final = 10_000
MAX_TOOL_CALLS: Final = 64
MAX_ARGUMENT_BYTES: Final = 256 * 1024
MAX_CONTENT_CHARS: Final = 1_000_000
MALFORMED_PREFIX_CHARS: Final = 200
USAGE_MISSING_NOTE: Final = (
    "the provider reported no token usage; charged the request size in bytes and the output limit instead"
)
MAX_TURN_TOKENS: Final = 100_000_000
"""Largest token count a provider may report for one turn (BM-00 ``Budget.max_tokens`` bound)."""
_REMEMBERED_CALLS: Final = 1024
_READ_CHUNK: Final = 64 * 1024
_SERVICE: Final = "the OpenAI-compatible endpoint"
_LOG = logging.getLogger("ontral_boundary.model_providers")


# --------------------------------------------------------------------------------------------
# Shared helpers (also used by the Anthropic provider)
# --------------------------------------------------------------------------------------------
def provider_status_error(status: int, *, service: str) -> BoundaryError:
    """Map a non-success HTTP status from a model provider to the closest catalogued error.

    401/403 AUTHORIZATION_REQUIRED (credentials); 404 NOT_FOUND; 413 INPUT_TOO_LARGE; 408, 429
    and 5xx EXECUTION_BACKEND_UNAVAILABLE (retryable); 3xx (redirects are never followed) and
    other 4xx INVALID_ARGUMENT; anything outside 100-599 UNSUPPORTED_CAPABILITY. The detail
    names only ``service`` and the status code, never a response body.
    """
    if status in (401, 403):
        return BoundaryError(
            ErrorCode.AUTHORIZATION_REQUIRED,
            f"{service} refused the credentials (HTTP {status}); check the API key variable named in the user config",
        )
    if status == 404:
        return BoundaryError(ErrorCode.NOT_FOUND, f"{service} has no such endpoint or model (HTTP 404)")
    if status == 413:
        return BoundaryError(ErrorCode.INPUT_TOO_LARGE, f"{service} refused the request size (HTTP 413)")
    if status in (408, 429) or 500 <= status <= 599:
        return BoundaryError(
            ErrorCode.EXECUTION_BACKEND_UNAVAILABLE,
            f"{service} is unavailable or rate limited (HTTP {status}); retry later within the budget",
        )
    if 300 <= status <= 399:
        return BoundaryError(
            ErrorCode.INVALID_ARGUMENT,
            f"{service} answered with a redirect (HTTP {status}); redirects are not followed, "
            "so configure the final endpoint as the base URL",
            fields=("base_url",),
        )
    if 400 <= status <= 499:
        return BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{service} rejected the request (HTTP {status})")
    return BoundaryError(ErrorCode.UNSUPPORTED_CAPABILITY, f"{service} answered with an invalid HTTP status")


def is_loopback_host(host: str | None) -> bool:
    """True for ``localhost`` and loopback IP literals (``127.0.0.0/8``, ``::1``)."""
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_endpoint(url: str) -> SplitResult:
    """Validate a provider URL: https (or http to a loopback host), a host, no credentials/query/fragment.

    Raises INVALID_ARGUMENT (field ``base_url``) naming the rule that failed; the URL itself is
    not echoed.
    """

    def refuse(why: str) -> BoundaryError:
        return BoundaryError(ErrorCode.INVALID_ARGUMENT, f"base_url {why}", fields=("base_url",))

    if not url or any(ch <= " " or ch == "\x7f" for ch in url):
        raise refuse("must be a URL without spaces or control characters")
    try:
        parts = urlsplit(url)
        _ = parts.port
    except ValueError:
        raise refuse("is not a valid URL") from None
    scheme = parts.scheme.lower()
    if scheme not in ("https", "http"):
        raise refuse("must use https")
    if not parts.hostname:
        raise refuse("must name a host")
    if parts.username is not None or parts.password is not None:
        raise refuse("must not contain credentials; set the API key environment variable in the user config")
    if parts.query or parts.fragment:
        raise refuse("must not contain a query string or fragment")
    if scheme == "http" and not is_loopback_host(parts.hostname):
        raise refuse("must use https unless the host is loopback")
    return parts


def json_arguments(value: object) -> dict[str, Any]:
    """Tool-call arguments as one plain JSON object, else ``{"_malformed": "<first 200 chars>"}``.

    ``value`` is a JSON text (OpenAI wire format) or an already-decoded mapping. Text is parsed
    with the strict bounded parser (at most 256 KiB, no duplicate keys, no ``NaN``); a decoded
    value is round-tripped through it so only JSON types survive. Empty text means ``{}``.
    """
    if isinstance(value, str):
        text = value
        if not text.strip():
            return {}
    else:
        try:
            text = json.dumps(value, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError, RecursionError):
            return {"_malformed": f"<{type(value).__name__}>"}
    data = text.encode("utf-8", "replace")
    try:
        parsed = load_bounded_json(data, MAX_ARGUMENT_BYTES)
    except MalformedJsonError:
        return {"_malformed": text[:MALFORMED_PREFIX_CHARS]}
    if not isinstance(parsed, dict):
        return {"_malformed": text[:MALFORMED_PREFIX_CHARS]}
    return parsed


def token_count(value: object) -> int | None:
    """``value`` when it is an ``int`` (not ``bool``) in ``[0, MAX_TURN_TOKENS]``, else ``None``."""
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_TURN_TOKENS:
        return value
    return None


def charged_usage(turn: ModelTurn, *, request_bytes: int, max_output: int) -> ModelTurn:
    """``turn`` with its usage raised to upper bounds when the provider reported none.

    A missing count must never be charged as an exact 0 (the budget would never bind): input is
    charged as the request size in bytes (a token is at least one byte) and output as the output
    limit that was sent.
    """
    usage = Usage(
        input_tokens=min(MAX_TURN_TOKENS, max(turn.usage.input_tokens, request_bytes)),
        output_tokens=min(MAX_TURN_TOKENS, max(turn.usage.output_tokens, max_output)),
    )
    return turn.model_copy(update={"usage": usage})


def wire_temperature(params: ModelParams) -> float | None:
    """The decimal-string temperature as a JSON number for the wire (``None`` when unset)."""
    return None if params.temperature is None else float(Decimal(params.temperature))


# --------------------------------------------------------------------------------------------
# Default transport
# --------------------------------------------------------------------------------------------
class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: urllib then raises ``HTTPError`` with the 3xx status."""

    def redirect_request(  # noqa: PLR0917 - signature fixed by urllib
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


def read_bounded(response: Any, max_bytes: int, deadline: float) -> bytes:
    """Read at most ``max_bytes + 1`` bytes from ``response`` in chunks, refusing to pass ``deadline``.

    ``deadline`` is a ``time.monotonic()`` value; passing it raises
    EXECUTION_BACKEND_UNAVAILABLE. The caller detects oversize by ``len(result) > max_bytes``.
    """
    chunks: list[bytes] = []
    total = 0
    while total <= max_bytes:
        # ``read1`` returns after one receive, so the deadline is checked at least once per socket
        # timeout; ``read(n)`` would keep receiving a slow drip until n bytes arrived.
        reader = getattr(response, "read1", None)
        size = min(_READ_CHUNK, max_bytes + 1 - total)
        chunk = reader(size) if callable(reader) else response.read(size)
        if not chunk:
            break
        if not isinstance(chunk, bytes):
            raise BoundaryError(ErrorCode.UNSUPPORTED_CAPABILITY, "the model provider response is not bytes")
        chunks.append(chunk)
        total += len(chunk)
        if time.monotonic() > deadline:
            raise BoundaryError(
                ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "the model provider response did not finish within the timeout"
            )
    return b"".join(chunks)


class UrllibTransport:
    """Default :data:`Transport`: one POST with ``urllib.request``, bounded in bytes and time.

    Refuses URLs that fail :func:`check_endpoint` before opening any connection. Redirects are
    never followed; proxies are bypassed for loopback hosts; TLS uses the default verified
    context. Network failures become EXECUTION_BACKEND_UNAVAILABLE naming only the exception
    type. A non-success status is returned with an empty body (error bodies are never read).
    """

    def __init__(self, max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES) -> None:
        self.max_response_bytes = max_response_bytes

    def __call__(self, url: str, body: bytes, headers: Mapping[str, str], timeout_s: float) -> tuple[int, bytes]:
        parts = check_endpoint(url)
        handlers: list[urllib.request.BaseHandler] = [
            _RefuseRedirects(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        ]
        if is_loopback_host(parts.hostname):
            handlers.append(urllib.request.ProxyHandler({}))
        opener = urllib.request.build_opener(*handlers)
        request = urllib.request.Request(url, data=body, headers=dict(headers), method="POST")  # noqa: S310 - scheme checked
        deadline = time.monotonic() + timeout_s
        try:
            with opener.open(request, timeout=timeout_s) as response:
                status = int(response.status)
                data = read_bounded(response, self.max_response_bytes, deadline)
        except urllib.error.HTTPError as exc:
            exc.close()
            return int(exc.code), b""
        except (HTTPException, OSError, ValueError) as exc:  # URLError and timeouts are OSError
            raise BoundaryError(
                ErrorCode.EXECUTION_BACKEND_UNAVAILABLE,
                f"the model provider could not be reached ({type(exc).__name__})",
            ) from None
        return status, data


# --------------------------------------------------------------------------------------------
# Provider
# --------------------------------------------------------------------------------------------
def _malformed(reason: str) -> BoundaryError:
    return BoundaryError(
        ErrorCode.UNSUPPORTED_CAPABILITY,
        f"{_SERVICE} returned a malformed chat-completions response ({reason})",
    )


class OpenAICompatibleProvider:
    """``ModelProvider`` for an OpenAI-compatible ``/chat/completions`` endpoint (see module docstring).

    Construction validates the base URL (INVALID_ARGUMENT when missing or not https to a
    non-loopback host) and the model ID; it performs no I/O. One instance may be shared
    between threads; it remembers the last 1,024 tool calls it returned so they can be paired
    with their results on later turns.
    """

    def __init__(
        self,
        config: ProviderConfig,
        *,
        model: str,
        transport: Transport | None = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        if config.base_url is None or not config.base_url.strip():
            raise BoundaryError(
                ErrorCode.INVALID_ARGUMENT,
                "the openai_compatible provider needs base_url in the user config",
                fields=("base_url",),
            )
        if not 1024 <= max_response_bytes <= 64 * 1024 * 1024:
            raise BoundaryError(
                ErrorCode.INVALID_ARGUMENT,
                "max_response_bytes must be between 1 KiB and 64 MiB",
                fields=("max_response_bytes",),
            )
        parts = check_endpoint(config.base_url.strip())
        self._model = validate_model_id(model)
        self._host = parts.hostname or ""
        self._endpoint = config.base_url.strip().rstrip("/") + "/chat/completions"
        self._api_key = config.api_key
        self._max_response_bytes = max_response_bytes
        self._transport: Transport = transport if transport is not None else UrllibTransport(max_response_bytes)
        self._lock = threading.Lock()
        self._issued: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._last_notes: tuple[str, ...] = ()

    def __repr__(self) -> str:
        return f"OpenAICompatibleProvider(model={self._model!r}, host={self._host!r})"

    @property
    def last_notes(self) -> tuple[str, ...]:
        """Notes about the most recent turn (for example, that usage was not reported)."""
        with self._lock:
            return self._last_notes

    def describe(self) -> ProviderIdentity:
        """Provider name, model ID and non-secret settings (API flavour and endpoint host)."""
        return ProviderIdentity(
            provider=PROVIDER_NAME,
            model_id=self._model,
            parameters={"api": "chat.completions", "endpoint_host": self._host},
        )

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(supports_tools=True, reports_usage=True, reports_cost=False, supports_seed=True)

    # ----------------------------------------------------------------------------------------
    def turn(
        self, messages: Sequence[Message], tools: Sequence[ToolSpec], params: ModelParams, limits: TurnLimits
    ) -> ModelTurn:
        """One request/response; raises ``BoundaryError`` (never with key or body text) on failure."""
        body = self._request_body(messages, tools, params, limits)
        headers = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "ontral-boundary"}
        if self._api_key is not None and self._api_key.get_secret_value():
            headers["Authorization"] = "Bearer " + self._api_key.get_secret_value()
        try:
            answer: object = self._transport(self._endpoint, body, headers, float(limits.timeout_s))
        except BoundaryError:
            raise
        except Exception as exc:  # noqa: BLE001 - transport failures never leak their text
            raise BoundaryError(
                ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, f"{_SERVICE} could not be reached ({type(exc).__name__})"
            ) from None
        if not isinstance(answer, tuple) or len(answer) != 2:
            raise _malformed("the transport returned no status and body")
        status, data = answer
        if isinstance(status, bool) or not isinstance(status, int):
            raise _malformed("no HTTP status")
        if not 200 <= status <= 299:
            raise provider_status_error(status, service=_SERVICE)
        if not isinstance(data, bytes):
            raise _malformed("the body is not bytes")
        if len(data) > self._max_response_bytes:
            raise BoundaryError(
                ErrorCode.INPUT_TOO_LARGE, f"{_SERVICE} response exceeds {self._max_response_bytes} bytes"
            )
        turn = self._parse(data)
        if USAGE_MISSING_NOTE in self.last_notes:
            max_output = min(params.max_output_tokens, limits.max_output_tokens)
            turn = charged_usage(turn, request_bytes=len(body), max_output=max_output)
        return turn

    def _request_body(
        self, messages: Sequence[Message], tools: Sequence[ToolSpec], params: ModelParams, limits: TurnLimits
    ) -> bytes:
        if len(messages) > MAX_MESSAGES:
            raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, f"at most {MAX_MESSAGES} messages are sent per turn")
        request: dict[str, Any] = {
            "model": self._model,
            "messages": self._wire_messages(messages),
            "max_tokens": min(params.max_output_tokens, limits.max_output_tokens),
        }
        if tools:
            request["tools"] = [
                {
                    "type": "function",
                    "function": {"name": t.name, "description": t.description, "parameters": t.input_schema},
                }
                for t in tools
            ]
        temperature = wire_temperature(params)
        if temperature is not None:
            request["temperature"] = temperature
        if params.seed is not None:
            request["seed"] = params.seed
        if params.stop:
            request["stop"] = list(params.stop)
        try:
            body = json.dumps(request, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError, RecursionError):
            raise BoundaryError(
                ErrorCode.INVALID_ARGUMENT, "a tool input_schema is not JSON-serializable", fields=("tools",)
            ) from None
        if len(body) > MAX_REQUEST_BYTES:
            raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, f"the request exceeds {MAX_REQUEST_BYTES} bytes")
        return body

    def _wire_messages(self, messages: Sequence[Message]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for index, message in enumerate(messages):
            if message.role == "tool":
                if not message.tool_call_id:
                    raise BoundaryError(
                        ErrorCode.INVALID_ARGUMENT,
                        "a tool message needs tool_call_id",
                        fields=(f"messages[{index}].tool_call_id",),
                    )
                out.append({"role": "tool", "tool_call_id": message.tool_call_id, "content": message.content})
                continue
            entry: dict[str, Any] = {"role": message.role, "content": message.content}
            if message.role == "assistant":
                calls = self._recall(_following_tool_ids(messages, index))
                if calls:
                    entry["tool_calls"] = calls
            out.append(entry)
        return out

    def _recall(self, ids: Sequence[str]) -> list[dict[str, Any]]:
        with self._lock:
            return [self._issued[i] for i in ids if i in self._issued]

    def _remember(self, calls: Sequence[dict[str, Any]], notes: tuple[str, ...]) -> None:
        with self._lock:
            for call in calls:
                self._issued[call["id"]] = call
                self._issued.move_to_end(call["id"])
            while len(self._issued) > _REMEMBERED_CALLS:
                self._issued.popitem(last=False)
            self._last_notes = notes

    # ----------------------------------------------------------------------------------------
    def _parse(self, data: bytes) -> ModelTurn:
        try:
            document = load_bounded_json(data, self._max_response_bytes)
        except MalformedJsonError:
            raise _malformed("the body is not one valid JSON value") from None
        if not isinstance(document, dict):
            raise _malformed("the body is not a JSON object")
        choices = document.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise _malformed("no choices")
        message = choices[0].get("message")
        if not isinstance(message, dict):
            raise _malformed("choices[0] has no message")
        content = message.get("content")
        if content is None:
            content = ""
        if not isinstance(content, str):
            raise _malformed("message content is not text")
        if len(content) > MAX_CONTENT_CHARS:
            raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, f"{_SERVICE} content exceeds {MAX_CONTENT_CHARS} characters")
        raw_calls = message.get("tool_calls")
        if raw_calls is None:
            raw_calls = []
        if not isinstance(raw_calls, list):
            raise _malformed("tool_calls is not a list")
        if len(raw_calls) > MAX_TOOL_CALLS:
            raise _malformed(f"more than {MAX_TOOL_CALLS} tool calls")
        calls: list[ToolCall] = []
        wire_calls: list[dict[str, Any]] = []
        for raw in raw_calls:
            call, wire = _tool_call(raw)
            calls.append(call)
            wire_calls.append(wire)
        usage, notes = _usage(document.get("usage"))
        if notes:
            _LOG.warning("model provider turn: %s", notes[0])
        self._remember(wire_calls, notes)
        return ModelTurn(content=content, tool_calls=tuple(calls), usage=usage, cost_usd=None)


def _following_tool_ids(messages: Sequence[Message], index: int) -> list[str]:
    """``tool_call_id`` of the consecutive tool messages right after ``messages[index]``."""
    ids: list[str] = []
    for message in messages[index + 1 :]:
        if message.role != "tool":
            break
        if message.tool_call_id:
            ids.append(message.tool_call_id)
    return ids


def _tool_call(raw: object) -> tuple[ToolCall, dict[str, Any]]:
    """One response tool call and its wire form (echoed on later turns); malformed structure raises."""
    if not isinstance(raw, dict):
        raise _malformed("a tool call is not an object")
    call_id = raw.get("id")
    function = raw.get("function")
    if not isinstance(call_id, str) or not 1 <= len(call_id) <= 256:
        raise _malformed("a tool call has no valid id")
    if raw.get("type", "function") != "function" or not isinstance(function, dict):
        raise _malformed("a tool call is not a function call")
    name = function.get("name")
    if not isinstance(name, str) or not 1 <= len(name) <= 64:
        raise _malformed("a tool call has no valid name")
    raw_arguments = function.get("arguments")
    if raw_arguments is None:
        raw_arguments = ""
    arguments = json_arguments(raw_arguments)
    if isinstance(raw_arguments, str):
        echoed = raw_arguments
    else:
        try:
            echoed = json.dumps(raw_arguments, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError, RecursionError):
            echoed = "{}"
    wire = {"id": call_id, "type": "function", "function": {"name": name, "arguments": echoed}}
    return ToolCall(id=call_id, name=name, arguments=arguments), wire


def _usage(raw: object) -> tuple[Usage, tuple[str, ...]]:
    if raw is None:
        return Usage(input_tokens=0, output_tokens=0), (USAGE_MISSING_NOTE,)
    if not isinstance(raw, dict):
        raise _malformed("usage is not an object")
    counts: list[int] = []
    missing = False
    for key in ("prompt_tokens", "completion_tokens"):
        value = raw.get(key)
        if value is None:
            missing = True
            counts.append(0)
            continue
        count = token_count(value)
        if count is None:
            raise _malformed(f"usage.{key} is not a non-negative integer")
        counts.append(count)
    return Usage(input_tokens=counts[0], output_tokens=counts[1]), ((USAGE_MISSING_NOTE,) if missing else ())


__all__ = [
    "DEFAULT_MAX_RESPONSE_BYTES",
    "PROVIDER_NAME",
    "USAGE_MISSING_NOTE",
    "OpenAICompatibleProvider",
    "Transport",
    "UrllibTransport",
    "charged_usage",
    "check_endpoint",
    "is_loopback_host",
    "json_arguments",
    "provider_status_error",
    "read_bounded",
    "token_count",
    "wire_temperature",
]

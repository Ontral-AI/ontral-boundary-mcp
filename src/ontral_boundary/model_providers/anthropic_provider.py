"""Optional provider for the Anthropic Messages API through the ``anthropic`` SDK.

The SDK is imported lazily inside :class:`AnthropicProvider.__init__` (never at module import),
and only when no ``client`` is injected. Without it the constructor raises
UNSUPPORTED_CAPABILITY ("install the providers-anthropic extra"). The SDK client is built with
``max_retries=0`` so one turn is exactly one model call charged to the audit budget (the agent
loop owns retries) and with ``config.api_key`` / ``config.base_url`` / ``config.timeout_s``.

``turn`` calls ``client.messages.create(model=..., system=..., messages=[...], tools=[...],
max_tokens=..., temperature=..., stop_sequences=..., timeout=...)``:

* every ``system`` message is joined into the top-level ``system`` text;
* consecutive ``tool`` messages go back as one ``user`` message of ``tool_result`` blocks;
* an assistant message followed by tool results is replaced by the exact content blocks this
  instance received for those ``tool_use`` IDs (the API requires the pairing, and thinking
  blocks must be passed back unchanged); otherwise its text is sent;
* ``temperature`` is sent only when set (current Claude models reject sampling parameters, so
  callers should leave it unset), ``stop_sequences`` only when non-empty.

The response is untrusted and read defensively (attribute or mapping access): ``text`` blocks
become ``content``, ``tool_use`` blocks become ``ToolCall(id, name, input)`` (an input that is
not one JSON object becomes ``{"_malformed": ...}``), other block types (thinking, server tools)
are ignored. ``usage.input_tokens`` (plus cache-creation and cache-read input tokens when
reported) and ``usage.output_tokens`` become ``Usage``; missing usage counts as 0/0 and is noted
in :attr:`AnthropicProvider.last_notes`. ``cost_usd`` is always ``None``. SDK exceptions map to
:func:`~.openai_compatible.provider_status_error` by ``status_code`` or to
EXECUTION_BACKEND_UNAVAILABLE; no detail contains exception text, the API key or response text.
"""

from __future__ import annotations

import importlib
import json
import logging
import threading
from collections import deque
from collections.abc import Mapping, Sequence
from typing import Any, Final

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

from .openai_compatible import (
    MAX_CONTENT_CHARS,
    MAX_MESSAGES,
    MAX_TOOL_CALLS,
    USAGE_MISSING_NOTE,
    charged_usage,
    check_endpoint,
    json_arguments,
    provider_status_error,
    token_count,
    wire_temperature,
)
from .registry import validate_model_id

DEFAULT_BASE_URL: Final = "https://api.anthropic.com"

PROVIDER_NAME: Final = "anthropic"
SDK_MODULE: Final = "anthropic"
SDK_MISSING: Final = "the anthropic SDK is not installed; install the providers-anthropic extra"
MAX_CONTENT_BLOCKS: Final = 512
_REMEMBERED_TURNS: Final = 64
_SERVICE: Final = "the Anthropic API"
_LOG = logging.getLogger("ontral_boundary.model_providers")


def _field(obj: object, name: str) -> Any:
    """``obj[name]`` for mappings, else ``getattr(obj, name, None)`` (SDK objects)."""
    if isinstance(obj, Mapping):
        return obj.get(name)
    return getattr(obj, name, None)


def _malformed(reason: str) -> BoundaryError:
    return BoundaryError(ErrorCode.UNSUPPORTED_CAPABILITY, f"{_SERVICE} returned a malformed response ({reason})")


class AnthropicProvider:
    """``ModelProvider`` over ``client.messages.create`` (see the module docstring).

    ``client`` is any object with ``messages.create(**kwargs)``; when ``None`` the ``anthropic``
    SDK is imported and ``anthropic.Anthropic(...)`` is constructed (UNSUPPORTED_CAPABILITY if the
    SDK is missing, INVALID_ARGUMENT if ``config.base_url`` is not https to a non-loopback host).
    Instances may be shared between threads; each remembers the content of its last 64 turns
    that requested tools.
    """

    def __init__(self, config: ProviderConfig, *, model: str, client: Any | None = None) -> None:
        self._model = validate_model_id(model)
        base_url = (config.base_url or "").strip() or DEFAULT_BASE_URL
        self._host = check_endpoint(base_url).hostname or ""
        if client is None:
            client = self._sdk_client(config, base_url)
        self._client: Any = client
        self._lock = threading.Lock()
        self._turns: deque[tuple[frozenset[str], list[Any]]] = deque(maxlen=_REMEMBERED_TURNS)
        self._last_notes: tuple[str, ...] = ()

    @staticmethod
    def _sdk_client(config: ProviderConfig, base_url: str) -> Any:
        """The SDK client with every authority from the user config, never from ambient settings.

        The endpoint and key are always passed explicitly (``ANTHROPIC_BASE_URL``/``ANTHROPIC_API_KEY``
        and profile files are never consulted); redirects are never followed, so the key header
        cannot travel to another origin; no ambient proxy, ``.netrc`` or ``ANTHROPIC_AUTH_TOKEN`` is used.
        """
        key = config.api_key.get_secret_value() if config.api_key is not None else ""
        if not key:
            raise BoundaryError(
                ErrorCode.INVALID_ARGUMENT,
                "the anthropic provider needs an API key from the user config",
                fields=("api_key",),
            )
        try:
            sdk = importlib.import_module(SDK_MODULE)
        except ImportError:
            raise BoundaryError(ErrorCode.UNSUPPORTED_CAPABILITY, SDK_MISSING) from None
        http_client_type = getattr(sdk, "DefaultHttpxClient", None)
        if not callable(http_client_type):
            raise BoundaryError(
                ErrorCode.UNSUPPORTED_CAPABILITY, "this anthropic SDK cannot be configured to refuse redirects"
            )
        kwargs: dict[str, Any] = {"timeout": float(config.timeout_s), "max_retries": 0, "api_key": key}
        kwargs["base_url"] = base_url
        try:
            # trust_env=False: no ambient proxy, .netrc or certificate settings (the user config has no
            # proxy setting, so none is ever used); redirects are never followed.
            kwargs["http_client"] = http_client_type(follow_redirects=False, trust_env=False)
            client = sdk.Anthropic(**kwargs)
            # The SDK falls back to ANTHROPIC_AUTH_TOKEN when no auth token is given and would send it
            # as a bearer header: only the configured API key may authenticate.
            client.auth_token = None
        except Exception as exc:  # noqa: BLE001 - SDK construction failures never leak their text
            raise BoundaryError(
                ErrorCode.UNSUPPORTED_CAPABILITY,
                f"the anthropic SDK client could not be created ({type(exc).__name__})",
            ) from None
        if getattr(client, "auth_token", None) is not None:
            raise BoundaryError(ErrorCode.UNSUPPORTED_CAPABILITY, "this anthropic SDK keeps an ambient auth token")
        return client

    def __repr__(self) -> str:
        return f"AnthropicProvider(model={self._model!r})"

    @property
    def last_notes(self) -> tuple[str, ...]:
        """Notes about the most recent turn (for example, that usage was not reported)."""
        with self._lock:
            return self._last_notes

    def describe(self) -> ProviderIdentity:
        """Provider name, model ID and non-secret settings."""
        parameters: dict[str, str | int | bool] = {"api": "messages"}
        if self._host:
            parameters["endpoint_host"] = self._host
        return ProviderIdentity(provider=PROVIDER_NAME, model_id=self._model, parameters=parameters)

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(supports_tools=True, reports_usage=True, reports_cost=False, supports_seed=False)

    # ----------------------------------------------------------------------------------------
    def turn(
        self, messages: Sequence[Message], tools: Sequence[ToolSpec], params: ModelParams, limits: TurnLimits
    ) -> ModelTurn:
        """One ``messages.create`` call; raises ``BoundaryError`` (never with key or response text)."""
        kwargs = self._request(messages, tools, params, limits)
        try:
            response = self._client.messages.create(**kwargs)
        except BoundaryError:
            raise
        except Exception as exc:  # noqa: BLE001 - SDK errors carry response text; only the status is kept
            status = token_count(getattr(exc, "status_code", None))
            if status is not None:
                raise provider_status_error(status, service=_SERVICE) from None
            raise BoundaryError(
                ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, f"{_SERVICE} call failed ({type(exc).__name__})"
            ) from None
        turn = self._parse(response)
        if USAGE_MISSING_NOTE in self.last_notes:
            request_bytes = len(json.dumps(kwargs, ensure_ascii=False, default=str).encode("utf-8"))
            turn = charged_usage(turn, request_bytes=request_bytes, max_output=int(kwargs.get("max_tokens", 0)))
        return turn

    def _request(
        self, messages: Sequence[Message], tools: Sequence[ToolSpec], params: ModelParams, limits: TurnLimits
    ) -> dict[str, Any]:
        if len(messages) > MAX_MESSAGES:
            raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, f"at most {MAX_MESSAGES} messages are sent per turn")
        system = "\n\n".join(m.content for m in messages if m.role == "system")
        kwargs: dict[str, Any] = {
            "model": self._model,
            "messages": self._wire_messages(messages),
            "max_tokens": min(params.max_output_tokens, limits.max_output_tokens),
            "timeout": float(limits.timeout_s),
        }
        if system:
            kwargs["system"] = system
        if tools:
            kwargs["tools"] = [
                {"name": t.name, "description": t.description, "input_schema": t.input_schema} for t in tools
            ]
        temperature = wire_temperature(params)
        if temperature is not None:
            kwargs["temperature"] = temperature
        if params.stop:
            kwargs["stop_sequences"] = list(params.stop)
        return kwargs

    def _wire_messages(self, messages: Sequence[Message]) -> list[dict[str, Any]]:
        chat = [m for m in messages if m.role != "system"]
        out: list[dict[str, Any]] = []
        index = 0
        while index < len(chat):
            message = chat[index]
            if message.role == "tool":
                blocks: list[dict[str, Any]] = []
                while index < len(chat) and chat[index].role == "tool":
                    result = chat[index]
                    if not result.tool_call_id:
                        raise BoundaryError(
                            ErrorCode.INVALID_ARGUMENT, "a tool message needs tool_call_id", fields=("tool_call_id",)
                        )
                    blocks.append(
                        {"type": "tool_result", "tool_use_id": result.tool_call_id, "content": result.content}
                    )
                    index += 1
                out.append({"role": "user", "content": blocks})
                continue
            if message.role == "assistant":
                recalled = self._recall(_following_tool_ids(chat, index))
                out.append({"role": "assistant", "content": recalled if recalled is not None else message.content})
            else:
                out.append({"role": "user", "content": message.content})
            index += 1
        return out

    def _recall(self, ids: frozenset[str]) -> list[Any] | None:
        if not ids:
            return None
        with self._lock:
            for issued, content in reversed(self._turns):
                if ids <= issued:
                    return list(content)
        return None

    # ----------------------------------------------------------------------------------------
    def _parse(self, response: object) -> ModelTurn:
        blocks = _field(response, "content")
        if not isinstance(blocks, (list, tuple)):
            raise _malformed("content is not a list of blocks")
        if len(blocks) > MAX_CONTENT_BLOCKS:
            raise _malformed(f"more than {MAX_CONTENT_BLOCKS} content blocks")
        texts: list[str] = []
        calls: list[ToolCall] = []
        for block in blocks:
            kind = _field(block, "type")
            if kind == "text":
                text = _field(block, "text")
                if not isinstance(text, str):
                    raise _malformed("a text block has no text")
                texts.append(text)
            elif kind == "tool_use":
                calls.append(_tool_call(block))
        if len(calls) > MAX_TOOL_CALLS:
            raise _malformed(f"more than {MAX_TOOL_CALLS} tool calls")
        content = "".join(texts)
        if len(content) > MAX_CONTENT_CHARS:
            raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, f"{_SERVICE} content exceeds {MAX_CONTENT_CHARS} characters")
        usage, notes = _usage(_field(response, "usage"))
        if notes:
            _LOG.warning("model provider turn: %s", notes[0])
        with self._lock:
            if calls:
                self._turns.append((frozenset(c.id for c in calls), list(blocks)))
            self._last_notes = notes
        return ModelTurn(content=content, tool_calls=tuple(calls), usage=usage, cost_usd=None)


def _following_tool_ids(chat: Sequence[Message], index: int) -> frozenset[str]:
    ids: set[str] = set()
    for message in chat[index + 1 :]:
        if message.role != "tool":
            break
        if message.tool_call_id:
            ids.add(message.tool_call_id)
    return frozenset(ids)


def _tool_call(block: object) -> ToolCall:
    call_id = _field(block, "id")
    name = _field(block, "name")
    if not isinstance(call_id, str) or not 1 <= len(call_id) <= 256:
        raise _malformed("a tool_use block has no valid id")
    if not isinstance(name, str) or not 1 <= len(name) <= 64:
        raise _malformed("a tool_use block has no valid name")
    raw_input = _field(block, "input")
    arguments = json_arguments(raw_input) if isinstance(raw_input, Mapping) else _not_an_object(raw_input)
    return ToolCall(id=call_id, name=name, arguments=arguments)


def _not_an_object(value: object) -> dict[str, Any]:
    if isinstance(value, str):
        return {"_malformed": value[:200]}
    return {"_malformed": f"<{type(value).__name__}>"}


def _usage(raw: object) -> tuple[Usage, tuple[str, ...]]:
    if raw is None:
        return Usage(input_tokens=0, output_tokens=0), (USAGE_MISSING_NOTE,)
    input_tokens = _field(raw, "input_tokens")
    output_tokens = _field(raw, "output_tokens")
    if input_tokens is None and output_tokens is None:
        return Usage(input_tokens=0, output_tokens=0), (USAGE_MISSING_NOTE,)
    counted: list[int] = []
    missing = False
    for key, value in (("input_tokens", input_tokens), ("output_tokens", output_tokens)):
        if value is None:
            missing = True
            counted.append(0)
            continue
        count = token_count(value)
        if count is None:
            raise _malformed(f"usage.{key} is not a non-negative integer")
        counted.append(count)
    for key in ("cache_creation_input_tokens", "cache_read_input_tokens"):
        value = _field(raw, key)
        if value is None:
            continue
        count = token_count(value)
        if count is None:
            raise _malformed(f"usage.{key} is not a non-negative integer")
        counted[0] += count
    return Usage(input_tokens=counted[0], output_tokens=counted[1]), ((USAGE_MISSING_NOTE,) if missing else ())


__all__ = ["PROVIDER_NAME", "SDK_MISSING", "AnthropicProvider"]

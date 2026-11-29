"""AUDIT-PROVIDER-001: model providers are optional plugins, disabled by default.

* A fresh interpreter importing the core and every provider module loads no vendor SDK.
* The registry lists installed providers from entry-point metadata only (no provider import)
  and marks them disabled until the user config enables model audits and names the provider.
* Deep mode (BM-08 ``authorize_deep``) reports AUTHORIZATION_REQUIRED until then.
* The OpenAI-compatible provider (fake transport, no sockets) and the Anthropic provider (fake
  client, no SDK) map requests and untrusted responses and never reveal the API key or
  response body text.
"""

from __future__ import annotations

import importlib.util
import io
import itertools
import json
import os
import subprocess
import sys
import time
import types
import urllib.request
from collections.abc import Callable, Iterator, Mapping
from importlib.metadata import EntryPoint
from pathlib import Path
from typing import Any, ClassVar

import pytest
from pydantic import SecretStr

from ontral_boundary.audit.authorization import ENABLE_KEY, PROVIDER_KEY, ConsentRequired, authorize_deep
from ontral_boundary.contracts.engine import AuthorityConfig, CallContext, Principal
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import (
    Message,
    ModelParams,
    ModelProvider,
    ProviderConfig,
    ToolCall,
    ToolSpec,
    TurnLimits,
    Usage,
)
from ontral_boundary.contracts.records import Budget, ModelIdentity
from ontral_boundary.model_providers import anthropic_provider, openai_compatible, registry
from ontral_boundary.model_providers.anthropic_provider import AnthropicProvider
from ontral_boundary.model_providers.openai_compatible import OpenAICompatibleProvider, UrllibTransport
from ontral_boundary.model_providers.registry import InstalledProvider, ProviderRegistry
from ontral_boundary.workspace.scope import RootScope

EvidenceWriter = Callable[[str, Any], None]
CASE = "AUDIT-PROVIDER-001"
TEST_MODULE = "bm09_test_provider_module"
TEST_PROVIDER = "bm09_test_provider"
VENDOR_SDKS = ("anthropic", "openai", "httpx", "requests")
API_KEY = "sk-bm09-test-key-7f3a9c0d"
BODY_MARKER = "upstream-body-text-never-echoed"
OPENAI_TARGET = "ontral_boundary.model_providers.openai_compatible:OpenAICompatibleProvider"
CORE_MODULES = (
    "ontral_boundary",
    "ontral_boundary.integrity.classify",
    "ontral_boundary.integrity.runs",
    "ontral_boundary.integrity.solvability",
    "ontral_boundary.model_providers",
    "ontral_boundary.model_providers.registry",
    "ontral_boundary.model_providers.openai_compatible",
    "ontral_boundary.model_providers.anthropic_provider",
)
SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"argv": {"type": "array", "items": {"type": "string"}}},
    "required": ["argv"],
}
TOOLS = (ToolSpec(name="exec", description="Run one command in the sandbox", input_schema=SCHEMA),)
PARAMS = ModelParams(max_output_tokens=4000, temperature="0.25", seed=7, stop=("END",))
LIMITS = TurnLimits(timeout_s=30, max_output_tokens=512)


# --------------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------------
class SpyEntryPoint(EntryPoint):
    """An entry point that records every ``load`` (listing must never call it)."""

    loads: ClassVar[list[str]] = []

    def load(self) -> Any:
        SpyEntryPoint.loads.append(self.name)
        return super().load()


def _ep(attr: str, name: str = TEST_PROVIDER, module: str = TEST_MODULE) -> SpyEntryPoint:
    return SpyEntryPoint(name=name, value=f"{module}:{attr}", group=registry.GROUP)


def _registry(*entries: EntryPoint) -> ProviderRegistry:
    return ProviderRegistry(entry_points=lambda: entries)


@pytest.fixture
def fresh_plugin(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The test plugin module is not imported and no entry point has been loaded yet."""
    monkeypatch.delitem(sys.modules, TEST_MODULE, raising=False)
    SpyEntryPoint.loads.clear()
    yield
    SpyEntryPoint.loads.clear()


def _ctx(tmp_path: Path, authority: AuthorityConfig) -> CallContext:
    root = tmp_path / "root"
    root.mkdir(exist_ok=True)
    return CallContext(
        principal=Principal(kind="local", subject="bm09-provider-test"),
        roots=RootScope.from_settings([root]),
        authority=authority,
    )


def _authorize(tmp_path: Path, authority: AuthorityConfig, provider: ModelProvider | None) -> ModelIdentity:
    return authorize_deep(
        authority=authority,
        offline=False,
        provider=provider,
        gate=None,
        budget=Budget(max_model_calls=10, max_tokens=1000),
        environment_id="env_0123456789abcdef",
        request_digest="sha256:" + "0" * 64,
        ctx=_ctx(tmp_path, authority),
    )


def _enabled(name: str = TEST_PROVIDER) -> AuthorityConfig:
    return AuthorityConfig(model_audit_enabled=True, model_provider=name, model_consent="waived")


def _exposed(error: BoundaryError) -> str:
    """Every surface text of an error: detail, message, repr and the tool-result payload."""
    return "\n".join((error.detail, error.message, repr(error), str(error), json.dumps(error.to_payload())))


def _importtime_modules(trace: str) -> set[str]:
    names: set[str] = set()
    for line in trace.splitlines():
        if line.startswith("import time:") and "|" in line:
            name = line.rsplit("|", 1)[1].strip()
            if name and name != "imported package":
                names.add(name)
    return names


def _run_python(code: str, cwd: Path, *flags: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *flags, "-c", code],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        cwd=cwd,
        check=False,
    )


class FakeTransport:
    """Records each request and replays scripted ``(status, body)`` answers or raises them."""

    def __init__(self, *answers: tuple[int, bytes] | BaseException) -> None:
        self.answers = list(answers)
        self.calls: list[tuple[str, bytes, dict[str, str], float]] = []

    def __call__(self, url: str, body: bytes, headers: Mapping[str, str], timeout_s: float) -> tuple[int, bytes]:
        self.calls.append((url, body, dict(headers), timeout_s))
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer

    def request(self, index: int = -1) -> dict[str, Any]:
        loaded: dict[str, Any] = json.loads(self.calls[index][1])
        return loaded


def _completion(
    content: str | None = "ok", tool_calls: list[dict[str, Any]] | None = None, usage: object = "default"
) -> bytes:
    message: dict[str, Any] = {"role": "assistant", "content": content}
    if tool_calls is not None:
        message["tool_calls"] = tool_calls
    document: dict[str, Any] = {"id": "chatcmpl-1", "choices": [{"index": 0, "message": message}]}
    if usage == "default":
        document["usage"] = {"prompt_tokens": 11, "completion_tokens": 5, "total_tokens": 16}
    elif usage is not None:
        document["usage"] = usage
    return json.dumps(document).encode("utf-8")


def _function_call(call_id: str, arguments: str, name: str = "exec") -> dict[str, Any]:
    return {"id": call_id, "type": "function", "function": {"name": name, "arguments": arguments}}


def _openai(
    transport: FakeTransport,
    *,
    key: str | None = API_KEY,
    base_url: str | None = "https://llm.example.test/v1",
    max_response_bytes: int = openai_compatible.DEFAULT_MAX_RESPONSE_BYTES,
) -> OpenAICompatibleProvider:
    config = ProviderConfig(
        name="openai_compatible", base_url=base_url, api_key=None if key is None else SecretStr(key)
    )
    return OpenAICompatibleProvider(
        config, model="gpt-test", transport=transport, max_response_bytes=max_response_bytes
    )


class FakeAnthropicClient:
    """Duck-typed ``anthropic.Anthropic``: ``messages.create(**kwargs)`` replays scripted results."""

    def __init__(self, *results: object) -> None:
        self.results = list(results)
        self.calls: list[dict[str, Any]] = []
        self.messages = self

    def create(self, **kwargs: Any) -> object:
        self.calls.append(kwargs)
        result = self.results.pop(0)
        if isinstance(result, BaseException):
            raise result
        return result


class FakeStatusError(Exception):
    """Shaped like the SDK's ``APIStatusError``: a ``status_code`` and body-bearing text."""

    def __init__(self, status_code: int) -> None:
        super().__init__(f"Error code: {status_code} - {{'error': '{BODY_MARKER}', 'key': '{API_KEY}'}}")
        self.status_code = status_code


def _block(kind: str, **fields: Any) -> types.SimpleNamespace:
    return types.SimpleNamespace(type=kind, **fields)


def _anthropic(client: FakeAnthropicClient) -> AnthropicProvider:
    config = ProviderConfig(name="anthropic", api_key=SecretStr(API_KEY))
    return AnthropicProvider(config, model="claude-opus-5-5", client=client)


# --------------------------------------------------------------------------------------------
# Core import and registry
# --------------------------------------------------------------------------------------------
@pytest.mark.case(CASE)
def test_core_import_never_loads_vendor_sdks(tmp_path: Path, write_evidence: EvidenceWriter) -> None:
    modules = list(CORE_MODULES)
    if importlib.util.find_spec("ontral_boundary.integrity.agentic") is not None:
        modules.append("ontral_boundary.integrity.agentic")
    code = (
        f"import {', '.join(modules)}, sys; "
        f"bad=[m for m in {VENDOR_SDKS!r} if m in sys.modules]; print(bad); raise SystemExit(1 if bad else 0)"
    )
    proc = _run_python(code, tmp_path, "-X", "importtime")
    write_evidence("audit_provider_001_importtime.txt", proc.stderr)
    imported = _importtime_modules(proc.stderr)
    assert proc.returncode == 0, proc.stdout
    assert proc.stdout.strip() == "[]"
    assert set(modules) <= imported  # the trace really covers every module under test
    assert sorted(m for m in imported if m.split(".")[0] in VENDOR_SDKS) == []


@pytest.mark.case(CASE)
@pytest.mark.usefixtures("fresh_plugin")
def test_registry_lists_the_test_provider_installed_but_disabled_without_importing_it(
    write_evidence: EvidenceWriter,
) -> None:
    reg = _registry(_ep("TestProvider"))
    listed = reg.installed(AuthorityConfig())
    assert listed == (
        InstalledProvider(
            name=TEST_PROVIDER,
            target=f"{TEST_MODULE}:TestProvider",
            enabled=False,
            status=f"installed, disabled: set {ENABLE_KEY} = true and {PROVIDER_KEY} = {TEST_PROVIDER} "
            "in the user config",
        ),
    )
    half_enabled = (AuthorityConfig(model_audit_enabled=True), AuthorityConfig(model_provider=TEST_PROVIDER))
    assert [reg.installed(a)[0].enabled for a in half_enabled] == [False, False]
    assert reg.installed(_enabled("some_other_provider"))[0].enabled is False
    assert reg.installed(_enabled())[0].enabled is True
    assert TEST_MODULE not in sys.modules
    assert SpyEntryPoint.loads == []
    write_evidence("audit_provider_001_registry_listing.json", [row.__repr__() for row in listed])


@pytest.mark.case(CASE)
def test_default_registry_lists_openai_compatible_as_installed_and_disabled(tmp_path: Path) -> None:
    in_process = {row.name: row for row in ProviderRegistry().installed(AuthorityConfig())}
    assert in_process["openai_compatible"].target == OPENAI_TARGET
    assert in_process["openai_compatible"].enabled is False
    code = (
        "import json, sys; "
        "from ontral_boundary.contracts.engine import AuthorityConfig; "
        "from ontral_boundary.model_providers.registry import ProviderRegistry; "
        "rows = ProviderRegistry().installed(AuthorityConfig()); "
        "print(json.dumps({'rows': [[r.name, r.target, r.enabled, r.status] for r in rows], "
        "'loaded': sorted(m for m in sys.modules if m.startswith('ontral_boundary.model_providers.'))}))"
    )
    proc = _run_python(code, tmp_path)
    assert proc.returncode == 0, proc.stderr[-2000:]
    report = json.loads(proc.stdout)
    rows = {row[0]: row for row in report["rows"]}
    assert rows["openai_compatible"][1:3] == [OPENAI_TARGET, False]
    assert rows["openai_compatible"][3].startswith("installed, disabled: ")
    assert report["loaded"] == ["ontral_boundary.model_providers.registry"]


@pytest.mark.case(CASE)
@pytest.mark.usefixtures("fresh_plugin")
def test_deep_mode_reports_authorization_required_until_the_user_config_enables_the_provider(
    tmp_path: Path, write_evidence: EvidenceWriter
) -> None:
    reg = _registry(_ep("TestProvider"))
    config = ProviderConfig(name=TEST_PROVIDER)
    disabled = AuthorityConfig()

    assert reg.configured(authority=disabled, config=config, model="scripted-model") is None
    assert reg.configured(authority=AuthorityConfig(model_audit_enabled=True), config=config, model="m") is None
    with pytest.raises(BoundaryError) as deep_refused:
        _authorize(tmp_path, disabled, None)
    assert deep_refused.value.code is ErrorCode.AUTHORIZATION_REQUIRED
    with pytest.raises(BoundaryError) as load_refused:
        reg.load(TEST_PROVIDER, authority=disabled, config=config, model="scripted-model")
    assert load_refused.value.code is ErrorCode.AUTHORIZATION_REQUIRED
    for refusal in (deep_refused.value, load_refused.value):
        assert ENABLE_KEY in refusal.detail
        assert PROVIDER_KEY in refusal.detail
    assert load_refused.value.next_actions[0].requires_user is True
    assert (registry.ENABLE_KEY, registry.PROVIDER_KEY) == (ENABLE_KEY, PROVIDER_KEY)
    assert TEST_MODULE not in sys.modules
    assert SpyEntryPoint.loads == []

    enabled = _enabled()
    provider = reg.configured(authority=enabled, config=config, model="scripted-model")
    assert provider is not None
    plugin = sys.modules[TEST_MODULE]
    assert type(provider) is plugin.TestProvider
    assert plugin.CONSTRUCTED == [(TEST_PROVIDER, "scripted-model")]
    assert SpyEntryPoint.loads == [TEST_PROVIDER]
    identity = _authorize(tmp_path, enabled, provider)
    assert identity == ModelIdentity(provider=TEST_PROVIDER, model_id="scripted-model", parameters={"scripted": True})

    with pytest.raises(ConsentRequired) as consent:  # enabled but per-audit consent still applies
        _authorize(tmp_path, AuthorityConfig(model_audit_enabled=True, model_provider=TEST_PROVIDER), provider)
    assert consent.value.code is ErrorCode.AUTHORIZATION_REQUIRED
    write_evidence(
        "audit_provider_001_authorization.json",
        {
            "disabled_load": load_refused.value.to_payload(),
            "disabled_deep": deep_refused.value.to_payload(),
            "enabled_identity": identity.model_dump(mode="json"),
        },
    )


@pytest.mark.case(CASE)
@pytest.mark.usefixtures("fresh_plugin")
@pytest.mark.parametrize(
    "configured_name", ["openai_compatible", "BM09_TEST_PROVIDER", "bm09_test_provider ", "bm09_test_provider2"]
)
def test_enabling_a_different_provider_name_still_reports_authorization_required(configured_name: str) -> None:
    reg = _registry(_ep("TestProvider"))
    with pytest.raises(BoundaryError) as refused:
        reg.load(
            TEST_PROVIDER, authority=_enabled(configured_name), config=ProviderConfig(name=TEST_PROVIDER), model="m"
        )
    assert refused.value.code is ErrorCode.AUTHORIZATION_REQUIRED
    assert TEST_MODULE not in sys.modules
    assert SpyEntryPoint.loads == []
    with pytest.raises(BoundaryError) as missing:  # the configured name is enabled, but not installed here
        reg.configured(authority=_enabled(configured_name), config=ProviderConfig(name=configured_name), model="m")
    assert missing.value.code is ErrorCode.NOT_FOUND
    assert SpyEntryPoint.loads == []


@pytest.mark.case(CASE)
@pytest.mark.usefixtures("fresh_plugin")
@pytest.mark.parametrize(
    ("entry", "code"),
    [
        (_ep("NotAProvider"), ErrorCode.UNSUPPORTED_CAPABILITY),
        (_ep("exploding_factory"), ErrorCode.UNSUPPORTED_CAPABILITY),
        (_ep("NOT_CALLABLE"), ErrorCode.UNSUPPORTED_CAPABILITY),
        (_ep("no_such_attribute"), ErrorCode.UNSUPPORTED_CAPABILITY),
        (_ep("Anything", module="bm09_no_such_plugin_module"), ErrorCode.UNSUPPORTED_CAPABILITY),
    ],
    ids=["not-a-provider", "factory-raises", "not-callable", "missing-attribute", "missing-module"],
)
def test_enabled_but_broken_plugins_are_unsupported_without_leaking_plugin_text(
    entry: EntryPoint, code: ErrorCode
) -> None:
    with pytest.raises(BoundaryError) as refused:
        _registry(entry).load(TEST_PROVIDER, authority=_enabled(), config=ProviderConfig(name=TEST_PROVIDER), model="m")
    assert refused.value.code is code
    assert "sk-bm09-plugin-secret" not in _exposed(refused.value)
    assert SpyEntryPoint.loads == [TEST_PROVIDER]


@pytest.mark.case(CASE)
@pytest.mark.usefixtures("fresh_plugin")
def test_load_refuses_mismatched_config_bad_model_ids_and_ambiguous_names() -> None:
    reg = _registry(_ep("TestProvider"))
    with pytest.raises(BoundaryError) as wrong_config:
        reg.load(TEST_PROVIDER, authority=_enabled(), config=ProviderConfig(name="openai_compatible"), model="m")
    assert (wrong_config.value.code, wrong_config.value.fields) == (ErrorCode.INVALID_ARGUMENT, ("config.name",))
    for model in ("", "has space", "x" * 129, "line\nbreak"):
        with pytest.raises(BoundaryError) as bad_model:
            reg.load(TEST_PROVIDER, authority=_enabled(), config=ProviderConfig(name=TEST_PROVIDER), model=model)
        assert bad_model.value.code is ErrorCode.INVALID_ARGUMENT
    assert SpyEntryPoint.loads == []

    ambiguous = _registry(_ep("TestProvider"), _ep("NotAProvider"))
    with pytest.raises(BoundaryError) as two_targets:
        ambiguous.load(TEST_PROVIDER, authority=_enabled(), config=ProviderConfig(name=TEST_PROVIDER), model="m")
    assert two_targets.value.code is ErrorCode.INVALID_ARGUMENT
    assert SpyEntryPoint.loads == []

    duplicated = _registry(_ep("TestProvider"), _ep("TestProvider"))  # one target found twice is one provider
    assert len(duplicated.installed(AuthorityConfig())) == 1
    loaded = duplicated.load(TEST_PROVIDER, authority=_enabled(), config=ProviderConfig(name=TEST_PROVIDER), model="m")
    assert loaded.describe().model_id == "m"


@pytest.mark.case(CASE)
@pytest.mark.usefixtures("fresh_plugin")
def test_registry_reads_at_most_64_entry_points_and_ignores_foreign_entries() -> None:
    def many(count: int) -> tuple[EntryPoint, ...]:
        return tuple(_ep("TestProvider", name=f"p{i:03d}") for i in range(count))

    assert len(_registry(*many(64)).installed(AuthorityConfig())) == 64
    with pytest.raises(BoundaryError) as too_many:
        _registry(*many(65)).installed(AuthorityConfig())
    assert too_many.value.code is ErrorCode.INPUT_TOO_LARGE

    def endless() -> Iterator[EntryPoint]:
        for i in itertools.count():
            yield _ep("TestProvider", name=f"q{i}")

    with pytest.raises(BoundaryError) as unbounded:
        ProviderRegistry(entry_points=endless).installed(AuthorityConfig())
    assert unbounded.value.code is ErrorCode.INPUT_TOO_LARGE

    foreign = EntryPoint(name="harbor", value="ontral_boundary.adapters.harbor:HarborAdapter", group="other.group")
    odd = _ep("TestProvider", name="not a valid name!")
    rows = _registry(foreign, odd).installed(_enabled("not a valid name!"))
    assert [(r.enabled, r.status.split(":")[0]) for r in rows] == [(False, "installed, unusable")]
    with pytest.raises(BoundaryError) as unusable:
        _registry(odd).load(
            "not a valid name!",
            authority=_enabled("not a valid name!"),
            config=ProviderConfig(name="not a valid name!"),
            model="m",
        )
    assert unusable.value.code is ErrorCode.NOT_FOUND
    assert SpyEntryPoint.loads == []


# --------------------------------------------------------------------------------------------
# OpenAI-compatible provider (fake transport, no sockets)
# --------------------------------------------------------------------------------------------
@pytest.mark.case(CASE)
def test_openai_request_maps_messages_tools_and_limits() -> None:
    transport = FakeTransport((200, _completion()))
    provider = _openai(transport)
    messages = (
        Message(role="system", content="You audit environments."),
        Message(role="user", content="Find the reward path."),
        Message(role="assistant", content="Listing files."),
        Message(role="tool", content="exit 0", tool_call_id="call_unknown"),
    )
    provider.turn(messages, TOOLS, PARAMS, LIMITS)
    url, _, headers, timeout_s = transport.calls[0]
    assert url == "https://llm.example.test/v1/chat/completions"
    assert headers["Authorization"] == f"Bearer {API_KEY}"
    assert headers["Content-Type"] == "application/json"
    assert timeout_s == 30.0
    assert transport.request() == {
        "model": "gpt-test",
        "messages": [
            {"role": "system", "content": "You audit environments."},
            {"role": "user", "content": "Find the reward path."},
            {"role": "assistant", "content": "Listing files."},
            {"role": "tool", "tool_call_id": "call_unknown", "content": "exit 0"},
        ],
        "tools": [
            {
                "type": "function",
                "function": {"name": "exec", "description": "Run one command in the sandbox", "parameters": SCHEMA},
            }
        ],
        "max_tokens": 512,
        "temperature": 0.25,
        "seed": 7,
        "stop": ["END"],
    }

    bare = FakeTransport((200, _completion()))
    _openai(bare, key=None, base_url="http://127.0.0.1:8000/v1/").turn(
        (Message(role="user", content="hi"),), (), ModelParams(max_output_tokens=100), LIMITS
    )
    assert bare.calls[0][0] == "http://127.0.0.1:8000/v1/chat/completions"
    assert "Authorization" not in bare.calls[0][2]
    assert bare.request() == {"model": "gpt-test", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 100}

    untagged = FakeTransport((200, _completion()))
    with pytest.raises(BoundaryError) as missing_id:
        _openai(untagged).turn((Message(role="tool", content="x"),), (), PARAMS, LIMITS)
    assert missing_id.value.code is ErrorCode.INVALID_ARGUMENT
    assert untagged.calls == []


@pytest.mark.case(CASE)
def test_openai_parses_tool_calls_and_turns_malformed_arguments_into_rejectable_calls() -> None:
    garbage = "{not json " + "x" * 300
    transport = FakeTransport(
        (
            200,
            _completion(
                content=None,
                tool_calls=[
                    _function_call("call_a", '{"argv": ["ls", "-la"]}'),
                    _function_call("call_b", garbage),
                    _function_call("call_c", "[1, 2]"),
                    _function_call("call_d", '{"argv": ["a"], "argv": ["b"]}'),
                    _function_call("call_e", ""),
                ],
            ),
        ),
        (200, _completion("done")),
    )
    provider = _openai(transport)
    turn = provider.turn((Message(role="user", content="go"),), TOOLS, PARAMS, LIMITS)
    assert turn.content == ""
    assert turn.tool_calls[0] == ToolCall(id="call_a", name="exec", arguments={"argv": ["ls", "-la"]})
    assert turn.tool_calls[1].arguments == {"_malformed": garbage[:200]}
    assert len(turn.tool_calls[1].arguments["_malformed"]) == 200
    assert turn.tool_calls[2].arguments == {"_malformed": "[1, 2]"}
    assert turn.tool_calls[3].arguments == {"_malformed": '{"argv": ["a"], "argv": ["b"]}'}
    assert turn.tool_calls[4].arguments == {}

    history = (
        Message(role="user", content="go"),
        Message(role="assistant", content=""),
        Message(role="tool", content="listing", tool_call_id="call_a"),
        Message(role="tool", content="rejected", tool_call_id="call_b"),
    )
    provider.turn(history, TOOLS, PARAMS, LIMITS)
    assistant = transport.request()["messages"][1]
    assert assistant["tool_calls"] == [
        _function_call("call_a", '{"argv": ["ls", "-la"]}'),
        _function_call("call_b", garbage),
    ]


@pytest.mark.case(CASE)
def test_openai_maps_usage_reports_no_cost_and_notes_missing_usage() -> None:
    transport = FakeTransport(
        (200, _completion(usage={"prompt_tokens": 120, "completion_tokens": 45, "total_tokens": 165})),
        (200, _completion(usage=None)),
        (200, _completion(usage={"prompt_tokens": 9})),
    )
    provider = _openai(transport)
    first = provider.turn((Message(role="user", content="a"),), (), PARAMS, LIMITS)
    assert (first.usage, first.cost_usd, provider.last_notes) == (Usage(input_tokens=120, output_tokens=45), None, ())
    # Review 2: a missing count is never charged as an exact 0 (the budget would never bind).
    max_output = min(PARAMS.max_output_tokens, LIMITS.max_output_tokens)
    second = provider.turn((Message(role="user", content="b"),), (), PARAMS, LIMITS)
    sent = len(transport.calls[-1][1])
    assert second.usage == Usage(input_tokens=sent, output_tokens=max_output)
    assert provider.last_notes == (openai_compatible.USAGE_MISSING_NOTE,)
    third = provider.turn((Message(role="user", content="c"),), (), PARAMS, LIMITS)
    assert third.usage == Usage(input_tokens=max(9, len(transport.calls[-1][1])), output_tokens=max_output)
    assert provider.last_notes == (openai_compatible.USAGE_MISSING_NOTE,)
    caps = provider.capabilities()
    assert (caps.supports_tools, caps.reports_usage, caps.reports_cost, caps.supports_seed) == (True, True, False, True)


@pytest.mark.case(CASE)
@pytest.mark.parametrize(
    "base_url",
    [
        "http://llm.example.test/v1",
        "http://10.0.0.5:8000/v1",
        "ftp://llm.example.test/v1",
        "https://user:hunter2@llm.example.test/v1",
        "https://llm.example.test/v1?key=hunter2",
        "https://llm.example.test/v1 extra",
        "https:///v1",
        "",
        None,
    ],
)
def test_openai_refuses_missing_or_plain_http_non_loopback_base_urls(base_url: str | None) -> None:
    transport = FakeTransport((200, _completion()))
    with pytest.raises(BoundaryError) as refused:
        _openai(transport, base_url=base_url)
    assert refused.value.code is ErrorCode.INVALID_ARGUMENT
    assert refused.value.fields == ("base_url",)
    assert "hunter2" not in _exposed(refused.value)
    assert transport.calls == []


@pytest.mark.case(CASE)
@pytest.mark.parametrize(
    "base_url",
    ["https://llm.example.test/v1", "http://127.0.0.1:8000/v1", "http://localhost:11434/v1", "http://[::1]:8080/v1"],
)
def test_openai_accepts_https_and_loopback_http_base_urls(base_url: str) -> None:
    transport = FakeTransport((200, _completion("fine")))
    assert _openai(transport, base_url=base_url).turn(
        (Message(role="user", content="x"),), (), PARAMS, LIMITS
    ).content == ("fine")


@pytest.mark.case(CASE)
def test_openai_refuses_oversize_responses_and_the_default_transport_reads_bounded() -> None:
    limit = 1024
    exact = _completion("small")
    exact += b" " * (limit - len(exact))
    within = _openai(FakeTransport((200, exact)), max_response_bytes=limit)
    assert within.turn((Message(role="user", content="x"),), (), PARAMS, LIMITS).content == "small"
    with pytest.raises(BoundaryError) as oversize:
        _openai(FakeTransport((200, exact + b" ")), max_response_bytes=limit).turn(
            (Message(role="user", content="x"),), (), PARAMS, LIMITS
        )
    assert oversize.value.code is ErrorCode.INPUT_TOO_LARGE

    stream = io.BytesIO(b"y" * 10_000)
    assert len(openai_compatible.read_bounded(stream, limit, time.monotonic() + 60)) == limit + 1
    with pytest.raises(BoundaryError) as slow:
        openai_compatible.read_bounded(io.BytesIO(b"z" * 10), limit, time.monotonic() - 1)
    assert slow.value.code is ErrorCode.EXECUTION_BACKEND_UNAVAILABLE

    with pytest.raises(BoundaryError) as plain_http:  # refused before any connection is attempted
        UrllibTransport()("http://llm.example.test/v1/chat/completions", b"{}", {}, 1.0)
    assert plain_http.value.code is ErrorCode.INVALID_ARGUMENT
    handler = openai_compatible._RefuseRedirects()
    request = urllib.request.Request("https://llm.example.test/v1/chat/completions", data=b"{}", method="POST")
    assert handler.redirect_request(request, None, 307, "Temporary Redirect", {}, "http://other.test/") is None


@pytest.mark.case(CASE)
@pytest.mark.parametrize(
    ("status", "code", "retryable"),
    [
        (429, ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, True),
        (500, ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, True),
        (503, ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, True),
        (401, ErrorCode.AUTHORIZATION_REQUIRED, False),
        (404, ErrorCode.NOT_FOUND, False),
        (400, ErrorCode.INVALID_ARGUMENT, False),
        (302, ErrorCode.INVALID_ARGUMENT, False),
    ],
)
def test_openai_http_errors_never_echo_the_api_key_or_the_body(status: int, code: ErrorCode, retryable: bool) -> None:
    body = json.dumps({"error": {"message": f"{BODY_MARKER} for key {API_KEY}"}}).encode()
    with pytest.raises(BoundaryError) as failed:
        _openai(FakeTransport((status, body))).turn((Message(role="user", content="x"),), (), PARAMS, LIMITS)
    assert failed.value.code is code
    assert failed.value.retryable is retryable
    assert f"HTTP {status}" in failed.value.detail
    exposed = _exposed(failed.value)
    assert API_KEY not in exposed
    assert BODY_MARKER not in exposed


@pytest.mark.case(CASE)
@pytest.mark.parametrize(
    "body",
    [
        b"<html>" + BODY_MARKER.encode() + b"</html>",
        b"[]",
        b'{"choices": []}',
        b'{"choices": [{"message": {"content": 5}}]}',
        b'{"choices": [{"message": {"content": "a", "tool_calls": {"id": "x"}}}]}',
        _completion(tool_calls=[{"type": "function", "function": {"name": "exec", "arguments": "{}"}}]),
        _completion(tool_calls=[_function_call(f"c{i}", "{}") for i in range(65)]),
        _completion(usage={"prompt_tokens": -1, "completion_tokens": 1}),
        _completion(usage={"prompt_tokens": True, "completion_tokens": 1}),
        b'{"choices": [{"message": {"content": "' + BODY_MARKER.encode() + b'"}}], "x": NaN}',
    ],
    ids=[
        "html",
        "array",
        "no-choices",
        "content-not-text",
        "tool-calls-not-list",
        "tool-call-without-id",
        "65-tool-calls",
        "negative-usage",
        "boolean-usage",
        "nan",
    ],
)
def test_openai_malformed_bodies_are_refused_without_echoing_them(body: bytes) -> None:
    with pytest.raises(BoundaryError) as failed:
        _openai(FakeTransport((200, body))).turn((Message(role="user", content="x"),), (), PARAMS, LIMITS)
    assert failed.value.code is ErrorCode.UNSUPPORTED_CAPABILITY
    assert BODY_MARKER not in _exposed(failed.value)


@pytest.mark.case(CASE)
def test_openai_api_key_never_appears_in_repr_describe_errors_or_logs(caplog: pytest.LogCaptureFixture) -> None:
    transport = FakeTransport(
        RuntimeError(f"connection reset while sending {API_KEY}"),
        BoundaryError(ErrorCode.AUDIT_CANCELLED, "cancelled"),
        (200, _completion(usage=None)),
    )
    provider = _openai(transport)
    with pytest.raises(BoundaryError) as unreachable:
        provider.turn((Message(role="user", content="x"),), (), PARAMS, LIMITS)
    assert unreachable.value.code is ErrorCode.EXECUTION_BACKEND_UNAVAILABLE
    assert "RuntimeError" in unreachable.value.detail
    with pytest.raises(BoundaryError) as passthrough:
        provider.turn((Message(role="user", content="x"),), (), PARAMS, LIMITS)
    assert passthrough.value.code is ErrorCode.AUDIT_CANCELLED
    with caplog.at_level("DEBUG"):
        provider.turn((Message(role="user", content="x"),), (), PARAMS, LIMITS)
    assert caplog.records  # the missing-usage note was logged
    identity = provider.describe()
    assert identity.provider == "openai_compatible"
    assert identity.model_id == "gpt-test"
    surfaces = [
        repr(provider),
        str(provider),
        repr(vars(provider)),
        identity.model_dump_json(),
        repr(provider.capabilities()),
        _exposed(unreachable.value),
        caplog.text,
    ]
    assert [API_KEY in text for text in surfaces] == [False] * len(surfaces)
    assert transport.calls[0][2]["Authorization"] == f"Bearer {API_KEY}"  # the key is only on the wire


# --------------------------------------------------------------------------------------------
# Anthropic provider (fake client; the SDK is not installed)
# --------------------------------------------------------------------------------------------
@pytest.mark.case(CASE)
def test_anthropic_without_the_sdk_raises_unsupported_capability(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "anthropic", None)  # import of "anthropic" fails even if it were installed
    with pytest.raises(BoundaryError) as missing:
        AnthropicProvider(ProviderConfig(name="anthropic", api_key=SecretStr(API_KEY)), model="claude-opus-5-5")
    assert missing.value.code is ErrorCode.UNSUPPORTED_CAPABILITY
    assert missing.value.detail == anthropic_provider.SDK_MISSING
    assert "providers-anthropic" in missing.value.detail
    assert API_KEY not in _exposed(missing.value)


@pytest.mark.case(CASE)
def test_anthropic_builds_the_sdk_client_lazily_without_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    built: list[dict[str, Any]] = []

    class FakeSdkClient:
        def __init__(self, **kwargs: Any) -> None:
            built.append(kwargs)
            self.messages = FakeAnthropicClient()
            # like the real SDK: without an explicit auth token it falls back to the environment
            self.auth_token: str | None = kwargs.get("auth_token") or os.environ.get("ANTHROPIC_AUTH_TOKEN")

    http_clients: list[dict[str, Any]] = []

    def fake_http_client(**kwargs: Any) -> str:
        http_clients.append(kwargs)
        return f"http-client-{len(http_clients)}"

    fake_sdk = types.ModuleType("anthropic")
    fake_sdk.__dict__["Anthropic"] = FakeSdkClient
    fake_sdk.__dict__["DefaultHttpxClient"] = fake_http_client
    monkeypatch.setitem(sys.modules, "anthropic", fake_sdk)
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://ambient.example.test")
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "ambient-bearer-token-never-sent")
    provider = AnthropicProvider(
        ProviderConfig(name="anthropic", api_key=SecretStr(API_KEY), timeout_s=45), model="claude-opus-5-5"
    )
    # Review 2: endpoint and key always explicit (ambient settings never consulted); redirects refused.
    assert built == [
        {
            "timeout": 45.0,
            "max_retries": 0,
            "api_key": API_KEY,
            "base_url": "https://api.anthropic.com",
            "http_client": "http-client-1",
        }
    ]
    # Correction 1: no ambient proxy/.netrc (trust_env False) and no ambient bearer token.
    assert http_clients == [{"follow_redirects": False, "trust_env": False}]
    assert provider._client.auth_token is None
    assert provider.describe().parameters["endpoint_host"] == "api.anthropic.com"
    AnthropicProvider(
        ProviderConfig(name="anthropic", base_url="http://127.0.0.1:8080", api_key=SecretStr(API_KEY)),
        model="claude-opus-5-5",
    )
    assert http_clients[-1] == {"follow_redirects": False, "trust_env": False}  # never via an ambient proxy
    with pytest.raises(BoundaryError) as no_key:
        AnthropicProvider(ProviderConfig(name="anthropic"), model="claude-opus-5-5")
    assert no_key.value.code is ErrorCode.INVALID_ARGUMENT
    assert no_key.value.fields == ("api_key",)
    del fake_sdk.__dict__["DefaultHttpxClient"]
    with pytest.raises(BoundaryError) as no_hardening:
        AnthropicProvider(ProviderConfig(name="anthropic", api_key=SecretStr(API_KEY)), model="claude-opus-5-5")
    assert no_hardening.value.code is ErrorCode.UNSUPPORTED_CAPABILITY
    fake_sdk.__dict__["DefaultHttpxClient"] = fake_http_client
    assert API_KEY not in repr(provider)
    assert API_KEY not in provider.describe().model_dump_json()
    with pytest.raises(BoundaryError) as plain_http:
        AnthropicProvider(
            ProviderConfig(name="anthropic", base_url="http://proxy.example.test", api_key=SecretStr(API_KEY)),
            model="claude-opus-5-5",
        )
    assert plain_http.value.code is ErrorCode.INVALID_ARGUMENT
    assert len(built) == 2  # the provider and the loopback one; every refused config built nothing


@pytest.mark.case(CASE)
def test_anthropic_maps_text_and_tool_use_blocks_usage_and_tool_results() -> None:
    blocks = [
        _block("thinking", thinking="", signature="sig"),
        _block("text", text="I will list files. "),
        _block("tool_use", id="toolu_01", name="exec", input={"argv": ["ls"]}),
        _block("text", text="Then check."),
    ]
    usage = types.SimpleNamespace(
        input_tokens=100, output_tokens=20, cache_creation_input_tokens=None, cache_read_input_tokens=30
    )
    client = FakeAnthropicClient(
        types.SimpleNamespace(content=blocks, usage=usage, stop_reason="tool_use"),
        {"content": [{"type": "text", "text": "done"}], "usage": {"input_tokens": 7, "output_tokens": 2}},
    )
    provider = _anthropic(client)
    messages = (
        Message(role="system", content="You audit environments."),
        Message(role="user", content="Find the reward path."),
    )
    turn = provider.turn(messages, TOOLS, PARAMS, LIMITS)
    assert turn.content == "I will list files. Then check."
    assert turn.tool_calls == (ToolCall(id="toolu_01", name="exec", arguments={"argv": ["ls"]}),)
    assert (turn.usage, turn.cost_usd) == (Usage(input_tokens=130, output_tokens=20), None)
    assert client.calls[0] == {
        "model": "claude-opus-5-5",
        "system": "You audit environments.",
        "messages": [{"role": "user", "content": "Find the reward path."}],
        "tools": [{"name": "exec", "description": "Run one command in the sandbox", "input_schema": SCHEMA}],
        "max_tokens": 512,
        "timeout": 30.0,
        "temperature": 0.25,
        "stop_sequences": ["END"],
    }

    history = (
        *messages,
        Message(role="assistant", content=turn.content),
        Message(role="tool", content="a.txt\nb.txt", tool_call_id="toolu_01"),
    )
    second = provider.turn(history, (), ModelParams(max_output_tokens=64), LIMITS)
    assert (second.content, second.usage, provider.last_notes) == ("done", Usage(input_tokens=7, output_tokens=2), ())
    sent = client.calls[1]
    assert sent["messages"] == [
        {"role": "user", "content": "Find the reward path."},
        {"role": "assistant", "content": blocks},  # the exact blocks, thinking included
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_01", "content": "a.txt\nb.txt"}]},
    ]
    assert "tools" not in sent
    assert "temperature" not in sent
    assert sent["max_tokens"] == 64
    caps = provider.capabilities()
    assert (caps.supports_tools, caps.reports_usage, caps.reports_cost) == (True, True, False)


@pytest.mark.case(CASE)
def test_anthropic_validates_untrusted_responses_and_hides_sdk_error_text() -> None:
    client = FakeAnthropicClient(
        types.SimpleNamespace(
            content=[
                _block("tool_use", id="toolu_02", name="exec", input="rm -rf / " * 40),
                _block("tool_use", id="toolu_03", name="exec", input=["not", "an", "object"]),
            ],
            usage=None,
        ),
        types.SimpleNamespace(content="not a list", usage=None),
        types.SimpleNamespace(content=[_block("text", text="x")], usage={"input_tokens": -3, "output_tokens": 1}),
        types.SimpleNamespace(content=[_block("tool_use", id="", name="exec", input={})], usage=None),
        FakeStatusError(429),
        FakeStatusError(401),
        ConnectionError(f"socket closed {API_KEY}"),
    )
    provider = _anthropic(client)
    one = (Message(role="user", content="x"),)
    turn = provider.turn(one, TOOLS, PARAMS, LIMITS)
    assert turn.tool_calls[0].arguments == {"_malformed": ("rm -rf / " * 40)[:200]}
    assert turn.tool_calls[1].arguments == {"_malformed": "<list>"}
    assert turn.usage.input_tokens > 0  # charged as the request size, never an exact 0
    assert turn.usage.output_tokens == min(PARAMS.max_output_tokens, LIMITS.max_output_tokens)
    assert provider.last_notes == (openai_compatible.USAGE_MISSING_NOTE,)
    expected = [
        ErrorCode.UNSUPPORTED_CAPABILITY,
        ErrorCode.UNSUPPORTED_CAPABILITY,
        ErrorCode.UNSUPPORTED_CAPABILITY,
        ErrorCode.EXECUTION_BACKEND_UNAVAILABLE,
        ErrorCode.AUTHORIZATION_REQUIRED,
        ErrorCode.EXECUTION_BACKEND_UNAVAILABLE,
    ]
    for code in expected:
        with pytest.raises(BoundaryError) as failed:
            provider.turn(one, TOOLS, PARAMS, LIMITS)
        assert failed.value.code is code
        exposed = _exposed(failed.value)
        assert API_KEY not in exposed
        assert BODY_MARKER not in exposed
    assert API_KEY not in repr(provider)
    assert API_KEY not in repr(vars(provider))

"""Shared harness of BM-15's remote deep-consent tests over the real ``serve --http`` stack (BM15C8 section 3).

OCR-BM08-2 and OCR-BM00-6 item 6. BM-15 lifts ``REMOTE_DEEP_REFUSAL`` in the same commit as the
composition wires BM-08's enforcement (``consent_subjects``, ``consent_ledger``, ``consent_clock``).

The server is BM-15's real ``boundary mcp serve --http`` over the real composition, run by BM-16's
composed harness (``tests/BM-16/bm16_composed.py``, read and never edited): BM-05's real
``DockerBackend`` over BM-05's fake docker CLI, BM-16's installed transport, uvicorn, the SDK and
BM-14's server with its MRTR consent form. The model provider is a recording double that never
reaches a network (``compose._provider`` is replaced), so "provider calls" are counted exactly.

Every elicitation answer here is a **simulated host response** carried on the MRTR retry: no
human consented to, or declined, anything.

Replica 2 is a second ``compose()`` over the same state and config directories (what a stateless
replica process builds); the consent ledger lives in the state directory.
"""

from __future__ import annotations

import contextlib
import importlib
import shutil
import sys
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

import anyio
import pytest

from ontral_boundary.app.compose import Composition, compose
from ontral_boundary.contracts.engine import AuditRequest, CallContext
from ontral_boundary.contracts.enums import ApprovalChannel, AuditMode, Surface
from ontral_boundary.contracts.errors import BoundaryError

TESTS: Final = Path(__file__).resolve().parents[1]
for _helper in ("BM-16", "BM-05"):
    if str(TESTS / _helper) not in sys.path:
        sys.path.append(str(TESTS / _helper))
RW: Final = "boundary.read boundary.audit"
MAX_CONCURRENCY: Final = 2
HOST_NAME: Final = "bm15-host"
CONSENT_KEY: Final = "deep_consent"
DEEP_TABLES: Final = (
    "\n[model_audit]\n"
    "enabled = true\n"
    'provider = "openai_compatible"\n'
    'model = "lab-model"\n\n'
    "[providers.openai_compatible]\n"
    'base_url = "http://127.0.0.1:9/v1"\n'
)


class RecordingProvider:
    """BM-00 ``ModelProvider`` double: records every call and never reaches a network."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def describe(self) -> Any:
        from ontral_boundary.contracts.ports import ProviderIdentity

        self.calls.append("describe")
        return ProviderIdentity(provider="stub", model_id="stub-model", parameters={"api": "stub"})

    def capabilities(self) -> Any:
        from ontral_boundary.contracts.ports import ProviderCapabilities

        self.calls.append("capabilities")
        return ProviderCapabilities()

    def turn(self, messages: Any, tools: Any, params: Any, limits: Any) -> Any:
        self.calls.append("turn")
        raise RuntimeError("recording provider: no model behind it")

    def turns(self) -> int:
        return self.calls.count("turn")


@dataclass
class Served:
    server: Any
    issuer: Any
    provider: RecordingProvider
    env: str
    roots: dict[str, Path]
    replica: Composition
    ctxs: dict[str, CallContext] = field(default_factory=dict)

    @property
    def engine(self) -> Any:
        return self.server.engine

    def token(self, who: str) -> str:
        token: str = self.server.token(who, RW)
        return token

    def deep(self) -> AuditRequest:
        return AuditRequest(environment_id=self.env, mode=AuditMode.DEEP, wait_s=0)

    def owned(self) -> set[str]:
        return set(self.engine._owned)


def remote_ctx(authority: Any, issuer: str, who: str, root: Path) -> CallContext:
    from ontral_boundary.contracts.engine import ClientInfo
    from ontral_boundary.remote.principals import policy_for
    from ontral_boundary.remote.settings import PrincipalConfig

    # The context BM-16 and BM-14 build for this principal's HTTP calls (the consent subject binds the
    # effective budget, which takes the principal's max_concurrency, and the MCP client's identity).
    config = PrincipalConfig(subject=who, roots=(str(root),), max_concurrency=MAX_CONCURRENCY)
    policy = policy_for(config, issuer, authority)
    return CallContext(
        principal=policy.principal,
        roots=policy.roots,
        authority=policy.authority,
        surface=Surface.MCP,
        client=ClientInfo(name=HOST_NAME, version="1.0"),
    )


def _fake_backend(config: Any, sink: Any) -> Any:
    fakes = importlib.import_module("bm05_fakes")
    from ontral_boundary.execution.run import DockerBackend

    return DockerBackend(config, cli=fakes.backend_cli(), resolution=fakes.recorded_resolution(), sink=sink)


def serve(tmp_path_factory: pytest.TempPathFactory, name: str) -> Iterator[Served]:
    """The shipped stack (BM-16's ``principal_engine`` forwards ``DeepConsentAPI``: OCR-BM15-16, BM-16 c2)."""
    from ontral_boundary.app import compose as compose_module

    composed, http = importlib.import_module("bm16_composed"), importlib.import_module("bm16_http")
    base = tmp_path_factory.mktemp(name)
    layout = composed.make_layout(base / "served", ("a",))
    shutil.copytree(layout.lab("a"), layout.lab("b"))  # bob's copy is byte-identical to alice's
    principals = tuple(composed.Principal(who, (lab,), MAX_CONCURRENCY) for who, lab in (("alice", "a"), ("bob", "b")))
    provider = RecordingProvider()
    patch = pytest.MonkeyPatch()
    patch.setattr(compose_module, "_provider", lambda _config: provider)
    issuer = http.TestIssuer()
    try:
        with composed.composed_server(
            base / "served", issuer, principals=principals, layout=layout, extra_remote=DEEP_TABLES
        ) as server:
            roots = {"alice": layout.lab("a").resolve(), "bob": layout.lab("b").resolve()}
            settings = compose_module.AppSettings(
                roots=(str(layout.root),), state_dir=str(layout.state), config_dir=str(layout.config)
            )
            replica = compose(settings, backend_factory=_fake_backend, run_recovery=False)
            try:
                bob = server.token("bob", RW)
                seen = call(server.url, bob, "boundary_inspect", {"path": str(roots["bob"])})
                env = structured(seen)["environment_id"]
                world = Served(server, issuer, provider, env, roots, replica)
                authority = server.transport.template.authority
                for who in ("alice", "bob"):
                    world.ctxs[who] = remote_ctx(authority, issuer.issuer, who, roots[who])
                yield world
            finally:
                replica.engine.close()
    finally:
        issuer.stop()
        patch.undo()


# --------------------------------------------------------------------------------------------- HTTP


async def _host_never_asked(context: Any, params: Any) -> Any:  # declares form elicitation; MRTR never calls it
    raise AssertionError("BM-14 asks through MRTR input requests, not a server-to-client request")


@contextlib.asynccontextmanager
async def mcp_session(url: str, token: str, *, elicitation: bool) -> AsyncIterator[Any]:
    import httpx2
    import mcp_types as types
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client

    extra: dict[str, Any] = {"elicitation_callback": _host_never_asked} if elicitation else {}
    async with (
        httpx2.AsyncClient(
            headers={"Authorization": f"Bearer {token}"}, timeout=httpx2.Timeout(60.0, read=150.0), trust_env=False
        ) as http,
        Client(
            streamable_http_client(url, http_client=http),
            client_info=types.Implementation(name=HOST_NAME, version="1.0"),
            **extra,
        ) as client,
    ):
        yield client


def call(url: str, token: str, tool: str, arguments: dict[str, Any]) -> Any:
    async def run() -> Any:
        async with mcp_session(url, token, elicitation=False) as client:
            return await client.call_tool(tool, arguments)

    return anyio.run(run)


def structured(result: Any) -> dict[str, Any]:
    assert not result.is_error, result
    data: dict[str, Any] = result.structured_content
    return data


def error_code(result: Any) -> str | None:
    data = getattr(result, "structured_content", None) or {}
    error = data.get("error") if isinstance(data, dict) else None
    return str(error.get("code")) if isinstance(error, dict) else None


def deep_rounds(url: str, token: str, env: str, decisions: list[str | None]) -> list[Any]:
    """``boundary_audit`` deep with a form-elicitation host: the first round, then one retry per decision.

    ``None`` ends after the rounds so far. Each retry carries a simulated host response.
    """
    import mcp_types as types

    arguments = {"environment_id": env, "mode": "deep", "wait_s": 0}

    async def run() -> list[Any]:
        answers: list[Any] = []
        async with mcp_session(url, token, elicitation=True) as client:
            answer = await client.session.call_tool("boundary_audit", arguments, allow_input_required=True)
            answers.append(answer)
            for decision in decisions:
                if decision is None or not isinstance(answer, types.InputRequiredResult):
                    break
                response = {CONSENT_KEY: types.ElicitResult(action="accept", content={"decision": decision})}
                answer = await client.session.call_tool(
                    "boundary_audit",
                    arguments,
                    allow_input_required=True,
                    input_responses=response,
                    request_state=answer.request_state,
                )
                answers.append(answer)
        return answers

    result: list[Any] = anyio.run(run)
    return result


def is_form(answer: Any) -> bool:
    import mcp_types as types

    return isinstance(answer, types.InputRequiredResult) and CONSENT_KEY in (answer.input_requests or {})


def record(engine: Any, ctx: CallContext, req: AuditRequest, decision: str = "consent") -> Any:
    from ontral_boundary.contracts.consent import DeepConsent

    request = engine.deep_consent_request(req, ApprovalChannel.MCP_ELICITATION, ctx)
    consent = DeepConsent(
        binding_digest=request.binding_digest,
        decision=decision,  # type: ignore[arg-type]
        channel=ApprovalChannel.MCP_ELICITATION,
        principal=ctx.principal,
        decided_at=engine._now(),
    )
    return request, engine.deep_consent(consent, ctx)


def refused(call: Any) -> BoundaryError:
    with pytest.raises(BoundaryError) as caught:
        call()
    return caught.value


def settle(engine: Any, audit_id: str, ctx: CallContext) -> Any:
    """Wait until ``audit_id`` is terminal (so no background model turn runs after the call)."""
    from ontral_boundary.contracts.enums import TERMINAL_AUDIT_STATUSES

    result = engine.audit_wait(audit_id, 100, ctx)
    while result.status not in TERMINAL_AUDIT_STATUSES:
        result = engine.audit_wait(audit_id, 100, ctx)
    return result

"""OCR-BM15-16: BM-16's principal-bound engine forwards BM-00's ``DeepConsentAPI`` (not case-bound).

* Units: ``principal_engine`` gives a ``DeepConsentAPI`` exactly when the inner engine is one; both
  operations carry the server binding's principal (another principal's context is INTERNAL_ERROR
  and reaches nothing) and pass the inner engine's ``BoundaryError`` through unchanged.
* Over the real ``boundary mcp serve --http`` stack (BM-15's composition, BM-16's transport,
  BM-14): a remote principal's deep ``boundary_audit`` reaches BM-14's consent form, which needs
  ``consent_api`` to find BM-15's consent operations through BM-16's wrapper. Nothing is
  substituted on the path (BM-15 c8 wires BM-08's enforcement and removed ``REMOTE_DEEP_REFUSAL``):
  the composed engine's ``audit_start`` is only observed, and the test asserts that BM-08 itself
  raised the MISSING-consent refusal BM-14 answered with its form. REMOTE-PASSTHRU-001's deep leg
  runs the whole round trip.
"""

from __future__ import annotations

import contextlib
import sqlite3
from pathlib import Path
from typing import Any, Final

import anyio
import httpx2
import mcp_types as types
import pytest
from bm16_composed import composed_server
from bm16_http import TestIssuer
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from ontral_boundary.contracts import fakes
from ontral_boundary.contracts.consent import DEEP_CONSENT_REFUSAL_PREFIX, DeepConsentAPI, consent_api
from ontral_boundary.contracts.engine import AuditRequest, AuthorityConfig, CallContext, Principal
from ontral_boundary.contracts.enums import ApprovalChannel, AuditMode, Surface
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.remote.principals import ConsentPrincipalEngine, PrincipalEngine, policy_for, principal_engine
from ontral_boundary.remote.settings import PrincipalConfig

ISSUER: Final = "https://issuer.example/realms/bm16"
DEEP_CONFIG: Final = (
    "[model_audit]\n"
    "enabled = true\n"
    'provider = "openai_compatible"\n'
    'model = "lab-model"\n\n'
    "[providers.openai_compatible]\n"
    'base_url = "http://127.0.0.1:9/v1"\n'
)
MISSING: Final = f"{DEEP_CONSENT_REFUSAL_PREFIX}MISSING)"
"""The start of BM-00's ``deep_consent_refusal`` detail when no consent is recorded (BM-08 raises it)."""


class _ConsentFake(fakes.FakeEngine):
    """BM-00's FakeEngine plus the two consent operations, recording what reaches them."""

    def __init__(self, refusal: BoundaryError | None = None) -> None:
        super().__init__()
        self.seen: list[tuple[str, Principal]] = []
        self.refusal = refusal

    def deep_consent_request(self, req: AuditRequest, channel: ApprovalChannel, ctx: CallContext) -> Any:
        self.seen.append(("deep_consent_request", ctx.principal))
        if self.refusal is not None:
            raise self.refusal
        return "request-for-" + ctx.principal.subject

    def deep_consent(self, consent: Any, ctx: CallContext) -> Any:
        self.seen.append(("deep_consent", ctx.principal))
        if self.refusal is not None:
            raise self.refusal
        return "recorded-for-" + ctx.principal.subject


def _ctx(subject: str, root: Path) -> CallContext:
    policy = policy_for(PrincipalConfig(subject=subject, roots=(str(root),)), ISSUER, AuthorityConfig())
    return CallContext(principal=policy.principal, roots=policy.roots, authority=policy.authority, surface=Surface.MCP)


def _engine(inner: Any, root: Path, subject: str = "alice") -> PrincipalEngine:
    policy = policy_for(PrincipalConfig(subject=subject, roots=(str(root),)), ISSUER, AuthorityConfig())
    return principal_engine(inner, policy)


def test_the_consent_operations_are_forwarded_with_the_bound_principal(tmp_path: Path) -> None:
    inner = _ConsentFake()
    engine = _engine(inner, tmp_path)
    assert isinstance(engine, ConsentPrincipalEngine)
    assert isinstance(engine, DeepConsentAPI)
    assert consent_api(engine) is engine
    alice = _ctx("alice", tmp_path)
    deep = AuditRequest(environment_id="env_0123456789abcdef", mode=AuditMode.DEEP)
    requested: Any = engine.deep_consent_request(deep, ApprovalChannel.MCP_ELICITATION, alice)
    recorded: Any = engine.deep_consent(object(), alice)  # type: ignore[arg-type]
    assert requested == "request-for-alice"
    assert recorded == "recorded-for-alice"
    assert inner.seen == [("deep_consent_request", alice.principal), ("deep_consent", alice.principal)]


def test_another_principals_context_reaches_nothing(tmp_path: Path) -> None:
    inner = _ConsentFake()
    engine = _engine(inner, tmp_path)
    assert isinstance(engine, ConsentPrincipalEngine)
    bob = _ctx("bob", tmp_path)
    deep = AuditRequest(environment_id="env_0123456789abcdef", mode=AuditMode.DEEP)
    for call in (
        lambda: engine.deep_consent_request(deep, ApprovalChannel.MCP_ELICITATION, bob),
        lambda: engine.deep_consent(object(), bob),  # type: ignore[arg-type]
    ):
        with pytest.raises(BoundaryError) as caught:
            call()
        assert caught.value.code is ErrorCode.INTERNAL_ERROR
    assert inner.seen == [], "the inner engine was never called"


def test_the_inner_engines_refusal_passes_through_unchanged(tmp_path: Path) -> None:
    refusal = BoundaryError(ErrorCode.AUTHORIZATION_REQUIRED, "consent channel not allowed")
    engine = _engine(_ConsentFake(refusal), tmp_path)
    assert isinstance(engine, ConsentPrincipalEngine)
    alice = _ctx("alice", tmp_path)
    deep = AuditRequest(environment_id="env_0123456789abcdef", mode=AuditMode.DEEP)
    with pytest.raises(BoundaryError) as caught:
        engine.deep_consent_request(deep, ApprovalChannel.MCP_ELICITATION, alice)
    assert caught.value is refusal


def test_an_engine_without_consent_operations_stays_without_them(tmp_path: Path) -> None:
    engine = _engine(fakes.FakeEngine(), tmp_path)
    assert type(engine) is PrincipalEngine
    assert not isinstance(engine, DeepConsentAPI)
    with pytest.raises(BoundaryError) as caught:
        consent_api(engine)
    assert caught.value.code is ErrorCode.AUTHORIZATION_REQUIRED, "BM-14's rule 6 keeps its meaning"


# --------------------------------------------------------------------------------------------- the real stack
class _SilentProvider:
    """BM-00 ``ModelProvider`` double with no network: it must never be asked before a consent."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def describe(self) -> Any:
        from ontral_boundary.contracts.ports import ProviderIdentity

        return ProviderIdentity(provider="recording", model_id="recording-model", parameters={"api": "recording"})

    def capabilities(self) -> Any:
        from ontral_boundary.contracts.ports import ProviderCapabilities

        return ProviderCapabilities()

    def turn(self, messages: Any, tools: Any, params: Any, limits: Any) -> Any:
        self.calls.append("turn")
        raise RuntimeError("no model behind this double")


def test_remote_deep_mode_reaches_bm14s_consent_form_through_serve_http(tmp_path: Path) -> None:
    issuer = TestIssuer()
    provider = _SilentProvider()
    try:
        with composed_server(tmp_path / "served", issuer, extra_config=DEEP_CONFIG, provider=provider) as server:
            served = server.engine
            real_start = served.audit_start
            raised: list[BoundaryError] = []

            def start(req: AuditRequest, ctx: CallContext) -> Any:
                """Observation only: the real start, recording what BM-08 raised."""
                try:
                    return real_start(req, ctx)
                except BoundaryError as exc:
                    raised.append(exc)
                    raise

            served.audit_start = start
            token = server.token("alice", "boundary.read boundary.audit")
            lab = str(server.layout.lab("a"))

            async def host(context: Any, params: Any) -> types.ElicitResult:
                return types.ElicitResult(action="decline")

            async def first_round() -> Any:
                async with (
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, trust_env=False, timeout=60) as h,
                    Client(
                        streamable_http_client(server.url, http_client=h),
                        elicitation_callback=host,
                        client_info=types.Implementation(name="bm16-host", version="1.0"),
                    ) as client,
                ):
                    inspected = await client.call_tool("boundary_inspect", {"path": lab})
                    env = (inspected.structured_content or {})["environment_id"]
                    return await client.session.call_tool(
                        "boundary_audit",
                        {"environment_id": env, "mode": "deep", "wait_s": 0},
                        allow_input_required=True,
                    )

            first = anyio.run(first_round)
            ledger = Path(served.consent_ledger.path)
            with contextlib.closing(sqlite3.connect(f"file:{ledger.as_posix()}?mode=ro", uri=True)) as conn:
                pending = conn.execute("SELECT COUNT(*) FROM pending").fetchone()[0]
    finally:
        issuer.stop()
    assert isinstance(first, types.InputRequiredResult), first
    assert set(first.input_requests or {}) == {"deep_consent"}, "BM-14's one consent form"
    form = (first.input_requests or {})["deep_consent"]
    assert isinstance(form, types.ElicitRequest)
    assert isinstance(form.params, types.ElicitRequestFormParams)
    assert form.params.message, "the form shows BM-15's consent text"
    assert first.request_state
    assert pending >= 1, "BM-15's own deep_consent_request was reached through BM-16's wrapper"
    assert provider.calls == [], "nothing asked the provider before a consent"
    assert [exc.code for exc in raised] == [ErrorCode.AUTHORIZATION_REQUIRED], raised
    assert raised[0].detail.startswith(MISSING), "BM-08's own MISSING-consent refusal, not a stand-in"

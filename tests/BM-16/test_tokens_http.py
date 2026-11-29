"""REMOTE-AUD-001 and REMOTE-ISS-001 over real HTTP through the installed SDK's middleware stack.

Production path: :func:`build_app` with the real :class:`BoundaryTokenVerifier` and
``AuthSettings(validate_token_resource=True)``. Mutation configurations (d), (e) and (f) exist only
in this file: a verifier subclass with its audience check removed, and a monkeypatched plugin whose
``AuthSettings`` disables the SDK resource check. None of them can be produced by production code
(``build_app`` refuses ``validate_token_resource != True``; see ``test_production_refuses_sdk_check_off``).
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable, Mapping
from typing import Any

import anyio
import jwt
import pytest
from bm16_http import TestIssuer, http_client, post_rpc
from bm16_remote import Remote, mcp_client
from mcp.server.auth.provider import AccessToken

from ontral_boundary.remote import plugin
from ontral_boundary.remote.settings import RemoteConfigError, RemoteSettings, build_auth_settings
from ontral_boundary.remote.tokens import BoundaryTokenVerifier, RejectReason, TokenRejected

OTHER_RESOURCE = "https://other-rs.example.test/api"
TOOL_CALL = ("tools/call", {"name": "boundary_status", "arguments": {"audit_id": "aud_01M8DKRCQS13W7B7W6J0603RFQ"}})
RESOURCE_READ = ("resources/read", {"uri": "boundary://audit/aud_01M8DKRCQS13W7B7W6J0603RFQ"})
PROMPT_GET = ("prompts/get", {"name": "boundary_audit_environment", "arguments": {"path": "."}})
OPERATIONS = (TOOL_CALL, RESOURCE_READ, PROMPT_GET)


def _reasons(caplog: pytest.LogCaptureFixture) -> list[str]:
    out = []
    for record in caplog.records:
        message = record.getMessage()
        if message.startswith("remote.token_rejected reason="):
            out.append(message.split("reason=", 1)[1].split()[0])
    return out


def _log_text(caplog: pytest.LogCaptureFixture) -> str:
    return "\n".join(f"{r.name} {r.getMessage()}" for r in caplog.records)


def _assert_no_leak(token: str, text: str, *values: str) -> None:
    assert token not in text
    for part in token.split("."):
        assert part not in text
    for value in values:
        assert value not in text


def _rejected_everywhere(remote: Remote, token: str, label: str) -> None:
    with http_client() as client:
        for method, params in OPERATIONS:
            response = post_rpc(client, remote.url, token, method, params)
            remote.transcript.add(f"{label}: {method}", response)
            assert response.status_code == 401, response.text
            assert 'error="invalid_token"' in response.headers["www-authenticate"]
            _assert_no_leak(token, response.text + json.dumps(dict(response.headers)))
    assert remote.lab.engine.calls == []


def _inspect_ok(remote: Remote, token: str) -> Any:
    async def go() -> Any:
        async with mcp_client(remote.url, token) as client:
            return await client.call_tool("boundary_inspect", {"path": str(remote.lab.env["a"])})

    return anyio.run(go)


@pytest.mark.case("REMOTE-AUD-001")
def test_control_handshake_era_client_is_served_under_the_same_principal(remote: Remote) -> None:
    """A 2025-11-25 (initialize handshake) client takes the SDK's stateless legacy path."""
    import httpx2
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client

    token = remote.token(sub="carol", scope="boundary.read")

    async def go() -> tuple[str, bool]:
        async with (
            httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, trust_env=False, timeout=60) as http,
            Client(streamable_http_client(remote.url, http_client=http), mode="legacy") as client,
        ):
            result = await client.call_tool("boundary_inspect", {"path": str(remote.lab.env["a"])})
            return client.protocol_version, result.is_error

    version, is_error = anyio.run(go)
    assert version == "2025-11-25"
    assert is_error is False
    assert {ctx.principal.subject for ctx in remote.lab.engine.contexts} == {"carol"}


# --------------------------------------------------------------------------------------------- REMOTE-AUD-001
@pytest.mark.case("REMOTE-AUD-001")
def test_control_correct_audience_reaches_the_tool(remote: Remote) -> None:
    result = _inspect_ok(remote, remote.token(scope="boundary.read"))
    remote.transcript.note("control inspect", result.model_dump(mode="json"))
    assert not result.is_error
    assert result.structured_content["environment_id"] == remote.lab.environment_id("a")
    assert [c.method for c in remote.lab.engine.calls] == ["inspect"]


@pytest.mark.case("REMOTE-AUD-001")
@pytest.mark.parametrize(
    ("label", "aud", "reason"),
    [
        ("a-foreign-audience", OTHER_RESOURCE, "audience_mismatch"),
        ("b-no-audience", None, "audience_missing"),
        ("c-list-without-canonical", [OTHER_RESOURCE, "https://third.example.test/"], "audience_mismatch"),
    ],
)
def test_production_path_rejects_wrong_audience(
    remote: Remote, caplog: pytest.LogCaptureFixture, label: str, aud: Any, reason: str
) -> None:
    caplog.set_level(logging.DEBUG)
    token = remote.issuer.mint(aud=aud, scope="boundary.read boundary.audit boundary.approve")
    _rejected_everywhere(remote, token, label)
    assert set(_reasons(caplog)) == {reason}
    _assert_no_leak(token, _log_text(caplog), OTHER_RESOURCE, "bm16-test-client")


class _NoAudienceCheck(BoundaryTokenVerifier):
    """TEST-ONLY mutation: the verifier's audience check is removed."""

    issued: list[AccessToken]

    def check_audience(self, claims: Mapping[str, Any]) -> None:
        return None

    async def verify_token(self, token: str) -> AccessToken | None:
        result = await super().verify_token(token)
        if result is not None:
            self.issued.append(result)
        return result


class _FaithfulForeign(_NoAudienceCheck):
    """(d) reports the token's real (foreign) audience in ``AccessToken.resource``."""

    def resource_for(self, claims: Mapping[str, Any]) -> str:
        aud = claims.get("aud")
        return str(aud[0] if isinstance(aud, list) else aud)


class _LiesCanonical(_NoAudienceCheck):
    """(e) reports ``resource = canonical_uri`` whatever the token's audience is."""


def _factory(cls: type[_NoAudienceCheck]) -> Callable[[RemoteSettings], BoundaryTokenVerifier]:
    def make(settings: RemoteSettings) -> BoundaryTokenVerifier:
        verifier = cls(settings)
        verifier.issued = []
        return verifier

    return make


@pytest.mark.case("REMOTE-AUD-001")
def test_mutation_d_sdk_resource_check_rejects_faithful_foreign_resource(
    remote_factory: Callable[..., Remote],
) -> None:
    server = remote_factory(verifier_factory=_factory(_FaithfulForeign))
    server.transcript.note("mutation d: effective", server.app.describe())
    token = server.issuer.mint(aud=OTHER_RESOURCE, scope="boundary.read")
    _rejected_everywhere(server, token, "mutation d")
    verifier = server.app.verifier
    assert isinstance(verifier, _FaithfulForeign)
    # The faulty verifier accepted the token and told the truth about its resource ...
    assert verifier.issued
    assert {t.resource for t in verifier.issued} == {OTHER_RESOURCE}
    # ... and only the SDK's validate_token_resource comparison stopped it.
    assert server.app.auth.validate_token_resource is True


@pytest.mark.case("REMOTE-AUD-001")
def test_mutation_e_sdk_cannot_detect_a_lying_verifier_and_the_test_detects_it(
    remote_factory: Callable[..., Remote], issuer: TestIssuer
) -> None:
    server = remote_factory(verifier_factory=_factory(_LiesCanonical))
    token = server.issuer.mint(aud=OTHER_RESOURCE, scope="boundary.read")
    result = _inspect_ok(server, token)
    verifier = server.app.verifier
    assert isinstance(verifier, _LiesCanonical)
    original_aud = jwt.decode(token, options={"verify_signature": False})["aud"]
    served = not result.is_error and [c.method for c in server.lab.engine.calls] == ["inspect"]
    reported = {t.resource for t in verifier.issued}
    invariant_broken = served and reported == {server.url} and server.url not in [original_aud]
    server.transcript.note(
        "mutation e: INSECURE CONFIGURATION (never a release PASS)",
        {
            "effective": server.app.describe(),
            "original_token_aud": original_aud,
            "verifier_reported_resource": sorted(reported),
            "request_served": served,
            "production_invariant_broken": invariant_broken,
        },
    )
    # Detection: the SDK let the foreign-audience token through because it only compares the
    # verifier's output; the signed audience never named this server.
    assert invariant_broken, "expected the faulty verifier to be undetectable by the SDK comparison"

    # The normal verifier rejects the very same token, and so does a production server.
    with pytest.raises(TokenRejected) as rejected:
        anyio.run(BoundaryTokenVerifier(server.app.settings).verified_claims, token)
    assert rejected.value.reason is RejectReason.AUDIENCE_MISMATCH
    production = remote_factory()
    replay = production.issuer.mint(aud=OTHER_RESOURCE, scope="boundary.read")
    before = len(production.lab.engine.calls)
    with http_client() as client:
        response = post_rpc(client, production.url, replay, *TOOL_CALL)
        production.transcript.add("mutation e: same token class on the production server", response)
    assert response.status_code == 401
    assert len(production.lab.engine.calls) == before


@pytest.mark.case("REMOTE-AUD-001")
def test_mutation_f_verifier_rejects_with_sdk_check_disabled(
    remote_factory: Callable[..., Remote], monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    real = build_auth_settings

    def sdk_check_off(settings: RemoteSettings) -> Any:
        return real(settings).model_copy(update={"validate_token_resource": False})

    monkeypatch.setattr(plugin, "build_auth_settings", sdk_check_off)
    monkeypatch.setattr(plugin, "require_production_auth", lambda auth, settings: None)
    server = remote_factory()
    assert server.app.auth.validate_token_resource is False
    server.transcript.note("mutation f: effective", server.app.describe())
    token = server.issuer.mint(aud=OTHER_RESOURCE, scope="boundary.read")
    _rejected_everywhere(server, token, "mutation f")
    assert set(_reasons(caplog)) == {"audience_mismatch"}


@pytest.mark.case("REMOTE-AUD-001")
def test_production_refuses_sdk_check_off(monkeypatch: pytest.MonkeyPatch, lab: Any, issuer: TestIssuer) -> None:
    from bm16_remote import default_principals, template_settings

    real = build_auth_settings
    monkeypatch.setattr(
        plugin,
        "build_auth_settings",
        lambda settings: real(settings).model_copy(update={"validate_token_resource": False}),
    )
    settings = RemoteSettings(
        canonical_uri="http://127.0.0.1:9/mcp",
        bind="127.0.0.1:9",
        issuer=issuer.issuer,
        jwks_uri=issuer.jwks_uri,
        principals=default_principals(lab),
    )
    with pytest.raises(RemoteConfigError, match="validate_token_resource"):
        plugin.build_app(lab.engine, settings, template_settings(lab))


# --------------------------------------------------------------------------------------------- REMOTE-ISS-001
@pytest.mark.case("REMOTE-ISS-001")
def test_wrong_issuer_expired_unsigned_and_unknown_key_are_rejected_with_distinct_reasons(
    remote: Remote, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    issuer = remote.issuer
    evil = "https://evil.example.test/realms/x"
    cases = {
        "issuer_untrusted": issuer.mint(aud=remote.url, iss=evil, key=issuer.foreign, kid="evil-kid", sub="mallory"),
        "expired": issuer.mint(aud=remote.url, exp_in=-600, sub="mallory"),
        "exp_missing": issuer.mint(aud=remote.url, exp_in=None, sub="mallory"),
        "not_yet_valid": issuer.mint(aud=remote.url, nbf_in=600, sub="mallory"),
        "key_unknown": issuer.mint(aud=remote.url, key=issuer.rogue, kid="rogue-kid", sub="mallory"),
        "signature_invalid": issuer.mint(aud=remote.url, key=issuer.rogue, sub="mallory"),
    }
    seen: dict[str, list[str]] = {}
    with http_client() as client:
        for expected, token in cases.items():
            before = len(caplog.records)
            response = post_rpc(client, remote.url, token, *TOOL_CALL)
            remote.transcript.add(f"ISS {expected}", response)
            assert response.status_code == 401, (expected, response.text)
            _assert_no_leak(token, response.text + json.dumps(dict(response.headers)), evil, "mallory")
            seen[expected] = [
                m.split("reason=", 1)[1].split()[0]
                for m in (r.getMessage() for r in caplog.records[before:])
                if m.startswith("remote.token_rejected reason=")
            ]
    remote.transcript.note("ISS reason codes", seen)
    assert dict(seen.items()) == {name: [name] for name in cases}
    assert len({codes[0] for codes in seen.values()}) == len(cases)
    assert remote.lab.engine.calls == []
    logs = _log_text(caplog)
    for token in cases.values():
        _assert_no_leak(token, logs, evil, "mallory")


@pytest.mark.case("REMOTE-ISS-001")
def test_nbf_within_skew_is_accepted_control(remote: Remote) -> None:
    result = _inspect_ok(remote, remote.token(nbf_in=20))
    assert not result.is_error


@pytest.mark.case("REMOTE-ISS-001")
def test_unreachable_jwks_answers_503_and_never_accepts(remote: Remote) -> None:
    remote.issuer.available = False
    token = remote.token()
    with http_client() as client:
        down = post_rpc(client, remote.url, token, *TOOL_CALL)
        remote.transcript.add("JWKS unreachable, first token", down)
        assert down.status_code == 503
        assert remote.lab.engine.calls == []
        remote.issuer.available = True
        deadline = time.monotonic() + 30
        while True:
            up = post_rpc(client, remote.url, token, *TOOL_CALL)
            if up.status_code != 503 or time.monotonic() > deadline:
                break
            time.sleep(0.2)
        remote.transcript.add("JWKS reachable again", up)
        assert up.status_code == 200
        # Cached keys keep serving their kid while the issuer is unreachable (within the TTL) ...
        remote.issuer.available = False
        cached = post_rpc(client, remote.url, remote.token(), *TOOL_CALL)
        assert cached.status_code == 200
        # ... but a token naming an unknown key is never accepted while keys cannot be fetched.
        time.sleep(1.2)  # past jwks_min_refresh_s = 1 so the unknown kid triggers a fetch
        unknown = post_rpc(
            client, remote.url, remote.issuer.mint(aud=remote.url, key=remote.issuer.rogue, kid="new-kid"), *TOOL_CALL
        )
        remote.transcript.add("unknown kid while JWKS unreachable", unknown)
        assert unknown.status_code == 503

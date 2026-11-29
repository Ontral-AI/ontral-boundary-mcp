"""Verifier unit tests against the loopback issuer stand-in's real JWKS endpoint.

These support REMOTE-AUD-001 and REMOTE-ISS-001 (bound to them) with checks the HTTP tests do not
isolate: algorithm confusion, malformed tokens, the exact ``AccessToken`` the SDK receives, the
principal ``validate`` returns, JWKS refresh rate limiting and private-key filtering.
"""

from __future__ import annotations

import base64
import json
from typing import Any

import anyio
import jwt
import pytest
from bm16_http import TestIssuer
from cryptography.hazmat.primitives import serialization

from ontral_boundary.contracts.engine import Principal
from ontral_boundary.remote.settings import RemoteSettings
from ontral_boundary.remote.tokens import (
    MAX_TOKEN_CHARS,
    BoundaryTokenVerifier,
    JwksCache,
    KeySetUnavailable,
    RejectReason,
    TokenRejected,
    _parse_jwks,
)

CANONICAL = "http://127.0.0.1:8080/mcp"


def _verifier(issuer: TestIssuer, **overrides: Any) -> BoundaryTokenVerifier:
    settings = RemoteSettings(
        canonical_uri=CANONICAL,
        bind="127.0.0.1:8080",
        issuer=issuer.issuer,
        jwks_uri=issuer.jwks_uri,
        jwks_min_refresh_s=overrides.pop("jwks_min_refresh_s", 30),
        **overrides,
    )
    return BoundaryTokenVerifier(settings)


def _reason(verifier: BoundaryTokenVerifier, token: str) -> RejectReason:
    with pytest.raises(TokenRejected) as rejected:
        anyio.run(verifier.verified_claims, token)
    return rejected.value.reason


@pytest.mark.case("REMOTE-AUD-001")
def test_access_token_shape_for_a_valid_token(issuer: TestIssuer) -> None:
    verifier = _verifier(issuer)
    token = issuer.mint(
        sub="alice", aud=[CANONICAL, "https://other.example.test/"], scope="boundary.read boundary.audit"
    )
    access = anyio.run(verifier.verify_token, token)
    assert access is not None
    assert access.resource == CANONICAL
    assert access.subject == "alice"
    assert access.claims == {"iss": issuer.issuer}
    assert access.scopes == ["boundary.audit", "boundary.read"]
    assert access.client_id == "bm16-test-client"
    assert isinstance(access.expires_at, int)
    principal = anyio.run(verifier.validate, token)
    assert principal == Principal(kind="remote", issuer=issuer.issuer, subject="alice")


@pytest.mark.case("REMOTE-AUD-001")
@pytest.mark.parametrize(
    ("aud", "reason"),
    [
        ("https://other.example.test/api", RejectReason.AUDIENCE_MISMATCH),
        (CANONICAL + "/", RejectReason.AUDIENCE_MISMATCH),
        (CANONICAL.upper(), RejectReason.AUDIENCE_MISMATCH),
        ([], RejectReason.AUDIENCE_MISSING),
        ("", RejectReason.AUDIENCE_MISSING),
        (None, RejectReason.AUDIENCE_MISSING),
        (["https://a.example.test/", "https://b.example.test/"], RejectReason.AUDIENCE_MISMATCH),
    ],
    ids=["foreign", "trailing-slash", "case", "empty-list", "empty-string", "absent", "list-without"],
)
def test_audience_is_matched_exactly(issuer: TestIssuer, aud: Any, reason: RejectReason) -> None:
    assert _reason(_verifier(issuer), issuer.mint(aud=aud)) is reason


@pytest.mark.case("REMOTE-AUD-001")
def test_non_string_audience_is_refused(issuer: TestIssuer) -> None:
    token = issuer.mint(aud=None, extra={"aud": [CANONICAL, 7]})
    assert _reason(_verifier(issuer), token) is RejectReason.AUDIENCE_MISMATCH


@pytest.mark.case("REMOTE-ISS-001")
def test_algorithm_confusion_and_unsigned_tokens_are_refused(issuer: TestIssuer) -> None:
    verifier = _verifier(issuer)
    public_pem = issuer.signing.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    claims = {"iss": issuer.issuer, "sub": "alice", "aud": CANONICAL, "exp": 4102444800}
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "kid": issuer.kid}).encode()).rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    import hashlib
    import hmac

    signature = (
        base64.urlsafe_b64encode(hmac.new(public_pem, f"{header}.{body}".encode(), hashlib.sha256).digest())
        .rstrip(b"=")
        .decode()
    )
    assert _reason(verifier, f"{header}.{body}.{signature}") is RejectReason.ALGORITHM
    unsigned = jwt.encode(claims, key="", algorithm="none", headers={"kid": issuer.kid})
    assert _reason(verifier, unsigned) is RejectReason.ALGORITHM
    restricted = _verifier(issuer, algorithms=("ES256",))
    assert _reason(restricted, issuer.mint(aud=CANONICAL)) is RejectReason.ALGORITHM


@pytest.mark.case("REMOTE-ISS-001")
@pytest.mark.parametrize(
    "token",
    ["", "opaque-token", "a.b", "a.b.c", "x" * (MAX_TOKEN_CHARS + 1)],
    ids=["empty", "opaque", "two-parts", "garbage", "oversized"],
)
def test_malformed_tokens_are_refused(issuer: TestIssuer, token: str) -> None:
    assert _reason(_verifier(issuer), token) is RejectReason.MALFORMED


@pytest.mark.case("REMOTE-ISS-001")
def test_missing_kid_subject_and_bad_scope_claims_are_refused(issuer: TestIssuer) -> None:
    verifier = _verifier(issuer)
    no_kid = jwt.encode(
        {"iss": issuer.issuer, "sub": "a", "aud": CANONICAL, "exp": 4102444800}, issuer.signing, algorithm="RS256"
    )
    assert _reason(verifier, no_kid) is RejectReason.MALFORMED
    assert _reason(verifier, issuer.mint(aud=CANONICAL, sub="")) is RejectReason.SUBJECT_INVALID
    assert (
        _reason(verifier, issuer.mint(aud=CANONICAL, scope=None, extra={"scope": ["ok", 3]}))
        is RejectReason.CLAIMS_INVALID
    )


@pytest.mark.case("REMOTE-ISS-001")
def test_unknown_kid_refresh_is_rate_limited(issuer: TestIssuer) -> None:
    verifier = _verifier(issuer, jwks_min_refresh_s=30)
    assert anyio.run(verifier.verify_token, issuer.mint(aud=CANONICAL)) is not None
    fetched = issuer.jwks_requests
    rogue = issuer.mint(aud=CANONICAL, key=issuer.rogue, kid="rogue")
    assert _reason(verifier, rogue) is RejectReason.UNKNOWN_KEY
    assert _reason(verifier, rogue) is RejectReason.UNKNOWN_KEY
    assert issuer.jwks_requests == fetched  # within jwks_min_refresh_s: no refetch per bad token


@pytest.mark.case("REMOTE-ISS-001")
def test_cached_keys_expire_at_the_ttl(issuer: TestIssuer) -> None:
    """The cache's upper bound (``jwks_cache_ttl_s``), on a fake clock.

    Within the TTL a known ``kid`` is answered from the cache, even while the issuer is down. Past
    the TTL the same ``kid`` is never served from stale keys: with the issuer down it is 503
    (``KeySetUnavailable``), and once the issuer has rotated the key away it is ``key_unknown``.
    """
    now = [1_000.0]
    ttl = 30.0
    settings = RemoteSettings(
        canonical_uri=CANONICAL,
        bind="127.0.0.1:8080",
        issuer=issuer.issuer,
        jwks_uri=issuer.jwks_uri,
        jwks_cache_ttl_s=int(ttl),
        jwks_min_refresh_s=1,
    )
    cache = JwksCache(issuer.jwks_uri, ttl_s=ttl, min_refresh_s=1, timeout_s=5, clock=lambda: now[0])
    verifier = BoundaryTokenVerifier(settings, jwks=cache)
    token = issuer.mint(aud=CANONICAL)
    assert anyio.run(verifier.verify_token, token) is not None
    fetched = issuer.jwks_requests

    issuer.available = False
    now[0] += ttl - 1
    assert anyio.run(verifier.verify_token, token) is not None, "cached keys serve their kid until the TTL"
    assert issuer.jwks_requests == fetched, "no fetch inside the TTL"

    now[0] += 2  # past the TTL, issuer still down
    with pytest.raises(KeySetUnavailable):
        anyio.run(verifier.verified_claims, token)
    assert issuer.jwks_requests == fetched + 1, "the expired cache went back to the issuer"

    issuer.available = True  # the issuer rotated: the old kid is gone from its JWKS
    issuer.signing, issuer.kid = issuer.rogue, "k-rotated"
    now[0] += 2  # past jwks_min_refresh_s
    assert _reason(verifier, token) is RejectReason.UNKNOWN_KEY, "a removed key is not trusted past the TTL"
    assert anyio.run(verifier.verify_token, issuer.mint(aud=CANONICAL)) is not None, "the rotated key works"


@pytest.mark.case("REMOTE-ISS-001")
def test_jwks_parsing_skips_private_symmetric_and_non_signing_keys() -> None:
    document = {
        "keys": [
            {"kty": "RSA", "kid": "priv", "n": "x", "e": "AQAB", "d": "secret"},
            {"kty": "oct", "kid": "sym", "k": "c2VjcmV0"},
            {"kty": "RSA", "kid": "enc", "use": "enc", "n": "x", "e": "AQAB"},
            {"kty": "RSA", "n": "x", "e": "AQAB"},
            {"kty": "RSA", "kid": "ok", "use": "sig", "n": "x", "e": "AQAB"},
        ]
    }
    assert sorted(_parse_jwks(json.dumps(document).encode())) == ["ok"]

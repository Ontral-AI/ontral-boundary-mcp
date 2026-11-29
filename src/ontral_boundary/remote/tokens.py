"""``BoundaryTokenVerifier``: the authoritative access-token check (SDK ``TokenVerifier`` protocol).

The SDK checks no signature, issuer, audience or ``nbf``; this verifier does, for every request:

1. the token is a compact JWS of at most 16 KiB whose header names an allowed asymmetric
   ``alg`` and a ``kid`` (opaque tokens are refused: introspection is not offered);
2. ``iss`` equals the one configured issuer exactly (checked first, so tokens from other issuers
   never trigger a key fetch);
3. the signing key is in the issuer's JWKS (:class:`JwksCache`: bounded TTL, refresh on an
   unknown ``kid`` at most once per ``jwks_min_refresh_s``; unreachable keys answer 503, never
   acceptance);
4. the signature verifies (PyJWT, the header's single ``alg`` only);
5. ``exp`` is present and not passed, ``nbf`` (and ``iat``) not in the future, both with the
   configured clock skew;
6. ``aud`` is present and is, or contains, ``canonical_uri`` exactly (RFC 8707);
7. ``sub`` is a string of 1 to 256 characters and the scopes are well formed.

Only then does it return an ``AccessToken`` whose ``resource`` is ``canonical_uri``, ``subject``
is ``sub``, ``claims`` is ``{"iss": iss}`` and ``expires_at`` is ``exp``. The SDK's
``validate_token_resource`` comparison of ``AccessToken.resource`` is a consistency check of this
output, not a second validation of the signed audience: if this verifier wrongly accepted a
foreign ``aud`` and reported ``resource = canonical_uri``, the SDK could not notice. Step 6 is
therefore unconditional.

A rejection logs a reason code (:class:`RejectReason`) and a correlation ID, never the token, a
claim value or key material.
"""

from __future__ import annotations

import json
import logging
import ssl
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final

import anyio
import httpx2
import jwt
from mcp.server.auth.provider import AccessToken
from starlette.authentication import AuthenticationError

from ontral_boundary.contracts.engine import Principal
from ontral_boundary.contracts.ids import new_correlation_id

from .accesslog import record_rejection
from .principals import principal_of
from .settings import RemoteSettings

_LOG = logging.getLogger("ontral_boundary.remote.tokens")
MAX_TOKEN_CHARS: Final = 16 * 1024
MAX_JWKS_BYTES: Final = 256 * 1024
MAX_JWKS_KEYS: Final = 64
MAX_SCOPES: Final = 64
MAX_SCOPE_CHARS: Final = 128
MAX_KID_CHARS: Final = 256


class RejectReason(StrEnum):
    """Internal reason codes (logged; never sent to the caller beyond a generic 401)."""

    MALFORMED = "token_malformed"
    ALGORITHM = "algorithm_not_allowed"
    ISSUER = "issuer_untrusted"
    UNKNOWN_KEY = "key_unknown"
    SIGNATURE = "signature_invalid"
    EXP_MISSING = "exp_missing"
    EXPIRED = "expired"
    NOT_YET_VALID = "not_yet_valid"
    AUDIENCE_MISSING = "audience_missing"
    AUDIENCE_MISMATCH = "audience_mismatch"
    SUBJECT_INVALID = "subject_invalid"
    CLAIMS_INVALID = "claims_invalid"
    VERIFIER_ERROR = "verifier_error"


class TokenRejected(Exception):  # noqa: N818 - an outcome, not a defect
    """The token is not valid for this resource server; ``reason`` says why (no token data)."""

    def __init__(self, reason: RejectReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


class KeySetUnavailable(AuthenticationError):  # noqa: N818
    """The issuer's signing keys could not be obtained; the request is answered 503, never accepted."""


# --------------------------------------------------------------------------------------------- JWKS
Fetcher = Callable[[], Any]
"""Async callable returning the raw JWKS bytes (tests inject failures through the HTTP server)."""


@dataclass(frozen=True, slots=True)
class _KeySet:
    keys: Mapping[str, Mapping[str, Any]]
    fetched_at: float


class JwksCache:
    """The issuer's signing keys, cached for ``ttl_s`` and refreshed on an unknown ``kid``.

    * A fresh cache answers known ``kid`` values without I/O.
    * An unknown ``kid`` triggers at most one fetch per ``min_refresh_s``; while rate-limited, or
      after a successful fetch that still lacks the ``kid``, the token is rejected ``key_unknown``.
    * If a needed fetch fails (network, status, size, JSON), cached keys still serve their known
      ``kid`` values until the TTL ends; anything else raises :class:`KeySetUnavailable` (503).
    * Fetches are bounded: ``timeout_s`` total, ``MAX_JWKS_BYTES``, ``MAX_JWKS_KEYS``, no redirects,
      no proxies from the environment.
    """

    def __init__(
        self,
        jwks_uri: str,
        *,
        ttl_s: float,
        min_refresh_s: float,
        timeout_s: float,
        ca_file: str | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._uri = jwks_uri
        self._ttl = ttl_s
        self._min_refresh = min_refresh_s
        self._timeout = timeout_s
        self._ca_file = ca_file
        self._clock = clock
        self._keys: _KeySet | None = None
        self._last_attempt: float | None = None
        self._last_failed = False
        self._lock = anyio.Lock()

    def _fresh(self, now: float) -> _KeySet | None:
        if self._keys is not None and now - self._keys.fetched_at < self._ttl:
            return self._keys
        return None

    async def key(self, kid: str) -> Mapping[str, Any]:
        """The JWK for ``kid``; raises :class:`TokenRejected` or :class:`KeySetUnavailable`."""
        now = self._clock()
        fresh = self._fresh(now)
        if fresh is not None and kid in fresh.keys:
            return fresh.keys[kid]
        async with self._lock:
            now = self._clock()
            fresh = self._fresh(now)
            if fresh is not None and kid in fresh.keys:
                return fresh.keys[kid]
            recently = self._last_attempt is not None and now - self._last_attempt < self._min_refresh
            if recently and fresh is not None:
                # Rate-limited and the current keys lack this kid: an unknown key, not an outage.
                raise TokenRejected(RejectReason.UNKNOWN_KEY)
            if recently and self._last_failed:
                raise KeySetUnavailable("signing keys unavailable")
            self._last_attempt = now
            try:
                keys = await self._fetch()
            except _FetchError:
                self._last_failed = True
                _LOG.warning("remote.jwks_unavailable correlation=%s", new_correlation_id())
                raise KeySetUnavailable("signing keys unavailable") from None
            self._last_failed = False
            self._keys = _KeySet(keys=keys, fetched_at=self._clock())
            if kid in keys:
                return keys[kid]
            raise TokenRejected(RejectReason.UNKNOWN_KEY)

    async def _fetch(self) -> Mapping[str, Mapping[str, Any]]:
        verify: ssl.SSLContext | bool = True
        if self._ca_file is not None:
            verify = ssl.create_default_context(cafile=self._ca_file)
        try:
            with anyio.fail_after(self._timeout):
                async with (
                    httpx2.AsyncClient(
                        timeout=httpx2.Timeout(self._timeout),
                        verify=verify,
                        trust_env=False,
                        follow_redirects=False,
                    ) as client,
                    client.stream("GET", self._uri, headers={"Accept": "application/json"}) as response,
                ):
                    if response.status_code != 200:
                        raise _FetchError
                    body = bytearray()
                    async for chunk in response.aiter_bytes():
                        body.extend(chunk)
                        if len(body) > MAX_JWKS_BYTES:
                            raise _FetchError
        except (httpx2.HTTPError, OSError, TimeoutError, ssl.SSLError):
            raise _FetchError from None
        return _parse_jwks(bytes(body))


class _FetchError(Exception):
    pass


def _parse_jwks(body: bytes) -> Mapping[str, Mapping[str, Any]]:
    try:
        document = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise _FetchError from None
    raw_keys = document.get("keys") if isinstance(document, dict) else None
    if not isinstance(raw_keys, list) or len(raw_keys) > MAX_JWKS_KEYS:
        raise _FetchError
    keys: dict[str, Mapping[str, Any]] = {}
    for entry in raw_keys:
        if not isinstance(entry, dict):
            continue
        kid = entry.get("kid")
        if not isinstance(kid, str) or not 0 < len(kid) <= MAX_KID_CHARS:
            continue
        if entry.get("use", "sig") != "sig":
            continue
        if any(name in entry for name in ("d", "p", "q", "k")):
            # Private or symmetric key material is never a verification key.
            continue
        keys.setdefault(kid, dict(entry))
    return keys


# --------------------------------------------------------------------------------------------- verifier
class BoundaryTokenVerifier:
    """The SDK ``TokenVerifier`` for Boundary (see the module docstring for the checks)."""

    def __init__(self, settings: RemoteSettings, *, jwks: JwksCache | None = None) -> None:
        if not isinstance(settings, RemoteSettings):
            raise TypeError("settings must be RemoteSettings")
        self.settings = settings
        self.canonical_uri = settings.canonical_uri
        self.issuer = settings.issuer
        self.algorithms = frozenset(settings.algorithms)
        self.skew_s = settings.clock_skew_s
        self.jwks = jwks or JwksCache(
            settings.jwks_uri,
            ttl_s=settings.jwks_cache_ttl_s,
            min_refresh_s=settings.jwks_min_refresh_s,
            timeout_s=settings.jwks_timeout_s,
            ca_file=settings.jwks_ca_file,
        )

    # ------------------------------------------------------------------ SDK protocol
    async def verify_token(self, token: str) -> AccessToken | None:
        """An ``AccessToken`` for a token valid for this resource server, else ``None`` (401).

        Raises :class:`KeySetUnavailable` (answered 503) only when the signing key needed to judge
        the token cannot be obtained. Unexpected failures reject (``verifier_error``).
        """
        try:
            claims = await self.verified_claims(token)
            return self.access_token(token, claims)
        except TokenRejected as rejected:
            self._log_rejection(rejected.reason)
            return None
        except KeySetUnavailable:
            raise
        except Exception as exc:  # noqa: BLE001 - fail closed on any verifier defect
            self._log_rejection(RejectReason.VERIFIER_ERROR, detail=type(exc).__name__)
            return None

    async def validate(self, token: str) -> Principal:
        """The same checks for non-SDK call paths; returns the ``iss`` + ``sub`` principal.

        Raises :class:`TokenRejected` (with the reason) or :class:`KeySetUnavailable`.
        """
        claims = await self.verified_claims(token)
        return principal_of(str(claims["iss"]), str(claims["sub"]))

    # ------------------------------------------------------------------ checks
    async def verified_claims(self, token: str) -> dict[str, Any]:
        """The verified claims of ``token``; raises :class:`TokenRejected` with the first failing reason."""
        if not _token_shaped(token):
            raise TokenRejected(RejectReason.MALFORMED)
        try:
            header = jwt.get_unverified_header(token)
            unverified = jwt.decode(token, options={"verify_signature": False})
        except jwt.PyJWTError:
            raise TokenRejected(RejectReason.MALFORMED) from None
        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in self.algorithms:
            raise TokenRejected(RejectReason.ALGORITHM)
        kid = header.get("kid")
        if not isinstance(kid, str) or not 0 < len(kid) <= MAX_KID_CHARS:
            raise TokenRejected(RejectReason.MALFORMED)
        if unverified.get("iss") != self.issuer:
            raise TokenRejected(RejectReason.ISSUER)
        jwk = await self.jwks.key(kid)
        if "alg" in jwk and jwk["alg"] != alg:
            raise TokenRejected(RejectReason.ALGORITHM)
        try:
            key = jwt.PyJWK(dict(jwk), algorithm=alg)
        except jwt.PyJWTError:
            raise TokenRejected(RejectReason.ALGORITHM) from None
        claims = self._decode(token, key, alg)
        self.check_audience(claims)
        self._check_subject_and_scopes(claims)
        return claims

    def _decode(self, token: str, key: jwt.PyJWK, alg: str) -> dict[str, Any]:
        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                key=key,
                algorithms=[alg],
                issuer=self.issuer,
                leeway=self.skew_s,
                options={
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iat": True,
                    "verify_iss": True,
                    # The audience is checked by check_audience() right after decoding (always),
                    # so that a missing and a foreign audience get distinct reason codes.
                    "verify_aud": False,
                    "require": ["exp", "iss", "sub"],
                },
            )
        except jwt.InvalidSignatureError:
            raise TokenRejected(RejectReason.SIGNATURE) from None
        except jwt.ExpiredSignatureError:
            raise TokenRejected(RejectReason.EXPIRED) from None
        except jwt.ImmatureSignatureError:
            raise TokenRejected(RejectReason.NOT_YET_VALID) from None
        except jwt.InvalidIssuerError:
            raise TokenRejected(RejectReason.ISSUER) from None
        except jwt.MissingRequiredClaimError as missing:
            reason = {"exp": RejectReason.EXP_MISSING, "iss": RejectReason.ISSUER, "sub": RejectReason.SUBJECT_INVALID}
            raise TokenRejected(reason.get(missing.claim, RejectReason.CLAIMS_INVALID)) from None
        except jwt.PyJWTError:
            raise TokenRejected(RejectReason.CLAIMS_INVALID) from None
        return claims

    def check_audience(self, claims: Mapping[str, Any]) -> None:
        """Require ``aud`` to be, or to contain, ``canonical_uri`` (exact string comparison)."""
        aud = claims.get("aud")
        if aud is None or aud in ("", []):
            raise TokenRejected(RejectReason.AUDIENCE_MISSING)
        if isinstance(aud, str):
            audiences = [aud]
        elif isinstance(aud, list) and all(isinstance(item, str) for item in aud):
            audiences = aud
        else:
            raise TokenRejected(RejectReason.AUDIENCE_MISMATCH)
        if self.canonical_uri not in audiences:
            raise TokenRejected(RejectReason.AUDIENCE_MISMATCH)

    def _check_subject_and_scopes(self, claims: Mapping[str, Any]) -> None:
        sub = claims.get("sub")
        if not isinstance(sub, str) or not 0 < len(sub) <= 256:
            raise TokenRejected(RejectReason.SUBJECT_INVALID)
        scopes_of(claims)
        if not isinstance(claims.get("exp"), int) or isinstance(claims.get("exp"), bool):
            raise TokenRejected(RejectReason.CLAIMS_INVALID)

    # ------------------------------------------------------------------ output
    def resource_for(self, claims: Mapping[str, Any]) -> str:
        """The resource a verified token was issued for: always ``canonical_uri`` after check_audience."""
        return self.canonical_uri

    def access_token(self, token: str, claims: Mapping[str, Any]) -> AccessToken:
        """The SDK ``AccessToken`` for verified ``claims`` (minimal claims: only ``iss``)."""
        client_id = claims.get("client_id")
        if not isinstance(client_id, str):
            azp = claims.get("azp")
            client_id = azp if isinstance(azp, str) else ""
        return AccessToken(
            token=token,
            client_id=client_id[:256],
            scopes=list(scopes_of(claims)),
            expires_at=int(claims["exp"]),
            resource=self.resource_for(claims),
            subject=str(claims["sub"]),
            claims={"iss": str(claims["iss"])},
        )

    def _log_rejection(self, reason: RejectReason, *, detail: str | None = None) -> None:
        correlation = new_correlation_id()
        record_rejection(reason.value)
        if detail is None:
            _LOG.warning("remote.token_rejected reason=%s correlation=%s", reason.value, correlation)
        else:
            _LOG.warning(
                "remote.token_rejected reason=%s error_type=%s correlation=%s", reason.value, detail, correlation
            )


def _token_shaped(token: object) -> bool:
    return isinstance(token, str) and 0 < len(token) <= MAX_TOKEN_CHARS and token.count(".") == 2


def scopes_of(claims: Mapping[str, Any]) -> tuple[str, ...]:
    """Granted scopes from ``scope`` (space-separated, RFC 9068) or ``scp`` (list or string)."""
    raw = claims.get("scope", claims.get("scp"))
    if raw is None:
        return ()
    if isinstance(raw, str):
        items = raw.split()
    elif isinstance(raw, list) and all(isinstance(item, str) for item in raw):
        items = list(raw)
    else:
        raise TokenRejected(RejectReason.CLAIMS_INVALID)
    if len(items) > MAX_SCOPES or any(not item or len(item) > MAX_SCOPE_CHARS for item in items):
        raise TokenRejected(RejectReason.CLAIMS_INVALID)
    return tuple(sorted(set(items)))


__all__ = [
    "BoundaryTokenVerifier",
    "JwksCache",
    "KeySetUnavailable",
    "RejectReason",
    "TokenRejected",
    "scopes_of",
]

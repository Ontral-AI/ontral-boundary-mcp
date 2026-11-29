"""``[remote]`` settings, the startup refusal rules and the SDK ``AuthSettings`` built from them.

Every value here comes from the server configuration that the composition root reads from the
user config file and command-line flags; nothing is ever read from a request. The table:

* ``canonical_uri``: the MCP endpoint URL that tokens must name in ``aud`` (RFC 8707), for example
  ``https://boundary.example.com/mcp``. No query, fragment, user info or trailing slash; the path
  is the MCP endpoint. ``http`` is accepted only for a loopback host.
* ``bind``: ``host:port`` (``[v6]:port`` for IPv6) the server listens on.
* ``issuer``: the one trusted authorization server issuer, compared exactly with ``iss``.
* ``jwks_uri``: where the issuer publishes its signing keys (discovery is not performed, so the
  key source is pinned in configuration).
* ``audience``: optional; must equal ``canonical_uri`` (the verifier, the SDK resource check and the
  PRM ``resource`` must name the same resource), otherwise startup is refused.
* ``tls_cert`` / ``tls_key``: PEM files for TLS on this server (both or neither).
* ``trusted_proxy_tls``: explicit statement that a TLS-terminating proxy fronts a non-TLS bind.
* ``algorithms``, ``clock_skew_s``, ``jwks_cache_ttl_s``, ``jwks_min_refresh_s``,
  ``jwks_timeout_s``, ``jwks_ca_file``, ``max_request_body_bytes``: verifier and transport limits.
* ``[remote.principals.<sub>]``: ``roots`` (list of directories), ``budgets_max`` (a ``Budget``
  table) and ``max_concurrency`` (audits running at once) for each authorised subject of the
  trusted issuer. A subject without an entry has no authority on this server.

Startup refusal (REMOTE-TLS-001): a non-loopback ``bind`` needs ``tls_cert`` and ``tls_key`` or an
explicit ``trusted_proxy_tls = true``; otherwise :class:`RemoteConfigError` explains why it refuses.
"""

from __future__ import annotations

import ipaddress
import math
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final
from urllib.parse import urlsplit

from mcp.server.auth.settings import AuthSettings
from mcp.server.transport_security import DEFAULT_MAX_REQUEST_BODY_SIZE
from pydantic import ValidationError

from ontral_boundary.contracts.records import Budget

LOOPBACK_NAMES: Final = frozenset({"localhost"})
ALLOWED_ALGORITHMS: Final = frozenset({"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA"})
"""Asymmetric JWS algorithms only: ``none`` and the HMAC family are never accepted."""
DEFAULT_ALGORITHMS: Final = ("RS256", "PS256", "ES256", "EdDSA")
MAX_PRINCIPALS: Final = 256
MAX_SUBJECT: Final = 256
MAX_URL: Final = 512
KNOWN_KEYS: Final = frozenset(
    {
        "canonical_uri",
        "bind",
        "issuer",
        "jwks_uri",
        "audience",
        "tls_cert",
        "tls_key",
        "trusted_proxy_tls",
        "algorithms",
        "clock_skew_s",
        "jwks_cache_ttl_s",
        "jwks_min_refresh_s",
        "jwks_timeout_s",
        "jwks_ca_file",
        "max_request_body_bytes",
        "principals",
    }
)
PRINCIPAL_KEYS: Final = frozenset({"roots", "budgets_max", "max_concurrency"})


class RemoteConfigError(ValueError):
    """Remote mode refuses to start; the message explains why and names the offending key."""


def is_loopback_host(host: str) -> bool:
    """True for ``localhost`` and loopback IP literals (``127.0.0.0/8``, ``::1``)."""
    name = host.strip("[]").lower()
    if name in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


def _is_text(value: object, max_len: int) -> bool:
    return isinstance(value, str) and 0 < len(value) <= max_len


def _is_int_in(value: object, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def parse_bind(bind: object) -> tuple[str, int]:
    """``(host, port)`` from ``host:port`` or ``[v6]:port``; raises :class:`RemoteConfigError`."""
    if not isinstance(bind, str) or not _is_text(bind, 300):
        raise RemoteConfigError("[remote].bind must be 'host:port'")
    if bind.startswith("["):
        host, sep, rest = bind[1:].partition("]")
        if not sep or not rest.startswith(":"):
            raise RemoteConfigError("[remote].bind must be '[v6-address]:port' for IPv6")
        port_text = rest[1:]
    else:
        host, sep, port_text = bind.rpartition(":")
        if not sep or ":" in host:
            raise RemoteConfigError("[remote].bind must be 'host:port' (bracket IPv6 addresses)")
    if not host or not port_text.isdigit() or not 0 < int(port_text) < 65536:
        raise RemoteConfigError("[remote].bind needs a host and a port between 1 and 65535")
    return host, int(port_text)


def _check_url(key: str, value: object, *, allow_path_root: bool) -> str:
    if not isinstance(value, str) or not value or len(value) > MAX_URL:
        raise RemoteConfigError(f"[remote].{key} must be an absolute URL of at most {MAX_URL} characters")
    parts = urlsplit(value)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise RemoteConfigError(f"[remote].{key} must be an absolute http(s) URL")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise RemoteConfigError(f"[remote].{key} must not contain user info, a query or a fragment")
    if parts.scheme == "http" and not is_loopback_host(parts.hostname):
        raise RemoteConfigError(f"[remote].{key} must use https unless its host is loopback")
    if not allow_path_root and (parts.path in ("", "/") or parts.path.endswith("/")):
        raise RemoteConfigError(
            f"[remote].{key} must name the MCP endpoint path (for example '/mcp') without a trailing '/'"
        )
    return value


@dataclass(frozen=True, slots=True)
class PrincipalConfig:
    """Server-side authority of one subject of the trusted issuer (``[remote.principals.<sub>]``)."""

    subject: str
    roots: tuple[str, ...]
    budgets_max: Budget | None = None
    max_concurrency: int = 1

    def __post_init__(self) -> None:
        if not _is_text(self.subject, MAX_SUBJECT):
            raise RemoteConfigError(f"principal subjects must be 1 to {MAX_SUBJECT} characters")
        if not self.roots or not all(_is_text(root, 4096) for root in self.roots):
            raise RemoteConfigError(f"[remote.principals.{self.subject[:64]}] needs at least one root directory")
        if not _is_int_in(self.max_concurrency, 1, 32):
            raise RemoteConfigError(f"[remote.principals.{self.subject[:64]}].max_concurrency must be 1 to 32")


@dataclass(frozen=True, slots=True)
class RemoteSettings:
    """Validated ``[remote]`` settings (see the module docstring); invalid values raise at construction."""

    canonical_uri: str
    bind: str
    issuer: str
    jwks_uri: str
    principals: tuple[PrincipalConfig, ...] = ()
    audience: str | None = None
    tls_cert: str | None = None
    tls_key: str | None = None
    trusted_proxy_tls: bool = False
    algorithms: tuple[str, ...] = DEFAULT_ALGORITHMS
    clock_skew_s: int = 60
    jwks_cache_ttl_s: int = 300
    jwks_min_refresh_s: int = 30
    jwks_timeout_s: float = 5.0
    jwks_ca_file: str | None = None
    max_request_body_bytes: int = DEFAULT_MAX_REQUEST_BODY_SIZE
    _subjects: Mapping[str, PrincipalConfig] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        _check_url("canonical_uri", self.canonical_uri, allow_path_root=False)
        _check_url("issuer", self.issuer, allow_path_root=True)
        _check_url("jwks_uri", self.jwks_uri, allow_path_root=True)
        if self.audience is not None and self.audience != self.canonical_uri:
            raise RemoteConfigError(
                "[remote].audience must equal [remote].canonical_uri: the token verifier, the SDK resource "
                "check and the Protected Resource Metadata must all name the same resource"
            )
        host, _port = parse_bind(self.bind)
        if (self.tls_cert is None) != (self.tls_key is None):
            raise RemoteConfigError("[remote].tls_cert and [remote].tls_key must be set together")
        if not isinstance(self.trusted_proxy_tls, bool):
            raise RemoteConfigError("[remote].trusted_proxy_tls must be true or false")
        if not is_loopback_host(host) and self.tls_cert is None and not self.trusted_proxy_tls:
            raise RemoteConfigError(
                f"refusing to start: [remote].bind = {self.bind!r} is not a loopback address and no TLS is "
                "configured. Set [remote].tls_cert and [remote].tls_key, or set [remote].trusted_proxy_tls = true "
                "if a TLS-terminating proxy you control fronts this address. Bearer tokens must never cross a "
                "network in clear text."
            )
        if (self.tls_cert is not None or self.trusted_proxy_tls) and urlsplit(self.canonical_uri).scheme != "https":
            raise RemoteConfigError("[remote].canonical_uri must use https when TLS or a TLS proxy is configured")
        if (
            not is_loopback_host(urlsplit(self.canonical_uri).hostname or "")
            and urlsplit(self.canonical_uri).scheme != "https"
        ):
            raise RemoteConfigError("[remote].canonical_uri must use https")
        if not self.algorithms or any(alg not in ALLOWED_ALGORITHMS for alg in self.algorithms):
            raise RemoteConfigError(f"[remote].algorithms must be a non-empty subset of {sorted(ALLOWED_ALGORITHMS)}")
        _check_int("clock_skew_s", self.clock_skew_s, 0, 300)
        _check_int("jwks_cache_ttl_s", self.jwks_cache_ttl_s, 30, 86400)
        _check_int("jwks_min_refresh_s", self.jwks_min_refresh_s, 1, 3600)
        if self.jwks_min_refresh_s > self.jwks_cache_ttl_s:
            raise RemoteConfigError("[remote].jwks_min_refresh_s must not exceed [remote].jwks_cache_ttl_s")
        if isinstance(self.jwks_timeout_s, bool) or not isinstance(self.jwks_timeout_s, int | float):
            raise RemoteConfigError("[remote].jwks_timeout_s must be a number of seconds")
        if not math.isfinite(self.jwks_timeout_s) or not 0.5 <= self.jwks_timeout_s <= 30:
            raise RemoteConfigError("[remote].jwks_timeout_s must be between 0.5 and 30 seconds")
        _check_int("max_request_body_bytes", self.max_request_body_bytes, 1024, 64 * 1024 * 1024)
        if len(self.principals) > MAX_PRINCIPALS:
            raise RemoteConfigError(f"at most {MAX_PRINCIPALS} remote principals are supported")
        subjects: dict[str, PrincipalConfig] = {}
        for principal in self.principals:
            if not isinstance(principal, PrincipalConfig):
                raise RemoteConfigError("principals must be PrincipalConfig entries")
            if principal.subject in subjects:
                raise RemoteConfigError(f"duplicate remote principal {principal.subject[:64]!r}")
            subjects[principal.subject] = principal
        object.__setattr__(self, "_subjects", subjects)

    # ------------------------------------------------------------------ derived values
    @property
    def bind_host(self) -> str:
        """The host part of ``bind`` (without IPv6 brackets)."""
        return parse_bind(self.bind)[0]

    @property
    def bind_port(self) -> int:
        """The port part of ``bind``."""
        return parse_bind(self.bind)[1]

    @property
    def bind_is_loopback(self) -> bool:
        """True when the server listens on a loopback address only."""
        return is_loopback_host(self.bind_host)

    @property
    def mcp_path(self) -> str:
        """The MCP endpoint path served by this server (the path of ``canonical_uri``)."""
        return urlsplit(self.canonical_uri).path

    @property
    def tls_enabled(self) -> bool:
        """True when this server terminates TLS itself."""
        return self.tls_cert is not None and self.tls_key is not None

    def principal(self, subject: str) -> PrincipalConfig | None:
        """The configuration of ``subject`` or ``None`` (no authority on this server)."""
        return self._subjects.get(subject)

    # ------------------------------------------------------------------ parsing
    @classmethod
    def from_mapping(cls, table: Mapping[str, Any]) -> RemoteSettings:
        """Settings from a parsed ``[remote]`` TOML table; raises :class:`RemoteConfigError`.

        Unknown keys are refused (a misspelled TLS or audience key must not be ignored silently).
        """
        if not isinstance(table, Mapping):
            raise RemoteConfigError("[remote] must be a table")
        unknown = sorted(str(key)[:64] for key in table if key not in KNOWN_KEYS)
        if unknown:
            raise RemoteConfigError(f"unknown [remote] keys: {', '.join(unknown)}")
        for required in ("canonical_uri", "bind", "issuer", "jwks_uri"):
            if required not in table:
                raise RemoteConfigError(f"[remote].{required} is required")
        principals_table = table.get("principals", {})
        if not isinstance(principals_table, Mapping):
            raise RemoteConfigError("[remote.principals] must be a table of subjects")
        principals = tuple(_principal(str(sub), entry) for sub, entry in principals_table.items())
        kwargs: dict[str, Any] = {key: table[key] for key in KNOWN_KEYS - {"principals"} if key in table}
        if "algorithms" in kwargs:
            algorithms = kwargs["algorithms"]
            if isinstance(algorithms, str) or not isinstance(algorithms, Sequence):
                raise RemoteConfigError("[remote].algorithms must be a list")
            kwargs["algorithms"] = tuple(str(alg) for alg in algorithms)
        for path_key in ("tls_cert", "tls_key", "jwks_ca_file"):
            if path_key in kwargs and not isinstance(kwargs[path_key], str):
                raise RemoteConfigError(f"[remote].{path_key} must be a file path")
        try:
            return cls(principals=principals, **kwargs)
        except TypeError as exc:
            raise RemoteConfigError(f"invalid [remote] value: {type(exc).__name__}") from None


def _check_int(key: str, value: object, low: int, high: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise RemoteConfigError(f"[remote].{key} must be an integer between {low} and {high}")


def _principal(subject: str, entry: object) -> PrincipalConfig:
    if not isinstance(entry, Mapping):
        raise RemoteConfigError(f"[remote.principals.{subject[:64]}] must be a table")
    unknown = sorted(str(key)[:64] for key in entry if key not in PRINCIPAL_KEYS)
    if unknown:
        raise RemoteConfigError(f"unknown keys in [remote.principals.{subject[:64]}]: {', '.join(unknown)}")
    roots = entry.get("roots", ())
    if isinstance(roots, str) or not isinstance(roots, Sequence):
        raise RemoteConfigError(f"[remote.principals.{subject[:64]}].roots must be a list of directories")
    budget_table = entry.get("budgets_max")
    budget: Budget | None = None
    if budget_table is not None:
        if not isinstance(budget_table, Mapping):
            raise RemoteConfigError(f"[remote.principals.{subject[:64]}].budgets_max must be a table")
        try:
            budget = Budget.model_validate(dict(budget_table))
        except ValidationError:
            raise RemoteConfigError(f"[remote.principals.{subject[:64]}].budgets_max is not a valid budget") from None
    return PrincipalConfig(
        subject=subject,
        roots=tuple(str(root) for root in roots),
        budgets_max=budget,
        max_concurrency=entry.get("max_concurrency", 1),
    )


def check_startup(settings: RemoteSettings) -> None:
    """Re-check the refusal rules right before serving, including that TLS files exist.

    Raises :class:`RemoteConfigError` with an explanation; called by :func:`~.plugin.serve`.
    """
    if not isinstance(settings, RemoteSettings):
        raise RemoteConfigError("remote mode needs RemoteSettings")
    if not settings.bind_is_loopback and not settings.tls_enabled and not settings.trusted_proxy_tls:
        raise RemoteConfigError(f"refusing to start: non-loopback bind {settings.bind!r} without TLS")
    for key in ("tls_cert", "tls_key", "jwks_ca_file"):
        path = getattr(settings, key)
        if path is not None and not os.path.isfile(path):
            raise RemoteConfigError(f"refusing to start: [remote].{key} is not a readable file")
    if not settings.principals:
        raise RemoteConfigError("refusing to start: no [remote.principals] are configured, so no caller has authority")


def build_auth_settings(settings: RemoteSettings) -> AuthSettings:
    """The SDK ``AuthSettings`` for this resource server.

    ``resource_server_url`` is ``canonical_uri`` and ``validate_token_resource`` is always passed
    explicitly as ``True`` (never left at the SDK 2.x default, which warns and behaves as false).
    No ``required_scopes``: Boundary's scopes are per tool (:mod:`.scopes`).
    """
    # Validated from strings so the model's ``url_preserve_empty_path`` keeps a path-less issuer
    # exactly as configured (RFC 8414 issuer comparison is an exact string comparison).
    return AuthSettings.model_validate(
        {
            "issuer_url": settings.issuer,
            "resource_server_url": settings.canonical_uri,
            "required_scopes": None,
            "validate_token_resource": True,
        }
    )


def describe_auth_settings(auth: AuthSettings) -> dict[str, Any]:
    """The effective, secret-free ``AuthSettings`` fields recorded with every test report and at startup."""
    return {
        "issuer_url": str(auth.issuer_url),
        "resource_server_url": None if auth.resource_server_url is None else str(auth.resource_server_url),
        "validate_token_resource": auth.validate_token_resource,
        "required_scopes": auth.required_scopes,
    }


__all__ = [
    "ALLOWED_ALGORITHMS",
    "PrincipalConfig",
    "RemoteConfigError",
    "RemoteSettings",
    "build_auth_settings",
    "check_startup",
    "describe_auth_settings",
    "is_loopback_host",
    "parse_bind",
]

"""BM-16: optional remote mode (Streamable HTTP with OAuth 2.1 resource-server enforcement).

Boundary is an OAuth 2.1 *resource server* here, never an authorization server. A configured
authorization server issues access tokens for Boundary's canonical URI; Boundary publishes
Protected Resource Metadata (RFC 9728), verifies every token itself (signature, exact issuer,
``aud`` containing the canonical URI, ``exp``, ``nbf``), enforces per-tool scopes, binds every
request to the ``iss`` + ``sub`` principal, gives that principal only its server-configured roots
and quotas, never forwards tokens and refuses non-loopback binds without TLS.

Remote mode is a transport plugin (entry point ``ontral_boundary.transports`` / ``http``,
:mod:`.plugin`). Local stdio installs never import this package: nothing outside it imports it,
and this module deliberately imports none of its submodules, so even ``import
ontral_boundary.remote`` loads no HTTP server, JWT or TLS code.

Submodules: :mod:`.settings` (the ``[remote]`` table, startup refusal rules, the SDK
``AuthSettings``), :mod:`.prm` (metadata document and challenges), :mod:`.tokens`
(``BoundaryTokenVerifier``), :mod:`.scopes` (scope map and 403 challenges), :mod:`.principals`
(principals, per-principal roots, budgets and concurrency) and :mod:`.plugin` (the ASGI app and
``serve``).
"""

from __future__ import annotations

__all__: list[str] = []

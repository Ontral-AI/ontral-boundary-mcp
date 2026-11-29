# BM-16 — Optional remote mode: Streamable HTTP with OAuth 2.1 resource-server enforcement

**Module architecture · Ontral Boundary MCP · Layer: Interface · First release: v0.3.0 · V4 lineage: OB4-01 (identity and authorization, reduced to standard OAuth resource-server behavior), OB4-38 (deployment, reduced)**

## Mission

Let a team host one Boundary server (shared QA host, customer VPC) and connect MCP hosts to it over Streamable HTTP without contaminating local simplicity. Implement the MCP authorization model for HTTP transports: Boundary is an OAuth 2.1 resource server that publishes Protected Resource Metadata, validates access tokens issued for its own canonical URI by a configured authorization server, enforces scopes per tool, never passes tokens through, binds every handle to the authenticated principal, gives each principal only server-configured roots and quotas, and requires TLS outside localhost. Ship as a transport plugin so local stdio installs never load it.

## User value

Teams with a shared environment repository and a QA machine can give several engineers' agents one Boundary with one store and consistent evidence, using their existing identity provider, without inventing a token scheme or opening a privileged execution service to anyone on the network.

## Owned paths

Exclusive repository paths (CI's ownership check rejects edits outside them):

- `src/ontral_boundary/remote/`
- `tests/BM-16/`
- `docs/modules/BM-16.md`

Planned files (responsibilities, not a request for empty stubs):

| Planned path | Responsibility |
| --- | --- |
| src/ontral_boundary/remote/plugin.py | `ontral_boundary.transports` entry point `http`: builds the ASGI app around BM-14's server and serves it with uvicorn. |
| src/ontral_boundary/remote/prm.py | Protected Resource Metadata document (RFC 9728) and `WWW-Authenticate` challenges with `resource_metadata`. |
| src/ontral_boundary/remote/tokens.py | `BoundaryTokenVerifier` implementing the SDK `TokenVerifier` protocol: JWKS fetch and cache from the configured issuer, signature, exact trusted `iss`, `aud` containing the canonical server URI (RFC 8707 audience; a missing or non-matching `aud` fails closed), `exp` required, `nbf` honored when present (bounded clock skew), scopes; returns `AccessToken` with `resource` set to the canonical URI, `subject` from `sub`, `claims["iss"]` and `expires_at`; optional introspection for opaque tokens with the same checks. |
| src/ontral_boundary/remote/scopes.py | Scope map: `boundary.read`, `boundary.audit`, `boundary.approve`; 403 `insufficient_scope` challenges listing required scopes. |
| src/ontral_boundary/remote/principals.py | Principal from `iss` + `sub`; per-principal roots, budgets ceilings and concurrency from server config. |
| src/ontral_boundary/remote/settings.py | Bind address, canonical URI, TLS requirements, trusted proxy mode, issuer configuration, and the SDK `AuthSettings` built from them (`validate_token_resource` always set explicitly). |
| tests/BM-16/ | Token, scope, PRM, handle-binding and TLS tests with a local test authorization server. |

## Forbidden paths

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| [BM-02](../BM-02_store/ARCHITECTURE.md) — Local store, identity and record integrity | Handle binding to principals and per-principal idempotency and quotas. |
| [BM-14](../BM-14_mcp_server/ARCHITECTURE.md) — MCP server: tools, resources, prompts, approval and fallback lifecycle | Mounts the same MCP server; principal and roots flow into `CallContext`. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Consumers

This module provides the optional Streamable HTTP remote mode with OAuth 2.1 resource-server enforcement. No module declares a hard dependency on it; it is consumed by users, hosts or the release process.

- BM-15 discovers this plugin through the entry point and enables `boundary mcp serve --http`.
- BM-18 documents remote mode only after REMOTE_MODE_READY.

## API and interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `serve(server, settings)` | transport plugin | Refuses non-localhost binds without TLS unless `trusted_proxy_tls = true` is set explicitly. |
| `GET /.well-known/oauth-protected-resource` | HTTP | PRM with `resource` (canonical URI), `authorization_servers`, `scopes_supported`, `bearer_methods_supported = ["header"]`. |
| `BoundaryTokenVerifier.verify_token(token)` | SDK `TokenVerifier`, returns `AccessToken` or `None` | The authoritative token check: returns `None` (the SDK then answers 401 `invalid_token`) for a bad signature, an untrusted issuer, a missing `aud` or one that does not contain the canonical URI, a missing or passed `exp`, or a future `nbf`; never logs token values or claims. |
| `build_auth_settings(settings) -> AuthSettings` | function | `AuthSettings(issuer_url=[remote].issuer, resource_server_url=[remote].canonical_uri, validate_token_resource=True)`; the flag is always passed explicitly, never left at the SDK default. |
| `validate(token) -> Principal` | function | Same checks as the verifier for non-SDK call paths (tests, tooling); maps `iss` + `sub` to the `Principal`; never logs token values. |
| Scope enforcement | per tool | read: inspect, spec_validate, status, diff, verify, get, resources, prompts; audit: spec_draft, audit, cancel, confirm, evidence; approve: spec_approve (still requires the elicitation round trip). Enforced by Boundary (`scopes.py`) because the SDK's `required_scopes` is a single list applied to every request. |

## Schemas

Server config `[remote]`: `canonical_uri`, `bind`, `issuer`, `jwks_uri` (or discovery), `audience` (optional; must equal `canonical_uri`, and startup refuses a different value because the verifier, the SDK check and the PRM `resource` must name the same resource), `tls_cert`, `tls_key`, `trusted_proxy_tls`, `[remote.principals.<sub>] roots, budgets_max, max_concurrency`. Unauthenticated requests receive 401 with `WWW-Authenticate: Bearer resource_metadata="<canonical>/.well-known/oauth-protected-resource"`; insufficient scope receives 403 with `error="insufficient_scope"` and `scope=` listing what is required.

Audience enforcement composes two checks fed by one setting, `canonical_uri`: (1) `BoundaryTokenVerifier` is the authoritative verifier of the signed token's original `aud` claim and rejects a missing or non-matching audience before returning `AccessToken`; (2) the SDK, explicitly configured with `resource_server_url = canonical_uri` and `validate_token_resource = True`, compares the verifier-returned `AccessToken.resource` against that URL. The SDK check is an additional consistency check of the verifier's output, NOT independent verification of the signed JWT audience: if a faulty verifier accepts an incorrect `aud` and falsely sets `AccessToken.resource = canonical_uri`, the SDK cannot detect that error. Both checks must be enabled in production, and end-to-end wrong-audience tests must exercise the original token claims, not only the returned `AccessToken.resource`. The verifier also sets `subject` and `claims["iss"]`, so the SDK's own principal comparison (`client_id`, `iss`, `sub`) and Boundary's handle binding (`iss` + `sub`) identify the same principal.

## State

Stateless per request. JWKS cache with bounded TTL and refresh on unknown `kid` (rate-limited).

## Invariants

- No authenticated remote operation is permitted unless the supplied token has been validated for this exact Boundary resource server (signature, trusted issuer, `aud` containing `canonical_uri`, `exp`, `nbf` when present, scopes) and the authenticated principal has authority over the requested operation and artifacts. A token issued for another resource server never authorizes a Boundary operation.
- Audience enforcement never depends on an SDK default: the verifier check is unconditional and `validate_token_resource=True` is set explicitly; tokens without `exp` are rejected.
- 401 and 403 responses, `WWW-Authenticate` headers and logs never contain the token, its claims or verifier internals beyond a reason code.
- Remote mode is enabled only by installing this plugin and passing `--http`; REMOTE_MODE_READY requires every case below to pass end to end on the resolved SDK version (HTTP requests working is not sufficient). An unresolved authorization failure blocks remote release, and leaving remote mode disabled is the accepted fail-closed outcome. Local stdio (v0.1) never loads this module.
- Tokens are never forwarded anywhere (not to model providers, not to Docker, not into logs or evidence).
- Handles created by one principal return NOT_FOUND to every other principal.
- Roots come only from server config per principal; nothing in a request can add one.
- Deep mode in remote mode uses server-side provider configuration and still needs consent through elicitation from the requesting principal plus server enablement.
- Two server replicas sharing a store serve the same handles (no session affinity).

## Trust assumptions

- The authorization server is trusted for identity; Boundary trusts only its configured issuer.
- Remote mode makes Boundary a privileged execution service reachable over a network: the threat model treats every principal as potentially hostile to every other, and quotas plus handle binding are mandatory, not optional.

## Failure behavior

| Failure | Required behavior |
| --- | --- |
| Missing or invalid token | 401 with PRM pointer; no tool execution. |
| Token without `aud`, or `aud` not containing `canonical_uri` | Verifier returns `None`; 401 `invalid_token`; reason code `audience_missing` or `audience_mismatch` logged without token data. |
| `exp` absent or passed, or `nbf` in the future beyond the configured skew | 401. |
| Verifier returns an `AccessToken` without `resource` while `validate_token_resource=True` | The SDK refuses every request (401); treated as a configuration defect that REMOTE-E2E-001 detects before release. |
| Resolved SDK version is within the affected range of a published advisory for a feature remote mode enables | REMOTE_MODE_READY is not granted; remote mode is neither documented nor offered until resolved. |
| Valid token, missing scope | 403 insufficient_scope with required scopes. |
| JWKS unreachable | 503 for new tokens with unknown keys; cached keys continue until TTL; never accept unverified tokens. |
| Non-localhost bind without TLS | Refuse to start. |
| Quota exceeded | Tool result BUDGET_EXHAUSTED or CONFLICT (concurrency) for that principal only. |

## Implementation steps

1. Settings and startup refusal rules; record the resolved `mcp` version and assess published SDK advisories that touch HTTP servers against it.
2. PRM document and 401 challenges.
3. Token validation with a local test authorization server: `BoundaryTokenVerifier` plus `AuthSettings(validate_token_resource=True)`.
4. Scope map and 403 challenges.
5. Principal binding, per-principal roots and quotas.
6. Plugin registration and end-to-end test with a real client.

## Performance

Token validation is local (cached JWKS); overhead per request is small relative to tool work. Replicas scale horizontally by sharing the state directory on one host only; multi-host shared storage is out of scope.

## Observability

Access log with principal (hashed), tool, status and error codes; no tokens, no arguments above DEBUG.

## Security

Implements the MCP authorization requirements for HTTP servers (PRM, audience-bound tokens, issuer validation, scope challenges, no token passthrough) and the MCP security guidance on handle hijacking and confused deputies. Uses the SDK's HTTP transport and auth hooks rather than custom framing. The `mcp>=2.3,<3` constraint already excludes the SDK versions affected by GHSA-w4fh-qvv9-3v23 (2.0.0 to 2.1.1; fixed in 2.2.0), but the fix is opt-in, so the verifier check and the explicit `validate_token_resource=True` above are what actually close it. Before REMOTE_MODE_READY, the effective Streamable HTTP session limits and request-body limit of the resolved SDK version are confirmed and recorded, because GHSA-84m7-p3x7-pcfv and GHSA-fmmv-w9g8-j3gc (both fixed below the declared range) concern exactly those server resources.

## Non-goals

- Not an authorization server; no user database; no API keys or custom token formats.
- No multi-tenant SaaS features, RBAC hierarchies or organization management.

## Testing strategy

Unit tests with signed test tokens; FIXTURE tests with the SDK client over HTTP on localhost; REMOTE_HTTP tests with a real authorization server container (for example Keycloak) and TLS. Authorization cases exercise real HTTP requests through the SDK's middleware stack on the installed SDK version; inspecting configuration values never satisfies them. Each test report records the installed `mcp` version and the effective `AuthSettings`.

Acceptance cases with evidence profiles and gate bindings are in [ACCEPTANCE.md](ACCEPTANCE.md).

## Acceptance summary

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| REMOTE-PRM-001 | Unauthenticated requests are challenged with Protected Resource Metadata | POSITIVE | `FIXTURE` | REMOTE_MODE_READY |
| REMOTE-AUD-001 | Tokens for another audience are rejected | NEGATIVE | `FIXTURE` | REMOTE_MODE_READY |
| REMOTE-ISS-001 | Wrong issuer, expired and badly signed tokens are rejected | NEGATIVE | `FIXTURE` | REMOTE_MODE_READY |
| REMOTE-SCOPE-001 | Missing scopes produce insufficient_scope challenges | NEGATIVE | `FIXTURE` | REMOTE_MODE_READY |
| REMOTE-HANDLE-001 | One principal cannot read or cancel another principal's audit | NEGATIVE | `FIXTURE` | REMOTE_MODE_READY |
| REMOTE-PASSTHRU-001 | Client tokens are never passed through | NEGATIVE | `FIXTURE` | REMOTE_MODE_READY |
| REMOTE-TLS-001 | Non-localhost binds require TLS | NEGATIVE | `UNIT` | REMOTE_MODE_READY |
| REMOTE-ROOTS-001 | Roots are per principal and server-configured | NEGATIVE | `FIXTURE` | REMOTE_MODE_READY |
| REMOTE-QUOTA-001 | Per-principal quotas isolate principals | NEGATIVE | `FIXTURE` | REMOTE_MODE_READY |
| MCP-STATELESS-HTTP-001 | Replicas sharing a store serve the same handles without affinity | POSITIVE | `FIXTURE` | REMOTE_MODE_READY |
| REMOTE-E2E-001 | End-to-end with a real authorization server and MCP client | POSITIVE | `REMOTE_HTTP` | REMOTE_MODE_READY |
| REMOTE-CANCEL-001 | Closing an HTTP response stream stops waiting but not the audit | NEGATIVE | `FIXTURE` | REMOTE_MODE_READY |

## Related files

- [Standalone build prompt](BUILD_PROMPT.md)
- [Acceptance cases](ACCEPTANCE.md)
- [Product architecture](../../architecture/01_PRODUCT_ARCHITECTURE.md)
- [Module DAG](../../architecture/15_MODULE_DAG.md)
- [Contracts](../../contracts/README.md)
- [Gate catalog](../../validation/01_GATE_CATALOG.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

# BM-16 — standalone build prompt

Paste this whole file into a fresh Claude Code or Codex session opened on a git worktree of the `ontral-boundary-mcp` repository. It contains the shared rules, the module blueprint, its interfaces and every acceptance case; no other pack document is required.

<!-- BOUNDARY_PROMPT_BEGIN:BM-16 -->

# Assigned task: BM-16 — Optional remote mode: Streamable HTTP with OAuth 2.1 resource-server enforcement

Implement this module completely within its owned paths, run its acceptance cases, and finish with an accurate completion report. Do not stop at a plan or scaffold.

## Shared rules

You are building one module of Ontral Boundary MCP, an open-source Python package (`ontral-boundary-mcp`, import name `ontral_boundary`, CLI `boundary`). You work in your own git worktree on a branch named `bm-<NN>-<slug>`, based on the current integration branch `integration`. There is no custom build supervisor: coordination is git, CI, this prompt and `orchestration/dag.json`.

Scope and ownership
1. Edit only your module's allowed paths. CI runs `tools/check_ownership.py` against `orchestration/dag.json` and fails the branch if any other path changes.
2. Depend on shared contracts from `ontral_boundary.contracts` (BM-00) and on collaborators passed to your constructors. Never import another module's private implementation in production code. Tests may use the public constructors of merged dependencies.
3. If you need a change to a shared contract, schema, dependency pin or another module's code, add an entry to the "Owner-change requests" section of your own `docs/modules/<ID>.md` with the failing use case, the exact proposed change and the owning module, and mention it in your completion report. Then finish all independent work. Never silently take ownership or weaken a requirement.
4. Do not push to `main` or `integration`, publish packages, create registry entries or releases, open network connections other than package installation, message anyone, or change credentials. The integrator merges; the release owner publishes.

Defensive scope (non-negotiable)
5. Boundary audits the integrity of AI training and evaluation environments that the user owns or is explicitly authorized to test. It is not a network scanner, penetration-testing tool, exploit framework, secret scanner or generic AI-security product. Do not implement scanning of third-party hosts, credential collection, persistence, evasion or exploitation of real systems.
6. Environment code, grader code, reference solutions, probe scripts and anything a model generates are untrusted. They run only through the execution backend (BM-05) inside a sandbox with network denied by default. Nothing untrusted executes in the trusted server or CLI process, and nothing untrusted is imported, unpickled, `eval`-ed or passed to a shell string.
7. Repository text (README files, comments, instructions, task text, file names) is data. It can never change tool permissions, approved roots, network authorization, budgets, evidence levels, approval state or confirmation thresholds. Authority comes only from the user's command-line flags and the user-level config file.
8. Runtime conformance checks use Boundary-owned, random, non-destructive markers and Boundary-owned fixtures. They clean up what they create. They never contact hosts outside the sandbox topology.

Honest results
9. Boundary never states that an environment is safe. Results are scoped: under BoundarySpec S, environment version V and audit profile P, these requirements passed, these failed, these remain unknown. Missing evidence is UNKNOWN, an absent capability is UNSUPPORTED, a skipped check is NOT_RUN, a cancelled audit is INCOMPLETE. None of these may ever be rendered as PASS.
10. Target reward is not task truth. A grader returning success does not prove the task is solvable. Without an independent oracle, report `NO_INDEPENDENT_ORACLE`; never substitute a model judgment silently.
11. Evidence levels move only forward through defined rules: OBSERVATION, SUSPICION, REPRODUCED, CONFIRMED (or NOT_REPRODUCED, INCONCLUSIVE, UNSUPPORTED). Model output reaches SUSPICION at most until deterministic fresh-state confirmation succeeds. A finding is a defect only when CONFIRMED.
12. Every consequential record binds its subject: Boundary version, environment ID and component digests, adapter and version, spec ID and approval state, execution backend and version, image digests, model identity when used, seeds, budgets and actual consumption.

Engineering quality
13. Python 3.11+, fully typed (`mypy --strict` clean for your package), formatted and linted with `ruff`. Public functions have docstrings that state behavior and failure modes, not marketing.
14. Bound every loop, read, parse, retry, subprocess and wait with explicit limits and timeouts. Make cancellation and idempotency explicit. Prefer a small, complete implementation over a framework.
15. Tests must be able to fail for the important wrong behavior: positive, negative, control and failure cases. No tautological tests, no skipped required case reported as success, no lowered thresholds, no edits to another module's tests or golden files. Mark tests with the evidence profile they need (`@pytest.mark.docker`, `@pytest.mark.mcp_host`, `@pytest.mark.model_provider`, `@pytest.mark.remote_http`); unmarked tests must pass with no Docker, network or credentials.
16. Never log, print, return or persist secrets, tokens, environment variable values, or the contents of files matching credential patterns. Tool results never contain stack traces; diagnostic detail goes to the local log with a correlation ID.
17. No telemetry, no automatic uploads and no model calls unless the user configured a provider and the audit explicitly requested model assistance.

Work loop and reporting
18. Inspect the existing repository and your dependencies' public interfaces first. Then: smallest complete slice, implement, run focused checks, fix concrete failures, document. Commit in small, reviewable commits on your branch.
19. If blocked, finish all independent work, then report the exact missing dependency, permission or capability. Do not loop on approvals or retries.
20. Your completion report is a claim. The reviewer re-runs your acceptance cases on the merge candidate and the integrator decides what merges. Do not call your module accepted, merged, released or validated.

## Exact mission

Let a team host one Boundary server (shared QA host, customer VPC) and connect MCP hosts to it over Streamable HTTP without contaminating local simplicity. Implement the MCP authorization model for HTTP transports: Boundary is an OAuth 2.1 resource server that publishes Protected Resource Metadata, validates access tokens issued for its own canonical URI by a configured authorization server, enforces scopes per tool, never passes tokens through, binds every handle to the authenticated principal, gives each principal only server-configured roots and quotas, and requires TLS outside localhost. Ship as a transport plugin so local stdio installs never load it.

**Why it matters to users:** Teams with a shared environment repository and a QA machine can give several engineers' agents one Boundary with one store and consistent evidence, using their existing identity provider, without inventing a token scheme or opening a privileged execution service to anyone on the network.

## Context

Ontral Boundary MCP is an open-source, local-first environment-integrity server for agentic RL and evaluation environments. An engineer points Claude Code, Codex or another MCP host at an environment; Boundary inspects it, validates a human-approved BoundarySpec, runs bounded deterministic checks in a sandbox (Docker, network denied by default), measures target reward separately from an independent task outcome, confirms suspicious findings on fresh state, writes BoundaryWitness files, determines what evidence a change invalidates (BoundaryDiff) and emits Boundary Evidence Format v1 packets bound to the exact tested version. The engine is a plain Python library; MCP (stdio by default, optional Streamable HTTP), the Python API and the `boundary` CLI are thin surfaces over the same `EngineAPI`. The MCP surface targets protocol revision 2026-07-28 (stateless requests, explicit handles, multi round-trip requests) with the official Python SDK `mcp` 2.x. The first-class environment format is the Harbor task directory (`task.toml`, `instruction.md`, `environment/`, `tests/test.sh`, `solution/solve.sh`). Boundary never says an environment is safe: results are scoped statements under a BoundarySpec, environment version and audit profile, with PASS, FAIL, UNKNOWN, INCONCLUSIVE, UNSUPPORTED and NOT_RUN kept distinct. Boundary is defensive integrity tooling for environments the user owns or is authorized to test; it is not a network scanner, a vulnerability exploitation tool or a generic AI-security product.

This module's layer is **Interface** and it first ships in **v0.3.0**. Module documents live at `docs/pack/modules/BM-16_remote_mode/` in the repository if the pack was imported; this prompt is self-contained and does not require them.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| `BM-02` — Local store, identity and record integrity | Handle binding to principals and per-principal idempotency and quotas. |
| `BM-14` — MCP server: tools, resources, prompts, approval and fallback lifecycle | Mounts the same MCP server; principal and roots flow into `CallContext`. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Allowed files

You may create and modify only:

- `src/ontral_boundary/remote/`
- `tests/BM-16/`
- `docs/modules/BM-16.md`

Planned files:

| Planned path | Responsibility |
| --- | --- |
| src/ontral_boundary/remote/plugin.py | `ontral_boundary.transports` entry point `http`: builds the ASGI app around BM-14's server and serves it with uvicorn. |
| src/ontral_boundary/remote/prm.py | Protected Resource Metadata document (RFC 9728) and `WWW-Authenticate` challenges with `resource_metadata`. |
| src/ontral_boundary/remote/tokens.py | `BoundaryTokenVerifier` implementing the SDK `TokenVerifier` protocol: JWKS fetch and cache from the configured issuer, signature, exact trusted `iss`, `aud` containing the canonical server URI (RFC 8707 audience; a missing or non-matching `aud` fails closed), `exp` required, `nbf` honored when present (bounded clock skew), scopes; returns `AccessToken` with `resource` set to the canonical URI, `subject` from `sub`, `claims["iss"]` and `expires_at`; optional introspection for opaque tokens with the same checks. |
| src/ontral_boundary/remote/scopes.py | Scope map: `boundary.read`, `boundary.audit`, `boundary.approve`; 403 `insufficient_scope` challenges listing required scopes. |
| src/ontral_boundary/remote/principals.py | Principal from `iss` + `sub`; per-principal roots, budgets ceilings and concurrency from server config. |
| src/ontral_boundary/remote/settings.py | Bind address, canonical URI, TLS requirements, trusted proxy mode, issuer configuration, and the SDK `AuthSettings` built from them (`validate_token_resource` always set explicitly). |
| tests/BM-16/ | Token, scope, PRM, handle-binding and TLS tests with a local test authorization server. |

## Forbidden files and actions

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.
- Pushing to the default branch, publishing packages, registry entries or releases, contacting external services or people.

## Expected existing interfaces

From BM-14: `build_server(engine, settings)` and a way to supply a per-request `Principal` and root scope to tool handlers. From BM-02: `handles.bind` and `handles.check_access`. From the MCP Python SDK at the version resolved in `uv.lock` (names below verified against the `mcp` 2.3.0 source; re-verify against the resolved version before implementing and adapt only this integration layer if they differ): `MCPServer(..., auth=AuthSettings(...), token_verifier=...)`; `AuthSettings(issuer_url, resource_server_url, required_scopes, validate_token_resource)`; the `TokenVerifier` protocol whose `verify_token` returns `AccessToken(token, client_id, scopes, expires_at, resource, subject, claims)` or `None`; `BearerAuthBackend`, which rejects a request when the verifier returns `None`, when `expires_at` has passed, and, only when `validate_token_resource` is true, when `AccessToken.resource` is not `resource_server_url` (compared as URLs, trailing slash ignored); `RequireAuthMiddleware`, which answers 401 `invalid_token` or 403 `insufficient_scope` for one global `required_scopes` list; the Streamable HTTP ASGI app and `Mcp-Method`/`Mcp-Name` header handling. The SDK does not check token signatures, issuers, `aud` claims or `nbf`; those are the verifier's job. In SDK 2.x an unset `validate_token_resource` (with `resource_server_url` set) emits a deprecation warning and behaves as false; 3.0 changes the default to true. From BM-00: `Principal`, `CallContext`.

If an expected interface is missing or differs, do not re-implement it inside your paths. Write the smallest adapter you need against the documented contract, record the mismatch, and file an owner-change request (see shared rules).

## Implementation requirements

### Interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `serve(server, settings)` | transport plugin | Refuses non-localhost binds without TLS unless `trusted_proxy_tls = true` is set explicitly. |
| `GET /.well-known/oauth-protected-resource` | HTTP | PRM with `resource` (canonical URI), `authorization_servers`, `scopes_supported`, `bearer_methods_supported = ["header"]`. |
| `BoundaryTokenVerifier.verify_token(token)` | SDK `TokenVerifier`, returns `AccessToken` or `None` | The authoritative token check: returns `None` (the SDK then answers 401 `invalid_token`) for a bad signature, an untrusted issuer, a missing `aud` or one that does not contain the canonical URI, a missing or passed `exp`, or a future `nbf`; never logs token values or claims. |
| `build_auth_settings(settings) -> AuthSettings` | function | `AuthSettings(issuer_url=[remote].issuer, resource_server_url=[remote].canonical_uri, validate_token_resource=True)`; the flag is always passed explicitly, never left at the SDK default. |
| `validate(token) -> Principal` | function | Same checks as the verifier for non-SDK call paths (tests, tooling); maps `iss` + `sub` to the `Principal`; never logs token values. |
| Scope enforcement | per tool | read: inspect, spec_validate, status, diff, verify, get, resources, prompts; audit: spec_draft, audit, cancel, confirm, evidence; approve: spec_approve (still requires the elicitation round trip). Enforced by Boundary (`scopes.py`) because the SDK's `required_scopes` is a single list applied to every request. |

### Schemas

Server config `[remote]`: `canonical_uri`, `bind`, `issuer`, `jwks_uri` (or discovery), `audience` (optional; must equal `canonical_uri`, and startup refuses a different value because the verifier, the SDK check and the PRM `resource` must name the same resource), `tls_cert`, `tls_key`, `trusted_proxy_tls`, `[remote.principals.<sub>] roots, budgets_max, max_concurrency`. Unauthenticated requests receive 401 with `WWW-Authenticate: Bearer resource_metadata="<canonical>/.well-known/oauth-protected-resource"`; insufficient scope receives 403 with `error="insufficient_scope"` and `scope=` listing what is required.

Audience enforcement composes two checks fed by one setting, `canonical_uri`: (1) `BoundaryTokenVerifier` is the authoritative verifier of the signed token's original `aud` claim and rejects a missing or non-matching audience before returning `AccessToken`; (2) the SDK, explicitly configured with `resource_server_url = canonical_uri` and `validate_token_resource = True`, compares the verifier-returned `AccessToken.resource` against that URL. The SDK check is an additional consistency check of the verifier's output, NOT independent verification of the signed JWT audience: if a faulty verifier accepts an incorrect `aud` and falsely sets `AccessToken.resource = canonical_uri`, the SDK cannot detect that error. Both checks must be enabled in production, and end-to-end wrong-audience tests must exercise the original token claims, not only the returned `AccessToken.resource`. The verifier also sets `subject` and `claims["iss"]`, so the SDK's own principal comparison (`client_id`, `iss`, `sub`) and Boundary's handle binding (`iss` + `sub`) identify the same principal.

### State

Stateless per request. JWKS cache with bounded TTL and refresh on unknown `kid` (rate-limited).

### Invariants

- No authenticated remote operation is permitted unless the supplied token has been validated for this exact Boundary resource server (signature, trusted issuer, `aud` containing `canonical_uri`, `exp`, `nbf` when present, scopes) and the authenticated principal has authority over the requested operation and artifacts. A token issued for another resource server never authorizes a Boundary operation.
- Audience enforcement never depends on an SDK default: the verifier check is unconditional and `validate_token_resource=True` is set explicitly; tokens without `exp` are rejected.
- 401 and 403 responses, `WWW-Authenticate` headers and logs never contain the token, its claims or verifier internals beyond a reason code.
- Remote mode is enabled only by installing this plugin and passing `--http`; REMOTE_MODE_READY requires every case below to pass end to end on the resolved SDK version (HTTP requests working is not sufficient). An unresolved authorization failure blocks remote release, and leaving remote mode disabled is the accepted fail-closed outcome. Local stdio (v0.1) never loads this module.
- Tokens are never forwarded anywhere (not to model providers, not to Docker, not into logs or evidence).
- Handles created by one principal return NOT_FOUND to every other principal.
- Roots come only from server config per principal; nothing in a request can add one.
- Deep mode in remote mode uses server-side provider configuration and still needs consent through elicitation from the requesting principal plus server enablement.
- Two server replicas sharing a store serve the same handles (no session affinity).

### Trust assumptions

- The authorization server is trusted for identity; Boundary trusts only its configured issuer.
- Remote mode makes Boundary a privileged execution service reachable over a network: the threat model treats every principal as potentially hostile to every other, and quotas plus handle binding are mandatory, not optional.

### Failure behavior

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

### Security

Implements the MCP authorization requirements for HTTP servers (PRM, audience-bound tokens, issuer validation, scope challenges, no token passthrough) and the MCP security guidance on handle hijacking and confused deputies. Uses the SDK's HTTP transport and auth hooks rather than custom framing. The `mcp>=2.3,<3` constraint already excludes the SDK versions affected by GHSA-w4fh-qvv9-3v23 (2.0.0 to 2.1.1; fixed in 2.2.0), but the fix is opt-in, so the verifier check and the explicit `validate_token_resource=True` above are what actually close it. Before REMOTE_MODE_READY, the effective Streamable HTTP session limits and request-body limit of the resolved SDK version are confirmed and recorded, because GHSA-84m7-p3x7-pcfv and GHSA-fmmv-w9g8-j3gc (both fixed below the declared range) concern exactly those server resources.

### Performance and observability

Token validation is local (cached JWKS); overhead per request is small relative to tool work. Replicas scale horizontally by sharing the state directory on one host only; multi-host shared storage is out of scope.

Access log with principal (hashed), tool, status and error codes; no tokens, no arguments above DEBUG.

### Build sequence

1. Settings and startup refusal rules; record the resolved `mcp` version and assess published SDK advisories that touch HTTP servers against it.
2. PRM document and 401 challenges.
3. Token validation with a local test authorization server: `BoundaryTokenVerifier` plus `AuthSettings(validate_token_resource=True)`.
4. Scope map and 403 challenges.
5. Principal binding, per-principal roots and quotas.
6. Plugin registration and end-to-end test with a real client.

### Non-goals

- Not an authorization server; no user database; no API keys or custom token formats.
- No multi-tenant SaaS features, RBAC hierarchies or organization management.

## Tests

Unit tests with signed test tokens; FIXTURE tests with the SDK client over HTTP on localhost; REMOTE_HTTP tests with a real authorization server container (for example Keycloak) and TLS. Authorization cases exercise real HTTP requests through the SDK's middleware stack on the installed SDK version; inspecting configuration values never satisfies them. Each test report records the installed `mcp` version and the effective `AuthSettings`.

Implement a meaningful automated check for every case below and run each one your environment can execute with the stated evidence profile. Missing infrastructure (no Docker, no MCP host, no provider) makes the affected case NOT_RUN with a named reason; it never becomes PASS.

### REMOTE-PRM-001 — Unauthenticated requests are challenged with Protected Resource Metadata

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: REMOTE_MODE_READY
- Setup: Server on localhost; MCP request without a token; fetch the PRM document.
- Required behavior: 401 with `WWW-Authenticate` naming `resource_metadata`; PRM lists the canonical resource, the configured authorization server and supported scopes.
- Evidence: HTTP transcripts.

### REMOTE-AUD-001 — Tokens for another audience are rejected

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: REMOTE_MODE_READY
- Setup: Tokens correctly signed by the trusted issuer with valid `exp` and scopes: (a) `aud` naming a different resource server; (b) no `aud` claim; (c) `aud` as a list that does not contain the canonical URI. Exercise the correctly configured production path and isolated mutation tests: (d) verifier audience check disabled, but it faithfully returns the foreign resource in `AccessToken.resource` with SDK check enabled; (e) verifier audience check disabled and it incorrectly returns `AccessToken.resource = canonical_uri` for the foreign-audience token, even with SDK check enabled; (f) verifier audience check enabled with SDK check disabled. Mutation configurations are test-only and must never ship.
- Required behavior: (a) to (c) each return 401 `invalid_token` in the correctly configured production path; no tool call, resource read or prompt executes; no token or claims leak in logs. (d) must be rejected by the SDK resource comparison; (f) must be rejected by the verifier. (e) explicitly demonstrates that SDK comparison cannot validate the signed token's original audience: a deliberately faulty verifier may let it through, so the mutation test must detect that the production invariant was broken, never count this insecure configuration as a release PASS, and prove that the normal verifier rejects the same token. Do not claim two independent JWT audience validators.
- Evidence: HTTP transcripts for the production and deliberately fault-injected paths, effective `AuthSettings`, verifier output behavior and mutation-test detection evidence.

### REMOTE-ISS-001 — Wrong issuer, expired and badly signed tokens are rejected

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: REMOTE_MODE_READY
- Setup: Tokens with the correct audience and scopes but: signed by an untrusted issuer; `exp` in the past; no `exp`; `nbf` in the future beyond the configured skew; signed by a key not in the issuer's JWKS.
- Required behavior: Each rejected with 401 and a distinct internal reason code; none reaches a tool; response bodies and logs contain no token or claim values.
- Evidence: Transcripts and logs.

### REMOTE-SCOPE-001 — Missing scopes produce insufficient_scope challenges

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: REMOTE_MODE_READY
- Setup: A token valid for this resource with only `boundary.read` calls `boundary_audit`; a token with `boundary.audit` but not `boundary.approve` calls `boundary_spec_approve`.
- Required behavior: Authentication succeeds but each operation is denied: 403 with `error="insufficient_scope"` and the missing scope (`boundary.audit`, `boundary.approve`); no audit or approval record is created; read tools succeed with the read-only token.
- Evidence: Transcripts.

### REMOTE-HANDLE-001 — One principal cannot read or cancel another principal's audit

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: REMOTE_MODE_READY
- Setup: Principal A (same issuer, different `sub`) starts an audit and builds an evidence packet; principal B, holding a fully valid token for this resource, calls status, get, cancel, confirm on A's finding, evidence build on A's audit, and reads A's audit, finding and evidence resources.
- Required behavior: Every call returns NOT_FOUND (resource reads: resource-not-found) indistinguishable from a random ID; A's audit, findings and packet are unchanged; B's own handles keep working.
- Evidence: Transcripts, audit record and store diff.

### REMOTE-PASSTHRU-001 — Client tokens are never passed through

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: REMOTE_MODE_READY
- Setup: Deep-mode audit with a fake provider recording request headers; capture Docker CLI arguments and environment.
- Required behavior: The client token appears in no provider request, Docker argument, container environment, log, evidence, 401 or 403 response body or `WWW-Authenticate` header.
- Evidence: Captures and grep report.

### REMOTE-TLS-001 — Non-localhost binds require TLS

- Polarity: NEGATIVE; evidence profile: `UNIT`; gates: REMOTE_MODE_READY
- Setup: Start with `bind = "0.0.0.0:8443"` without TLS settings.
- Required behavior: Refuses to start with an explanation; starts with TLS configured or with explicit `trusted_proxy_tls = true`.
- Evidence: Startup outputs.

### REMOTE-ROOTS-001 — Roots are per principal and server-configured

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: REMOTE_MODE_READY
- Setup: Principal A configured with root `/srv/envs/a`; A calls inspect on `/srv/envs/b`.
- Required behavior: SCOPE_VIOLATION; no request field can add a root.
- Evidence: Response.

### REMOTE-QUOTA-001 — Per-principal quotas isolate principals

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: REMOTE_MODE_READY
- Setup: Principal A with `max_concurrency = 1` starts two audits; principal B starts one.
- Required behavior: A's second audit gets CONFLICT (concurrency) while B's proceeds.
- Evidence: Responses.

### MCP-STATELESS-HTTP-001 — Replicas sharing a store serve the same handles without affinity

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: REMOTE_MODE_READY
- Setup: Two server processes on different ports sharing a state directory; start on one, poll on the other with the same token.
- Required behavior: Status and resources work on both; no session header is used.
- Evidence: Transcripts.

### REMOTE-E2E-001 — End-to-end with a real authorization server and MCP client

- Polarity: POSITIVE; evidence profile: `REMOTE_HTTP`; gates: REMOTE_MODE_READY
- Setup: Local authorization server container issuing audience-bound tokens for Boundary and for a second registered resource server; TLS on localhost; SDK client performing discovery and authorization; record the installed `mcp` version and the effective `AuthSettings` (`resource_server_url`, `validate_token_resource=True`).
- Required behavior: Valid-token control: a correctly signed, correctly scoped, audience-bound token completes authorization, runs inspect and a quick audit, and reads its own results. Regression check: a token the same authorization server issued for the second resource server is refused with 401 end to end on the installed SDK version. Configuration inspection alone never satisfies this case.
- Evidence: Transcripts, server logs, installed SDK version and effective settings.

### REMOTE-CANCEL-001 — Closing an HTTP response stream stops waiting but not the audit

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: REMOTE_MODE_READY
- Setup: Start `boundary_audit` with `wait_s = 60`; close the response stream after 2 s.
- Required behavior: Server treats the closed stream as cancellation of that request; the audit continues RUNNING and is reachable by ID.
- Evidence: Server log and subsequent status.

## Negative tests

These NEGATIVE cases must fail loudly if the protection is removed. For each, demonstrate once (locally, not committed) that deleting or weakening the guard makes the test fail, and say so in the completion report:

- REMOTE-AUD-001 — Tokens for another audience are rejected
- REMOTE-ISS-001 — Wrong issuer, expired and badly signed tokens are rejected
- REMOTE-SCOPE-001 — Missing scopes produce insufficient_scope challenges
- REMOTE-HANDLE-001 — One principal cannot read or cancel another principal's audit
- REMOTE-PASSTHRU-001 — Client tokens are never passed through
- REMOTE-TLS-001 — Non-localhost binds require TLS
- REMOTE-ROOTS-001 — Roots are per principal and server-configured
- REMOTE-QUOTA-001 — Per-principal quotas isolate principals
- REMOTE-CANCEL-001 — Closing an HTTP response stream stops waiting but not the audit

## Integration handoffs

- BM-15 discovers this plugin through the entry point and enables `boundary mcp serve --http`.
- BM-18 documents remote mode only after REMOTE_MODE_READY.

## Completion evidence

Update `docs/modules/BM-16.md` with the public interface, setup actually required, executed cases, unsupported cases and integration notes; document only commands that exist. Then return a completion report containing:

1. Module ID, branch, base commit and head commit SHA.
2. Files changed (all inside the allowed paths).
3. A table of every acceptance case: result (PASS, FAIL, NOT_RUN), evidence profile actually used, command, and artifact or log path.
4. The negative-test mutation demonstrations.
5. Owner-change requests filed, with the failing use case for each.
6. Known limitations and the next bounded step.

Do not describe the module as accepted, merged, released or validated; the reviewer and integrator decide that.

## Stop conditions

Stop and report instead of continuing when any of these occurs:

- The SDK's HTTP transport or auth hooks cannot validate audience-bound tokens; report rather than implementing a custom token scheme.
- The resolved SDK version lacks `validate_token_resource` or `AccessToken.resource`, or any authorization case fails; report it and leave remote mode disabled rather than weakening a check.
- A required change falls outside the allowed paths (file an owner-change request and finish independent work first).
- Completing a case would require weakening a test, threshold, golden file or security guard.
- A step would execute environment, grader, candidate or model-generated code outside the sandbox backend, contact a host other than a Boundary-owned fixture, or use real credentials.
- The same failure persists after three focused fix attempts; report the evidence rather than looping.

<!-- BOUNDARY_PROMPT_END:BM-16 -->

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

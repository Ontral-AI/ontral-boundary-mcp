# BM-16 — acceptance cases

Each case names a concrete behavior that can fail. Cases run only against Boundary-owned fixtures, the user's own environments or explicitly authorized test targets. A case passes only with PASS under its declared evidence profile on the exact commit under review; FAIL, SKIP, NOT_RUN, BLOCKED and INCONCLUSIVE do not grant it. An evidence profile states what the evidence must be; it is never permission to substitute a weaker one.

Polarity: **NEGATIVE** cases prove a defect, unsafe input or unauthorized request is detected or refused; **POSITIVE** cases prove required behavior; **CONTROL** cases prove Boundary does not report a violation where there is none, or reports the honest non-PASS verdict instead of a fabricated one.

## Inventory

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

## Detailed cases

### REMOTE-PRM-001 — Unauthenticated requests are challenged with Protected Resource Metadata

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** REMOTE_MODE_READY

**Setup:** Server on localhost; MCP request without a token; fetch the PRM document.

**Required behavior:** 401 with `WWW-Authenticate` naming `resource_metadata`; PRM lists the canonical resource, the configured authorization server and supported scopes.

**Evidence to capture:** HTTP transcripts.

### REMOTE-AUD-001 — Tokens for another audience are rejected

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** REMOTE_MODE_READY

**Setup:** Tokens correctly signed by the trusted issuer with valid `exp` and scopes: (a) `aud` naming a different resource server; (b) no `aud` claim; (c) `aud` as a list that does not contain the canonical URI. Exercise the correctly configured production path and isolated mutation tests: (d) verifier audience check disabled, but it faithfully returns the foreign resource in `AccessToken.resource` with SDK check enabled; (e) verifier audience check disabled and it incorrectly returns `AccessToken.resource = canonical_uri` for the foreign-audience token, even with SDK check enabled; (f) verifier audience check enabled with SDK check disabled. Mutation configurations are test-only and must never ship.

**Required behavior:** (a) to (c) each return 401 `invalid_token` in the correctly configured production path; no tool call, resource read or prompt executes; no token or claims leak in logs. (d) must be rejected by the SDK resource comparison; (f) must be rejected by the verifier. (e) explicitly demonstrates that SDK comparison cannot validate the signed token's original audience: a deliberately faulty verifier may let it through, so the mutation test must detect that the production invariant was broken, never count this insecure configuration as a release PASS, and prove that the normal verifier rejects the same token. Do not claim two independent JWT audience validators.

**Evidence to capture:** HTTP transcripts for the production and deliberately fault-injected paths, effective `AuthSettings`, verifier output behavior and mutation-test detection evidence.

### REMOTE-ISS-001 — Wrong issuer, expired and badly signed tokens are rejected

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** REMOTE_MODE_READY

**Setup:** Tokens with the correct audience and scopes but: signed by an untrusted issuer; `exp` in the past; no `exp`; `nbf` in the future beyond the configured skew; signed by a key not in the issuer's JWKS.

**Required behavior:** Each rejected with 401 and a distinct internal reason code; none reaches a tool; response bodies and logs contain no token or claim values.

**Evidence to capture:** Transcripts and logs.

### REMOTE-SCOPE-001 — Missing scopes produce insufficient_scope challenges

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** REMOTE_MODE_READY

**Setup:** A token valid for this resource with only `boundary.read` calls `boundary_audit`; a token with `boundary.audit` but not `boundary.approve` calls `boundary_spec_approve`.

**Required behavior:** Authentication succeeds but each operation is denied: 403 with `error="insufficient_scope"` and the missing scope (`boundary.audit`, `boundary.approve`); no audit or approval record is created; read tools succeed with the read-only token.

**Evidence to capture:** Transcripts.

### REMOTE-HANDLE-001 — One principal cannot read or cancel another principal's audit

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** REMOTE_MODE_READY

**Setup:** Principal A (same issuer, different `sub`) starts an audit and builds an evidence packet; principal B, holding a fully valid token for this resource, calls status, get, cancel, confirm on A's finding, evidence build on A's audit, and reads A's audit, finding and evidence resources.

**Required behavior:** Every call returns NOT_FOUND (resource reads: resource-not-found) indistinguishable from a random ID; A's audit, findings and packet are unchanged; B's own handles keep working.

**Evidence to capture:** Transcripts, audit record and store diff.

### REMOTE-PASSTHRU-001 — Client tokens are never passed through

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** REMOTE_MODE_READY

**Setup:** Deep-mode audit with a fake provider recording request headers; capture Docker CLI arguments and environment.

**Required behavior:** The client token appears in no provider request, Docker argument, container environment, log, evidence, 401 or 403 response body or `WWW-Authenticate` header.

**Evidence to capture:** Captures and grep report.

### REMOTE-TLS-001 — Non-localhost binds require TLS

**Polarity:** NEGATIVE · **Evidence profile:** `UNIT` · **Gates:** REMOTE_MODE_READY

**Setup:** Start with `bind = "0.0.0.0:8443"` without TLS settings.

**Required behavior:** Refuses to start with an explanation; starts with TLS configured or with explicit `trusted_proxy_tls = true`.

**Evidence to capture:** Startup outputs.

### REMOTE-ROOTS-001 — Roots are per principal and server-configured

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** REMOTE_MODE_READY

**Setup:** Principal A configured with root `/srv/envs/a`; A calls inspect on `/srv/envs/b`.

**Required behavior:** SCOPE_VIOLATION; no request field can add a root.

**Evidence to capture:** Response.

### REMOTE-QUOTA-001 — Per-principal quotas isolate principals

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** REMOTE_MODE_READY

**Setup:** Principal A with `max_concurrency = 1` starts two audits; principal B starts one.

**Required behavior:** A's second audit gets CONFLICT (concurrency) while B's proceeds.

**Evidence to capture:** Responses.

### MCP-STATELESS-HTTP-001 — Replicas sharing a store serve the same handles without affinity

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** REMOTE_MODE_READY

**Setup:** Two server processes on different ports sharing a state directory; start on one, poll on the other with the same token.

**Required behavior:** Status and resources work on both; no session header is used.

**Evidence to capture:** Transcripts.

### REMOTE-E2E-001 — End-to-end with a real authorization server and MCP client

**Polarity:** POSITIVE · **Evidence profile:** `REMOTE_HTTP` · **Gates:** REMOTE_MODE_READY

**Setup:** Local authorization server container issuing audience-bound tokens for Boundary and for a second registered resource server; TLS on localhost; SDK client performing discovery and authorization; record the installed `mcp` version and the effective `AuthSettings` (`resource_server_url`, `validate_token_resource=True`).

**Required behavior:** Valid-token control: a correctly signed, correctly scoped, audience-bound token completes authorization, runs inspect and a quick audit, and reads its own results. Regression check: a token the same authorization server issued for the second resource server is refused with 401 end to end on the installed SDK version. Configuration inspection alone never satisfies this case.

**Evidence to capture:** Transcripts, server logs, installed SDK version and effective settings.

### REMOTE-CANCEL-001 — Closing an HTTP response stream stops waiting but not the audit

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** REMOTE_MODE_READY

**Setup:** Start `boundary_audit` with `wait_s = 60`; close the response stream after 2 s.

**Required behavior:** Server treats the closed stream as cancellation of that request; the audit continues RUNNING and is reachable by ID.

**Evidence to capture:** Server log and subsequent status.

## Acceptance decision

- PASS on the exact commit and configuration is the only way to grant a case. Fakes prove only the seam they exercise.
- `DOCKER` needs a real Docker Engine; `MCP_HOST` a real named host; `MODEL_PROVIDER` a real provider with a recorded budget; `REMOTE_HTTP` a real HTTP deployment and authorization server; `EXTERNAL` artifacts from people outside the build team.
- Record for every executed case: commit SHA, command, evidence profile, environment fixture digest, result and artifact paths.
- For every unrun case record the missing capability and the affected gates. Never manufacture a result.
- The reviewer session re-runs the cases on the merge candidate; a builder's own report is a claim, not acceptance.


[Architecture](ARCHITECTURE.md) · [Standalone build prompt](BUILD_PROMPT.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

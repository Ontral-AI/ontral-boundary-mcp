# MCP 2026 technical baseline

**Purpose.** Record what the current Model Context Protocol actually specifies, as verified from primary sources between 6 and 7 October 2026, and what each fact means for Boundary MCP. Where something could not be verified, it is marked **UNVERIFIED** and the design does not depend on it. Implementers must re-check every pinned version at bootstrap (BM-00, BM-14).

## Sources consulted

| Topic | Primary source |
| --- | --- |
| Changes in revision 2026-07-28 | [Specification changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog) |
| Multi round-trip requests | [MRTR pattern](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr) |
| Tasks extension | [Tasks overview](https://modelcontextprotocol.io/extensions/tasks/overview) and [ext-tasks repository](https://github.com/modelcontextprotocol/ext-tasks) |
| Tools | [Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools) |
| Resources | [Resources](https://modelcontextprotocol.io/specification/2026-07-28/server/resources) |
| Cancellation | [Cancellation](https://modelcontextprotocol.io/specification/2026-07-28/basic/utilities/cancellation) |
| Schema types | [schema.ts for 2026-07-28](https://raw.githubusercontent.com/modelcontextprotocol/modelcontextprotocol/main/schema/2026-07-28/schema.ts) and the [schema reference](https://modelcontextprotocol.io/specification/2026-07-28/schema) |
| Authorization | [Authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) |
| Security guidance | [Security best practices](https://modelcontextprotocol.io/specification/2026-07-28/basic/security_best_practices) |
| Extension support by client | [Extension support matrix](https://modelcontextprotocol.io/extensions/client-matrix) |
| Python SDK | [PyPI `mcp`](https://pypi.org/project/mcp/) and [python-sdk releases](https://github.com/modelcontextprotocol/python-sdk/releases) |
| TypeScript SDK | [TypeScript SDK v2 docs](https://ts.sdk.modelcontextprotocol.io/v2/) and [npm `@modelcontextprotocol/server`](https://www.npmjs.com/package/@modelcontextprotocol/server) |
| Registry | [Registry overview](https://modelcontextprotocol.io/registry/about) and [package types](https://modelcontextprotocol.io/registry/package-types) |
| Claude Code as a host | [Claude Code MCP documentation](https://code.claude.com/docs/en/mcp) |

## 1. The core protocol is stateless

Revision 2026-07-28 removed protocol-level sessions. The changelog lists:

- The `Mcp-Session-Id` header is removed from Streamable HTTP; list endpoints no longer vary per connection; servers needing cross-call state use explicit, server-minted handles passed as ordinary tool arguments (SEP-2567).
- The initialize handshake (`initialize` request plus `notifications/initialized`) is removed for 2026-07-28 clients. Every request carries `_meta` keys `io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities`; clients should send `io.modelcontextprotocol/clientInfo`; servers should return `io.modelcontextprotocol/serverInfo` in result `_meta` (SEP-2575).
- `server/discover` is mandatory for servers; its `DiscoverResult` carries `supportedVersions`, `capabilities` and optional `instructions`, and is a cacheable result.
- SSE resumability and redelivery (event IDs and `Last-Event-ID`) were removed; a broken stream loses the in-flight request and the client re-issues it with a new request ID.
- `ping`, `logging/setLevel` and `notifications/roots/list_changed` were removed. Log level is now per request (`io.modelcontextprotocol/logLevel` in `_meta`), and servers must not emit `notifications/message` for requests without it.
- The standalone GET stream and the resource subscribe and unsubscribe methods were replaced by `subscriptions/listen`, a single opted-in POST response stream for change notifications. Request-scoped notifications such as progress still flow on the request's own response stream.

**Consequence for Boundary.** All application state lives in Boundary's local store and is addressed by explicit IDs (`environment_id`, `spec_id`, `audit_id`, `finding_id`, `witness_id`, `packet_id`, `diff_id`). Handles are random where they are capabilities (`aud_`, `fnd_`) and content-derived where they name immutable content. Any server instance sharing a store can answer any call (cases MCP-STATELESS-001, MCP-STATELESS-002, MCP-STATELESS-HTTP-001). Following the protocol's guidance on stateful tools and handle hijacking, a handle is never treated as authentication: it is bound to the principal that created it (BM-02, BM-16).

## 2. Results, structured output and errors

- Every result carries `resultType`: `"complete"` for ordinary results and `"input_required"` for MRTR interim results; clients treat a missing field from older servers as complete.
- Tools declare `inputSchema` and optional `outputSchema`, which may be any JSON Schema 2020-12 document; `structuredContent` may be any JSON value; servers should also return a serialized text form for clients that do not read structured content.
- Tool execution failures are reported in the result with `isError: true`; protocol failures (unknown tool, malformed request) are JSON-RPC errors.
- Tool names are 1 to 128 characters from `[A-Za-z0-9_.-]`.
- Tool annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) are hints and are untrusted unless the client trusts the server.
- `tools/list` should be returned in deterministic order and must not vary per connection, though it may vary with the authorization presented.
- Resource-not-found changed from the earlier `-32002` code to `-32602`. The range `-32020` to `-32099` is reserved by the protocol (for example HeaderMismatch `-32020`, MissingRequiredClientCapability `-32021`, UnsupportedProtocolVersion `-32022`).

**Consequence for Boundary.** Twelve tools with explicit schemas in a fixed order; outputs use one object schema whose `anyOf` admits either the success shape or an `error` object, so error results also conform. Input schemas are plain objects without root-level `oneOf` or `anyOf` because some hosts' model APIs reject them; "exactly one of" rules are enforced by the server. Boundary's own error codes are strings inside tool results (see the [error model](../contracts/03_ERROR_MODEL.md)); Boundary never defines JSON-RPC codes in the reserved range.

## 3. Caching

`tools/list`, `prompts/list`, `resources/list`, `resources/read` and `resources/templates/list` return `CacheableResult` fields `ttlMs` (freshness hint) and `cacheScope` (`public` or `private`) (SEP-2549).

**Consequence.** Content-addressed Boundary objects (environment manifests, witnesses, evidence packets, diffs) are immutable and get long `ttlMs`; running audits get about two seconds; everything user-specific is `private`; static guides are `public` ([resource catalog](../mcp/RESOURCE_CATALOG.md)).

## 4. Multi round-trip requests (MRTR)

MRTR replaces server-initiated requests. A server answers `tools/call`, `prompts/get` or `resources/read` with an `InputRequiredResult` whose `inputRequests` map contains elicitation, sampling or roots requests; the client gathers the input and retries the original request (new JSON-RPC ID) with `inputResponses` and the opaque `requestState`. The specification states that clients must not inspect or modify `requestState`; servers must treat it as client-supplied data. The server must not send input requests the client did not declare support for on that request.

**Consequence.** Spec approval (`boundary_spec_approve`) and deep-mode consent (`boundary_audit` with `mode = "deep"`) use a form elicitation through MRTR when the client declares elicitation. `requestState` is integrity-protected (HMAC-SHA256 with a server key), bound to the principal, spec ID, binding digest and requirement IDs, single-use and valid for ten minutes (MCP-MRTR-001, MCP-MRTR-002). Hosts without elicitation get `AUTHORIZATION_REQUIRED` with a terminal command for the human. Boundary does not use the sampling input request at all (see §8).

## 5. Tasks are an extension, and nobody we can rely on implements them yet

- Tasks moved out of the core into the official extension `io.modelcontextprotocol/tasks` (SEP-2663). A server may answer a supported request with a `CreateTaskResult` (`resultType: "task"`) containing `taskId`, status, TTL and suggested polling interval; clients poll with `tasks/get`, send mid-flight input with `tasks/update`, and request cooperative cancellation with `tasks/cancel`. The earlier blocking `tasks/result` and the `tasks/list` method were removed. Statuses: `working`, `input_required`, `completed`, `failed`, `cancelled`.
- Both sides opt in through the `extensions` capability; a server must not return a task to a client that did not declare the extension on the request.
- The ext-tasks repository marks the 2026-07-28 version of the extension stable and ships a TypeScript package (`@modelcontextprotocol/ext-tasks`).
- The Python SDK 2.x release notes list the Tasks extension (SEP-2663) as **not yet implemented**.
- The [extension support matrix](https://modelcontextprotocol.io/extensions/client-matrix) lists clients for MCP Apps, OAuth client credentials, enterprise-managed authorization and Skills, and has **no Tasks column**; we found no documented host support for Tasks.

**Consequence.** Boundary v0.1 does not implement or advertise Tasks. The primary lifecycle works on every host: `boundary_audit` waits at most `wait_s` (default 25 s, maximum 110 s), then returns `RUNNING` with `audit_id` and `poll_after_ms`; the agent polls `boundary_status` or reads `boundary://audit/{audit_id}`; `boundary_cancel` stops the audit. A v0.2 adapter maps `audit_id` to `taskId` once the Python SDK supports the extension and at least one target host uses it ([roadmap](../release/ROADMAP_V0_2_V0_3.md)). Case MCP-DEGRADE-001 is the design's core compatibility test.

## 6. Cancellation and timeouts

- Streamable HTTP: closing the response stream is the cancellation signal for that request.
- stdio: the client must send `notifications/cancelled` referencing the request ID.
- Senders should apply timeouts and may reset them on progress notifications but should enforce a maximum.

**Consequence.** Host-side cancellation of a `tools/call` ends the bounded wait only; the audit keeps running and is reachable by ID. Stopping an audit is an explicit, idempotent `boundary_cancel` (also reachable from the CLI, the Python API and OS signals). Progress notifications are sent during waits when the request carries a progress token.

## 7. Authorization and transports

- Authorization is optional. HTTP implementations should follow the specification: the MCP server is an OAuth 2.1 resource server, must publish OAuth 2.0 Protected Resource Metadata (RFC 9728), and clients use resource indicators (RFC 8707) so tokens are audience-bound; issuer identification (RFC 9207) is part of the referenced set. Client ID Metadata Documents are preferred; Dynamic Client Registration is deprecated and retained only for backward compatibility.
- stdio implementations should not follow the HTTP authorization flow and should take credentials from the environment.
- Streamable HTTP requests carry `Mcp-Method` and `Mcp-Name` headers; tool parameters can map to custom headers via `x-mcp-header`.
- The [security best practices](https://modelcontextprotocol.io/specification/2026-07-28/basic/security_best_practices) cover confused deputies, token passthrough (forbidden), SSRF, session and handle hijacking, local server compromise and scope minimization.

**Consequence.** Local mode (stdio) has no tokens: the OS user is the principal and authority comes from the user's config and flags. Remote mode (BM-16, planned for v0.3) implements resource-server behavior with audience-bound tokens, scope challenges and no passthrough; it is a transport plugin so local installs never load it. In the Python SDK (verified in the 2.3.0 source) the bearer middleware checks only what the token verifier returns plus `expires_at`; audience is compared only when `AuthSettings.validate_token_resource` is true, which is unset by default in 2.x (GHSA-w4fh-qvv9-3v23). BM-16 therefore checks `aud` in its own verifier and also sets the flag explicitly.

## 8. Deprecated features Boundary will not use

The 2026-07-28 revision deprecates Roots, Sampling and protocol Logging for new implementations (SEP-2577), deprecates the legacy HTTP+SSE transport, removed the `notifications/elicitation/complete` notification and `elicitationId`, and deprecated `includeContext` values `thisServer` and `allServers`.

- **Roots (deprecated):** approved roots come from Boundary's own `--root` flags and user config, never from the client.
- **Sampling (deprecated):** model-assisted auditing uses an explicitly configured provider plugin with its own budget and provenance, never the host's model through a sampling request.
- **Protocol logging (deprecated):** Boundary writes local structured logs and an audit timeline resource; it emits log notifications only when a request asks for them.
- **HTTP+SSE (deprecated legacy transport):** only stdio and Streamable HTTP are supported.

## 9. SDK facts (pinned in the [SDK decision](../architecture/02_LANGUAGE_AND_SDK_DECISION.md))

| SDK | Verified facts |
| --- | --- |
| Python `mcp` | Latest release on PyPI when checked: **2.3.0**; requires Python >= 3.10; depends on `mcp-types==2.3.0`, pydantic >= 2.12, anyio, starlette, uvicorn, jsonschema, pyjwt[crypto], opentelemetry-api and others; extras `cli` and `rich`. v2 speaks 2026-07-28 and serves 2025-era clients from the same server over stdio and Streamable HTTP. The FastMCP class was renamed `MCPServer`; there is a first-class `Client`. v1.x is in maintenance (security fixes only). Release notes list Tasks (SEP-2663), DPoP and JWT-bearer grants as not yet implemented, a 4 MiB request body limit, a `max_sse_event_size` setting, `MCPServer(subscriptions=False)`, and idle-session expiry on the legacy HTTP path. |
| TypeScript | `@modelcontextprotocol/server` and `@modelcontextprotocol/client` **2.3.1** (Node >= 20, zod ^4.2, `@modelcontextprotocol/core`); framework adapters for Express, Fastify, Hono and Node HTTP; the v2 documentation calls v2 the stable release line for 2026-07-28. Tasks support ships separately in `@modelcontextprotocol/ext-tasks`. |

PyPI's release metadata shows `mcp` 2.3.0 uploaded on 2 October 2026 (2.2.0 on 7 September 2026); the version number and dependency list are from PyPI's JSON metadata. Published SDK security advisories and their applicability to `mcp>=2.3,<3` are assessed in the [SDK decision](../architecture/02_LANGUAGE_AND_SDK_DECISION.md). **UNVERIFIED:** whether the Python SDK's high-level `MCPServer` API accepts hand-written output schemas for every tool and exposes per-request client capabilities to handlers; BM-14's build prompt instructs falling back to the low-level server API if not.

## 10. Registry

- The MCP Registry is in preview (breaking changes and data resets possible), hosts metadata only, and does not support private servers.
- `server.json` uses `$schema` `https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json`; names are reverse-DNS (`io.github.<owner>/<server>`), authenticated through GitHub, DNS or HTTP namespace verification.
- PyPI packages use `"registryType": "pypi"` with `identifier`, `version` and `transport: {"type": "stdio"}`; ownership is verified by an `mcp-name: <server name>` string in the package README (an HTML comment is allowed); `uvx` is the PyPI runtime hint.

**Consequence.** See [registry distribution](../release/REGISTRY_DISTRIBUTION.md) and the draft [server.json](../release/server.json). Nothing is published during this architecture task.

## 11. Claude Code as the primary host

From the [Claude Code MCP documentation](https://code.claude.com/docs/en/mcp):

- Servers are added with `claude mcp add [--transport stdio|http] <name> -- <command> [args...]`, in local, project (`.mcp.json`) or user scope.
- Resources can be referenced with @-mentions; prompts appear as slash commands.
- Tool output: a warning at 10,000 tokens and a default limit of 25,000 tokens (`MAX_MCP_OUTPUT_TOKENS`); text over 50,000 characters is saved to a file; servers can raise a per-tool limit with `_meta["anthropic/maxResultSizeChars"]`.
- Timeouts: `MCP_TIMEOUT`, `CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT` (default 5 minutes for HTTP, 30 minutes for stdio) and a per-server `timeout` in `.mcp.json`. Calls running longer than two minutes are moved to background tasks by default (`CLAUDE_CODE_MCP_AUTO_BACKGROUND_MS`).
- Elicitation requests are supported. A newer runtime negotiates revision 2026-07-28 with HTTP servers (controlled by `MCP_PROTOCOL_NEGOTIATION` and `MCP_SDK_GENERATION`); tool search with deferred loading is on by default.

**Consequence.** Results stay far below the warning threshold (text at most 4,000 characters; structured content at most 24 KB). The default bounded wait (25 s) is well under the two-minute auto-background threshold, so a quick audit usually completes in one or a few calls and long audits never hold a call open for minutes. Because stdio sessions may still negotiate an earlier revision, Boundary must work on both (MCP-LEGACY-001), which the Python SDK v2 supports from one server. Whether the stdio path in the current Claude Code release negotiates 2026-07-28 is **UNVERIFIED** and is recorded per test run in [client compatibility](../mcp/CLIENT_COMPATIBILITY.md).

## 12. What this baseline rules out

- No reliance on protocol sessions, connection identity, `Mcp-Session-Id`, the removed initialize handshake, or SSE resumability.
- No server-initiated requests outside MRTR.
- No Tasks dependency for usability.
- No roots, sampling or log-level methods, which are deprecated.
- No invented protocol behavior: every protocol feature the design uses is listed above with its source, and the rest is marked UNVERIFIED with a fallback.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

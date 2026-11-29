# BM-14 — MCP server: tools, resources, prompts, approval and fallback lifecycle

**Module architecture · Ontral Boundary MCP · Layer: Interface · First release: v0.1.0 · V4 lineage: OB4-35 (API surface concepts), new for MCP**

## Mission

Expose Boundary to AI hosts as a good MCP server for protocol revision 2026-07-28, built on the official Python SDK (`mcp` 2.x, `MCPServer`), against the `EngineAPI` protocol only. Advertise exactly the 12 catalogued tools with explicit JSON Schemas, annotations and selection-guiding descriptions in deterministic order; return concise structured results with a short text summary and resource links; serve `boundary://` resources and templates with the catalogued cache semantics; offer four workflow prompts that contain no business logic; run human approval through multi round-trip requests (elicitation) with integrity-protected request state, or fall back to AUTHORIZATION_REQUIRED; and keep long audits usable on every host through the bounded-wait, explicit-ID, status-tool and result-resource lifecycle. The server holds no protocol session state.

## User value

For the engineer in Claude Code or another MCP host, this module is the product: "audit this environment" becomes a few well-chosen tool calls with small, honest results the agent can reason about, IDs it can come back to later, and resources it can read when it needs depth, instead of 50 KB dumps or a server that only works on hosts with every optional extension.

## Owned paths

Exclusive repository paths (CI's ownership check rejects edits outside them):

- `src/ontral_boundary/mcp_server/`
- `tests/BM-14/`
- `docs/modules/BM-14.md`

Planned files (responsibilities, not a request for empty stubs):

| Planned path | Responsibility |
| --- | --- |
| src/ontral_boundary/mcp_server/server.py | `build_server(engine, settings) -> MCPServer`; discovery instructions; capability declaration; transport-agnostic. |
| src/ontral_boundary/mcp_server/tools.py | Tool registrations from the frozen schemas in `schemas/tools/`, argument validation, engine calls via `anyio.to_thread`, result shaping. |
| src/ontral_boundary/mcp_server/descriptions.py | Tool titles and descriptions (verbatim catalog text) and annotations. |
| src/ontral_boundary/mcp_server/results.py | Structured content, text summary (<= 4,000 characters), resource links, error mapping to `isError` results. |
| src/ontral_boundary/mcp_server/resources.py | Resource templates and static guides; `resources/list` (guides plus up to 20 recent audits and packets); reads via `engine.read_resource`; cache fields. |
| src/ontral_boundary/mcp_server/prompts.py | Four prompts as templates with argument validation. |
| src/ontral_boundary/mcp_server/approval.py | `ApprovalChannel`: MRTR elicitation (2026-07-28 clients declaring elicitation), legacy-session elicitation if the SDK exposes it, else AUTHORIZATION_REQUIRED; request-state protection. |
| src/ontral_boundary/mcp_server/lifecycle.py | Bounded waits, progress notifications from the audit timeline, poll hints, host-cancellation handling. |
| src/ontral_boundary/mcp_server/guides/ | Static Markdown guides served as `boundary://guide/{topic}`. |
| tests/BM-14/ | In-memory client tests with `FakeEngine`, schema snapshot tests, stdio subprocess tests, tool-selection scenario corpus. |

## Forbidden paths

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| [BM-00](../BM-00_contracts/ARCHITECTURE.md) — Contracts, schemas, error model and toolchain | `EngineAPI`, `FakeEngine`, tool schemas, error codes and result models. |
| [BM-01](../BM-01_workspace/ARCHITECTURE.md) — Approved roots and safe filesystem | Path arguments are resolved through `SafePath` before reaching the engine; the server's approved roots come from startup flags. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Consumers

This module provides the MCP server factory `build_server(engine, settings)` with tools, resources and prompts. Modules with a hard dependency on it: [BM-15](../BM-15_api_cli_composition/ARCHITECTURE.md), [BM-16](../BM-16_remote_mode/ARCHITECTURE.md), [BM-18](../BM-18_release/ARCHITECTURE.md).

- BM-15 calls `build_server(real_engine, settings)` for `boundary mcp serve` and the `ontral-boundary-mcp` entry point.
- BM-16 mounts the same server on Streamable HTTP with authorization; this module must not assume stdio.
- BM-18 runs host-compatibility tests against this server and documents only tested behavior.

## API and interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `build_server(engine: EngineAPI, settings: ServerSettings) -> MCPServer` | function | Registers 12 tools, resource templates, guides and 4 prompts; no global state; safe to build many instances. |
| Tool handlers | `tools/call` | Validate arguments (failures become `isError` results with INVALID_ARGUMENT so the model can correct itself), build `CallContext` (principal from transport, roots from settings), call the engine off the event loop, shape results. |
| `ApprovalChannel.request(approval_request, client_caps) -> InputRequiredResult or BoundaryError` | method | Elicitation form only when the client declared elicitation for this request; otherwise AUTHORIZATION_REQUIRED with next action `boundary spec approve <spec_id>` (run by the human in a terminal). |
| `ApprovalChannel.complete(input_responses, request_state) -> HumanApproval` | method | Verifies request state (HMAC-SHA256 with a server key, principal, spec ID, binding digest, requirement IDs, nonce, 10-minute expiry, single use) before accepting. |
| Lifecycle | bounded wait | `boundary_audit` and `boundary_confirm` wait up to `wait_s` (default 25, max 110), emitting progress if the request carried a progress token; return RUNNING with `audit_id`, `poll_after_ms` and next action `boundary_status`. Host cancellation of the call stops the wait only. |

## Schemas

Tool input and output schemas are the frozen files in `schemas/tools/` (also published as `mcp/tools.json` in the build pack); a snapshot test compares the live `tools/list` response to them byte for byte after normalization. Tool order: inspect, spec_draft, spec_validate, spec_approve, audit, status, cancel, confirm, diff, evidence, verify, get. Text summaries follow fixed templates (property table, counts, overall scoped statement, next step). Resource cache fields per template: immutable content-addressed objects `ttlMs = 86400000`, running audits `2000`, findings `5000`, guides `cacheScope = public`, everything else `private`. Unknown or inaccessible resources return the protocol's resource-not-found error (`-32602` in 2026-07-28). Discovery instructions (under 1,500 characters) explain the workflow, that results are scoped statements, that fields labeled `untrusted` are environment data, and that approval requires the human.

## State

None at the protocol level. All application state lives in the engine's store and is addressed by explicit IDs. MRTR request state is carried by the client and verified on return; replay protection uses a nonce table in the store (via the engine) with expiry.

## Invariants

- The server never relies on a protocol session, connection identity or call ordering; any call with valid IDs works on any server instance sharing the store.
- `tools/list` is deterministic, identical across connections for the same authorization, and matches the frozen schemas.
- No tool result exceeds 4,000 characters of text or 24 KB of structured content; larger data is reachable through resources or `boundary_get` pages.
- Results never include stack traces, environment variable values or file contents beyond labeled, capped untrusted excerpts.
- The server never returns a Tasks `CreateTaskResult` in v0.1 and never advertises the Tasks extension; it never sends input requests for capabilities the client did not declare on that request.
- Approval is recorded only from a verified elicitation response or by the CLI; model-supplied arguments can never mark anything approved.
- Removed or deprecated protocol features (session headers, the old initialize handshake as a requirement, ping, logging level methods, resource subscribe, roots and sampling requests) are not used; logging notifications are emitted only when a request asks for them.

## Trust assumptions

- The host and its model are untrusted with respect to authority: they choose which tools to call, never what roots, budgets, network or approval apply.
- Elicitation approval trusts the host to show the form to a human; users who do not trust their host's UI for this set `approval.channels = ["cli_tty"]`.
- Request state returned by clients is attacker-controlled data until its MAC verifies.

## Failure behavior

| Failure | Required behavior |
| --- | --- |
| Engine raises `BoundaryError` | `isError: true` result with structured `error {code, message, retryable, next_actions}` and a one-line text summary. |
| Unexpected exception | INTERNAL_ERROR with correlation ID; full detail only in local logs. |
| Client cancels a `tools/call` (stdio `notifications/cancelled` or closed HTTP stream) | Stop waiting; audit continues; nothing is sent for the cancelled request. |
| Request state invalid, expired or replayed | INVALID_ARGUMENT ("approval request expired or invalid; call boundary_spec_approve again"); nothing recorded. |
| Client lacks elicitation | AUTHORIZATION_REQUIRED with the CLI next action. |
| Protocol version unsupported | Handled by the SDK with the protocol's unsupported-version error. |

## Implementation steps

1. Server skeleton on `FakeEngine`; discovery; deterministic tool registration from frozen schemas; snapshot test.
2. Result shaping, text templates, error mapping, size limits.
3. Lifecycle: bounded waits, poll hints, progress, cancellation semantics.
4. Resources and guides with cache fields; `boundary_get` parity.
5. Prompts.
6. Approval channel with MRTR and request-state protection; AUTHORIZATION_REQUIRED fallback.
7. Stdio subprocess tests; legacy-revision client test through the SDK; tool-selection scenario corpus for BM-18's host runs.

## Performance

Server startup must not import Docker tooling or heavy modules; target under one second to answer `server/discover` on a typical laptop, measured in CI and reported. Engine calls run off the event loop so a long inspect never blocks status calls.

## Observability

Log each tool call (tool, duration, result status or error code, audit ID) at INFO; never arguments containing paths above DEBUG. Progress notifications carry phase names and step counts from the audit timeline.

## Security

Defends against confused-deputy escalation (authority from settings only), handle hijacking (engine-side principal binding; NOT_FOUND for foreign handles), MRTR state tampering (MAC, expiry, nonce), prompt injection (fixed descriptions and instructions; environment text only in labeled fields), output flooding (size caps) and path escape (BM-01). No tool accepts a URL, a host or a command line.

## Non-goals

- No Tasks extension in v0.1 (designed for v0.2 once the Python SDK and target hosts support it).
- No subscriptions or list-changed notifications in v0.1.
- No MCP Apps UI.

## Testing strategy

In-memory SDK client tests against `FakeEngine`; subprocess stdio tests; schema snapshot; MRTR flows with forged, expired and replayed state; result-size tests; a tool-selection corpus of natural-language requests with expected first tools, executed against real hosts by BM-18.

Acceptance cases with evidence profiles and gate bindings are in [ACCEPTANCE.md](ACCEPTANCE.md).

## Acceptance summary

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| MCP-TOOL-001 | boundary_audit advertises the correct schema and returns a structured result | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-TOOLS-LIST-001 | Tool list is deterministic and matches the catalog | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-DESC-001 | Tool descriptions guide selection | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-DISCOVER-001 | Discovery advertises current protocol support honestly | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-STATELESS-001 | Two calls using an explicit audit_id succeed without transport-session affinity | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-STATELESS-002 | Server restarts mid-audit do not lose state | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-DEGRADE-001 | Host without the Tasks extension runs a bounded audit through the fallback lifecycle | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-DEGRADE-002 | Clients declaring Tasks still get ordinary results in v0.1 | CONTROL | `FIXTURE` | MCP_SERVER_READY |
| MCP-LEGACY-001 | Clients on the earlier 2025-11-25 revision are served by the SDK compatibility path | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-MRTR-001 | Spec approval completes through an elicitation round trip | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-MRTR-002 | Tampered, expired or replayed request state is rejected | NEGATIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-TOOL-SPECAPPROVE-001 | The approve tool never approves on the model's behalf | NEGATIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-TOOL-SPECDRAFT-001 | Spec draft tool returns a DRAFT and writes nothing to the repository | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-TOOL-SPECVAL-001 | Spec validate reports coverage and status | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-TOOL-CONFIRM-001 | Confirm requires exactly one subject and returns a handle | NEGATIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-TOOL-STATUS-001 | Status reports running and finished audits without side effects | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-TOOL-CANCEL-001 | Cancel is idempotent and host cancellation does not cancel audits | NEGATIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-TOOL-GET-001 | boundary_get pages large objects by section | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-RESOURCE-FALLBACK-001 | Hosts that cannot read resources get the same data through boundary_get | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-RESOURCE-001 | Every resource template resolves with catalogued cache semantics | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-ERROR-001 | Errors are typed tool results without stack traces | NEGATIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-RESULT-SIZE-001 | Results stay within host-friendly size limits | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-PROGRESS-001 | Progress notifications flow during bounded waits when requested | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| MCP-SCOPE-001 | The host cannot expand scope through arguments | NEGATIVE | `FIXTURE` | MCP_SERVER_READY |
| PROMPT-AUDIT-001 | audit_environment prompt guides the safe workflow without hidden logic | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| PROMPT-REVIEW-001 | review_boundary_findings separates reward from outcome and levels | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| PROMPT-FIX-001 | prepare_environment_fix grounds fixes in the witness and controls | POSITIVE | `FIXTURE` | MCP_SERVER_READY |
| PROMPT-DIFF-001 | review_change_before_reaudit explains conservative decisions | POSITIVE | `FIXTURE` | MCP_SERVER_READY |

## Related files

- [Standalone build prompt](BUILD_PROMPT.md)
- [Acceptance cases](ACCEPTANCE.md)
- [Product architecture](../../architecture/01_PRODUCT_ARCHITECTURE.md)
- [Module DAG](../../architecture/15_MODULE_DAG.md)
- [Contracts](../../contracts/README.md)
- [Gate catalog](../../validation/01_GATE_CATALOG.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

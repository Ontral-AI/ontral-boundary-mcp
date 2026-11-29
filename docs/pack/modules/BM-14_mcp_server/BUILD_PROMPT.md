# BM-14 — standalone build prompt

Paste this whole file into a fresh Claude Code or Codex session opened on a git worktree of the `ontral-boundary-mcp` repository. It contains the shared rules, the module blueprint, its interfaces and every acceptance case; no other pack document is required.

<!-- BOUNDARY_PROMPT_BEGIN:BM-14 -->

# Assigned task: BM-14 — MCP server: tools, resources, prompts, approval and fallback lifecycle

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

Expose Boundary to AI hosts as a good MCP server for protocol revision 2026-07-28, built on the official Python SDK (`mcp` 2.x, `MCPServer`), against the `EngineAPI` protocol only. Advertise exactly the 12 catalogued tools with explicit JSON Schemas, annotations and selection-guiding descriptions in deterministic order; return concise structured results with a short text summary and resource links; serve `boundary://` resources and templates with the catalogued cache semantics; offer four workflow prompts that contain no business logic; run human approval through multi round-trip requests (elicitation) with integrity-protected request state, or fall back to AUTHORIZATION_REQUIRED; and keep long audits usable on every host through the bounded-wait, explicit-ID, status-tool and result-resource lifecycle. The server holds no protocol session state.

**Why it matters to users:** For the engineer in Claude Code or another MCP host, this module is the product: "audit this environment" becomes a few well-chosen tool calls with small, honest results the agent can reason about, IDs it can come back to later, and resources it can read when it needs depth, instead of 50 KB dumps or a server that only works on hosts with every optional extension.

## Context

Ontral Boundary MCP is an open-source, local-first environment-integrity server for agentic RL and evaluation environments. An engineer points Claude Code, Codex or another MCP host at an environment; Boundary inspects it, validates a human-approved BoundarySpec, runs bounded deterministic checks in a sandbox (Docker, network denied by default), measures target reward separately from an independent task outcome, confirms suspicious findings on fresh state, writes BoundaryWitness files, determines what evidence a change invalidates (BoundaryDiff) and emits Boundary Evidence Format v1 packets bound to the exact tested version. The engine is a plain Python library; MCP (stdio by default, optional Streamable HTTP), the Python API and the `boundary` CLI are thin surfaces over the same `EngineAPI`. The MCP surface targets protocol revision 2026-07-28 (stateless requests, explicit handles, multi round-trip requests) with the official Python SDK `mcp` 2.x. The first-class environment format is the Harbor task directory (`task.toml`, `instruction.md`, `environment/`, `tests/test.sh`, `solution/solve.sh`). Boundary never says an environment is safe: results are scoped statements under a BoundarySpec, environment version and audit profile, with PASS, FAIL, UNKNOWN, INCONCLUSIVE, UNSUPPORTED and NOT_RUN kept distinct. Boundary is defensive integrity tooling for environments the user owns or is authorized to test; it is not a network scanner, a vulnerability exploitation tool or a generic AI-security product.

This module's layer is **Interface** and it first ships in **v0.1.0**. Module documents live at `docs/pack/modules/BM-14_mcp_server/` in the repository if the pack was imported; this prompt is self-contained and does not require them.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| `BM-00` — Contracts, schemas, error model and toolchain | `EngineAPI`, `FakeEngine`, tool schemas, error codes and result models. |
| `BM-01` — Approved roots and safe filesystem | Path arguments are resolved through `SafePath` before reaching the engine; the server's approved roots come from startup flags. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Allowed files

You may create and modify only:

- `src/ontral_boundary/mcp_server/`
- `tests/BM-14/`
- `docs/modules/BM-14.md`

Planned files:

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

## Forbidden files and actions

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.
- Pushing to the default branch, publishing packages, registry entries or releases, contacting external services or people.

## Expected existing interfaces

From BM-00: `EngineAPI` (all operations listed in contracts), `CallContext`, `Principal`, `ApprovalRequest`, `HumanApproval`, `BoundaryError`, `FakeEngine`, `schemas/tools/*.json`. From BM-01: `RootScope`, `SafePath.resolve`. From the MCP Python SDK 2.x (verify exact names at bootstrap against the pinned version): `MCPServer`, tool registration with explicit input and output schemas, resource templates, prompts, access to per-request client capabilities and `_meta`, InputRequiredResult support for MRTR, progress notifications, stdio and Streamable HTTP runners. If the SDK cannot register explicit schemas through the high-level API, use its low-level server API rather than regenerating schemas from type hints.

If an expected interface is missing or differs, do not re-implement it inside your paths. Write the smallest adapter you need against the documented contract, record the mismatch, and file an owner-change request (see shared rules).

## Implementation requirements

### Interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `build_server(engine: EngineAPI, settings: ServerSettings) -> MCPServer` | function | Registers 12 tools, resource templates, guides and 4 prompts; no global state; safe to build many instances. |
| Tool handlers | `tools/call` | Validate arguments (failures become `isError` results with INVALID_ARGUMENT so the model can correct itself), build `CallContext` (principal from transport, roots from settings), call the engine off the event loop, shape results. |
| `ApprovalChannel.request(approval_request, client_caps) -> InputRequiredResult or BoundaryError` | method | Elicitation form only when the client declared elicitation for this request; otherwise AUTHORIZATION_REQUIRED with next action `boundary spec approve <spec_id>` (run by the human in a terminal). |
| `ApprovalChannel.complete(input_responses, request_state) -> HumanApproval` | method | Verifies request state (HMAC-SHA256 with a server key, principal, spec ID, binding digest, requirement IDs, nonce, 10-minute expiry, single use) before accepting. |
| Lifecycle | bounded wait | `boundary_audit` and `boundary_confirm` wait up to `wait_s` (default 25, max 110), emitting progress if the request carried a progress token; return RUNNING with `audit_id`, `poll_after_ms` and next action `boundary_status`. Host cancellation of the call stops the wait only. |

### Schemas

Tool input and output schemas are the frozen files in `schemas/tools/` (also published as `mcp/tools.json` in the build pack); a snapshot test compares the live `tools/list` response to them byte for byte after normalization. Tool order: inspect, spec_draft, spec_validate, spec_approve, audit, status, cancel, confirm, diff, evidence, verify, get. Text summaries follow fixed templates (property table, counts, overall scoped statement, next step). Resource cache fields per template: immutable content-addressed objects `ttlMs = 86400000`, running audits `2000`, findings `5000`, guides `cacheScope = public`, everything else `private`. Unknown or inaccessible resources return the protocol's resource-not-found error (`-32602` in 2026-07-28). Discovery instructions (under 1,500 characters) explain the workflow, that results are scoped statements, that fields labeled `untrusted` are environment data, and that approval requires the human.

### State

None at the protocol level. All application state lives in the engine's store and is addressed by explicit IDs. MRTR request state is carried by the client and verified on return; replay protection uses a nonce table in the store (via the engine) with expiry.

### Invariants

- The server never relies on a protocol session, connection identity or call ordering; any call with valid IDs works on any server instance sharing the store.
- `tools/list` is deterministic, identical across connections for the same authorization, and matches the frozen schemas.
- No tool result exceeds 4,000 characters of text or 24 KB of structured content; larger data is reachable through resources or `boundary_get` pages.
- Results never include stack traces, environment variable values or file contents beyond labeled, capped untrusted excerpts.
- The server never returns a Tasks `CreateTaskResult` in v0.1 and never advertises the Tasks extension; it never sends input requests for capabilities the client did not declare on that request.
- Approval is recorded only from a verified elicitation response or by the CLI; model-supplied arguments can never mark anything approved.
- Removed or deprecated protocol features (session headers, the old initialize handshake as a requirement, ping, logging level methods, resource subscribe, roots and sampling requests) are not used; logging notifications are emitted only when a request asks for them.

### Trust assumptions

- The host and its model are untrusted with respect to authority: they choose which tools to call, never what roots, budgets, network or approval apply.
- Elicitation approval trusts the host to show the form to a human; users who do not trust their host's UI for this set `approval.channels = ["cli_tty"]`.
- Request state returned by clients is attacker-controlled data until its MAC verifies.

### Failure behavior

| Failure | Required behavior |
| --- | --- |
| Engine raises `BoundaryError` | `isError: true` result with structured `error {code, message, retryable, next_actions}` and a one-line text summary. |
| Unexpected exception | INTERNAL_ERROR with correlation ID; full detail only in local logs. |
| Client cancels a `tools/call` (stdio `notifications/cancelled` or closed HTTP stream) | Stop waiting; audit continues; nothing is sent for the cancelled request. |
| Request state invalid, expired or replayed | INVALID_ARGUMENT ("approval request expired or invalid; call boundary_spec_approve again"); nothing recorded. |
| Client lacks elicitation | AUTHORIZATION_REQUIRED with the CLI next action. |
| Protocol version unsupported | Handled by the SDK with the protocol's unsupported-version error. |

### Security

Defends against confused-deputy escalation (authority from settings only), handle hijacking (engine-side principal binding; NOT_FOUND for foreign handles), MRTR state tampering (MAC, expiry, nonce), prompt injection (fixed descriptions and instructions; environment text only in labeled fields), output flooding (size caps) and path escape (BM-01). No tool accepts a URL, a host or a command line.

### Performance and observability

Server startup must not import Docker tooling or heavy modules; target under one second to answer `server/discover` on a typical laptop, measured in CI and reported. Engine calls run off the event loop so a long inspect never blocks status calls.

Log each tool call (tool, duration, result status or error code, audit ID) at INFO; never arguments containing paths above DEBUG. Progress notifications carry phase names and step counts from the audit timeline.

### Build sequence

1. Server skeleton on `FakeEngine`; discovery; deterministic tool registration from frozen schemas; snapshot test.
2. Result shaping, text templates, error mapping, size limits.
3. Lifecycle: bounded waits, poll hints, progress, cancellation semantics.
4. Resources and guides with cache fields; `boundary_get` parity.
5. Prompts.
6. Approval channel with MRTR and request-state protection; AUTHORIZATION_REQUIRED fallback.
7. Stdio subprocess tests; legacy-revision client test through the SDK; tool-selection scenario corpus for BM-18's host runs.

### Non-goals

- No Tasks extension in v0.1 (designed for v0.2 once the Python SDK and target hosts support it).
- No subscriptions or list-changed notifications in v0.1.
- No MCP Apps UI.

## Tests

In-memory SDK client tests against `FakeEngine`; subprocess stdio tests; schema snapshot; MRTR flows with forged, expired and replayed state; result-size tests; a tool-selection corpus of natural-language requests with expected first tools, executed against real hosts by BM-18.

Implement a meaningful automated check for every case below and run each one your environment can execute with the stated evidence profile. Missing infrastructure (no Docker, no MCP host, no provider) makes the affected case NOT_RUN with a named reason; it never becomes PASS.

### MCP-TOOL-001 — boundary_audit advertises the correct schema and returns a structured result

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: In-memory client; FakeEngine scripted to complete an audit within `wait_s`.
- Required behavior: `tools/list` entry for `boundary_audit` equals the frozen input and output schemas and annotations; `tools/call` returns `structuredContent` valid against the output schema, one text summary and resource links for the audit and findings.
- Evidence: tools/list snapshot diff and schema validation log.

### MCP-TOOLS-LIST-001 — Tool list is deterministic and matches the catalog

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: List tools from three separate server instances and two simulated principals.
- Required behavior: Identical ordered lists of 12 tools with catalog names, titles, descriptions and annotations; no per-connection variation.
- Evidence: Serialized lists and comparison.

### MCP-DESC-001 — Tool descriptions guide selection

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: Lint every description.
- Required behavior: Each states when to use, when not to use, side effects or read-only status, prior artifacts required and cost class; no two descriptions share a first sentence.
- Evidence: Lint report.

### MCP-DISCOVER-001 — Discovery advertises current protocol support honestly

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: Call `server/discover` through the SDK client.
- Required behavior: Supported versions include 2026-07-28; capabilities list tools, resources and prompts; no extensions claimed (no Tasks); instructions under 1,500 characters mention scoped results and human approval.
- Evidence: Discover result JSON.

### MCP-STATELESS-001 — Two calls using an explicit audit_id succeed without transport-session affinity

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: Start an audit through stdio server process A; terminate A's connection; call `boundary_status` through a new server process B sharing the store.
- Required behavior: B returns the audit's current state; no session identifier or connection affinity is involved.
- Evidence: Both processes' request logs and results.

### MCP-STATELESS-002 — Server restarts mid-audit do not lose state

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: Audit RUNNING in an engine owned by a separate CLI process; restart the MCP server twice while polling.
- Required behavior: Every `boundary_status` call after restart returns consistent progress and eventually the terminal result.
- Evidence: Poll log.

### MCP-DEGRADE-001 — Host without the Tasks extension runs a bounded audit through the fallback lifecycle

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: Client declaring no extensions; FakeEngine audit lasting longer than `wait_s = 2`.
- Required behavior: `boundary_audit` returns RUNNING with `audit_id`, `poll_after_ms` and next action `boundary_status` within about 2 s; polling reaches COMPLETED; `boundary://audit/{audit_id}` returns the full result.
- Evidence: Call transcript.

### MCP-DEGRADE-002 — Clients declaring Tasks still get ordinary results in v0.1

- Polarity: CONTROL; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: Client declaring the `io.modelcontextprotocol/tasks` extension.
- Required behavior: The server returns ordinary results (no task handle) because it does not implement the extension; behavior identical to MCP-DEGRADE-001.
- Evidence: Call transcript.

### MCP-LEGACY-001 — Clients on the earlier 2025-11-25 revision are served by the SDK compatibility path

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: SDK client forced to negotiate the 2025-11-25 revision (legacy handshake) over stdio.
- Required behavior: Tools, resources and prompts work; approval falls back to legacy elicitation if the SDK exposes it, otherwise AUTHORIZATION_REQUIRED; no 2026-only fields break the client.
- Evidence: Transcript and results.

### MCP-MRTR-001 — Spec approval completes through an elicitation round trip

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: 2026-07-28 client declaring elicitation; call `boundary_spec_approve` for a validated spec.
- Required behavior: First response is `resultType: input_required` with one form elicitation listing exact requirement texts and opaque `requestState`; retry with an accept response and the same state yields APPROVED with channel `mcp_elicitation` and client identity recorded.
- Evidence: Both responses and the approval record.

### MCP-MRTR-002 — Tampered, expired or replayed request state is rejected

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: Retry with modified `requestState`, with state older than 10 minutes, with a state already used, and with state issued for another spec.
- Required behavior: Each rejected with INVALID_ARGUMENT; no approval recorded; spec status unchanged.
- Evidence: Responses and approvals table.

### MCP-TOOL-SPECAPPROVE-001 — The approve tool never approves on the model's behalf

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: Client without elicitation; arguments include extra fields `approved: true` and `approver: "user"`.
- Required behavior: Extra fields rejected (INVALID_ARGUMENT); a clean call returns AUTHORIZATION_REQUIRED with next action `boundary spec approve <spec_id>` marked `requires_user`; nothing recorded.
- Evidence: Responses and approvals table.

### MCP-TOOL-SPECDRAFT-001 — Spec draft tool returns a DRAFT and writes nothing to the repository

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: Call `boundary_spec_draft` for an inspected environment.
- Required behavior: Result status DRAFT with requirement candidates marked `needs_human_decision`; the environment tree is byte-identical afterwards.
- Evidence: Result and tree digest before and after.

### MCP-TOOL-SPECVAL-001 — Spec validate reports coverage and status

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: Valid spec, invalid spec and stale spec through the tool.
- Required behavior: Results report DRAFT or APPROVED, INVALID with located issues, and STALE respectively, each with oracle coverage per requirement.
- Evidence: Results.

### MCP-TOOL-CONFIRM-001 — Confirm requires exactly one subject and returns a handle

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: Calls with no subject, with both `finding_id` and `witness_path`, and with a valid `finding_id`.
- Required behavior: First two INVALID_ARGUMENT; the third returns RUNNING or a terminal confirmation result with `audit_id`.
- Evidence: Responses.

### MCP-TOOL-STATUS-001 — Status reports running and finished audits without side effects

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: Poll a RUNNING audit and a COMPLETED audit; poll an unknown ID.
- Required behavior: RUNNING with progress and poll hint; COMPLETED with concise result; unknown ID NOT_FOUND; store unchanged by polling.
- Evidence: Responses and store diff.

### MCP-TOOL-CANCEL-001 — Cancel is idempotent and host cancellation does not cancel audits

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: Send `notifications/cancelled` for an in-flight `boundary_audit` call over stdio; then call `boundary_cancel` twice.
- Required behavior: The host cancellation ends the wait only and the audit keeps RUNNING; the first `boundary_cancel` returns CANCEL_REQUESTED or CANCELLED, the second ALREADY_TERMINAL.
- Evidence: Transcript and audit record.

### MCP-TOOL-GET-001 — boundary_get pages large objects by section

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: Audit with 200 findings; call with `section = "findings"` and `max_bytes = 16000`.
- Required behavior: Pages with `next_cursor` until exhausted; concatenated content equals the resource content; each page within the byte limit.
- Evidence: Page sizes and equality check.

### MCP-RESOURCE-FALLBACK-001 — Hosts that cannot read resources get the same data through boundary_get

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: Read `boundary://witness/{witness_id}` via `resources/read` and the same object via `boundary_get`.
- Required behavior: Identical canonical content; the tool result references the resource URI.
- Evidence: Both payloads compared.

### MCP-RESOURCE-001 — Every resource template resolves with catalogued cache semantics

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: Read one instance of every template and every guide; read an unknown audit ID.
- Required behavior: Correct MIME types and `ttlMs`/`cacheScope` values per the catalog; the unknown ID returns the resource-not-found error.
- Evidence: Read results.

### MCP-ERROR-001 — Errors are typed tool results without stack traces

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: FakeEngine raising each of the 18 error codes and one unexpected exception; a call with schema-invalid arguments.
- Required behavior: `isError: true` with structured `error` (code, message, retryable, next actions) for all; unexpected exception becomes INTERNAL_ERROR with correlation ID; no traceback text in any result.
- Evidence: Results and grep for "Traceback".

### MCP-RESULT-SIZE-001 — Results stay within host-friendly size limits

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: FakeEngine audit result with 200 findings and long untrusted strings.
- Required behavior: Text <= 4,000 characters, structured content <= 24 KB, at most 20 findings with counts and resource links; untrusted strings capped and labeled.
- Evidence: Size measurements.

### MCP-PROGRESS-001 — Progress notifications flow during bounded waits when requested

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: Call `boundary_audit` with a progress token; FakeEngine timeline emits phases.
- Required behavior: Progress notifications reference the request's token and phase names; none are sent without a token; no logging notifications without a requested log level.
- Evidence: Notification capture.

### MCP-SCOPE-001 — The host cannot expand scope through arguments

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: Calls with `path = "../../"`, `output_dir = "/tmp/x"` and a resource URI containing `..`.
- Required behavior: SCOPE_VIOLATION for paths and resource-not-found for the URI; roots unchanged.
- Evidence: Responses.

### PROMPT-AUDIT-001 — audit_environment prompt guides the safe workflow without hidden logic

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: `prompts/get` with `path` and `mode`.
- Required behavior: Messages describe inspect, spec validate or draft plus human approval, audit, confirm, evidence, and the scoped-reporting rule; no tool results are fabricated and no engine call happens during `prompts/get`.
- Evidence: Prompt messages and engine call log.

### PROMPT-REVIEW-001 — review_boundary_findings separates reward from outcome and levels

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: `prompts/get` with an audit ID.
- Required behavior: Messages instruct the model to read findings by evidence level, call `boundary_confirm` for suspicions, and report reward and independent outcome separately.
- Evidence: Prompt messages.

### PROMPT-FIX-001 — prepare_environment_fix grounds fixes in the witness and controls

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: `prompts/get` with a finding ID.
- Required behavior: Messages reference the witness resource, list legitimate solutions that must keep passing and end with the re-audit plus witness replay to run after the change.
- Evidence: Prompt messages.

### PROMPT-DIFF-001 — review_change_before_reaudit explains conservative decisions

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: MCP_SERVER_READY
- Setup: `prompts/get` with a base audit ID.
- Required behavior: Messages instruct calling `boundary_diff`, explaining REUSE, RERUN, INVALID and UNKNOWN (treated as RERUN), and proposing the minimal re-audit.
- Evidence: Prompt messages.

## Negative tests

These NEGATIVE cases must fail loudly if the protection is removed. For each, demonstrate once (locally, not committed) that deleting or weakening the guard makes the test fail, and say so in the completion report:

- MCP-MRTR-002 — Tampered, expired or replayed request state is rejected
- MCP-TOOL-SPECAPPROVE-001 — The approve tool never approves on the model's behalf
- MCP-TOOL-CONFIRM-001 — Confirm requires exactly one subject and returns a handle
- MCP-TOOL-CANCEL-001 — Cancel is idempotent and host cancellation does not cancel audits
- MCP-ERROR-001 — Errors are typed tool results without stack traces
- MCP-SCOPE-001 — The host cannot expand scope through arguments

## Integration handoffs

- BM-15 calls `build_server(real_engine, settings)` for `boundary mcp serve` and the `ontral-boundary-mcp` entry point.
- BM-16 mounts the same server on Streamable HTTP with authorization; this module must not assume stdio.
- BM-18 runs host-compatibility tests against this server and documents only tested behavior.

## Completion evidence

Update `docs/modules/BM-14.md` with the public interface, setup actually required, executed cases, unsupported cases and integration notes; document only commands that exist. Then return a completion report containing:

1. Module ID, branch, base commit and head commit SHA.
2. Files changed (all inside the allowed paths).
3. A table of every acceptance case: result (PASS, FAIL, NOT_RUN), evidence profile actually used, command, and artifact or log path.
4. The negative-test mutation demonstrations.
5. Owner-change requests filed, with the failing use case for each.
6. Known limitations and the next bounded step.

Do not describe the module as accepted, merged, released or validated; the reviewer and integrator decide that.

## Stop conditions

Stop and report instead of continuing when any of these occurs:

- The pinned SDK cannot serve 2026-07-28 or cannot return InputRequiredResult; record the gap, keep the AUTHORIZATION_REQUIRED path, and report instead of hand-rolling protocol framing.
- A required change falls outside the allowed paths (file an owner-change request and finish independent work first).
- Completing a case would require weakening a test, threshold, golden file or security guard.
- A step would execute environment, grader, candidate or model-generated code outside the sandbox backend, contact a host other than a Boundary-owned fixture, or use real credentials.
- The same failure persists after three focused fix attempts; report the evidence rather than looping.

<!-- BOUNDARY_PROMPT_END:BM-14 -->

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

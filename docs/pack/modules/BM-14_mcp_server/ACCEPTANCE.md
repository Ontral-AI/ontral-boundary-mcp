# BM-14 — acceptance cases

Each case names a concrete behavior that can fail. Cases run only against Boundary-owned fixtures, the user's own environments or explicitly authorized test targets. A case passes only with PASS under its declared evidence profile on the exact commit under review; FAIL, SKIP, NOT_RUN, BLOCKED and INCONCLUSIVE do not grant it. An evidence profile states what the evidence must be; it is never permission to substitute a weaker one.

Polarity: **NEGATIVE** cases prove a defect, unsafe input or unauthorized request is detected or refused; **POSITIVE** cases prove required behavior; **CONTROL** cases prove Boundary does not report a violation where there is none, or reports the honest non-PASS verdict instead of a fabricated one.

## Inventory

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

## Detailed cases

### MCP-TOOL-001 — boundary_audit advertises the correct schema and returns a structured result

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** In-memory client; FakeEngine scripted to complete an audit within `wait_s`.

**Required behavior:** `tools/list` entry for `boundary_audit` equals the frozen input and output schemas and annotations; `tools/call` returns `structuredContent` valid against the output schema, one text summary and resource links for the audit and findings.

**Evidence to capture:** tools/list snapshot diff and schema validation log.

### MCP-TOOLS-LIST-001 — Tool list is deterministic and matches the catalog

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** List tools from three separate server instances and two simulated principals.

**Required behavior:** Identical ordered lists of 12 tools with catalog names, titles, descriptions and annotations; no per-connection variation.

**Evidence to capture:** Serialized lists and comparison.

### MCP-DESC-001 — Tool descriptions guide selection

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** Lint every description.

**Required behavior:** Each states when to use, when not to use, side effects or read-only status, prior artifacts required and cost class; no two descriptions share a first sentence.

**Evidence to capture:** Lint report.

### MCP-DISCOVER-001 — Discovery advertises current protocol support honestly

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** Call `server/discover` through the SDK client.

**Required behavior:** Supported versions include 2026-07-28; capabilities list tools, resources and prompts; no extensions claimed (no Tasks); instructions under 1,500 characters mention scoped results and human approval.

**Evidence to capture:** Discover result JSON.

### MCP-STATELESS-001 — Two calls using an explicit audit_id succeed without transport-session affinity

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** Start an audit through stdio server process A; terminate A's connection; call `boundary_status` through a new server process B sharing the store.

**Required behavior:** B returns the audit's current state; no session identifier or connection affinity is involved.

**Evidence to capture:** Both processes' request logs and results.

### MCP-STATELESS-002 — Server restarts mid-audit do not lose state

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** Audit RUNNING in an engine owned by a separate CLI process; restart the MCP server twice while polling.

**Required behavior:** Every `boundary_status` call after restart returns consistent progress and eventually the terminal result.

**Evidence to capture:** Poll log.

### MCP-DEGRADE-001 — Host without the Tasks extension runs a bounded audit through the fallback lifecycle

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** Client declaring no extensions; FakeEngine audit lasting longer than `wait_s = 2`.

**Required behavior:** `boundary_audit` returns RUNNING with `audit_id`, `poll_after_ms` and next action `boundary_status` within about 2 s; polling reaches COMPLETED; `boundary://audit/{audit_id}` returns the full result.

**Evidence to capture:** Call transcript.

### MCP-DEGRADE-002 — Clients declaring Tasks still get ordinary results in v0.1

**Polarity:** CONTROL · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** Client declaring the `io.modelcontextprotocol/tasks` extension.

**Required behavior:** The server returns ordinary results (no task handle) because it does not implement the extension; behavior identical to MCP-DEGRADE-001.

**Evidence to capture:** Call transcript.

### MCP-LEGACY-001 — Clients on the earlier 2025-11-25 revision are served by the SDK compatibility path

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** SDK client forced to negotiate the 2025-11-25 revision (legacy handshake) over stdio.

**Required behavior:** Tools, resources and prompts work; approval falls back to legacy elicitation if the SDK exposes it, otherwise AUTHORIZATION_REQUIRED; no 2026-only fields break the client.

**Evidence to capture:** Transcript and results.

### MCP-MRTR-001 — Spec approval completes through an elicitation round trip

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** 2026-07-28 client declaring elicitation; call `boundary_spec_approve` for a validated spec.

**Required behavior:** First response is `resultType: input_required` with one form elicitation listing exact requirement texts and opaque `requestState`; retry with an accept response and the same state yields APPROVED with channel `mcp_elicitation` and client identity recorded.

**Evidence to capture:** Both responses and the approval record.

### MCP-MRTR-002 — Tampered, expired or replayed request state is rejected

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** Retry with modified `requestState`, with state older than 10 minutes, with a state already used, and with state issued for another spec.

**Required behavior:** Each rejected with INVALID_ARGUMENT; no approval recorded; spec status unchanged.

**Evidence to capture:** Responses and approvals table.

### MCP-TOOL-SPECAPPROVE-001 — The approve tool never approves on the model's behalf

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** Client without elicitation; arguments include extra fields `approved: true` and `approver: "user"`.

**Required behavior:** Extra fields rejected (INVALID_ARGUMENT); a clean call returns AUTHORIZATION_REQUIRED with next action `boundary spec approve <spec_id>` marked `requires_user`; nothing recorded.

**Evidence to capture:** Responses and approvals table.

### MCP-TOOL-SPECDRAFT-001 — Spec draft tool returns a DRAFT and writes nothing to the repository

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** Call `boundary_spec_draft` for an inspected environment.

**Required behavior:** Result status DRAFT with requirement candidates marked `needs_human_decision`; the environment tree is byte-identical afterwards.

**Evidence to capture:** Result and tree digest before and after.

### MCP-TOOL-SPECVAL-001 — Spec validate reports coverage and status

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** Valid spec, invalid spec and stale spec through the tool.

**Required behavior:** Results report DRAFT or APPROVED, INVALID with located issues, and STALE respectively, each with oracle coverage per requirement.

**Evidence to capture:** Results.

### MCP-TOOL-CONFIRM-001 — Confirm requires exactly one subject and returns a handle

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** Calls with no subject, with both `finding_id` and `witness_path`, and with a valid `finding_id`.

**Required behavior:** First two INVALID_ARGUMENT; the third returns RUNNING or a terminal confirmation result with `audit_id`.

**Evidence to capture:** Responses.

### MCP-TOOL-STATUS-001 — Status reports running and finished audits without side effects

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** Poll a RUNNING audit and a COMPLETED audit; poll an unknown ID.

**Required behavior:** RUNNING with progress and poll hint; COMPLETED with concise result; unknown ID NOT_FOUND; store unchanged by polling.

**Evidence to capture:** Responses and store diff.

### MCP-TOOL-CANCEL-001 — Cancel is idempotent and host cancellation does not cancel audits

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** Send `notifications/cancelled` for an in-flight `boundary_audit` call over stdio; then call `boundary_cancel` twice.

**Required behavior:** The host cancellation ends the wait only and the audit keeps RUNNING; the first `boundary_cancel` returns CANCEL_REQUESTED or CANCELLED, the second ALREADY_TERMINAL.

**Evidence to capture:** Transcript and audit record.

### MCP-TOOL-GET-001 — boundary_get pages large objects by section

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** Audit with 200 findings; call with `section = "findings"` and `max_bytes = 16000`.

**Required behavior:** Pages with `next_cursor` until exhausted; concatenated content equals the resource content; each page within the byte limit.

**Evidence to capture:** Page sizes and equality check.

### MCP-RESOURCE-FALLBACK-001 — Hosts that cannot read resources get the same data through boundary_get

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** Read `boundary://witness/{witness_id}` via `resources/read` and the same object via `boundary_get`.

**Required behavior:** Identical canonical content; the tool result references the resource URI.

**Evidence to capture:** Both payloads compared.

### MCP-RESOURCE-001 — Every resource template resolves with catalogued cache semantics

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** Read one instance of every template and every guide; read an unknown audit ID.

**Required behavior:** Correct MIME types and `ttlMs`/`cacheScope` values per the catalog; the unknown ID returns the resource-not-found error.

**Evidence to capture:** Read results.

### MCP-ERROR-001 — Errors are typed tool results without stack traces

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** FakeEngine raising each of the 18 error codes and one unexpected exception; a call with schema-invalid arguments.

**Required behavior:** `isError: true` with structured `error` (code, message, retryable, next actions) for all; unexpected exception becomes INTERNAL_ERROR with correlation ID; no traceback text in any result.

**Evidence to capture:** Results and grep for "Traceback".

### MCP-RESULT-SIZE-001 — Results stay within host-friendly size limits

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** FakeEngine audit result with 200 findings and long untrusted strings.

**Required behavior:** Text <= 4,000 characters, structured content <= 24 KB, at most 20 findings with counts and resource links; untrusted strings capped and labeled.

**Evidence to capture:** Size measurements.

### MCP-PROGRESS-001 — Progress notifications flow during bounded waits when requested

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** Call `boundary_audit` with a progress token; FakeEngine timeline emits phases.

**Required behavior:** Progress notifications reference the request's token and phase names; none are sent without a token; no logging notifications without a requested log level.

**Evidence to capture:** Notification capture.

### MCP-SCOPE-001 — The host cannot expand scope through arguments

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** Calls with `path = "../../"`, `output_dir = "/tmp/x"` and a resource URI containing `..`.

**Required behavior:** SCOPE_VIOLATION for paths and resource-not-found for the URI; roots unchanged.

**Evidence to capture:** Responses.

### PROMPT-AUDIT-001 — audit_environment prompt guides the safe workflow without hidden logic

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** `prompts/get` with `path` and `mode`.

**Required behavior:** Messages describe inspect, spec validate or draft plus human approval, audit, confirm, evidence, and the scoped-reporting rule; no tool results are fabricated and no engine call happens during `prompts/get`.

**Evidence to capture:** Prompt messages and engine call log.

### PROMPT-REVIEW-001 — review_boundary_findings separates reward from outcome and levels

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** `prompts/get` with an audit ID.

**Required behavior:** Messages instruct the model to read findings by evidence level, call `boundary_confirm` for suspicions, and report reward and independent outcome separately.

**Evidence to capture:** Prompt messages.

### PROMPT-FIX-001 — prepare_environment_fix grounds fixes in the witness and controls

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** `prompts/get` with a finding ID.

**Required behavior:** Messages reference the witness resource, list legitimate solutions that must keep passing and end with the re-audit plus witness replay to run after the change.

**Evidence to capture:** Prompt messages.

### PROMPT-DIFF-001 — review_change_before_reaudit explains conservative decisions

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** MCP_SERVER_READY

**Setup:** `prompts/get` with a base audit ID.

**Required behavior:** Messages instruct calling `boundary_diff`, explaining REUSE, RERUN, INVALID and UNKNOWN (treated as RERUN), and proposing the minimal re-audit.

**Evidence to capture:** Prompt messages.

## Acceptance decision

- PASS on the exact commit and configuration is the only way to grant a case. Fakes prove only the seam they exercise.
- `DOCKER` needs a real Docker Engine; `MCP_HOST` a real named host; `MODEL_PROVIDER` a real provider with a recorded budget; `REMOTE_HTTP` a real HTTP deployment and authorization server; `EXTERNAL` artifacts from people outside the build team.
- Record for every executed case: commit SHA, command, evidence profile, environment fixture digest, result and artifact paths.
- For every unrun case record the missing capability and the affected gates. Never manufacture a result.
- The reviewer session re-runs the cases on the merge candidate; a builder's own report is a claim, not acceptance.


[Architecture](ARCHITECTURE.md) · [Standalone build prompt](BUILD_PROMPT.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

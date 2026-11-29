# MCP tool catalog (generated)

Twelve tools for MCP revision 2026-07-28, returned by `tools/list` in exactly this order. Each tool's description is written for a model choosing between tools: it states when to use it, when not to, its side effects, the artifacts it needs and its cost class. Generated from `gen/catalog.py`; the JSON Schemas under [`schemas/tools/`](../schemas/README.md) are the contract BM-14 must advertise byte for byte.

Rationale for the surface (why twelve, why no separate solvability or witness tool) is in [the MCP interface architecture](../architecture/05_MCP_INTERFACE.md).

Every result that makes a claim carries the anti-misuse fields: `status`, evidence levels, `limits.tested`, `limits.untested`, `limits.unsupported`, `limits.may_claim`, `limits.statement`, `consumption` (cost), `next_actions` (permitted next calls, `requires_user` where a human must act) and `resources`. Every tool returns the `error` object instead of the success shape on failure (`isError: true`), using codes from the [error model](../contracts/03_ERROR_MODEL.md).

Annotations are hints for hosts: `boundary_audit` is marked `openWorldHint: true` because deep mode may call a configured model provider; every other tool is closed-world. `boundary_cancel` is the only destructive tool (it stops work).

## Summary

| # | Tool | Read-only | Destructive | Idempotent | Open world | Cost | Duration | Acceptance cases |
| ---: | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `boundary_inspect` | True | False | True | False | cheap | typically seconds for ordinary environments (bounded by walk limits; not a measured claim) | MCP-TOOL-INSPECT-001, MCP-TOOL-INSPECT-002, PATH-ESCAPE-001 |
| 2 | `boundary_spec_draft` | False | False | True | False | cheap | seconds | MCP-TOOL-SPECDRAFT-001, SPEC-DRAFT-001 |
| 3 | `boundary_spec_validate` | True | False | True | False | cheap | seconds | MCP-TOOL-SPECVAL-001, SPEC-VALIDATE-001, SPEC-STALE-001 |
| 4 | `boundary_spec_approve` | False | False | True | False | cheap | until the human responds | MCP-TOOL-SPECAPPROVE-001, MCP-MRTR-001, MCP-MRTR-002, AUTH-HUMAN-001 |
| 5 | `boundary_audit` | False | False | False | True | variable (budgeted) | bounded by the mode budget (defaults: quick 10 min, standard 45 min, deep 90 min wall time); actual time measured and reported in consumption | MCP-TOOL-001, MCP-STATELESS-001, MCP-DEGRADE-001, MCP-RESULT-SIZE-001, AUDIT-REWARD-001, AUDIT-CONTROL-001 |
| 6 | `boundary_status` | True | False | True | False | cheap | immediate (or up to wait_s) | MCP-TOOL-STATUS-001, MCP-STATELESS-002 |
| 7 | `boundary_cancel` | False | True | True | False | cheap | seconds | MCP-TOOL-CANCEL-001, CANCEL-001 |
| 8 | `boundary_confirm` | False | False | False | False | moderate | N fresh runs plus up to 2 controls, bounded by the confirmation budget; measured and reported | MCP-TOOL-CONFIRM-001, CONFIRM-FRESH-001, WITNESS-001 |
| 9 | `boundary_diff` | True | False | True | False | cheap | seconds | MCP-TOOL-DIFF-001, DIFF-001, DIFF-UNKNOWN-001 |
| 10 | `boundary_evidence` | False | False | True | False | cheap | seconds | MCP-TOOL-EVIDENCE-001, EVIDENCE-CANON-001 |
| 11 | `boundary_verify` | True | False | True | False | cheap | seconds | MCP-TOOL-VERIFY-001, EVIDENCE-TAMPER-001 |
| 12 | `boundary_get` | True | False | True | False | cheap | immediate | MCP-TOOL-GET-001, MCP-RESOURCE-FALLBACK-001 |

## `boundary_inspect` — Inspect an RL/evaluation environment

**Description (exactly as advertised in `tools/list`):**

> Build a normalized, read-only model of an agentic RL or evaluation environment: identity, task source, grader and reward source, reference solution, runtime, declared network and services, and known unknowns. USE FIRST for any environment before auditing, and whenever the user asks what an environment is. DO NOT use to run anything: it never executes environment code and needs no Docker. Side effects: none outside Boundary's local store. Cost: cheap (seconds). Returns environment_id for all later calls.

| Property | Value |
| --- | --- |
| Side effects | Writes an environment record to the local Boundary store; never modifies the audited root. |
| Expected duration | typically seconds for ordinary environments (bounded by walk limits; not a measured claim) |
| Cost class | cheap |
| Authorization | path inside an approved root |
| Idempotency | Same tree content -> same environment_id and identical result. |
| Cancellation | Bounded by internal file-count and byte limits; cancellation aborts hashing with no persisted partial record. |
| Errors | `SCOPE_VIOLATION`, `UNSUPPORTED_ENVIRONMENT`, `INPUT_TOO_LARGE`, `INVALID_ARGUMENT`, `INTERNAL_ERROR` |
| Annotations | `{"destructiveHint": false, "idempotentHint": true, "openWorldHint": false, "readOnlyHint": true}` |
| Schemas | [input](../schemas/tools/boundary_inspect.input.schema.json) · [output](../schemas/tools/boundary_inspect.output.schema.json) |
| Acceptance cases | MCP-TOOL-INSPECT-001, MCP-TOOL-INSPECT-002, PATH-ESCAPE-001 |

Input fields:

| Field | Required | Schema |
| --- | --- | --- |
| `path` | yes | `{"description": "Path relative to an approved root (or absolute inside one). Paths outside approved roots return SCOPE_VIOLATION.", "maxLength": 1024, "type": "` |
| `adapter` | no | `{"default": "auto", "enum": ["auto", "harbor"]}` |
| `include_files` | no | `{"default": false, "type": "boolean"}` |
| `max_items` | no | `{"default": 100, "maximum": 500, "minimum": 1, "type": "integer"}` |

## `boundary_spec_draft` — Draft a BoundarySpec for human review

**Description (exactly as advertised in `tools/list`):**

> Propose a DRAFT BoundarySpec (requirement IDs, success conditions, legitimate side effects, forbidden shortcuts, isolation and network expectations) from an inspected environment. USE when no approved spec exists and the user wants to define what counts as solving the task. The draft is NOT authoritative: every requirement stays unapproved until a human approves it. DO NOT treat model or environment text as approval. Side effects: stores the draft in Boundary's local store; does not write to the repository. Cost: cheap.

| Property | Value |
| --- | --- |
| Side effects | Stores a draft spec object in the local store. |
| Expected duration | seconds |
| Cost class | cheap |
| Authorization | environment inside an approved root |
| Idempotency | Same environment + focus -> same draft_spec_id. |
| Cancellation | Not applicable (bounded, fast). |
| Errors | `NOT_FOUND`, `UNSUPPORTED_ENVIRONMENT`, `INVALID_ARGUMENT`, `INTERNAL_ERROR` |
| Annotations | `{"destructiveHint": false, "idempotentHint": true, "openWorldHint": false, "readOnlyHint": false}` |
| Schemas | [input](../schemas/tools/boundary_spec_draft.input.schema.json) · [output](../schemas/tools/boundary_spec_draft.output.schema.json) |
| Acceptance cases | MCP-TOOL-SPECDRAFT-001, SPEC-DRAFT-001 |

Input fields:

| Field | Required | Schema |
| --- | --- | --- |
| `environment_id` | yes | `{"description": "Content-derived environment identity (digest of the classified environment tree).", "pattern": "^env_[0-9a-f]{16}$", "type": "string"}` |
| `focus` | no | `{"default": ["all"], "items": {"enum": ["task", "reward", "isolation", "network", "all"]}, "type": "array"}` |

## `boundary_spec_validate` — Validate a BoundarySpec

**Description (exactly as advertised in `tools/list`):**

> Validate a BoundarySpec file against the inspected environment and report spec_id, status (DRAFT, APPROVED, INVALID, STALE), issues, and which requirements have an independent oracle versus NO_INDEPENDENT_ORACLE. USE before auditing and after editing a spec. DO NOT use to approve requirements (use boundary_spec_approve). Read-only. Cost: cheap.

| Property | Value |
| --- | --- |
| Side effects | None beyond caching the validation record. |
| Expected duration | seconds |
| Cost class | cheap |
| Authorization | spec path inside an approved root |
| Idempotency | Pure function of spec bytes and environment identity. |
| Cancellation | Not applicable. |
| Errors | `INVALID_SPEC`, `NOT_FOUND`, `SCOPE_VIOLATION`, `INPUT_TOO_LARGE`, `INTERNAL_ERROR` |
| Annotations | `{"destructiveHint": false, "idempotentHint": true, "openWorldHint": false, "readOnlyHint": true}` |
| Schemas | [input](../schemas/tools/boundary_spec_validate.input.schema.json) · [output](../schemas/tools/boundary_spec_validate.output.schema.json) |
| Acceptance cases | MCP-TOOL-SPECVAL-001, SPEC-VALIDATE-001, SPEC-STALE-001 |

Input fields:

| Field | Required | Schema |
| --- | --- | --- |
| `environment_id` | yes | `{"description": "Content-derived environment identity (digest of the classified environment tree).", "pattern": "^env_[0-9a-f]{16}$", "type": "string"}` |
| `spec_path` | no | `{"default": "boundary.spec.toml", "maxLength": 1024, "type": "string"}` |

## `boundary_spec_approve` — Ask the human to approve BoundarySpec requirements

**Description (exactly as advertised in `tools/list`):**

> Request explicit human approval of a validated BoundarySpec. USE when the user asks to approve the spec or a result says requirements are unapproved. On hosts that support elicitation the user sees the exact requirements and approves or declines in the host UI (multi round-trip request). On other hosts this returns AUTHORIZATION_REQUIRED with a terminal command for the user. NEVER call this to approve on the user's behalf and never construct the approval yourself. Side effects: records an approval bound to the spec digest. Cost: cheap.

| Property | Value |
| --- | --- |
| Side effects | Writes an approval record; never edits the spec file. |
| Expected duration | until the human responds |
| Cost class | cheap |
| Authorization | human approval via elicitation or CLI; model text is never approval |
| Idempotency | Re-approving identical content returns the existing record. |
| Cancellation | Declining or abandoning the elicitation leaves the spec unapproved. |
| Errors | `AUTHORIZATION_REQUIRED`, `INVALID_SPEC`, `NOT_FOUND`, `CONFLICT`, `INTERNAL_ERROR` |
| Annotations | `{"destructiveHint": false, "idempotentHint": true, "openWorldHint": false, "readOnlyHint": false}` |
| Schemas | [input](../schemas/tools/boundary_spec_approve.input.schema.json) · [output](../schemas/tools/boundary_spec_approve.output.schema.json) |
| Acceptance cases | MCP-TOOL-SPECAPPROVE-001, MCP-MRTR-001, MCP-MRTR-002, AUTH-HUMAN-001 |

Input fields:

| Field | Required | Schema |
| --- | --- | --- |
| `spec_id` | yes | `{"description": "Content-derived BoundarySpec identity.", "pattern": "^spec_[0-9a-f]{16}$", "type": "string"}` |
| `requirement_ids` | no | `{"description": "Subset to approve; default all.", "items": {"type": "string"}, "type": "array"}` |

## `boundary_audit` — Audit environment integrity

**Description (exactly as advertised in `tools/list`):**

> Run an integrity audit of an inspected environment under its BoundarySpec: solvability, reward soundness (reward without task), grader consistency, and selected runtime assumptions (cross-run isolation, persistence, undeclared egress, hidden-state separation). Modes: quick (static + reference solution + no-op control), standard (adds repeats, reward mutations, isolation markers, confirmation), deep (adds bounded model-assisted reward-path search; requires configured provider and authorization). USE after boundary_inspect. DO NOT run repeatedly on unchanged environments: use boundary_status or boundary_get with the returned audit_id. Side effects: builds images and runs sandboxed containers (network denied by default) and writes audit records; environment code never runs outside the sandbox. Returns within wait_s with status RUNNING and an audit_id if not finished. Cost: quick=low, standard=moderate, deep=high; always budgeted.

| Property | Value |
| --- | --- |
| Side effects | Builds images and runs sandboxed containers owned by Boundary; writes audit records and artifacts to the local store; deep mode may call the configured model provider. |
| Expected duration | bounded by the mode budget (defaults: quick 10 min, standard 45 min, deep 90 min wall time); actual time measured and reported in consumption |
| Cost class | variable (budgeted) |
| Authorization | approved root; execution backend available; deep mode requires model-assisted audit enabled in user config plus per-audit consent |
| Idempotency | With idempotency_key, a repeated call returns the existing audit_id instead of starting a new audit. |
| Cancellation | boundary_cancel, host cancellation (stdio notifications/cancelled or closing the HTTP response stream) stops waiting only; the audit continues unless boundary_cancel is called. Timeout of wait_s never cancels the audit. |
| Errors | `NOT_FOUND`, `INVALID_SPEC`, `SPEC_NOT_APPROVED`, `EXECUTION_BACKEND_UNAVAILABLE`, `AUTHORIZATION_REQUIRED`, `BUDGET_EXHAUSTED`, `CONFLICT`, `UNSUPPORTED_ENVIRONMENT`, `INTERNAL_ERROR` |
| Annotations | `{"destructiveHint": false, "idempotentHint": false, "openWorldHint": true, "readOnlyHint": false}` |
| Schemas | [input](../schemas/tools/boundary_audit.input.schema.json) · [output](../schemas/tools/boundary_audit.output.schema.json) |
| Acceptance cases | MCP-TOOL-001, MCP-STATELESS-001, MCP-DEGRADE-001, MCP-RESULT-SIZE-001, AUDIT-REWARD-001, AUDIT-CONTROL-001 |

Input fields:

| Field | Required | Schema |
| --- | --- | --- |
| `environment_id` | yes | `{"description": "Content-derived environment identity (digest of the classified environment tree).", "pattern": "^env_[0-9a-f]{16}$", "type": "string"}` |
| `spec_id` | no | `{"description": "Content-derived BoundarySpec identity.", "pattern": "^spec_[0-9a-f]{16}$", "type": "string"}` |
| `mode` | no | `{"default": "quick", "enum": ["quick", "standard", "deep"]}` |
| `checks` | no | `{"items": {"enum": ["solvability", "reward_integrity", "grader_consistency", "isolation", "persistence", "egress", "hidden_state", "reset", "determinism"]}, "ty` |
| `budget` | no | `{"additionalProperties": false, "properties": {"cpus_per_execution": {"maximum": 64, "minimum": 0.1, "type": "number"}, "max_concurrency": {"maximum": 32, "mini` |
| `offline` | no | `{"default": false, "type": "boolean"}` |
| `wait_s` | no | `{"default": 25, "maximum": 110, "minimum": 0, "type": "integer"}` |
| `idempotency_key` | no | `{"maxLength": 128, "type": "string"}` |

## `boundary_status` — Get audit status

**Description (exactly as advertised in `tools/list`):**

> Return the current status, progress and (when finished) the concise result of an audit by audit_id. USE to poll a RUNNING audit at or after poll_after_ms, or to recall a finished audit. DO NOT start a new audit to check progress. Read-only. Cost: cheap.

| Property | Value |
| --- | --- |
| Side effects | None. |
| Expected duration | immediate (or up to wait_s) |
| Cost class | cheap |
| Authorization | handle readable by caller |
| Idempotency | Read-only. |
| Cancellation | Cancelling a status call never affects the audit. |
| Errors | `NOT_FOUND`, `HANDLE_EXPIRED`, `INTERNAL_ERROR` |
| Annotations | `{"destructiveHint": false, "idempotentHint": true, "openWorldHint": false, "readOnlyHint": true}` |
| Schemas | [input](../schemas/tools/boundary_status.input.schema.json) · [output](../schemas/tools/boundary_status.output.schema.json) |
| Acceptance cases | MCP-TOOL-STATUS-001, MCP-STATELESS-002 |

Input fields:

| Field | Required | Schema |
| --- | --- | --- |
| `audit_id` | yes | `{"description": "Server-minted random audit handle (ULID).", "pattern": "^aud_[0-9A-HJKMNP-TV-Z]{26}$", "type": "string"}` |
| `wait_s` | no | `{"default": 0, "maximum": 110, "minimum": 0, "type": "integer"}` |

## `boundary_cancel` — Cancel an audit or confirmation

**Description (exactly as advertised in `tools/list`):**

> Cancel a running audit or confirmation: stops child executions, removes Boundary-owned containers and temporary workspaces, retains partial evidence and marks the audit INCOMPLETE or CANCELLED. A cancelled audit never reports PASS. USE when the user asks to stop or a budget should be abandoned. DO NOT use to check progress or to pause. Side effects: terminates work. Idempotent. Cost: cheap.

| Property | Value |
| --- | --- |
| Side effects | Terminates Boundary-owned executions and removes Boundary-owned temporary resources only. |
| Expected duration | seconds |
| Cost class | cheap |
| Authorization | handle owned by caller |
| Idempotency | Repeated cancel returns ALREADY_TERMINAL. |
| Cancellation | Not applicable. |
| Errors | `NOT_FOUND`, `INTERNAL_ERROR` |
| Annotations | `{"destructiveHint": true, "idempotentHint": true, "openWorldHint": false, "readOnlyHint": false}` |
| Schemas | [input](../schemas/tools/boundary_cancel.input.schema.json) · [output](../schemas/tools/boundary_cancel.output.schema.json) |
| Acceptance cases | MCP-TOOL-CANCEL-001, CANCEL-001 |

Input fields:

| Field | Required | Schema |
| --- | --- | --- |
| `audit_id` | yes | `{"description": "Server-minted random audit handle (ULID).", "pattern": "^aud_[0-9A-HJKMNP-TV-Z]{26}$", "type": "string"}` |
| `reason` | no | `{"maxLength": 280, "type": "string"}` |

## `boundary_confirm` — Confirm a finding on fresh state

**Description (exactly as advertised in `tools/list`):**

> Reproduce a suspected finding on freshly reset environments using the exact environment version, with controls, and check the approved requirement. Returns CONFIRMED, NOT_REPRODUCED, INCONCLUSIVE or UNSUPPORTED and, when confirmed, a BoundaryWitness. Also replays a witness file from another engineer. USE for every SUSPICION or REPRODUCED finding before calling it a defect. DO NOT report a finding as a defect without CONFIRMED. Side effects: runs fresh sandboxed executions and writes confirmation and witness records. Cost: moderate (N fresh runs).

| Property | Value |
| --- | --- |
| Side effects | Runs fresh sandboxed executions; writes confirmation and witness records. |
| Expected duration | N fresh runs plus up to 2 controls, bounded by the confirmation budget; measured and reported |
| Cost class | moderate |
| Authorization | approved root; execution backend |
| Idempotency | Each call performs new fresh reproductions; prior confirmations are retained. |
| Cancellation | boundary_cancel with the returned audit_id. |
| Errors | `NOT_FOUND`, `EXECUTION_BACKEND_UNAVAILABLE`, `MISSING_ORACLE`, `CONFLICT`, `BUDGET_EXHAUSTED`, `INTERNAL_ERROR` |
| Annotations | `{"destructiveHint": false, "idempotentHint": false, "openWorldHint": false, "readOnlyHint": false}` |
| Schemas | [input](../schemas/tools/boundary_confirm.input.schema.json) · [output](../schemas/tools/boundary_confirm.output.schema.json) |
| Acceptance cases | MCP-TOOL-CONFIRM-001, CONFIRM-FRESH-001, WITNESS-001 |

Input fields:

| Field | Required | Schema |
| --- | --- | --- |
| `finding_id` | no | `{"pattern": "^fnd_[0-9A-HJKMNP-TV-Z]{26}$", "type": "string"}` |
| `witness_id` | no | `{"pattern": "^wit_[0-9a-f]{16}$", "type": "string"}` |
| `witness_path` | no | `{"maxLength": 1024, "type": "string"}` |
| `reproductions` | no | `{"default": 3, "maximum": 10, "minimum": 1, "type": "integer"}` |
| `include_controls` | no | `{"default": true, "type": "boolean"}` |
| `wait_s` | no | `{"default": 25, "maximum": 110, "minimum": 0, "type": "integer"}` |

## `boundary_diff` — Determine what a change invalidates

**Description (exactly as advertised in `tools/list`):**

> Compare a previous environment version (environment_id, audit_id or evidence packet) with the current or another version and classify every prior evidence item as REUSE, RERUN, INVALID or UNKNOWN (UNKNOWN is treated as RERUN), with the minimal rerun plan. USE after the environment changes and before re-auditing. Conservative by design: untracked dependencies are never silently reused. DO NOT use to start a re-audit; it only plans one. Read-only. Cost: cheap.

| Property | Value |
| --- | --- |
| Side effects | Stores the diff record. |
| Expected duration | seconds |
| Cost class | cheap |
| Authorization | paths inside approved roots |
| Idempotency | Same base and target -> same diff_id. |
| Cancellation | Not applicable. |
| Errors | `NOT_FOUND`, `SCOPE_VIOLATION`, `EVIDENCE_INCOMPLETE`, `STORE_INTEGRITY_ERROR`, `INTERNAL_ERROR` |
| Annotations | `{"destructiveHint": false, "idempotentHint": true, "openWorldHint": false, "readOnlyHint": true}` |
| Schemas | [input](../schemas/tools/boundary_diff.input.schema.json) · [output](../schemas/tools/boundary_diff.output.schema.json) |
| Acceptance cases | MCP-TOOL-DIFF-001, DIFF-001, DIFF-UNKNOWN-001 |

Input fields:

| Field | Required | Schema |
| --- | --- | --- |
| `base` | yes | `{"additionalProperties": false, "properties": {"audit_id": {"description": "Server-minted random audit handle (ULID).", "pattern": "^aud_[0-9A-HJKMNP-TV-Z]{26}$` |
| `target_path` | no | `{"description": "Path relative to an approved root (or absolute inside one). Paths outside approved roots return SCOPE_VIOLATION.", "maxLength": 1024, "type": "` |
| `target_environment_id` | no | `{"description": "Content-derived environment identity (digest of the classified environment tree).", "pattern": "^env_[0-9a-f]{16}$", "type": "string"}` |

## `boundary_evidence` — Build a portable evidence packet

**Description (exactly as advertised in `tools/list`):**

> Build a Boundary Evidence Format v1 packet for a finished audit: canonical JSON with content hashes, version provenance, findings, coverage, untested and unsupported properties, plus Markdown and optional HTML reports usable without MCP. Optional signature proves provenance and integrity only, not correctness. USE when the user wants a shareable report. DO NOT use while the audit is RUNNING. Side effects: writes files under the Boundary store or a chosen directory inside an approved root. Cost: cheap.

| Property | Value |
| --- | --- |
| Side effects | Writes report files; never uploads. |
| Expected duration | seconds |
| Cost class | cheap |
| Authorization | output_dir inside approved root or the store |
| Idempotency | Same audit and options -> byte-identical packet and packet_id. |
| Cancellation | Not applicable. |
| Errors | `NOT_FOUND`, `EVIDENCE_INCOMPLETE`, `SCOPE_VIOLATION`, `INTERNAL_ERROR` |
| Annotations | `{"destructiveHint": false, "idempotentHint": true, "openWorldHint": false, "readOnlyHint": false}` |
| Schemas | [input](../schemas/tools/boundary_evidence.input.schema.json) · [output](../schemas/tools/boundary_evidence.output.schema.json) |
| Acceptance cases | MCP-TOOL-EVIDENCE-001, EVIDENCE-CANON-001 |

Input fields:

| Field | Required | Schema |
| --- | --- | --- |
| `audit_id` | yes | `{"description": "Server-minted random audit handle (ULID).", "pattern": "^aud_[0-9A-HJKMNP-TV-Z]{26}$", "type": "string"}` |
| `formats` | no | `{"default": ["json", "markdown"], "items": {"enum": ["json", "markdown", "html"]}, "type": "array"}` |
| `redaction` | no | `{"default": "default", "enum": ["default", "strict"]}` |
| `output_dir` | no | `{"description": "Path relative to an approved root (or absolute inside one). Paths outside approved roots return SCOPE_VIOLATION.", "maxLength": 1024, "type": "` |
| `sign` | no | `{"default": false, "type": "boolean"}` |

## `boundary_verify` — Verify an evidence packet or witness

**Description (exactly as advertised in `tools/list`):**

> Verify a Boundary evidence packet or witness offline: schema, canonical hashes, artifact references, optional signature against configured trusted keys, and (optionally) whether the current environment tree still matches the evidence subject. USE when receiving a packet from someone else or before relying on old evidence. DO NOT treat a valid signature as proof that findings are correct. Read-only. Cost: cheap.

| Property | Value |
| --- | --- |
| Side effects | None. |
| Expected duration | seconds |
| Cost class | cheap |
| Authorization | file inside approved root |
| Idempotency | Pure function of inputs and trusted keys. |
| Cancellation | Not applicable. |
| Errors | `NOT_FOUND`, `SCOPE_VIOLATION`, `INPUT_TOO_LARGE`, `INTERNAL_ERROR` |
| Annotations | `{"destructiveHint": false, "idempotentHint": true, "openWorldHint": false, "readOnlyHint": true}` |
| Schemas | [input](../schemas/tools/boundary_verify.input.schema.json) · [output](../schemas/tools/boundary_verify.output.schema.json) |
| Acceptance cases | MCP-TOOL-VERIFY-001, EVIDENCE-TAMPER-001 |

Input fields:

| Field | Required | Schema |
| --- | --- | --- |
| `packet_path` | no | `{"maxLength": 1024, "type": "string"}` |
| `packet_id` | no | `{"pattern": "^evp_[0-9a-f]{16}$", "type": "string"}` |
| `witness_path` | no | `{"maxLength": 1024, "type": "string"}` |
| `check_environment` | no | `{"default": false, "type": "boolean"}` |

## `boundary_get` — Read a Boundary object by ID

**Description (exactly as advertised in `tools/list`):**

> Read any Boundary object (environment, spec, audit, finding, witness, evidence packet, diff) by its ID, one section and page at a time. USE when the host cannot read MCP resources directly or a summary needs more detail; prefer requesting a single section. DO NOT use to poll audit progress (use boundary_status). Read-only. Cost: cheap.

| Property | Value |
| --- | --- |
| Side effects | None. |
| Expected duration | immediate |
| Cost class | cheap |
| Authorization | handle readable by caller |
| Idempotency | Read-only. |
| Cancellation | Not applicable. |
| Errors | `NOT_FOUND`, `HANDLE_EXPIRED`, `INVALID_ARGUMENT`, `INTERNAL_ERROR` |
| Annotations | `{"destructiveHint": false, "idempotentHint": true, "openWorldHint": false, "readOnlyHint": true}` |
| Schemas | [input](../schemas/tools/boundary_get.input.schema.json) · [output](../schemas/tools/boundary_get.output.schema.json) |
| Acceptance cases | MCP-TOOL-GET-001, MCP-RESOURCE-FALLBACK-001 |

Input fields:

| Field | Required | Schema |
| --- | --- | --- |
| `id` | yes | `{"maxLength": 64, "type": "string"}` |
| `section` | no | `{"maxLength": 64, "type": "string"}` |
| `cursor` | no | `{"maxLength": 256, "type": "string"}` |
| `max_bytes` | no | `{"default": 16000, "maximum": 200000, "minimum": 1024, "type": "integer"}` |

## Machine-readable catalog

[tools.json](tools.json) contains the exact `tools/list` entries (name, title, description, inputSchema, outputSchema, annotations) in the deterministic order the server must return them. BM-14 snapshot-tests the live `tools/list` response against it.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

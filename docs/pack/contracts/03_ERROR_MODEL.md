# 03 — Error model (generated)

Owner: BM-00. Errors are stable string codes inside tool results, not JSON-RPC codes; Boundary never defines codes in the protocol's reserved range. A tool execution error is returned as an MCP result with `isError: true` and structured content:

```json
{"error": {"code": "EXECUTION_BACKEND_UNAVAILABLE", "message": "Docker daemon is not reachable; runtime checks cannot run.", "retryable": true, "next_actions": [{"tool": "boundary_audit", "arguments": {"mode": "quick", "checks": ["solvability"]}, "why": "static checks still run; runtime properties will be UNSUPPORTED"}]}}
```

Argument validation failures use `INVALID_ARGUMENT` in the same shape so the model can correct itself. Protocol problems (unknown tool, unknown resource, unsupported revision) are JSON-RPC errors produced by the SDK. Messages never contain stack traces, environment variable values, tokens or file contents; `INTERNAL_ERROR` carries a correlation ID pointing to the local log.

`NO_INDEPENDENT_ORACLE` is not an error: it is an outcome value. Missing oracles produce UNKNOWN verdicts, not failures; `MISSING_ORACLE` is raised only by operations that strictly need an oracle (for example confirming against a requirement that has none, when the caller asked for confirmation rather than reproduction).

## Error codes

| Code | Retryable | Meaning | Recommended next action |
| --- | --- | --- | --- |
| `INVALID_ARGUMENT` | no | Arguments failed schema or semantic validation. | Fix the arguments as described in message. |
| `INVALID_SPEC` | no | BoundarySpec is malformed or internally inconsistent. | Run boundary_spec_validate and fix the listed issues. |
| `SPEC_NOT_APPROVED` | no | Operation requires approved requirements and the spec is DRAFT or STALE. | Ask the user to approve via boundary_spec_approve or the CLI; or run with approved_only=false where allowed (results stay non-claimable). |
| `UNSUPPORTED_ENVIRONMENT` | no | No installed adapter recognizes the environment, or a required feature is outside adapter support. | Check boundary_inspect known_unknowns; use a supported format. |
| `UNSUPPORTED_CAPABILITY` | no | The host or a backend lacks a capability the operation needs (e.g. elicitation). | Follow next_actions (e.g. the CLI fallback). |
| `MISSING_ORACLE` | no | Operation strictly requires an independent oracle and none is configured for the requirement. | Add an oracle to the spec; audits report NO_INDEPENDENT_ORACLE instead of failing. |
| `EXECUTION_BACKEND_UNAVAILABLE` | yes | No usable execution backend (e.g. Docker daemon unreachable). | Start the backend or use mode=quick static checks; runtime properties will be UNSUPPORTED. |
| `AUTHORIZATION_REQUIRED` | no | Operation exceeds configured authority (scope expansion, model use, network, approval). | Ask the user to grant it through the host UI or the CLI command in next_actions. |
| `SCOPE_VIOLATION` | no | A path resolves outside approved roots, through a symlink escape, or into a denied location. | Use a path inside an approved root. |
| `BUDGET_EXHAUSTED` | no | A budget limit was reached; partial evidence retained, audit INCOMPLETE. | Raise the budget explicitly or accept INCOMPLETE results. |
| `AUDIT_CANCELLED` | no | The audit was cancelled; partial evidence retained. | Start a new audit if needed. |
| `EVIDENCE_INCOMPLETE` | no | Required evidence is missing or failed integrity checks. | Re-run the affected checks. |
| `NOT_FOUND` | no | Unknown handle or object. | Re-run boundary_inspect or check the ID. |
| `HANDLE_EXPIRED` | no | The handle exists but its retention period lapsed. | Re-run the producing tool. |
| `CONFLICT` | yes | A conflicting operation is in progress or an idempotency key was reused with different arguments. | Use the existing audit_id or a new idempotency key. |
| `STORE_INTEGRITY_ERROR` | no | Local store records failed integrity verification (possible tampering). | Run boundary doctor; do not trust affected evidence. |
| `INPUT_TOO_LARGE` | no | Input exceeds configured size, file-count or archive limits. | Narrow the path or raise limits in user config. |
| `INTERNAL_ERROR` | yes | Unexpected failure; details are in local logs, never in the tool result. | Retry once; report with the correlation ID if it persists. |

## Errors by tool

| Tool | Errors |
| --- | --- |
| `boundary_inspect` | `SCOPE_VIOLATION`, `UNSUPPORTED_ENVIRONMENT`, `INPUT_TOO_LARGE`, `INVALID_ARGUMENT`, `INTERNAL_ERROR` |
| `boundary_spec_draft` | `NOT_FOUND`, `UNSUPPORTED_ENVIRONMENT`, `INVALID_ARGUMENT`, `INTERNAL_ERROR` |
| `boundary_spec_validate` | `INVALID_SPEC`, `NOT_FOUND`, `SCOPE_VIOLATION`, `INPUT_TOO_LARGE`, `INTERNAL_ERROR` |
| `boundary_spec_approve` | `AUTHORIZATION_REQUIRED`, `INVALID_SPEC`, `NOT_FOUND`, `CONFLICT`, `INTERNAL_ERROR` |
| `boundary_audit` | `NOT_FOUND`, `INVALID_SPEC`, `SPEC_NOT_APPROVED`, `EXECUTION_BACKEND_UNAVAILABLE`, `AUTHORIZATION_REQUIRED`, `BUDGET_EXHAUSTED`, `CONFLICT`, `UNSUPPORTED_ENVIRONMENT`, `INTERNAL_ERROR` |
| `boundary_status` | `NOT_FOUND`, `HANDLE_EXPIRED`, `INTERNAL_ERROR` |
| `boundary_cancel` | `NOT_FOUND`, `INTERNAL_ERROR` |
| `boundary_confirm` | `NOT_FOUND`, `EXECUTION_BACKEND_UNAVAILABLE`, `MISSING_ORACLE`, `CONFLICT`, `BUDGET_EXHAUSTED`, `INTERNAL_ERROR` |
| `boundary_diff` | `NOT_FOUND`, `SCOPE_VIOLATION`, `EVIDENCE_INCOMPLETE`, `STORE_INTEGRITY_ERROR`, `INTERNAL_ERROR` |
| `boundary_evidence` | `NOT_FOUND`, `EVIDENCE_INCOMPLETE`, `SCOPE_VIOLATION`, `INTERNAL_ERROR` |
| `boundary_verify` | `NOT_FOUND`, `SCOPE_VIOLATION`, `INPUT_TOO_LARGE`, `INTERNAL_ERROR` |
| `boundary_get` | `NOT_FOUND`, `HANDLE_EXPIRED`, `INVALID_ARGUMENT`, `INTERNAL_ERROR` |

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

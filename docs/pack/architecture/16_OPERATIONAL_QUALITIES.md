# 16 — Operational qualities

Dependency discipline, performance, observability, privacy and errors.

## Dependency discipline and progressive capability

The package requires none of the following: Kubernetes, PostgreSQL, Redis, a cloud account, a GPU, a hosted model, an account with Ontral, or a Docker daemon for commands that do not execute anything.

| Command or tool | Needs Docker | Needs network | Needs a model |
| --- | --- | --- | --- |
| `inspect`, `spec draft`, `spec validate`, `spec approve` | No | No | No |
| `audit --mode quick` static part | No | No | No |
| `audit` runtime checks (quick, standard) | Yes | Only for image builds unless `--offline` | No |
| `audit --mode deep` | Yes | Provider endpoint | Yes (configured provider, consent) |
| `confirm`, `witness replay` | Yes | Only for builds unless `--offline` | No |
| `diff`, `evidence build`, `evidence show`, `evidence verify`, `get` | No | No | No |

Missing capabilities produce UNSUPPORTED properties or EXECUTION_BACKEND_UNAVAILABLE with `boundary doctor` as the next action, never a crash (AUDIT-PLAN-002, EXEC-UNAVAILABLE-001).

## Offline mode

`boundary audit PATH --offline` (and `offline: true` in the tool) uses only local images, local reference solutions, local oracles and local containers: builds run with `--network none` and `--pull=never`, deep mode is refused, and no model or network call is made (CLI-OFFLINE-001). `boundary doctor --prepare` pulls the pinned probe and canary images and builds environment images ahead of time.

## Performance goals (to be measured, not promised)

| Goal | How it is checked |
| --- | --- |
| MCP server answers discovery within about one second of start on a typical laptop | Measured in CI (STDIO-ENTRY-001) and reported in release notes |
| `inspect` within seconds for ordinary environments; repeat inspection mostly cache hits | Measured on the benchmark suite (MCP-TOOL-INSPECT-002) |
| Bounded audit parallelism (default 2 concurrent runs) | Configuration and AUDIT-PLAN-001 |
| Report generation cheap relative to audits | EVIDENCE tests measure build time |
| No repeated whole-tree hashing | Stat cache for inspection; full re-hash only where evidence binding requires it |
| Diff proportional to changed digests | DIFF tests on large manifests |

No performance number appears in user-facing documentation unless it was measured on a stated machine, version and date.

## Observability (local-first)

- Structured JSON logs to stderr and `.boundary/logs/`, with correlation IDs.
- Per-audit timeline (`boundary://audit/{audit_id}/timeline`): plan, step starts and ends, reservations and commits, confirmations, cancellations.
- Execution receipts for every run; model-call records with usage for deep mode; evidence-gap lists in results (`limits.untested`, `limits.unsupported`).
- Tool-call durations in logs.
- **No telemetry.** Nothing is sent anywhere. The OpenTelemetry API package arrives as an SDK dependency, but Boundary configures no exporter; a future opt-in would be explicit in user config and documented.

## Privacy

- No automatic uploads; no hosted telemetry; no model calls unless a provider is configured and the audit requests model assistance with consent.
- Environment content leaves the machine only when the user enables deep mode with a remote provider, and then only the instruction text, command outputs and (in white-box mode) grader source the episode needs; all of it is recorded in the transcript artifact so the user can see exactly what was sent.
- Credentials are never printed; evidence bundles support `default` and `strict` redaction.

## Errors

Eighteen stable error codes with retryability and next actions: [error model](../contracts/03_ERROR_MODEL.md). Tool results never contain stack traces; local logs keep details under a correlation ID.

## License

Apache-2.0 is recommended over MIT for its explicit patent grant and contribution terms, which matter to the enterprise RL teams Boundary hopes to reach; MIT remains a reasonable choice. See [license decision](../release/LICENSE_DECISION.md); this is not legal advice.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

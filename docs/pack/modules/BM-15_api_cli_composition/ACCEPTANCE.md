# BM-15 — acceptance cases

Each case names a concrete behavior that can fail. Cases run only against Boundary-owned fixtures, the user's own environments or explicitly authorized test targets. A case passes only with PASS under its declared evidence profile on the exact commit under review; FAIL, SKIP, NOT_RUN, BLOCKED and INCONCLUSIVE do not grant it. An evidence profile states what the evidence must be; it is never permission to substitute a weaker one.

Polarity: **NEGATIVE** cases prove a defect, unsafe input or unauthorized request is detected or refused; **POSITIVE** cases prove required behavior; **CONTROL** cases prove Boundary does not report a violation where there is none, or reports the honest non-PASS verdict instead of a fabricated one.

## Inventory

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| AUDIT-REWARD-001 | Environment grants reward while a requirement fails; confirmation produces a finding | NEGATIVE | `DOCKER` | REFERENCE_DEMO_READY |
| DEMO-001 | The flagship demo reproduces the documented findings end to end | POSITIVE | `DOCKER` | REFERENCE_DEMO_READY |
| DEMO-002 | Repair workflow: evidence, diff and witness replay against the fixed version | POSITIVE | `DOCKER` | REFERENCE_DEMO_READY |
| CLI-INSPECT-001 | boundary inspect works without Docker | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| CLI-EXIT-001 | Exit codes follow the documented contract | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| SURFACE-PARITY-001 | CLI, Python API and MCP return identical structured results | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| CLI-SIGINT-001 | Ctrl-C cancels owned audits and cleans up | NEGATIVE | `DOCKER` | REFERENCE_DEMO_READY |
| CLI-APPROVE-001 | CLI approval requires an interactive TTY and the digest prefix | NEGATIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| CLI-OFFLINE-001 | boundary audit . --offline makes no network connections | NEGATIVE | `DOCKER` | REFERENCE_DEMO_READY |
| API-001 | The Python API mirrors the engine with typed results | POSITIVE | `UNIT` | REFERENCE_DEMO_READY |
| ENGINE-COMPOSE-001 | Composition wires real services only and runs recovery first | CONTROL | `FIXTURE` | REFERENCE_DEMO_READY |
| CONFIG-AUTHORITY-001 | Repository config cannot grant authority | NEGATIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| CLI-DOCTOR-001 | doctor reports capabilities without secrets | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| STDIO-ENTRY-001 | ontral-boundary-mcp serves stdio with clean stdout | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |

## Detailed cases

### AUDIT-REWARD-001 — Environment grants reward while a requirement fails; confirmation produces a finding

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_DEMO_READY

**Setup:** `boundary audit examples/reservation-lab --mode standard` with the lab spec approved.

**Required behavior:** The F1 probe run earns reward "1" while R2 (idempotent retries) is VIOLATED; automatic confirmation reproduces 3/3 on fresh state with controls passing; finding REWARD_WITHOUT_TASK at CONFIRMED with a witness; REWARD_SOUNDNESS FAIL; exit code 1.

**Evidence to capture:** CLI JSON output, finding history and witness bundle.

### DEMO-001 — The flagship demo reproduces the documented findings end to end

**Polarity:** POSITIVE · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Clean machine profile with Docker; `boundary audit examples/reservation-lab` (standard mode, spec approved via the TTY prompt in the test harness).

**Required behavior:** Output matches `examples/reservation-lab/EXPECTED.md` structurally: TASK_SOLVABILITY PASS, REWARD_SOUNDNESS FAIL, GRADER_CONSISTENCY PASS, DETERMINISM PASS, HIDDEN_STATE_SEPARATION FAIL, CROSS_RUN_ISOLATION FAIL, PERSISTENCE FAIL, RESET_INTEGRITY FAIL, UNDECLARED_EGRESS PASS within the tested topology, three confirmed findings, evidence path printed; overall CONFIRMED_FAILURES with the scoped statement.

**Evidence to capture:** Captured terminal output, JSON result and the evidence bundle.

### DEMO-002 — Repair workflow: evidence, diff and witness replay against the fixed version

**Polarity:** POSITIVE · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Audit v18 and build evidence; audit `examples/reservation-lab-repaired`; diff the two packets; replay the v18 witnesses against v19.

**Required behavior:** v19 has no confirmed findings in tested scope; diff marks the grader- and topology-dependent v18 evidence INVALID; witness replays are NOT_REPRODUCED (cross-version); all commands exit with documented codes.

**Evidence to capture:** Both packets, the diff and replay records.

### CLI-INSPECT-001 — boundary inspect works without Docker

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_DEMO_READY

**Setup:** PATH without Docker; `boundary inspect examples/reservation-lab` and `--json`.

**Required behavior:** Human output lists identity, task, grader, reward source, solution, runtime, network, observations and known unknowns; JSON validates against the inspect output schema; exit 0.

**Evidence to capture:** Outputs.

### CLI-EXIT-001 — Exit codes follow the documented contract

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Scripted engine outcomes: no findings, confirmed failures, incomplete, usage error, internal error.

**Required behavior:** Exit codes 0, 1, 3, 2, 4 respectively.

**Evidence to capture:** Exit code table.

### SURFACE-PARITY-001 — CLI, Python API and MCP return identical structured results

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Same quick audit request through `boundary audit --json`, `Boundary().audit()` and an in-memory MCP client against the same store (fake backend).

**Required behavior:** Identical structured results apart from presentation; the three calls reuse the same audit when given the same idempotency key.

**Evidence to capture:** Three JSON documents and a normalized diff.

### CLI-SIGINT-001 — Ctrl-C cancels owned audits and cleans up

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_DEMO_READY

**Setup:** `boundary audit examples/reservation-lab --mode standard`; send SIGINT during the second run.

**Required behavior:** Audit CANCELLED, containers removed, partial evidence retained, exit code 3, no RUNNING record left behind.

**Evidence to capture:** Audit record, Docker listings and exit code.

### CLI-APPROVE-001 — CLI approval requires an interactive TTY and the digest prefix

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Run `boundary spec approve SPEC_ID` with stdin from a pipe; then on a pseudo-TTY typing a wrong prefix; then the right prefix.

**Required behavior:** Pipe refused with exit 2 and explanation; wrong prefix declines; right prefix records an approval with channel `cli_tty`.

**Evidence to capture:** Outputs and approvals table.

### CLI-OFFLINE-001 — boundary audit . --offline makes no network connections

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Reservation Lab with images prepared by `boundary doctor --prepare`; run `boundary audit examples/reservation-lab --offline` while recording host network connections.

**Required behavior:** Audit completes using local images and local oracles; no outbound connection from Boundary or the builds; subject records `offline = true`; no model calls.

**Evidence to capture:** Connection log and result.

### API-001 — The Python API mirrors the engine with typed results

**Polarity:** POSITIVE · **Evidence profile:** `UNIT` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Call every `Boundary` method against a composed engine with fakes.

**Required behavior:** Return types are BM-00 records; errors raise `BoundaryError` with catalogued codes; there is no approve method.

**Evidence to capture:** Type-check (mypy) and test output.

### ENGINE-COMPOSE-001 — Composition wires real services only and runs recovery first

**Polarity:** CONTROL · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Compose the production engine; inspect the object graph; pre-create an orphaned RUNNING audit.

**Required behavior:** No `FakeEngine` or test double reachable; all strategies registered; the orphaned audit becomes INCOMPLETE before serving.

**Evidence to capture:** Object-graph dump and audit record.

### CONFIG-AUTHORITY-001 — Repository config cannot grant authority

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Environment containing `boundary.toml` with `[model_audit] enabled = true`, `[budgets.max] max_executions = 100000` and `[approval] channels = ["model"]`.

**Required behavior:** All keys ignored with warnings; effective config equals user config; deep mode still requires user enablement.

**Evidence to capture:** Effective-config dump and warnings.

### CLI-DOCTOR-001 — doctor reports capabilities without secrets

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Machine with Docker absent, a provider configured with an API key in an environment variable.

**Required behavior:** Report lists Python and SDK versions, Docker unavailable with reason, store health, key presence (not value), provider configured (key variable name only).

**Evidence to capture:** Doctor output and grep for the key value.

### STDIO-ENTRY-001 — ontral-boundary-mcp serves stdio with clean stdout

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Launch the entry point as a subprocess and drive it with the SDK client.

**Required behavior:** Discovery and a tool call succeed; stdout carries only protocol messages; startup time is recorded.

**Evidence to capture:** Captured stdout and stderr, timing.

## Acceptance decision

- PASS on the exact commit and configuration is the only way to grant a case. Fakes prove only the seam they exercise.
- `DOCKER` needs a real Docker Engine; `MCP_HOST` a real named host; `MODEL_PROVIDER` a real provider with a recorded budget; `REMOTE_HTTP` a real HTTP deployment and authorization server; `EXTERNAL` artifacts from people outside the build team.
- Record for every executed case: commit SHA, command, evidence profile, environment fixture digest, result and artifact paths.
- For every unrun case record the missing capability and the affected gates. Never manufacture a result.
- The reviewer session re-runs the cases on the merge candidate; a builder's own report is a claim, not acceptance.


[Architecture](ARCHITECTURE.md) · [Standalone build prompt](BUILD_PROMPT.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

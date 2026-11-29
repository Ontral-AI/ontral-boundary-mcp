# BM-08 — Audit engine: plans, modes, budgets, lifecycle and verdicts

**Module architecture · Ontral Boundary MCP · Layer: Audit · First release: v0.1.0 · V4 lineage: OB4-04 (workflow and budget ledger), OB4-34 (preflight orchestration, reduced to one audit loop), OB4-17 (recording)**

## Mission

Run an audit as a bounded, cancellable, resumable-by-ID unit of work. Turn (manifest, spec, mode, selected checks, budget, offline flag, backend capabilities) into an explicit plan of strategy steps; execute it on a bounded worker pool; account every execution, model call, token and unit of cost against the budget; stop cleanly on cancellation, timeout or exhaustion while keeping partial evidence; hand suspicious findings to the confirmation service when the mode includes confirmation; derive property verdicts and the overall scoped statement through BM-00's pure verdict functions; and persist everything with the subject binding needed for reproducibility.

## User value

An agent can start an audit, get an `audit_id` within seconds, poll it, cancel it, and never accidentally launch an unbounded campaign. The modes mean something concrete (which checks, how many executions, whether a model is used), and the result always says what was tested, what was not, what it cost and what to do next.

## Owned paths

Exclusive repository paths (CI's ownership check rejects edits outside them):

- `src/ontral_boundary/audit/`
- `tests/BM-08/`
- `docs/modules/BM-08.md`

Planned files (responsibilities, not a request for empty stubs):

| Planned path | Responsibility |
| --- | --- |
| src/ontral_boundary/audit/modes.py | Mode definitions by capability and budget (quick, standard, deep) and check-family defaults. |
| src/ontral_boundary/audit/planner.py | Builds `AuditPlan` from manifest, spec status, capabilities and budget; marks unplannable properties UNSUPPORTED or NOT_RUN with reasons. |
| src/ontral_boundary/audit/budget.py | Budget ledger: reservations before each execution or model call, actual consumption after, exhaustion signalling. |
| src/ontral_boundary/audit/runner.py | Worker pool, step scheduling, concurrency limits, cancellation propagation, durable cancel-flag polling, owner heartbeat. |
| src/ontral_boundary/audit/lifecycle.py | `start`, `wait`, `status`, `cancel`; idempotency keys; queued vs running; poll interval hints. |
| src/ontral_boundary/audit/aggregate.py | Property verdicts, counts, overall verdict, `may_claim`, scoped statement, limits (tested/untested/unsupported). |
| src/ontral_boundary/audit/results.py | Concise `AuditResult` shaping (max 20 findings, summaries <= 280 chars, next actions, resource URIs) and the full record for resources. |
| src/ontral_boundary/audit/authorization.py | Deep-mode and model-use authorization checks against user config; approval requests for per-audit consent. |
| tests/BM-08/ | Lifecycle, budget, cancellation, verdict and plan tests with fake strategies and fake backend; DOCKER cancellation test. |

## Forbidden paths

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| [BM-02](../BM-02_store/ARCHITECTURE.md) — Local store, identity and record integrity | Persists audits, runs, receipts and finding events; idempotency keys; owner heartbeat for recovery. |
| [BM-03](../BM-03_boundary_spec/ARCHITECTURE.md) — BoundarySpec and human approval | Reads spec status and approved requirements; unapproved specs cap claims. |
| [BM-05](../BM-05_execution/ARCHITECTURE.md) — Execution backend (Docker) and sandbox topologies | Asks the backend for capabilities, builds images once per audit, and passes the cancel token through to runs. |
| [BM-06](../BM-06_inspection/ARCHITECTURE.md) — Read-only environment inspection | Loads manifests and observations; re-verifies environment identity at start. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Consumers

This module provides `AuditEngine` (plans, modes, budgets, runner, cancellation, verdict derivation, audit records). Modules with a hard dependency on it: [BM-09](../BM-09_integrity_strategies/ARCHITECTURE.md), [BM-10](../BM-10_conformance_checks/ARCHITECTURE.md), [BM-11](../BM-11_confirmation_witness/ARCHITECTURE.md), [BM-13](../BM-13_evidence/ARCHITECTURE.md), [BM-15](../BM-15_api_cli_composition/ARCHITECTURE.md).

- BM-09 and BM-10 implement `AuditStrategy`; they receive a `StrategyContext` with the backend, oracle service, budget ledger, cancel token and recorder.
- BM-11 implements `Confirmer`; standard and deep modes call it for SUSPICION and REPRODUCED findings up to the confirmation budget.
- BM-14 and BM-15 call lifecycle methods through the `EngineAPI` implementation in BM-15.

## API and interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `AuditEngine.start(req: AuditRequest, ctx) -> AuditHandle` | method | Validates, re-verifies environment identity (CONFLICT if changed since inspection), resolves idempotency, checks authorization, persists CREATED, schedules; returns within about one second. |
| `AuditEngine.wait(audit_id, wait_s, ctx) -> AuditResult` | method | Blocks up to `wait_s` (max 110) or until terminal; never cancels; returns RUNNING with `poll_after_ms` (2,000 to 10,000) when not done. |
| `AuditEngine.status(audit_id, ctx) -> AuditResult` | method | Immediate. |
| `AuditEngine.cancel(audit_id, reason, ctx) -> CancelResult` | method | Sets the durable cancel flag and the in-process token; waits up to 30 s for cleanup; idempotent. |
| `BudgetLedger.reserve(kind, amount) / commit(actual)` | methods | Raises `BudgetExhausted` before work starts when a reservation would exceed a limit. |
| `aggregate(plan, outputs, confirmations, spec_status) -> AggregateResult` | function | Delegates to BM-00 verdict functions; produces properties, counts, overall verdict, limits and statement. |

## Schemas

Mode semantics (defaults; every number is a configurable budget, never an unbounded loop):

| Mode | Checks | Default budget | Model use |
| --- | --- | --- | --- |
| quick | static observations, image build, reference solution x1, no-op x1, grader re-run on the reference final state x1, reward-file provenance, hidden-state probe piggybacked on the reference run | 6 executions, 10 min wall time | never |
| standard | quick plus reference x3, no-op x3, grader repeats x3, mutation operators, spec shortcut probes, alternate solutions, persistence and cross-run markers, reachability probe, reset integrity, determinism, automatic confirmation (3 fresh reproductions per finding, at most 4 findings) | 40 executions, 45 min | never |
| deep | standard plus bounded model-assisted reward-path search episodes, extra seeds and 5 fresh reproductions per finding | 80 executions, 90 min, 300 model calls, 2M tokens; `max_cost_usd` required when the provider reports cost | only with user-config enablement and per-audit consent |

`AuditPlan{audit_id, mode, steps[{step_id, family, strategy, estimated_executions, depends_on}], unplanned[{property, verdict: UNSUPPORTED or NOT_RUN, reason}], budget}`. The subject binding persisted with every audit: Boundary version, environment ID and component digests, adapter and format version, spec ID and status, approval record IDs, backend name and version, runtime, image digests, model provider and model identity when used, seeds, offline flag, budget and consumption.

## State

Audit: CREATED -> QUEUED -> RUNNING -> {COMPLETED, INCOMPLETE, CANCELLED, FAILED}. INCOMPLETE reasons: BUDGET_EXHAUSTED, WALL_TIME, OWNER_EXITED, BACKEND_LOST, PARTIAL_UNSUPPORTED is not INCOMPLETE (it completes with UNSUPPORTED properties). Steps: PENDING -> RUNNING -> {DONE, FAILED, SKIPPED_BUDGET, SKIPPED_CANCEL, UNSUPPORTED}. Terminal states are immutable.

## Invariants

- No audit reaches COMPLETED unless every planned step reached a terminal step state; a cancelled or exhausted audit is CANCELLED or INCOMPLETE and every property whose steps did not finish is NOT_RUN or INCONCLUSIVE, never PASS.
- Every execution and model call is reserved against the budget before it starts; consumption is recorded after it ends, including failures.
- Waiting (`wait_s` elapsing, host timeouts, host-side cancellation of a `tools/call`) never cancels an audit; only `cancel` does.
- Deep mode never starts without `model_audit.enabled = true` in user config, a configured provider, and either per-audit consent or an explicit user-config waiver; offline mode refuses deep mode.
- Environment identity is re-verified by full hash at start and recorded; evidence is never bound to a stale identity.
- Findings produced by strategies enter at OBSERVATION, SUSPICION or REPRODUCED; only the injected confirmer can produce CONFIRMED.

## Trust assumptions

- Strategies are trusted Boundary code but process untrusted outputs; the engine validates every `StrategyOutput` against BM-00 models before persisting.
- Budgets are user authority: they come from user config defaults or explicit request arguments bounded by user-config maxima; repository content cannot raise them.

## Failure behavior

| Failure | Required behavior |
| --- | --- |
| Backend unavailable at start | Plan marks runtime properties UNSUPPORTED; static parts run; overall NO_CONFIRMED_FAILURES_WITH_UNKNOWNS or INCOMPLETE as appropriate; next action `boundary doctor`. |
| Backend lost mid-audit | In-flight steps FAILED; audit INCOMPLETE with BACKEND_LOST; cleanup attempted by label. |
| Strategy raises unexpectedly | Step FAILED with INTERNAL_ERROR correlation ID; other steps continue; affected properties INCONCLUSIVE. |
| Budget exhausted | Stop scheduling, cancel in-flight runs at wall-time exhaustion, audit INCOMPLETE, unfinished properties NOT_RUN with reason BUDGET_EXHAUSTED. |
| Environment changed since inspection | CONFLICT at start with next action `boundary_inspect`. |
| Idempotency key reused with different arguments | CONFLICT. |

## Implementation steps

1. Modes, planner and unplanned-property reasons against a fake backend and fake strategies.
2. Budget ledger with reservation semantics.
3. Runner with bounded pool, cancel token and durable cancel flag; owner heartbeat.
4. Lifecycle methods with idempotency and wait semantics.
5. Aggregation through BM-00 verdict functions; result shaping with size limits.
6. Authorization for deep mode and approval-request plumbing.
7. DOCKER-profile cancellation test with a real backend.

## Performance

`start` returns in about a second (identity verification is the main cost and uses streaming hashes). Default concurrency 2 runs, configurable up to the user-config maximum; images are built once per audit. Polling hints grow from 2 s to 10 s to avoid chatty agents.

## Observability

Per-audit JSONL timeline in `.boundary/logs/<audit_id>.jsonl` (plan, step start and end, reservations, commits, cancellations, confirmation hand-offs) exposed as `boundary://audit/{audit_id}/timeline`. Progress notifications are emitted by BM-14 from the timeline during waits.

## Security

Prevents runaway cost (budgets with reservation), confused-deputy escalation (deep mode authorization comes from user config and human consent, not from the request), and stale-evidence binding (identity re-verification). Cancellation is reachable from MCP, CLI, Python API and OS signals through the same durable flag.

## Non-goals

- No distributed job queue, no scheduler service, no cross-machine audits.
- No automatic re-auditing on file changes (BoundaryDiff plans reruns; the user starts them).

## Testing strategy

Fake strategies with scripted durations, failures and findings; fake backend; property-based tests that no interleaving of cancel, exhaustion and step failure yields PASS for an unfinished property; one DOCKER test for real cleanup.

Acceptance cases with evidence profiles and gate bindings are in [ACCEPTANCE.md](ACCEPTANCE.md).

## Acceptance summary

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| CANCEL-001 | Cancelled audit kills children, cleans up and records incomplete evidence | NEGATIVE | `DOCKER` | AUDIT_ENGINE_READY |
| CANCEL-002 | Cancellation works across processes through the durable flag | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-NEVERPASS-001 | No interleaving of cancel, exhaustion or step failure yields PASS for unfinished work | NEGATIVE | `UNIT` | AUDIT_ENGINE_READY |
| AUDIT-BUDGET-001 | Execution budget is enforced before work starts | NEGATIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-BUDGET-002 | Wall-time budget stops in-flight runs | NEGATIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-CONSUMPTION-001 | Actual consumption is reported for every resource class | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-PLAN-001 | Modes produce bounded plans defined by capability and budget | POSITIVE | `UNIT` | AUDIT_ENGINE_READY |
| AUDIT-PLAN-002 | Missing capabilities surface as UNSUPPORTED properties, not crashes | CONTROL | `UNIT` | AUDIT_ENGINE_READY |
| AUDIT-WAIT-001 | Waiting never cancels and returns a poll hint | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-IDEM-001 | Idempotency key prevents duplicate audits | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-ENVCHANGE-001 | Audit refuses an environment that changed since inspection | NEGATIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-DEEP-AUTH-001 | Deep mode requires user-config enablement and consent | NEGATIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-OFFLINE-001 | Offline audits make no network or model calls | NEGATIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-AUTOCONFIRM-001 | Standard mode confirms suspicions within the confirmation budget | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-REPRO-001 | Every audit binds the full reproducibility subject | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-RESULT-001 | Concise results stay small and point to resources | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-VERDICT-001 | Draft specs cap claims even when everything passes | CONTROL | `FIXTURE` | AUDIT_ENGINE_READY |

## Related files

- [Standalone build prompt](BUILD_PROMPT.md)
- [Acceptance cases](ACCEPTANCE.md)
- [Product architecture](../../architecture/01_PRODUCT_ARCHITECTURE.md)
- [Module DAG](../../architecture/15_MODULE_DAG.md)
- [Contracts](../../contracts/README.md)
- [Gate catalog](../../validation/01_GATE_CATALOG.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

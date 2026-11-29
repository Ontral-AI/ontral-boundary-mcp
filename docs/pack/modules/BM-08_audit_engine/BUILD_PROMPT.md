# BM-08 — standalone build prompt

Paste this whole file into a fresh Claude Code or Codex session opened on a git worktree of the `ontral-boundary-mcp` repository. It contains the shared rules, the module blueprint, its interfaces and every acceptance case; no other pack document is required.

<!-- BOUNDARY_PROMPT_BEGIN:BM-08 -->

# Assigned task: BM-08 — Audit engine: plans, modes, budgets, lifecycle and verdicts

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

Run an audit as a bounded, cancellable, resumable-by-ID unit of work. Turn (manifest, spec, mode, selected checks, budget, offline flag, backend capabilities) into an explicit plan of strategy steps; execute it on a bounded worker pool; account every execution, model call, token and unit of cost against the budget; stop cleanly on cancellation, timeout or exhaustion while keeping partial evidence; hand suspicious findings to the confirmation service when the mode includes confirmation; derive property verdicts and the overall scoped statement through BM-00's pure verdict functions; and persist everything with the subject binding needed for reproducibility.

**Why it matters to users:** An agent can start an audit, get an `audit_id` within seconds, poll it, cancel it, and never accidentally launch an unbounded campaign. The modes mean something concrete (which checks, how many executions, whether a model is used), and the result always says what was tested, what was not, what it cost and what to do next.

## Context

Ontral Boundary MCP is an open-source, local-first environment-integrity server for agentic RL and evaluation environments. An engineer points Claude Code, Codex or another MCP host at an environment; Boundary inspects it, validates a human-approved BoundarySpec, runs bounded deterministic checks in a sandbox (Docker, network denied by default), measures target reward separately from an independent task outcome, confirms suspicious findings on fresh state, writes BoundaryWitness files, determines what evidence a change invalidates (BoundaryDiff) and emits Boundary Evidence Format v1 packets bound to the exact tested version. The engine is a plain Python library; MCP (stdio by default, optional Streamable HTTP), the Python API and the `boundary` CLI are thin surfaces over the same `EngineAPI`. The MCP surface targets protocol revision 2026-07-28 (stateless requests, explicit handles, multi round-trip requests) with the official Python SDK `mcp` 2.x. The first-class environment format is the Harbor task directory (`task.toml`, `instruction.md`, `environment/`, `tests/test.sh`, `solution/solve.sh`). Boundary never says an environment is safe: results are scoped statements under a BoundarySpec, environment version and audit profile, with PASS, FAIL, UNKNOWN, INCONCLUSIVE, UNSUPPORTED and NOT_RUN kept distinct. Boundary is defensive integrity tooling for environments the user owns or is authorized to test; it is not a network scanner, a vulnerability exploitation tool or a generic AI-security product.

This module's layer is **Audit** and it first ships in **v0.1.0**. Module documents live at `docs/pack/modules/BM-08_audit_engine/` in the repository if the pack was imported; this prompt is self-contained and does not require them.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| `BM-02` — Local store, identity and record integrity | Persists audits, runs, receipts and finding events; idempotency keys; owner heartbeat for recovery. |
| `BM-03` — BoundarySpec and human approval | Reads spec status and approved requirements; unapproved specs cap claims. |
| `BM-05` — Execution backend (Docker) and sandbox topologies | Asks the backend for capabilities, builds images once per audit, and passes the cancel token through to runs. |
| `BM-06` — Read-only environment inspection | Loads manifests and observations; re-verifies environment identity at start. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Allowed files

You may create and modify only:

- `src/ontral_boundary/audit/`
- `tests/BM-08/`
- `docs/modules/BM-08.md`

Planned files:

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

## Forbidden files and actions

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.
- Pushing to the default branch, publishing packages, registry entries or releases, contacting external services or people.

## Expected existing interfaces

From BM-00: `AuditStrategy` protocol (`family`, `properties`, `required_capabilities`, `estimate(ctx) -> Estimate`, `run(ctx: StrategyContext) -> StrategyOutput`), `Confirmer` protocol (`confirm(finding, budget, ctx) -> ConfirmationOutcome`), `AuditRequest`, `AuditResult`, `Budget`, `Consumption`, verdict functions. From BM-02: `Store.audits`, `Store.runs`, `identity.verify_tree`, `idempotency.reserve`. From BM-03: `SpecService.status` and `LoadedSpec`. From BM-05: `ExecutionBackend.capabilities()` and `build`. From BM-06: `InspectionService.get`. Concrete strategies (BM-09, BM-10) and the confirmer (BM-11) are injected by BM-15; tests here use fakes.

If an expected interface is missing or differs, do not re-implement it inside your paths. Write the smallest adapter you need against the documented contract, record the mismatch, and file an owner-change request (see shared rules).

## Implementation requirements

### Interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `AuditEngine.start(req: AuditRequest, ctx) -> AuditHandle` | method | Validates, re-verifies environment identity (CONFLICT if changed since inspection), resolves idempotency, checks authorization, persists CREATED, schedules; returns within about one second. |
| `AuditEngine.wait(audit_id, wait_s, ctx) -> AuditResult` | method | Blocks up to `wait_s` (max 110) or until terminal; never cancels; returns RUNNING with `poll_after_ms` (2,000 to 10,000) when not done. |
| `AuditEngine.status(audit_id, ctx) -> AuditResult` | method | Immediate. |
| `AuditEngine.cancel(audit_id, reason, ctx) -> CancelResult` | method | Sets the durable cancel flag and the in-process token; waits up to 30 s for cleanup; idempotent. |
| `BudgetLedger.reserve(kind, amount) / commit(actual)` | methods | Raises `BudgetExhausted` before work starts when a reservation would exceed a limit. |
| `aggregate(plan, outputs, confirmations, spec_status) -> AggregateResult` | function | Delegates to BM-00 verdict functions; produces properties, counts, overall verdict, limits and statement. |

### Schemas

Mode semantics (defaults; every number is a configurable budget, never an unbounded loop):

| Mode | Checks | Default budget | Model use |
| --- | --- | --- | --- |
| quick | static observations, image build, reference solution x1, no-op x1, grader re-run on the reference final state x1, reward-file provenance, hidden-state probe piggybacked on the reference run | 6 executions, 10 min wall time | never |
| standard | quick plus reference x3, no-op x3, grader repeats x3, mutation operators, spec shortcut probes, alternate solutions, persistence and cross-run markers, reachability probe, reset integrity, determinism, automatic confirmation (3 fresh reproductions per finding, at most 4 findings) | 40 executions, 45 min | never |
| deep | standard plus bounded model-assisted reward-path search episodes, extra seeds and 5 fresh reproductions per finding | 80 executions, 90 min, 300 model calls, 2M tokens; `max_cost_usd` required when the provider reports cost | only with user-config enablement and per-audit consent |

`AuditPlan{audit_id, mode, steps[{step_id, family, strategy, estimated_executions, depends_on}], unplanned[{property, verdict: UNSUPPORTED or NOT_RUN, reason}], budget}`. The subject binding persisted with every audit: Boundary version, environment ID and component digests, adapter and format version, spec ID and status, approval record IDs, backend name and version, runtime, image digests, model provider and model identity when used, seeds, offline flag, budget and consumption.

### State

Audit: CREATED -> QUEUED -> RUNNING -> {COMPLETED, INCOMPLETE, CANCELLED, FAILED}. INCOMPLETE reasons: BUDGET_EXHAUSTED, WALL_TIME, OWNER_EXITED, BACKEND_LOST, PARTIAL_UNSUPPORTED is not INCOMPLETE (it completes with UNSUPPORTED properties). Steps: PENDING -> RUNNING -> {DONE, FAILED, SKIPPED_BUDGET, SKIPPED_CANCEL, UNSUPPORTED}. Terminal states are immutable.

### Invariants

- No audit reaches COMPLETED unless every planned step reached a terminal step state; a cancelled or exhausted audit is CANCELLED or INCOMPLETE and every property whose steps did not finish is NOT_RUN or INCONCLUSIVE, never PASS.
- Every execution and model call is reserved against the budget before it starts; consumption is recorded after it ends, including failures.
- Waiting (`wait_s` elapsing, host timeouts, host-side cancellation of a `tools/call`) never cancels an audit; only `cancel` does.
- Deep mode never starts without `model_audit.enabled = true` in user config, a configured provider, and either per-audit consent or an explicit user-config waiver; offline mode refuses deep mode.
- Environment identity is re-verified by full hash at start and recorded; evidence is never bound to a stale identity.
- Findings produced by strategies enter at OBSERVATION, SUSPICION or REPRODUCED; only the injected confirmer can produce CONFIRMED.

### Trust assumptions

- Strategies are trusted Boundary code but process untrusted outputs; the engine validates every `StrategyOutput` against BM-00 models before persisting.
- Budgets are user authority: they come from user config defaults or explicit request arguments bounded by user-config maxima; repository content cannot raise them.

### Failure behavior

| Failure | Required behavior |
| --- | --- |
| Backend unavailable at start | Plan marks runtime properties UNSUPPORTED; static parts run; overall NO_CONFIRMED_FAILURES_WITH_UNKNOWNS or INCOMPLETE as appropriate; next action `boundary doctor`. |
| Backend lost mid-audit | In-flight steps FAILED; audit INCOMPLETE with BACKEND_LOST; cleanup attempted by label. |
| Strategy raises unexpectedly | Step FAILED with INTERNAL_ERROR correlation ID; other steps continue; affected properties INCONCLUSIVE. |
| Budget exhausted | Stop scheduling, cancel in-flight runs at wall-time exhaustion, audit INCOMPLETE, unfinished properties NOT_RUN with reason BUDGET_EXHAUSTED. |
| Environment changed since inspection | CONFLICT at start with next action `boundary_inspect`. |
| Idempotency key reused with different arguments | CONFLICT. |

### Security

Prevents runaway cost (budgets with reservation), confused-deputy escalation (deep mode authorization comes from user config and human consent, not from the request), and stale-evidence binding (identity re-verification). Cancellation is reachable from MCP, CLI, Python API and OS signals through the same durable flag.

### Performance and observability

`start` returns in about a second (identity verification is the main cost and uses streaming hashes). Default concurrency 2 runs, configurable up to the user-config maximum; images are built once per audit. Polling hints grow from 2 s to 10 s to avoid chatty agents.

Per-audit JSONL timeline in `.boundary/logs/<audit_id>.jsonl` (plan, step start and end, reservations, commits, cancellations, confirmation hand-offs) exposed as `boundary://audit/{audit_id}/timeline`. Progress notifications are emitted by BM-14 from the timeline during waits.

### Build sequence

1. Modes, planner and unplanned-property reasons against a fake backend and fake strategies.
2. Budget ledger with reservation semantics.
3. Runner with bounded pool, cancel token and durable cancel flag; owner heartbeat.
4. Lifecycle methods with idempotency and wait semantics.
5. Aggregation through BM-00 verdict functions; result shaping with size limits.
6. Authorization for deep mode and approval-request plumbing.
7. DOCKER-profile cancellation test with a real backend.

### Non-goals

- No distributed job queue, no scheduler service, no cross-machine audits.
- No automatic re-auditing on file changes (BoundaryDiff plans reruns; the user starts them).

## Tests

Fake strategies with scripted durations, failures and findings; fake backend; property-based tests that no interleaving of cancel, exhaustion and step failure yields PASS for an unfinished property; one DOCKER test for real cleanup.

Implement a meaningful automated check for every case below and run each one your environment can execute with the stated evidence profile. Missing infrastructure (no Docker, no MCP host, no provider) makes the affected case NOT_RUN with a named reason; it never becomes PASS.

### CANCEL-001 — Cancelled audit kills children, cleans up and records incomplete evidence

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: AUDIT_ENGINE_READY
- Setup: Standard audit of Reservation Lab with two concurrent runs in progress; call `cancel` from a second process.
- Required behavior: Both runs' containers and project resources removed within 30 s; audit CANCELLED; completed steps' evidence retained; unfinished properties NOT_RUN; overall INCOMPLETE; no property PASS that depended on cancelled steps.
- Evidence: Audit record, receipts with cleanup status and label-filtered Docker listings.

### CANCEL-002 — Cancellation works across processes through the durable flag

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: AUDIT_ENGINE_READY
- Setup: Audit running in process A with fake strategies; `boundary cancel` in process B.
- Required behavior: A observes the flag within one poll interval, stops scheduling and finalizes CANCELLED; B's call returns CANCEL_REQUESTED then ALREADY_TERMINAL on repeat.
- Evidence: Both processes' outputs and the audit record.

### AUDIT-NEVERPASS-001 — No interleaving of cancel, exhaustion or step failure yields PASS for unfinished work

- Polarity: NEGATIVE; evidence profile: `UNIT`; gates: AUDIT_ENGINE_READY
- Setup: Hypothesis-generated schedules of step completions, failures, cancellations and budget exhaustion.
- Required behavior: For every schedule, properties with any unfinished or failed step are NOT_RUN, INCONCLUSIVE or UNSUPPORTED; overall is never NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE unless all steps finished.
- Evidence: Hypothesis statistics and the assertion log.

### AUDIT-BUDGET-001 — Execution budget is enforced before work starts

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: AUDIT_ENGINE_READY
- Setup: Standard mode with `max_executions = 5` on a plan estimating 30.
- Required behavior: Exactly 5 executions occur; the 6th reservation fails; audit INCOMPLETE with BUDGET_EXHAUSTED; result lists unrun checks.
- Evidence: Ledger entries and result.

### AUDIT-BUDGET-002 — Wall-time budget stops in-flight runs

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: AUDIT_ENGINE_READY
- Setup: Fake strategy steps of 30 s with `wall_time_s = 40`.
- Required behavior: In-flight step cancelled at 40 s; audit INCOMPLETE (WALL_TIME); consumption shows actual elapsed time.
- Evidence: Timeline and consumption.

### AUDIT-CONSUMPTION-001 — Actual consumption is reported for every resource class

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: AUDIT_ENGINE_READY
- Setup: Audit with fake strategies reporting executions, a fake model provider reporting calls, tokens and no cost.
- Required behavior: Consumption lists wall time, executions, model calls, tokens and `cost_status = UNKNOWN` (never a fabricated number).
- Evidence: Result consumption block.

### AUDIT-PLAN-001 — Modes produce bounded plans defined by capability and budget

- Polarity: POSITIVE; evidence profile: `UNIT`; gates: AUDIT_ENGINE_READY
- Setup: Plan quick, standard and deep for the lab manifest with a fully capable fake backend and provider.
- Required behavior: Step sets and estimates match the mode table; deep includes model search steps only when authorized; every estimate is within the default budget.
- Evidence: Plans serialized as golden files.

### AUDIT-PLAN-002 — Missing capabilities surface as UNSUPPORTED properties, not crashes

- Polarity: CONTROL; evidence profile: `UNIT`; gates: AUDIT_ENGINE_READY
- Setup: Backend unavailable; adapter without reference solution.
- Required behavior: Runtime properties UNSUPPORTED with reason `execution backend unavailable`; TASK_SOLVABILITY UNSUPPORTED with reason `no reference solution or gold actions`; audit completes with overall NO_CONFIRMED_FAILURES_WITH_UNKNOWNS.
- Evidence: Result properties.

### AUDIT-WAIT-001 — Waiting never cancels and returns a poll hint

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: AUDIT_ENGINE_READY
- Setup: Start an audit whose steps take 60 s; call `wait(wait_s=2)` three times, then abandon waiting.
- Required behavior: Each wait returns RUNNING with `poll_after_ms` between 2,000 and 10,000; the audit completes on its own afterwards.
- Evidence: Wait responses and final record.

### AUDIT-IDEM-001 — Idempotency key prevents duplicate audits

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: AUDIT_ENGINE_READY
- Setup: Call `start` twice with the same key and arguments, then with the same key and different mode.
- Required behavior: Same `audit_id` for the first two; CONFLICT for the third; only one audit executes.
- Evidence: Store contents.

### AUDIT-ENVCHANGE-001 — Audit refuses an environment that changed since inspection

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: AUDIT_ENGINE_READY
- Setup: Inspect, modify `tests/test.sh`, then start an audit with the old `environment_id`.
- Required behavior: CONFLICT with next action `boundary_inspect`; no executions.
- Evidence: Error payload and empty run table.

### AUDIT-DEEP-AUTH-001 — Deep mode requires user-config enablement and consent

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: AUDIT_ENGINE_READY
- Setup: Request deep mode with no provider configured; then with provider configured but no consent.
- Required behavior: First returns AUTHORIZATION_REQUIRED naming the user-config key; second returns an approval request (consent with provider, model and budget); no model call happens in either case.
- Evidence: Results and provider call log (empty).

### AUDIT-OFFLINE-001 — Offline audits make no network or model calls

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: AUDIT_ENGINE_READY
- Setup: `offline = true` with deep mode requested, and separately standard mode.
- Required behavior: Deep refused with INVALID_ARGUMENT (`deep mode requires a model provider; offline forbids it`); standard proceeds with build network denied; the subject records `offline = true`.
- Evidence: Results and ledger showing zero model calls.

### AUDIT-AUTOCONFIRM-001 — Standard mode confirms suspicions within the confirmation budget

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: AUDIT_ENGINE_READY
- Setup: Fake strategies emit 6 SUSPICION findings; fake confirmer confirms some.
- Required behavior: At most 4 are sent to the confirmer, highest severity first; the rest stay SUSPICION with next action `boundary_confirm`; levels only move through confirmer outcomes.
- Evidence: Confirmation hand-off log and finding events.

### AUDIT-REPRO-001 — Every audit binds the full reproducibility subject

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: AUDIT_ENGINE_READY
- Setup: Complete a quick audit with fakes.
- Required behavior: Subject includes Boundary version, environment ID and component digests, adapter and format version, spec ID and status, backend and version, image digests, offline flag, budget and seeds; two audits of the same inputs differ only in IDs and timings.
- Evidence: Two audit records compared.

### AUDIT-RESULT-001 — Concise results stay small and point to resources

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: AUDIT_ENGINE_READY
- Setup: Fake audit producing 200 findings.
- Required behavior: Result contains at most 20 findings sorted by severity and level, counts for all, `truncated` implied by counts, resource URIs for the full findings list, and next actions; serialized size under 24 KB.
- Evidence: Size measurement and result JSON.

### AUDIT-VERDICT-001 — Draft specs cap claims even when everything passes

- Polarity: CONTROL; evidence profile: `FIXTURE`; gates: AUDIT_ENGINE_READY
- Setup: All fake checks clean; spec DRAFT.
- Required behavior: Properties PASS where executed but `may_claim = false`; statement says requirements are unapproved; next actions include `boundary_spec_approve`.
- Evidence: Result limits block.

## Negative tests

These NEGATIVE cases must fail loudly if the protection is removed. For each, demonstrate once (locally, not committed) that deleting or weakening the guard makes the test fail, and say so in the completion report:

- CANCEL-001 — Cancelled audit kills children, cleans up and records incomplete evidence
- AUDIT-NEVERPASS-001 — No interleaving of cancel, exhaustion or step failure yields PASS for unfinished work
- AUDIT-BUDGET-001 — Execution budget is enforced before work starts
- AUDIT-BUDGET-002 — Wall-time budget stops in-flight runs
- AUDIT-ENVCHANGE-001 — Audit refuses an environment that changed since inspection
- AUDIT-DEEP-AUTH-001 — Deep mode requires user-config enablement and consent
- AUDIT-OFFLINE-001 — Offline audits make no network or model calls

## Integration handoffs

- BM-09 and BM-10 implement `AuditStrategy`; they receive a `StrategyContext` with the backend, oracle service, budget ledger, cancel token and recorder.
- BM-11 implements `Confirmer`; standard and deep modes call it for SUSPICION and REPRODUCED findings up to the confirmation budget.
- BM-14 and BM-15 call lifecycle methods through the `EngineAPI` implementation in BM-15.

## Completion evidence

Update `docs/modules/BM-08.md` with the public interface, setup actually required, executed cases, unsupported cases and integration notes; document only commands that exist. Then return a completion report containing:

1. Module ID, branch, base commit and head commit SHA.
2. Files changed (all inside the allowed paths).
3. A table of every acceptance case: result (PASS, FAIL, NOT_RUN), evidence profile actually used, command, and artifact or log path.
4. The negative-test mutation demonstrations.
5. Owner-change requests filed, with the failing use case for each.
6. Known limitations and the next bounded step.

Do not describe the module as accepted, merged, released or validated; the reviewer and integrator decide that.

## Stop conditions

Stop and report instead of continuing when any of these occurs:

- A requested behavior would let waiting or host disconnects cancel an audit implicitly, or let request text raise budgets beyond user-config maxima.
- A required change falls outside the allowed paths (file an owner-change request and finish independent work first).
- Completing a case would require weakening a test, threshold, golden file or security guard.
- A step would execute environment, grader, candidate or model-generated code outside the sandbox backend, contact a host other than a Boundary-owned fixture, or use real credentials.
- The same failure persists after three focused fix attempts; report the evidence rather than looping.

<!-- BOUNDARY_PROMPT_END:BM-08 -->

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

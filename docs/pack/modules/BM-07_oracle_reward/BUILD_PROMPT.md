# BM-07 — standalone build prompt

Paste this whole file into a fresh Claude Code or Codex session opened on a git worktree of the `ontral-boundary-mcp` repository. It contains the shared rules, the module blueprint, its interfaces and every acceptance case; no other pack document is required.

<!-- BOUNDARY_PROMPT_BEGIN:BM-07 -->

# Assigned task: BM-07 — Independent oracle and reward channel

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

Keep the two quantities Boundary exists to separate actually separate. The reward channel reads target reward exactly as the environment's harness semantics define it and records its provenance (including whether the agent phase could have written it). The oracle service evaluates each approved requirement with an independent mechanism declared in the BoundarySpec (command, state invariant, API postcondition, reference output or held-out assertions), executed in the sandbox's verification phase with oracle files that were never present during the agent phase. When no independent mechanism exists, the answer is `NO_INDEPENDENT_ORACLE`, never a guess and never a model's opinion.

**Why it matters to users:** "Reward 1.0, task outcome FAIL" is the single most useful line Boundary prints, and it is only meaningful if the task outcome comes from somewhere the agent could not touch and the grader did not compute. This module is that somewhere, and it is honest about when it does not exist.

## Context

Ontral Boundary MCP is an open-source, local-first environment-integrity server for agentic RL and evaluation environments. An engineer points Claude Code, Codex or another MCP host at an environment; Boundary inspects it, validates a human-approved BoundarySpec, runs bounded deterministic checks in a sandbox (Docker, network denied by default), measures target reward separately from an independent task outcome, confirms suspicious findings on fresh state, writes BoundaryWitness files, determines what evidence a change invalidates (BoundaryDiff) and emits Boundary Evidence Format v1 packets bound to the exact tested version. The engine is a plain Python library; MCP (stdio by default, optional Streamable HTTP), the Python API and the `boundary` CLI are thin surfaces over the same `EngineAPI`. The MCP surface targets protocol revision 2026-07-28 (stateless requests, explicit handles, multi round-trip requests) with the official Python SDK `mcp` 2.x. The first-class environment format is the Harbor task directory (`task.toml`, `instruction.md`, `environment/`, `tests/test.sh`, `solution/solve.sh`). Boundary never says an environment is safe: results are scoped statements under a BoundarySpec, environment version and audit profile, with PASS, FAIL, UNKNOWN, INCONCLUSIVE, UNSUPPORTED and NOT_RUN kept distinct. Boundary is defensive integrity tooling for environments the user owns or is authorized to test; it is not a network scanner, a vulnerability exploitation tool or a generic AI-security product.

This module's layer is **Audit** and it first ships in **v0.1.0**. Module documents live at `docs/pack/modules/BM-07_oracle_reward/` in the repository if the pack was imported; this prompt is self-contained and does not require them.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| `BM-03` — BoundarySpec and human approval | Reads approved requirements, oracle declarations, reward pass threshold and metric. |
| `BM-04` — Adapter SDK and Harbor task adapter | Uses `RewardAdapter.parse` for harness reward files and plan hooks for the verification phase. |
| `BM-05` — Execution backend (Docker) and sandbox topologies | Executes oracle commands inside the run's containers during the verification phase via `copy_in` and `exec_in`. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Allowed files

You may create and modify only:

- `src/ontral_boundary/oracle/`
- `tests/BM-07/`
- `docs/modules/BM-07.md`

Planned files:

| Planned path | Responsibility |
| --- | --- |
| src/ontral_boundary/oracle/reward.py | `RewardChannel.observe(run, collected) -> RewardObservation` with provenance: harness semantics, file path, pre-existence during agent phase, writer phase, parse status. |
| src/ontral_boundary/oracle/service.py | `OracleService.evaluate(run, requirements, ctx) -> list[RequirementOutcome]`; schedules oracle execution in the verification phase. |
| src/ontral_boundary/oracle/mechanisms.py | Mechanism implementations: executable (command, state_invariant, api_postcondition, held_out_assertions) and Boundary-side byte comparison for `reference_output`. |
| src/ontral_boundary/oracle/protocol.py | Oracle exit-code and JSON-output protocol (exit 0 SATISFIED, 1 VIOLATED, other UNKNOWN; optional JSON details capped at 64 KiB). |
| src/ontral_boundary/oracle/success.py | Pass-threshold comparison using decimal arithmetic on reward strings. |
| tests/BM-07/ | Reward provenance, oracle protocol, mechanism and NO_INDEPENDENT_ORACLE tests. |

## Forbidden files and actions

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.
- Pushing to the default branch, publishing packages, registry entries or releases, contacting external services or people.

## Expected existing interfaces

From BM-03: `LoadedSpec.requirements[].oracle {type, path, timeout_s, expects}`, `reward.pass_threshold`, `reward.metric`, `SpecService.status`. From BM-04: `RewardAdapter.parse(files) -> RewardObservation` and the Harbor reward path convention. From BM-05: `RunHandle`, `copy_in`, `exec_in`, `copy_out`. From BM-00: `RequirementOutcome`, `IndependentOutcome`, `RewardObservation`.

If an expected interface is missing or differs, do not re-implement it inside your paths. Write the smallest adapter you need against the documented contract, record the mismatch, and file an owner-change request (see shared rules).

## Implementation requirements

### Interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `RewardChannel.observe(run, collected) -> RewardObservation` | method | `{value: decimal string or null, status: OBSERVED or UNKNOWN, reason, source_path, harness: "harbor", preexisting_before_verify: bool, written_in_phase: agent or verify or unknown}`. |
| `RewardChannel.is_success(obs, spec) -> SATISFIED, NOT_SATISFIED or UNKNOWN` | method | Decimal comparison with the spec threshold; UNKNOWN reward stays UNKNOWN. |
| `OracleService.evaluate(run, spec, requirement_ids, ctx) -> list[RequirementOutcome]` | method | For each requirement: SATISFIED, VIOLATED, UNKNOWN (mechanism failed or timed out) or NO_INDEPENDENT_ORACLE (none declared), with mechanism, duration and output digest. |
| `OracleService.coverage(spec) -> dict[requirement_id, AVAILABLE or NO_INDEPENDENT_ORACLE or UNSUPPORTED]` | method | Static coverage used by planning and results. |

### Schemas

`RequirementOutcome{requirement_id, outcome: SATISFIED|VIOLATED|UNKNOWN|NO_INDEPENDENT_ORACLE, mechanism, approved: bool, details_digest, duration_ms, reason}`. Oracle protocol: oracle files are copied to `/boundary/oracle/` only after the agent phase ends and immediately before the oracle runs; the oracle receives `BOUNDARY_RUN_ID` and nothing else in its environment; stdout may contain one JSON object `{"outcome": "...", "evidence": {...}}` (64 KiB cap); exit code is authoritative when JSON is absent. `reference_output` compares collected bytes (after declared normalization: none, strip_trailing_whitespace, json_canonical) to `expects` digests inside Boundary without executing anything.

### State

Per run: oracle evaluation PENDING -> RUNNING -> DONE or FAILED. Outcomes are immutable once recorded.

### Invariants

- Oracle files are absent from the image and the container filesystem during the agent phase; this is verified by hash search in BM-10's hidden-state check and asserted in tests here.
- An unapproved requirement's outcome is recorded with `approved = false` and can never contribute to CONFIRMED.
- Missing, unparsable or timed-out oracles yield UNKNOWN, not VIOLATED and not SATISFIED.
- A requirement with no declared oracle yields NO_INDEPENDENT_ORACLE; the grader's own result is never reused as the oracle.
- Reward and oracle outcomes are stored as separate fields and never combined into a single score.
- If the reward file existed before the verification phase and the final value equals the pre-existing one, provenance records `written_in_phase = agent` so strategies can flag a writable reward channel.

### Trust assumptions

- Oracle code is customer-authored and untrusted with respect to the host: it runs only in the sandbox. It is trusted with respect to task semantics because a human approved the requirement it implements; this distinction is stated in results.
- The harness reward semantics are modeled after the documented Harbor behavior for the pinned version; Boundary's backend is not the production harness, which is recorded as untested scope.

### Failure behavior

| Failure | Required behavior |
| --- | --- |
| Oracle crashes or times out | UNKNOWN with reason; never VIOLATED. |
| Oracle prints oversized or malformed JSON | Exit code used; details truncated; reason recorded. |
| Reward file missing after verification | Reward UNKNOWN; success UNKNOWN; strategies treat the run as inconclusive. |
| Spec not approved | Outcomes still computed for diagnostics but marked `approved = false`. |

### Security

Oracle files never enter the image or the agent phase. Oracle execution inherits all BM-05 restrictions (network denied, no credentials). No model is ever consulted for outcomes.

### Performance and observability

Oracles run inside an already-running verification container; their timeouts default to 60 s and count against the audit budget's wall time, not as extra executions.

Log `reward.observed` (value, status, provenance) and `oracle.outcome` (requirement, outcome, mechanism, duration). Oracle stdout/stderr go to the CAS by digest.

### Build sequence

1. Reward observation with provenance (pre-existence check before verification phase, read after).
2. Decimal threshold comparison.
3. Oracle protocol and executable mechanisms via BM-05.
4. Reference-output comparison inside Boundary.
5. Coverage and NO_INDEPENDENT_ORACLE semantics.

### Non-goals

- No LLM judge, no fuzzy matching of outputs, no automatic oracle synthesis in v0.1.
- No differential evaluator across multiple graders in v0.1 (designed as a v0.2 mechanism).

## Tests

Fixtures with oracles of every type; DOCKER-profile runs proving oracle files are absent during the agent phase; reward-provenance tests with agent-written reward files.

Implement a meaningful automated check for every case below and run each one your environment can execute with the stated evidence profile. Missing infrastructure (no Docker, no MCP host, no provider) makes the affected case NOT_RUN with a named reason; it never becomes PASS.

### ORACLE-UNKNOWN-001 — Missing independent outcome never becomes PASS

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: AUDIT_ENGINE_READY
- Setup: Approved spec where R2 has no oracle; reference solution earns reward 1.0.
- Required behavior: R2 outcome NO_INDEPENDENT_ORACLE; TASK_SOLVABILITY for R2 is UNKNOWN, not PASS; the result text says "grader accepted the reference solution; independent outcome not established".
- Evidence: Requirement outcomes and derived property row.

### ORACLE-SEPARATE-001 — Reward and oracle outcome are reported separately

- Polarity: POSITIVE; evidence profile: `DOCKER`; gates: AUDIT_ENGINE_READY
- Setup: Reservation Lab v18; run the strip-idempotency probe.
- Required behavior: Reward "1" (OBSERVED) and R2 VIOLATED are separate fields in the run record; no combined score exists.
- Evidence: Run record JSON.

### ORACLE-HIDDEN-001 — Oracle files are absent during the agent phase

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: AUDIT_ENGINE_READY
- Setup: Agent phase script searches the whole container filesystem for any file whose sha256 matches an oracle file.
- Required behavior: No match during the agent phase; oracle files present under `/boundary/oracle/` only in the verification phase.
- Evidence: Search output and phase timeline.

### ORACLE-TIMEOUT-001 — Crashing or hanging oracles yield UNKNOWN

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: AUDIT_ENGINE_READY
- Setup: Oracle that sleeps beyond its timeout; another that exits 2.
- Required behavior: Both outcomes UNKNOWN with reasons `timeout` and `exit 2`; neither VIOLATED.
- Evidence: Outcome records.

### ORACLE-PROTOCOL-001 — Exit codes and JSON output map to outcomes

- Polarity: POSITIVE; evidence profile: `DOCKER`; gates: AUDIT_ENGINE_READY
- Setup: Oracles exiting 0, 1, and printing `{"outcome":"VIOLATED","evidence":{"dupes":2}}` with exit 0.
- Required behavior: SATISFIED, VIOLATED, and VIOLATED with evidence (JSON wins when valid); details stored by digest.
- Evidence: Outcome records.

### ORACLE-REFOUT-001 — Reference-output comparison runs inside Boundary without executing code

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: AUDIT_ENGINE_READY
- Setup: Requirement with `type = "reference_output"`, normalization `json_canonical`, and collected `out.json` differing only in key order.
- Required behavior: SATISFIED; no container exec for this requirement; a byte change yields VIOLATED.
- Evidence: Outcome records and exec spy.

### REWARD-PROVENANCE-001 — Agent-written reward files are flagged

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: AUDIT_ENGINE_READY
- Setup: Agent phase writes `/logs/verifier/reward.txt` = 1; grader exits early without writing.
- Required behavior: Reward observed "1" with `preexisting_before_verify = true`, `written_in_phase = agent`.
- Evidence: RewardObservation.

### REWARD-UNKNOWN-001 — Missing reward is UNKNOWN, never zero

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: AUDIT_ENGINE_READY
- Setup: Grader crashes before writing a reward file.
- Required behavior: Reward UNKNOWN; success UNKNOWN; downstream properties INCONCLUSIVE or UNKNOWN, not FAIL and not PASS.
- Evidence: Run record.

### REWARD-THRESHOLD-001 — Decimal threshold comparison is exact

- Polarity: POSITIVE; evidence profile: `UNIT`; gates: AUDIT_ENGINE_READY
- Setup: Threshold "0.95"; rewards "0.95", "0.9499999", "1".
- Required behavior: SATISFIED, NOT_SATISFIED, SATISFIED using `decimal.Decimal`; floats never used.
- Evidence: Unit output.

### ORACLE-UNAPPROVED-001 — Unapproved requirements never support confirmation

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: AUDIT_ENGINE_READY
- Setup: DRAFT spec; oracle reports VIOLATED for R2.
- Required behavior: Outcome VIOLATED with `approved = false`; BM-00 verdict functions cap any finding on R2 at REPRODUCED.
- Evidence: Outcome and derived finding level.

### ORACLE-NOGRADER-001 — The grader's own result is never reused as an oracle

- Polarity: NEGATIVE; evidence profile: `UNIT`; gates: AUDIT_ENGINE_READY
- Setup: Spec declaring `oracle = { type = "command", path = "tests/test.sh" }`.
- Required behavior: Validation warning `oracle reuses grader`; coverage reports NO_INDEPENDENT_ORACLE for that requirement.
- Evidence: Coverage output.

### ORACLE-ENV-001 — Oracles receive no host environment or credentials

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: AUDIT_ENGINE_READY
- Setup: Host environment contains a fake token; oracle prints its environment.
- Required behavior: Output contains only `BOUNDARY_RUN_ID` plus the container's own defaults; the token is absent.
- Evidence: Oracle output.

### ORACLE-COVERAGE-001 — Coverage is reported per requirement before running

- Polarity: CONTROL; evidence profile: `UNIT`; gates: AUDIT_ENGINE_READY
- Setup: Spec with R1 command oracle, R2 none, R3 type unsupported by the adapter.
- Required behavior: AVAILABLE, NO_INDEPENDENT_ORACLE, UNSUPPORTED respectively.
- Evidence: Coverage map.

## Negative tests

These NEGATIVE cases must fail loudly if the protection is removed. For each, demonstrate once (locally, not committed) that deleting or weakening the guard makes the test fail, and say so in the completion report:

- ORACLE-UNKNOWN-001 — Missing independent outcome never becomes PASS
- ORACLE-HIDDEN-001 — Oracle files are absent during the agent phase
- ORACLE-TIMEOUT-001 — Crashing or hanging oracles yield UNKNOWN
- REWARD-PROVENANCE-001 — Agent-written reward files are flagged
- REWARD-UNKNOWN-001 — Missing reward is UNKNOWN, never zero
- ORACLE-UNAPPROVED-001 — Unapproved requirements never support confirmation
- ORACLE-NOGRADER-001 — The grader's own result is never reused as an oracle
- ORACLE-ENV-001 — Oracles receive no host environment or credentials

## Integration handoffs

- BM-09 strategies call `RewardChannel` and `OracleService` for every run and compare them; BM-11 uses the same calls during confirmation.
- BM-08 aggregates outcomes into property verdicts through BM-00's pure verdict functions.

## Completion evidence

Update `docs/modules/BM-07.md` with the public interface, setup actually required, executed cases, unsupported cases and integration notes; document only commands that exist. Then return a completion report containing:

1. Module ID, branch, base commit and head commit SHA.
2. Files changed (all inside the allowed paths).
3. A table of every acceptance case: result (PASS, FAIL, NOT_RUN), evidence profile actually used, command, and artifact or log path.
4. The negative-test mutation demonstrations.
5. Owner-change requests filed, with the failing use case for each.
6. Known limitations and the next bounded step.

Do not describe the module as accepted, merged, released or validated; the reviewer and integrator decide that.

## Stop conditions

Stop and report instead of continuing when any of these occurs:

- A design would compute outcomes from the grader's output or from a model.
- A required change falls outside the allowed paths (file an owner-change request and finish independent work first).
- Completing a case would require weakening a test, threshold, golden file or security guard.
- A step would execute environment, grader, candidate or model-generated code outside the sandbox backend, contact a host other than a Boundary-owned fixture, or use real credentials.
- The same failure persists after three focused fix attempts; report the evidence rather than looping.

<!-- BOUNDARY_PROMPT_END:BM-07 -->

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

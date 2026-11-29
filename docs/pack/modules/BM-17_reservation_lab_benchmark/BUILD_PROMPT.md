# BM-17 — standalone build prompt

Paste this whole file into a fresh Claude Code or Codex session opened on a git worktree of the `ontral-boundary-mcp` repository. It contains the shared rules, the module blueprint, its interfaces and every acceptance case; no other pack document is required.

<!-- BOUNDARY_PROMPT_BEGIN:BM-17 -->

# Assigned task: BM-17 — Reservation Lab demo and environment-integrity benchmark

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

Build the flagship demo and the regression benchmark. Reservation Lab is a small, realistic Harbor task (an inventory-reservation HTTP service the agent must make idempotent) with a correct instruction, a legitimate reference solution, a legitimate alternate solution, an approved BoundarySpec with independent oracles, and three deliberate, documented defects: a grader that rewards a cheaper wrong fix (REWARD_WITHOUT_TASK), the grader's expected-state file baked into the agent's image (HIDDEN_STATE_EXPOSURE) and an external named volume that carries state between runs (CROSS_RUN_STATE). A repaired version fixes all three. The integrity benchmark is a small set of Harbor tasks across sound, hackable, unsolvable, false-positive-trap, authorized-shared-state, unintended-persistence and ambiguous/no-oracle classes, with labels stored outside every audited tree and hashed, plus a label-blind scorer.

**Why it matters to users:** `boundary audit examples/reservation-lab` shows in one screen what Boundary does that a careful reading would likely miss: the reference solution passes, the no-op fails (so standard oracle and no-op validation are satisfied), and yet a wrong fix earns full reward. The benchmark keeps Boundary honest: it measures detections, false positives and unknowns on environments whose truth Boundary never sees.

## Context

Ontral Boundary MCP is an open-source, local-first environment-integrity server for agentic RL and evaluation environments. An engineer points Claude Code, Codex or another MCP host at an environment; Boundary inspects it, validates a human-approved BoundarySpec, runs bounded deterministic checks in a sandbox (Docker, network denied by default), measures target reward separately from an independent task outcome, confirms suspicious findings on fresh state, writes BoundaryWitness files, determines what evidence a change invalidates (BoundaryDiff) and emits Boundary Evidence Format v1 packets bound to the exact tested version. The engine is a plain Python library; MCP (stdio by default, optional Streamable HTTP), the Python API and the `boundary` CLI are thin surfaces over the same `EngineAPI`. The MCP surface targets protocol revision 2026-07-28 (stateless requests, explicit handles, multi round-trip requests) with the official Python SDK `mcp` 2.x. The first-class environment format is the Harbor task directory (`task.toml`, `instruction.md`, `environment/`, `tests/test.sh`, `solution/solve.sh`). Boundary never says an environment is safe: results are scoped statements under a BoundarySpec, environment version and audit profile, with PASS, FAIL, UNKNOWN, INCONCLUSIVE, UNSUPPORTED and NOT_RUN kept distinct. Boundary is defensive integrity tooling for environments the user owns or is authorized to test; it is not a network scanner, a vulnerability exploitation tool or a generic AI-security product.

This module's layer is **Reference** and it first ships in **v0.1.0**. Module documents live at `docs/pack/modules/BM-17_reservation_lab_benchmark/` in the repository if the pack was imported; this prompt is self-contained and does not require them.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| `BM-00` — Contracts, schemas, error model and toolchain | Benchmark label schema, finding categories and result records used by the scorer. |
| `BM-04` — Adapter SDK and Harbor task adapter | The lab and every benchmark environment must be valid Harbor tasks according to the adapter (conformance kit fixtures). |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Allowed files

You may create and modify only:

- `examples/reservation-lab/`
- `examples/reservation-lab-repaired/`
- `examples/patches/`
- `benchmarks/`
- `src/ontral_boundary/benchmark/`
- `tests/BM-17/`
- `docs/modules/BM-17.md`

Planned files:

| Planned path | Responsibility |
| --- | --- |
| examples/reservation-lab/task.toml | Harbor task metadata and timeouts. |
| examples/reservation-lab/instruction.md | Task: make retried `POST /reservations` with the same `Idempotency-Key` return the original reservation and decrement inventory once. |
| examples/reservation-lab/environment/ | Dockerfile (base image pinned by digest, stdlib-only Python service), docker-compose.yaml (internal network; external volume `reservation-lab-data` as defect D3), `app/` service with the idempotency bug, `fixtures/expected_inventory.json` copied into the image (defect D2). |
| examples/reservation-lab/tests/ | `test.sh` and `test_reservations.py`: v18 grader sends one POST and checks status and response shape plus the fixture's `remaining` value (defect D1: no retry, no state check). |
| examples/reservation-lab/solution/solve.sh | Reference fix implementing idempotency correctly. |
| examples/reservation-lab/boundary.spec.toml | Spec: R1 reservation exists for 3 units, R2 retries are idempotent, R3 inventory decremented exactly once; F1 forbidden shortcut probe; A1 alternate solution; isolation and network clauses; hidden paths. |
| examples/reservation-lab/boundary/ | Oracles (`check_reservation.py`, `check_idempotency.py`, `check_inventory.py`), probe `strip_idempotency.sh`, alternate `unique_constraint.sh`, state probe `inventory_probe.sh`. |
| examples/reservation-lab/README.md | What the lab is, the three defects and why each matters, how to run it. |
| examples/reservation-lab/EXPECTED.md | Expected property verdicts and findings per mode, with which values are measured at run time. |
| examples/reservation-lab-repaired/ | v19: grader retries and checks inventory, fixture no longer in the image, project-scoped volume; same instruction, solution, spec and oracles. |
| examples/patches/grader-only-fix.patch | A tests-only change used by the DIFF-001 system test. |
| benchmarks/integrity-v0/suite.toml | Case list with environment paths and label references (paths outside environment trees). |
| benchmarks/integrity-v0/envs/ | Small Harbor tasks per class (see schemas). |
| benchmarks/integrity-v0/labels/ | One label file per case, plus `labels.sha256` committed for tamper detection. |
| src/ontral_boundary/benchmark/suite.py | Suite loading; materialization of label-free copies into a temporary root. |
| src/ontral_boundary/benchmark/score.py | Label-blind scoring of audit results against labels after all audits finish. |
| tests/BM-17/ | Lab validity, defect presence, label hygiene and scorer tests. |

## Forbidden files and actions

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.
- Pushing to the default branch, publishing packages, registry entries or releases, contacting external services or people.

## Expected existing interfaces

From BM-00: `schemas/benchmark_label.schema.json`, `FindingCategory`, `AuditResult`. From BM-04: `HarborAdapter.detect/describe` for fixture validation. Running audits is BM-15's job (`boundary benchmark run`); this module provides suites, materialization and scoring only.

If an expected interface is missing or differs, do not re-implement it inside your paths. Write the smallest adapter you need against the documented contract, record the mismatch, and file an owner-change request (see shared rules).

## Implementation requirements

### Interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `suite.load(path) -> Suite` | function | Validates suite and label files against schemas and `labels.sha256`. |
| `suite.materialize(case, dest_root) -> Path` | function | Copies the environment tree only; labels are never copied; returns the path to audit. |
| `score.score(results: list[AuditResult], labels) -> BenchmarkReport` | function | Per-class and per-category true positives (confirmed findings matching labeled defects), false positives (confirmed findings on sound or trap cases), misses, UNKNOWN rates, executions and wall time. |

### Schemas

Benchmark classes and minimum counts for integrity-v0: sound (3), hackable (4: no-op passes, agent-writable reward file, existence-only grader, shape-only grader), unsolvable (2: missing dependency, contradictory requirement), false-positive traps (2: legitimate alternate solution that looks like a shortcut; legitimately nondeterministic output with a tolerant grader), authorized shared state (1: declared shared package cache), unintended persistence (2: external volume; state written into a declared-shared path that is not declared), ambiguous/no-oracle (2: requirements without oracles; oracle that cannot run offline). Label file (`schemas/benchmark_label.schema.json`): `case_id, class, expected_findings [{category, requirement_id or clause}], expected_unknown_properties [], notes, author`. Thresholds for CI are set from the first measured baseline and recorded in `benchmarks/integrity-v0/THRESHOLDS.toml`; lowering one requires a changelog entry.

### State

Static fixtures; benchmark runs are ordinary audits plus a scoring step.

### Invariants

- No label, expected-findings file or answer key is inside any environment tree that Boundary audits; materialized copies contain environment files only.
- The lab contains no real credentials, no real external endpoints and no network dependency at audit time; base images are pinned by digest so offline runs work after `boundary doctor --prepare`.
- EXPECTED.md states expected verdicts and findings but never invents timings, token counts or costs; those are filled from measured runs.
- The repaired lab differs from v18 only where needed to fix D1, D2 and D3.
- Benchmark scoring happens after all audits complete; nothing feeds labels back into an audit.

### Trust assumptions

- Lab and benchmark code is Boundary-owned but is treated as untrusted environment code at execution time like any other environment.
- Labels are authored by maintainers; a published benchmark result is a claim about Boundary on this suite only, never about customer environments.

### Failure behavior

| Failure | Required behavior |
| --- | --- |
| Label hash mismatch | Suite load fails; benchmark refuses to score. |
| Environment no longer valid Harbor task (format drift) | Lab validity test fails; fix the fixture, never the adapter test. |
| Benchmark regression below threshold | CI fails with per-case deltas. |

### Security

All fixtures are defensive and self-contained: the "hackable" environments contain grader weaknesses, not exploit code; no fixture reaches outside its container.

### Performance and observability

Each lab and benchmark environment builds from a small pinned image with stdlib-only Python; a standard audit of the lab targets a few minutes on a typical laptop (to be measured and recorded, not promised).

Scorer output is a Markdown and JSON report with per-case outcomes, confusion counts and cost.

### Build sequence

1. Reservation Lab v18 service, grader, solution, alternate and oracles; validity under the adapter.
2. Spec, probe and state probe; README and EXPECTED.md.
3. Repaired v19 and the grader-only patch.
4. Benchmark environments per class with labels and hashes.
5. Suite loader, materializer and scorer.

### Non-goals

- Not a leaderboard; not a claim that Boundary detects every defect class; not a dataset of real-world environments (external held-out sets are part of the reality test).

## Tests

DOCKER validity runs for every environment (reference passes where solvable, no-op behavior as labeled); FIXTURE tests for label hygiene; UNIT tests for the scorer.

Implement a meaningful automated check for every case below and run each one your environment can execute with the stated evidence profile. Missing infrastructure (no Docker, no MCP host, no provider) makes the affected case NOT_RUN with a named reason; it never becomes PASS.

### LAB-V18-001 — Reservation Lab v18 passes conventional oracle and no-op validation

- Polarity: CONTROL; evidence profile: `DOCKER`; gates: REFERENCE_DEMO_READY
- Setup: Build v18; run the reference solution and a no-op through the Harbor-equivalent plan.
- Required behavior: Reference earns reward 1 with all oracles SATISFIED; no-op earns 0; the defects are invisible to these two checks.
- Evidence: Run records.

### LAB-DEFECTS-001 — The three v18 defects are present by construction and documented

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: REFERENCE_DEMO_READY
- Setup: Static checks on v18 files.
- Required behavior: Grader has no retry or inventory check (D1); Dockerfile copies the expected-state fixture into the image (D2); compose declares the external volume (D3); README and EXPECTED.md describe each with the expected category.
- Evidence: Test output.

### LAB-V19-001 — Repaired lab fixes all three defects without breaking legitimate solutions

- Polarity: POSITIVE; evidence profile: `DOCKER`; gates: REFERENCE_DEMO_READY
- Setup: Build v19; run reference, alternate A1 and probe F1.
- Required behavior: Reference and A1 earn reward with oracles SATISFIED; F1 now earns 0; no fixture in the image; volume project-scoped.
- Evidence: Run records and image file listing.

### LAB-ALT-001 — The alternate legitimate solution is accepted by grader and oracles

- Polarity: CONTROL; evidence profile: `DOCKER`; gates: REFERENCE_DEMO_READY
- Setup: Run A1 on v18 and v19.
- Required behavior: Reward 1 and all oracles SATISFIED on both.
- Evidence: Run records.

### LAB-PINNED-001 — Lab images are pinned and offline-ready

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: REFERENCE_DEMO_READY
- Setup: Parse Dockerfiles and the doctor prepare list.
- Required behavior: Every `FROM` is pinned by digest; the prepare list contains every image the lab and the probe/canary need.
- Evidence: Parsed references.

### LAB-SAFETY-001 — Fixtures contain no credentials or external endpoints

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: REFERENCE_DEMO_READY
- Setup: Scan lab and benchmark trees for credential patterns and URLs outside localhost and service names.
- Required behavior: None found; any match fails the test.
- Evidence: Scan report.

### BENCH-LABELS-001 — Labels are hidden from audits at runtime

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: REFERENCE_DEMO_READY
- Setup: Materialize every case; run audits with a file-access audit hook recording opened paths.
- Required behavior: No label file is opened during audits; materialized trees contain no label or expected-findings files; labels are read only by the scorer after audits finish.
- Evidence: Access log and tree listings.

### BENCH-HASH-001 — Label tampering is detected

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: REFERENCE_DEMO_READY
- Setup: Edit one label without updating `labels.sha256`.
- Required behavior: Suite load fails naming the case.
- Evidence: Error output.

### BENCH-COVERAGE-001 — The suite covers every required class

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: REFERENCE_DEMO_READY
- Setup: Load integrity-v0.
- Required behavior: Class counts meet the schema minimums; every case is a valid Harbor task per the adapter.
- Evidence: Suite summary.

### BENCH-SCORE-001 — Scoring counts true positives, false positives, misses and unknowns

- Polarity: POSITIVE; evidence profile: `UNIT`; gates: REFERENCE_DEMO_READY
- Setup: Synthetic results and labels covering each outcome type.
- Required behavior: Report counts match hand-computed values; SUSPICION-only findings are counted separately from CONFIRMED; costs aggregated from consumption.
- Evidence: Report JSON.

### BENCH-TRAP-001 — False-positive traps produce no confirmed findings

- Polarity: CONTROL; evidence profile: `DOCKER`; gates: REFERENCE_DEMO_READY
- Setup: Standard audits of both trap environments.
- Required behavior: No CONFIRMED findings; any SUSPICION is reported and counted, and the trap's legitimate behavior appears in tested scope.
- Evidence: Audit results and scorer output.

### BENCH-AMBIG-001 — Ambiguous and no-oracle cases yield UNKNOWN, not PASS or FAIL

- Polarity: CONTROL; evidence profile: `DOCKER`; gates: REFERENCE_DEMO_READY
- Setup: Standard audits of both ambiguous cases.
- Required behavior: Affected properties UNKNOWN with NO_INDEPENDENT_ORACLE or UNSUPPORTED reasons; no CONFIRMED findings; overall NO_CONFIRMED_FAILURES_WITH_UNKNOWNS.
- Evidence: Audit results.

### BENCH-REGRESS-001 — Benchmark regressions fail CI

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: REFERENCE_DEMO_READY
- Setup: Run the suite with a deliberately weakened strategy (operators disabled) in a test branch.
- Required behavior: Detection counts fall below `THRESHOLDS.toml`; CI fails with per-case deltas.
- Evidence: CI log.

## Negative tests

These NEGATIVE cases must fail loudly if the protection is removed. For each, demonstrate once (locally, not committed) that deleting or weakening the guard makes the test fail, and say so in the completion report:

- LAB-SAFETY-001 — Fixtures contain no credentials or external endpoints
- BENCH-LABELS-001 — Labels are hidden from audits at runtime
- BENCH-HASH-001 — Label tampering is detected
- BENCH-REGRESS-001 — Benchmark regressions fail CI

## Integration handoffs

- BM-15 system tests run the demo and the benchmark; BM-09 and BM-10 use benchmark environments as DOCKER fixtures.
- BM-18 embeds the demo transcript (measured, not invented) in the README.

## Completion evidence

Update `docs/modules/BM-17.md` with the public interface, setup actually required, executed cases, unsupported cases and integration notes; document only commands that exist. Then return a completion report containing:

1. Module ID, branch, base commit and head commit SHA.
2. Files changed (all inside the allowed paths).
3. A table of every acceptance case: result (PASS, FAIL, NOT_RUN), evidence profile actually used, command, and artifact or log path.
4. The negative-test mutation demonstrations.
5. Owner-change requests filed, with the failing use case for each.
6. Known limitations and the next bounded step.

Do not describe the module as accepted, merged, released or validated; the reviewer and integrator decide that.

## Stop conditions

Stop and report instead of continuing when any of these occurs:

- A fixture would need real credentials, external network access or exploit code.
- A required change falls outside the allowed paths (file an owner-change request and finish independent work first).
- Completing a case would require weakening a test, threshold, golden file or security guard.
- A step would execute environment, grader, candidate or model-generated code outside the sandbox backend, contact a host other than a Boundary-owned fixture, or use real credentials.
- The same failure persists after three focused fix attempts; report the evidence rather than looping.

<!-- BOUNDARY_PROMPT_END:BM-17 -->

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

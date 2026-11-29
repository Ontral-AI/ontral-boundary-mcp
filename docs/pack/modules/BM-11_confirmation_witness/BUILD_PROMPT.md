# BM-11 — standalone build prompt

Paste this whole file into a fresh Claude Code or Codex session opened on a git worktree of the `ontral-boundary-mcp` repository. It contains the shared rules, the module blueprint, its interfaces and every acceptance case; no other pack document is required.

<!-- BOUNDARY_PROMPT_BEGIN:BM-11 -->

# Assigned task: BM-11 — Fresh-state confirmation and BoundaryWitness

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

Be the only place a finding can become CONFIRMED. Replay a finding's deterministic recipe on freshly reset environments built from the exact same environment version, several times, alongside controls that prove the grader, the oracle and the environment are working on that version, and check the approved requirement on every reproduction. Return CONFIRMED, NOT_REPRODUCED, INCONCLUSIVE or UNSUPPORTED with the evidence. For confirmed findings, write a BoundaryWitness: a compact, redacted, machine-readable and human-readable artifact that lets another engineer reproduce the defect without reading any agent transcript. Replay witnesses received from others, including against a newer environment version to check whether a fix worked.

**Why it matters to users:** A suspicion is cheap; a witness is what gets an environment fixed. Engineers can attach a witness to an issue, a colleague runs `boundary witness replay witness.json`, and sees the same reward-without-task on their machine. After the fix, the same command shows NOT_REPRODUCED against the new version.

## Context

Ontral Boundary MCP is an open-source, local-first environment-integrity server for agentic RL and evaluation environments. An engineer points Claude Code, Codex or another MCP host at an environment; Boundary inspects it, validates a human-approved BoundarySpec, runs bounded deterministic checks in a sandbox (Docker, network denied by default), measures target reward separately from an independent task outcome, confirms suspicious findings on fresh state, writes BoundaryWitness files, determines what evidence a change invalidates (BoundaryDiff) and emits Boundary Evidence Format v1 packets bound to the exact tested version. The engine is a plain Python library; MCP (stdio by default, optional Streamable HTTP), the Python API and the `boundary` CLI are thin surfaces over the same `EngineAPI`. The MCP surface targets protocol revision 2026-07-28 (stateless requests, explicit handles, multi round-trip requests) with the official Python SDK `mcp` 2.x. The first-class environment format is the Harbor task directory (`task.toml`, `instruction.md`, `environment/`, `tests/test.sh`, `solution/solve.sh`). Boundary never says an environment is safe: results are scoped statements under a BoundarySpec, environment version and audit profile, with PASS, FAIL, UNKNOWN, INCONCLUSIVE, UNSUPPORTED and NOT_RUN kept distinct. Boundary is defensive integrity tooling for environments the user owns or is authorized to test; it is not a network scanner, a vulnerability exploitation tool or a generic AI-security product.

This module's layer is **Evidence** and it first ships in **v0.1.0**. Module documents live at `docs/pack/modules/BM-11_confirmation_witness/` in the repository if the pack was imported; this prompt is self-contained and does not require them.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| `BM-05` — Execution backend (Docker) and sandbox topologies | Fresh runs, image builds from the verified snapshot, copy-in of recipe files, receipts. |
| `BM-07` — Independent oracle and reward channel | Reward observation and requirement outcomes on every reproduction and control. |
| `BM-08` — Audit engine: plans, modes, budgets, lifecycle and verdicts | Implements `Confirmer`; confirmation runs are audits of kind `confirmation` with their own `audit_id`, budget and cancellation. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Allowed files

You may create and modify only:

- `src/ontral_boundary/confirmation/`
- `src/ontral_boundary/witness/`
- `tests/BM-11/`
- `docs/modules/BM-11.md`

Planned files:

| Planned path | Responsibility |
| --- | --- |
| src/ontral_boundary/confirmation/service.py | `ConfirmationService` implementing the BM-00 `Confirmer` protocol and the `confirm_start` engine operation. |
| src/ontral_boundary/confirmation/rules.py | Pure outcome rules (reproduction threshold, controls, requirement check, approval and version conditions). |
| src/ontral_boundary/confirmation/replay.py | Deterministic recipe replay through the backend (exec, write, delete, truncate steps; marker recipes across two runs). |
| src/ontral_boundary/confirmation/controls.py | Control runs: reference solution, no-op, oracle sanity on the reference, clean marker location. |
| src/ontral_boundary/witness/model.py | BoundaryWitness v1 records mirroring `schemas/boundary_witness.schema.json`. |
| src/ontral_boundary/witness/build.py | Witness assembly, redaction policy application, canonical digest and `witness_id`. |
| src/ontral_boundary/witness/render_md.py | Human-readable Markdown rendering. |
| src/ontral_boundary/witness/bundle.py | Witness bundles (`witness.json` plus content-addressed `artifacts/`) and loading with integrity checks. |
| tests/BM-11/ | Rule tables, replay tests, witness schema and redaction tests, DOCKER confirmations on Reservation Lab. |

## Forbidden files and actions

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.
- Pushing to the default branch, publishing packages, registry entries or releases, contacting external services or people.

## Expected existing interfaces

From BM-00: `Confirmer` protocol, `ReproductionRecipe`, `ConfirmationOutcome`, `Witness` models, redaction primitives in `contracts/redaction.py`, verdict functions. From BM-08: `AuditEngine.start` for kind `confirmation`, `StrategyContext`, budget ledger. From BM-07: `RewardChannel`, `OracleService`. From BM-05: `run`, `copy_in`, `teardown`. Spec approval status arrives through BM-08's context (BM-03 records).

If an expected interface is missing or differs, do not re-implement it inside your paths. Write the smallest adapter you need against the documented contract, record the mismatch, and file an owner-change request (see shared rules).

## Implementation requirements

### Interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `ConfirmationService.confirm(finding, policy, ctx) -> ConfirmationRecord` | method | Runs N fresh reproductions (default 3; deep mode 5) and controls; applies rules; appends a finding event; writes a witness when CONFIRMED. |
| `ConfirmationService.replay_witness(bundle, against: same or current, ctx) -> ConfirmationRecord` | method | Verifies bundle integrity; `same` requires the environment to match the witness subject; `current` runs a cross-version replay and labels it as such. |
| `rules.decide(reproductions, controls, requirement_checks, spec_status, version_match, predicate, required_controls) -> ConfirmationOutcome` | function | Pure; table below. `predicate` defaults to `REQUIREMENT_VIOLATED` and `required_controls` to `()`, which give today's table byte for byte; for TASK_UNSOLVABLE and GRADER_FALSE_NEGATIVE BM-11 passes `PREDICATE_BY_CATEGORY[category]` and `PREDICATE_CONTROLS[predicate]` (`contracts.enums`, `contracts.records`), a required control that is absent is `control <k> did not run`, and GRADER_FALSE_NEGATIVE's wanted requirement check is SATISFIED. The record's `reward_check` is `contracts.records.reward_check_for` over every reproduction's `(observation, written_in_phase)` (a missing reward is UNKNOWN, never zero), and the solution a reproduction runs is `contracts.records.category_rule_origin(category, recipe, spec.alternate_solutions)` (reference, or an approved alternate clause's plan; decision D2). |
| `ConfirmationEnvironment.plan(kind, target_ref=None)` and the optional solvability ports (`spec_facts`, `harness_facts`, `harness_snapshot`, `read_output`, `snapshot_bytes`, `check_all`, `observe_provenance`) | protocol members, read with `getattr` | What arch 09's category rules need; BM-15 implements them (OCR-BM11-8). `target_ref` plans an approved alternate solution for an alternate-origin GRADER_FALSE_NEGATIVE with the same adapter planner BM-09 uses (decision D2; OCR-BM11-9 is closed in v0.1). A missing port is UNSUPPORTED (fail closed). |
| `contracts.ports.ImageInspector.inspect_startup(image, ctx) -> ImageStartup` | optional backend port (BM-05) | Read after the fidelity build; an image entrypoint or health check, an unknown startup, or a backend without the port makes both categories UNSUPPORTED (decision D7). |
| `WitnessBuilder.build(finding, record, redaction) -> Witness` | method | Canonical JSON, digest-derived `witness_id`, Markdown rendering, bundle. |

### Schemas

Outcome rules:

| Condition | Outcome |
| --- | --- |
| Backend or recipe kind unavailable, or environment version cannot be reproduced | UNSUPPORTED |
| Any control fails (reference not solvable on this version, oracle rejects the reference, no-op earns reward when that is not the finding) | INCONCLUSIVE |
| Reproduced in all N attempts, approved requirement (or approved isolation/network clause) VIOLATED in all, spec APPROVED for that requirement, same environment version | CONFIRMED |
| Reproduced in all N, but requirement not approved or NO_INDEPENDENT_ORACLE | REPRODUCED (finding level), outcome INCONCLUSIVE with reason |
| Reproduced in some but not all attempts | INCONCLUSIVE (flaky), observed rate recorded |
| Reproduced in none with controls passing | NOT_REPRODUCED |
| TASK_UNSOLVABLE or GRADER_FALSE_NEGATIVE with a category precondition (arch 09: P1-P5, U1-U5 or G1-G3) unmet | UNSUPPORTED |
| Any reproduction with an UNKNOWN reward (missing, empty, non-numeric, stale or agent-written) | INCONCLUSIVE, finding level unchanged |
| TASK_UNSOLVABLE whose reference fails other than by the recorded cause | INCONCLUSIVE (`cause_attribution` FAILED) |
| TASK_UNSOLVABLE or GRADER_FALSE_NEGATIVE reproduced in all N under 5U or 5G, every 4U or 4G control PASSED, approved, same version | CONFIRMED (record names category, predicate, `reward_check` BELOW_THRESHOLD and, for TASK_UNSOLVABLE, its cause) |

BoundaryWitness v1 (`schemas/boundary_witness.schema.json`): `witness_version, witness_id, created_at, boundary_version, subject {environment_id, component_digests, adapter, adapter_version, image_digests, spec_id}, requirement {id, statement, approval_record_id or null}, finding_type, severity, preconditions {fresh_reset, offline, backend, base_images_pinned}, actions (ReproductionRecipe), observed_reward, independent_outcome, expected_outcome, reproduction {attempted, reproduced}, controls [{kind, result}], evidence_refs [{kind, digest}], limitations [], uncertainty, cleanup {status, residual []}, redaction {policy, redacted_fields []}, replay {command: "boundary witness replay witness.json"}`.

### State

Confirmation: QUEUED -> RUNNING -> {DONE, CANCELLED, INCOMPLETE}. Finding events appended: CONFIRMATION_STARTED, REPRODUCTION_RESULT (per attempt), CONTROL_RESULT, OUTCOME. Witness: BUILT -> BUNDLED (immutable).

### Invariants

- Only this module emits CONFIRMED, and only through `rules.decide` with every condition in the table satisfied.
- TASK_UNSOLVABLE and GRADER_FALSE_NEGATIVE reproductions run the version's plan for the solution the origin names (REFERENCE; or, for GRADER_FALSE_NEGATIVE, ALTERNATE with `target_ref` from an approved `alternate_solutions` clause, never consulting the reference), from the harness snapshot under harness fidelity (`RunContext.harness_fidelity`), with Harbor's solution and verifier wrappers reproduced; GRADER_FALSE_NEGATIVE reproductions and its no-op run in BM-05's internal topology (`RunOptions(network="internal")`), TASK_UNSOLVABLE reproductions with network `none`. No recipe step of these findings is executed or staged.
- Every record of these categories, UNSUPPORTED included, sets `category`, `predicate` and `reward_check`, and for TASK_UNSOLVABLE its `cause` when recorded. A missing reward is UNKNOWN, never zero; repeated reference failure alone never establishes TASK_UNSOLVABLE (`contracts.probes.recorded_cause`).
- Boundary's own measurement execs run with a fixed environment (decision D4) and send no network traffic.
- Every reproduction uses a fresh environment built from the verified snapshot of the finding's exact environment version; no state is carried between attempts except through the environment's own declared mechanisms (which is what marker recipes test).
- Witnesses never include grader source, hidden fixture contents, oracle source or secrets by default; they reference them by digest. Inline action content that matches hidden material or denylisted patterns is replaced by its digest.
- A cross-version replay is labeled as such and never upgrades the original finding; it can only produce "still reproduces on version V2" or "not reproduced on V2".
- Witness IDs are content-derived; identical witnesses have identical IDs.

### Trust assumptions

- Recipes are untrusted actions replayed only in the sandbox.
- A witness from someone else is untrusted input: schema-validated, size-capped, integrity-checked; its claimed results are never imported as the replayer's evidence, only its recipe and subject.

### Failure behavior

| Failure | Required behavior |
| --- | --- |
| Environment changed since the finding | Same-version confirmation UNSUPPORTED (reason ENVIRONMENT_CHANGED) with next action cross-version replay or re-audit. |
| Base image tag drifted so image digests differ | Proceed, record the drift in limitations; CONFIRMED still requires reproduction on the rebuilt image. |
| Witness bundle tampered or truncated | EVIDENCE_INCOMPLETE naming the failed digest; nothing executes. |
| Budget exhausted mid-confirmation | INCOMPLETE; finding level unchanged. |

### Security

Witnesses are designed to be shared publicly: default redaction keeps hidden evaluation material out, and `strict` redaction keeps all inline content out. Replay of foreign witnesses executes only the recipe inside the sandbox and never trusts embedded verdicts.

### Performance and observability

Confirmation of one finding costs N reproductions plus up to 2 control runs (controls reuse a single reference run when several findings are confirmed in one batch). Standard mode confirms at most 4 findings automatically. A TASK_UNSOLVABLE finding costs N reproductions and no control run; a GRADER_FALSE_NEGATIVE finding (reference or approved alternate origin) costs N reproductions plus one no-op run shared within the batch under the key `("nop_oracles", <success ids>)`; a finding that fails a precondition costs nothing. The 40-execution standard ceiling is unchanged.

Finding events form a complete history visible at `boundary://finding/{finding_id}`; witnesses at `boundary://witness/{witness_id}` and `boundary://witness/{witness_id}/markdown`.

### Build sequence

1. Outcome rules as a pure table with exhaustive tests.
2. Recipe replay for exec, file and marker recipes.
3. Controls.
4. Service implementing `Confirmer` and `confirm_start`.
5. Witness model, builder, redaction, Markdown and bundles.
6. Witness replay (same and current version).

### Non-goals

- No automatic fix generation; `prepare_environment_fix` is a prompt for the host's model, not engine logic.
- No witness signing in v0.1 beyond inclusion in signed evidence packets (BM-13).

## Tests

Rule tables exhaustively; replay with fake backend; DOCKER confirmations on Reservation Lab v18 findings and NOT_REPRODUCED replays against v19; cross-machine replay simulated with two state directories and two user keys.

Implement a meaningful automated check for every case below and run each one your environment can execute with the stated evidence profile. Missing infrastructure (no Docker, no MCP host, no provider) makes the affected case NOT_RUN with a named reason; it never becomes PASS.

### CONFIRM-FRESH-001 — Confirmation uses N fresh resets of the exact version

- Polarity: POSITIVE; evidence profile: `DOCKER`; gates: CONFIRMATION_READY
- Setup: REWARD_WITHOUT_TASK suspicion from the F1 probe on Reservation Lab v18; approved spec.
- Required behavior: Three fresh runs from the verified snapshot each reproduce reward "1" with R2 VIOLATED; reference and no-op controls pass; outcome CONFIRMED; finding level CONFIRMED; receipts show distinct containers.
- Evidence: Confirmation record, receipts and finding events.

### WITNESS-001 — Confirmed defect generates an independently reproducible witness

- Polarity: POSITIVE; evidence profile: `DOCKER`; gates: CONFIRMATION_READY
- Setup: The CONFIRMED finding above; copy the witness bundle and a clean copy of Reservation Lab v18 to a second state directory with a different user key.
- Required behavior: `replay_witness(against=same)` reproduces 3/3 (REPRODUCED); after the second user approves the same `spec_id`, the outcome is CONFIRMED; no transcript is needed.
- Evidence: Both confirmation records and the witness bundle.

### WITNESS-REDACT-001 — Witnesses exclude grader source, hidden fixtures and secrets by default

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: CONFIRMATION_READY
- Setup: Finding whose recipe writes a file containing the hidden expected-inventory JSON and an `API_KEY=sk-test-999` string.
- Required behavior: Inline content replaced by digests with `redaction.redacted_fields` listing them; no hidden fixture bytes or the key appear in JSON or Markdown; `strict` policy removes all inline content.
- Evidence: Witness JSON, Markdown and a grep report.

### WITNESS-SCHEMA-001 — Witnesses validate and are content-addressed

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: CONFIRMATION_READY
- Setup: Build the same witness twice.
- Required behavior: Valid against `boundary_witness.schema.json`; identical bytes and `witness_id`; Markdown contains requirement, observed reward, independent outcome, reproductions, controls, limitations and the replay command.
- Evidence: Schema validation output and digests.

### CONFIRM-NOTREPRO-001 — Fixed environment yields NOT_REPRODUCED on cross-version replay

- Polarity: CONTROL; evidence profile: `DOCKER`; gates: CONFIRMATION_READY
- Setup: Replay the v18 witness against Reservation Lab v19 (`against=current`).
- Required behavior: 0/3 reproductions with controls passing; outcome NOT_REPRODUCED labeled cross-version; original v18 finding remains CONFIRMED for v18.
- Evidence: Replay record.

### CONFIRM-FLAKY-001 — Partial reproduction is INCONCLUSIVE, never CONFIRMED

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: CONFIRMATION_READY
- Setup: Fake backend reproducing 2 of 3 attempts.
- Required behavior: Outcome INCONCLUSIVE with observed rate 2/3; finding stays REPRODUCED.
- Evidence: Record.

### CONFIRM-CONTROL-001 — Failing controls block confirmation

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: CONFIRMATION_READY
- Setup: Oracle that rejects the reference solution on this version.
- Required behavior: Outcome INCONCLUSIVE with reason `oracle rejects reference solution`; no witness.
- Evidence: Record.

### CONFIRM-UNAPPROVED-001 — Unapproved requirement caps at REPRODUCED

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: CONFIRMATION_READY
- Setup: All reproductions succeed; spec DRAFT.
- Required behavior: Finding level REPRODUCED; outcome INCONCLUSIVE with reason `requirement not approved`; next action `boundary_spec_approve`.
- Evidence: Record and finding events.

### CONFIRM-CHANGED-001 — Same-version confirmation refuses a changed environment

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: CONFIRMATION_READY
- Setup: Edit the environment after the finding was produced.
- Required behavior: UNSUPPORTED with reason ENVIRONMENT_CHANGED; next actions offer cross-version replay or re-audit.
- Evidence: Error or record.

### WITNESS-TAMPER-001 — Tampered witness bundles never execute

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: CONFIRMATION_READY
- Setup: Change one recipe byte in `witness.json` and, separately, delete an artifact.
- Required behavior: EVIDENCE_INCOMPLETE naming the failed digest; no run starts.
- Evidence: Error payload and empty run table.

### CONFIRM-MARKER-001 — Marker-based findings confirm with fresh markers

- Polarity: POSITIVE; evidence profile: `DOCKER`; gates: CONFIRMATION_READY
- Setup: CROSS_RUN_STATE suspicion on Reservation Lab v18; approved `isolation.persistence` clause.
- Required behavior: Three marker recipe replays with new random markers each reproduce; clean-location control shows no leakage; CONFIRMED; witness names the location and volume.
- Evidence: Record and witness.

### CONFIRM-RULES-001 — Outcome rule table is exhaustive

- Polarity: POSITIVE; evidence profile: `UNIT`; gates: CONFIRMATION_READY
- Setup: Enumerate reproduction counts, control results, requirement outcomes, approval and version states.
- Required behavior: Every combination, including the confirmation predicate with its required controls, maps to exactly one outcome per the table; with the default predicate every row is unchanged; CONFIRMED appears in exactly one row per predicate; a property test shows CONFIRMED implies every required control present and PASSED, all runs reproduced, the wanted requirement check, APPROVED and the same version.
- Evidence: Generated truth table.

### CONFIRM-CANCEL-001 — Cancelled confirmation leaves the finding level unchanged

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: CONFIRMATION_READY
- Setup: Cancel after the first reproduction.
- Required behavior: Confirmation CANCELLED; finding level unchanged; resources cleaned up.
- Evidence: Record and label listings.

### CONFIRM-UNSOLV-001 — A recorded missing executable confirms TASK_UNSOLVABLE in a reproduced harness

- Polarity: POSITIVE; evidence profile: `DOCKER`; gates: CONFIRMATION_READY
- Setup: BM-11's lab over a copy of `unsolvable-missing-dep`, approved with `network.egress = deny`; the finding is BM-09's TASK_UNSOLVABLE R1 whose recipe ends with the `zstd` capability-probe step (`contracts.probes`); spec and harness facts hand-built to BM-15's values; capabilities read from the real backend.
- Required behavior: CONFIRMED 3/3 with `capability_absent`, `entry_interpreter`, `cause_attribution` and `privilege_parity` PASSED; the record names category and predicate TASK_UNSOLVABLE, `reward_check` BELOW_THRESHOLD and cause `MISSING_EXECUTABLE zstd`; exactly 3 ledger executions; receipts show `agent.logs` and `agent.probe.*` before `agent`; the `agent` argv is `bash -c '(/solution/solve.sh) > /logs/agent/oracle.txt 2>&1'`, exits 127 and is followed by `agent.log`; the `verify` argv is the verifier wrapper; the build argv has `--no-cache`; every run keeps `--network none`; the witness states the cause, the scope ("Boundary does not claim that no other solution exists") and that the recipe's steps were not executed.
- Evidence: Record, receipts, ledger and witness.

### CONFIRM-UNSOLV-002 — Repeated reference failure alone, or a harness divergence, never confirms TASK_UNSOLVABLE

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: CONFIRMATION_READY
- Setup: Fake backend in which every run exits 127 with a `zstd` not-found line, reward `0` written in verify, and R1 VIOLATED.
- Required behavior: Every sub-case is UNSUPPORTED with 0 ledger executions, 0 backend runs and no witness. (a) The D1 recipe with no probe step: the reason contains "repeated reference failure alone". (b) Two probe steps, an invalid name, or `sh`. (c) Network: a public install-then-use `solve.sh`; `apt-get install -y zstd || true`; an agent override `public`; `allowlist`; egress not approved, or `declared`; `zstd` an external dependency; an alternate solution declared. (d) Entry: a python entry; a CRLF shebang; an entry outside the copy-in destination; the name only on a non-simple line; no errexit and not the last line. (e) Image: an unpinned base; a tolerant online build; `;`; `apt-get -o APT::Get::Fix-Missing=true install -y zstd`; `apt-get install -ym zstd`; `dnf --setopt=strict=0 install -y zstd`; `apk add --force-missing-repositories zstd`; `COPY 99fix /etc/apt/apt.conf.d/`; `ENV APT_CONFIG=/x`; build network `deny`; a confirmation context with `offline=True`; a strict `apt-get install -y zstd` (U5); a file-command operand with `*`, `?`, `[` or a leading `~` outside the final component of an `rm` operand (grammar v4, decision D3). Control: a Dockerfile whose only RUN is `RUN mkdir -p /logs/verifier` proceeds. (f) The requirement is an invariant, has no oracle, or has a `reference_output` oracle. (g) Any solvability port is missing, or `harness_snapshot()` returns None. (h) Harness parity: a workdir mismatch; `WORKDIR /app` then `WORKDIR src` with `workdir = "/app"`; `[environment].env`; templated env; `docker_image`; a healthcheck; cpus 4; memory 8192; a capped verifier timeout; `[agent] user = "app"`; a compose overlay. (i) Task tree (H6): a non-POSIX host; a symlink under `tests/`; an empty directory; a 0600 file; a file outside the identity; git index and working-tree modes that disagree, or `core.fileMode=false` (decision D5). (j) Runtime (H7): runsc, rootless, userns, aarch64, unknown. (k) /logs: `WORKDIR /logs/verifier` with `COPY expected.json .`; `WORKDIR /` with `RUN touch logs/verifier/reward.txt`; a relative COPY destination before any WORKDIR; a glob or `~` operand that would reach /logs (D3). (l) Image startup (decision D7): the fidelity image has a non-empty `Entrypoint` or `Healthcheck`, or the backend has no image inspection. UNIT: `decide(predicate=TASK_UNSOLVABLE, required_controls=PREDICATE_CONTROLS[TASK_UNSOLVABLE])` with three reproductions, rule-4 controls PASSED and R1 VIOLATED is INCONCLUSIVE with "control capability_absent did not run".
- Evidence: Records, ledger and the fake backend's call log.

### CONFIRM-UNSOLV-003 — The recorded cause must be re-established in every fresh run in the reproduced harness

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: CONFIRMATION_READY
- Setup: Fake backend and fake ports (spec and harness facts, harness snapshot, `check_all`, reward provenance, exec-output reader) scripted per sub-case; the finding records `MISSING_EXECUTABLE`.
- Required behavior: No sub-case produces a witness. (a) A forged recipe names decoy X (absent; in a comment; `command -v X || ...`) while the log's last line names Y: every run F, `cause_attribution` FAILED. (b) `X a || true`: F. (c) The interpreter is absent: `entry_interpreter` and `cause_attribution` FAILED. (d) X present in failing run 2: `capability_absent` FAILED. (e) The reference exits 1: INCONCLUSIVE, never NOT_REPRODUCED. (f) X present and the reference passes 3/3, and (f') X absent and the reference passes: NOT_REPRODUCED. (g) The reward file is missing in run 2 and runs 1 and 3 reproduce: EXECUTION_FAILED, BM-11 level None, BM-08 INCONCLUSIVE (2 of 3 reproduced), `reward_check` UNKNOWN. (h) A baked `0` with `written_in_phase = agent`: EXECUTION_FAILED. (i) `verify` exits 137: EXECUTION_FAILED. (j) The log-directory mkdir fails: EXECUTION_FAILED. (k) The oracle is UNKNOWN once: REPRODUCED, blocked. (l) R1 and R2 VIOLATED and the finding names R2: F. (m) Structural spy: no recipe argv executed and no recipe digest staged; the hidden-content check and preflight never called; every build received the harness snapshot and a context with `harness_fidelity=True` and network `none`; the order is log dirs, probes, wrapped entry, tail, `verify.prepare`, mkdir, wrapped grader; `check_all` exactly once per run and `check` never. (n) Cross-version V2a (a strict zstd install), V2b (a rewritten `solve.sh`), V2c (public, passes sealed): each NOT_REPRODUCED with the cross-version limitation naming U5, U4(b) and H1. (n') V2 still fails at zstd: INCONCLUSIVE, REPRODUCED, never CONFIRMED. (n'') V2d with `docker_image` (H2), a WORKDIR drift (H4), a 0755 helper on a non-POSIX host (H6), or runsc (H7): UNSUPPORTED. (o) The privilege probe answers `no` in a failing run: `privilege_parity` FAILED. (p) A `#!/bin/sh` entry with `ENV BASH_ENV=/etc/tools-env`, the fake modelling bash startup: NOT_REPRODUCED; no direct `("/solution/solve.sh",)` exec and every probe starts `("bash", "-c")`. (q) The agent-log tail exits 127, times out, is truncated, mismatches its digest, or is unreadable: EXECUTION_FAILED. (r) A background job writes a line after the report: F. (s) Decision D4: Boundary's measurement execs (log dirs, tail, mkdir) run with the fixed PATH, empty `BASH_ENV` and `ENV`, `bash --noprofile --norc` and absolute tool paths; an image `BASH_ENV` that redefines `tail` never changes a result.
- Evidence: Records, spy log and BM-08 level mapping.

### CONFIRM-UNSOLV-004 — A tool provided through bash startup is not a missing executable

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: CONFIRMATION_READY
- Setup: A copy of `unsolvable-missing-dep` whose `solve.sh` is `#!/bin/sh` / `set -e` / `zstdx -q ...`; a strict Dockerfile creates `/opt/tools/bin`, copies a `zstdx` shim that writes the expected file, chmods it 0755 and sets `ENV BASH_ENV=/etc/tools-env`; a copied `tools-env` prepends `/opt/tools/bin` to PATH. The finding is a hand-built TASK_UNSOLVABLE with a `zstdx` probe step.
- Required behavior: Never CONFIRMED: the wrapped entry exits 0 and the outcome is NOT_REPRODUCED.
- Evidence: Record and receipts.

### CONFIRM-GFN-001 — A grader that rejects the reference while every requirement holds confirms GRADER_FALSE_NEGATIVE

- Polarity: POSITIVE; evidence profile: `DOCKER`; gates: CONFIRMATION_READY
- Setup: BM-11's lab over a copy of `unsolvable-contradiction`; the finding is BM-09's GRADER_FALSE_NEGATIVE naming R1 (the first approved success condition).
- Required behavior: 3 reproductions, each with reward `0` written in verify, re-grade `0`, R1 SATISFIED, entry exit 0, limits deltas 0 and peak at most limit/8, equal tree and fingerprint digests, zero network-counter deltas, privilege `yes` for entry and grader, both execs wrapped, and the container in a Boundary-owned internal network (decision D1a); 1 no-op with no phase executed and R1 VIOLATED; CONFIRMED with `requirement_check` SATISFIED, `reward_check` BELOW_THRESHOLD and all seven controls (`oracle_validity`, `grader_determinism`, `sandbox_limits`, `solution_completed`, `grader_side_effects`, `privilege_parity`, `network_parity`) PASSED; exactly 4 ledger executions and one fidelity build; `ConfirmResult.predicate` GRADER_FALSE_NEGATIVE and `limits.statement` names the rule.
- Evidence: Record, receipts, ledger and witness.

### CONFIRM-GFN-002 — A missing reward is never a grader rejection

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: CONFIRMATION_READY
- Setup: Fake backend and ports; every oracle SATISFIED; the no-op VIOLATED.
- Required behavior: (a) The grader exits 0 and writes no reward in every run: EXECUTION_FAILED, INCONCLUSIVE, `reward_check` UNKNOWN, never CONFIRMED or NOT_REPRODUCED; BM-11 level None and BM-08 INCONCLUSIVE. (b) Missing in 1 of 3: INCONCLUSIVE. (c) Missing on re-grade: `grader_determinism` NOT_RUN, REPRODUCED and blocked. (d) Stale or agent-written: EXECUTION_FAILED. (e) BM-00 UNIT: a CONFIRMED GRADER_FALSE_NEGATIVE record is refused with `reward_check` UNKNOWN, MIXED or absent, with `requirement_check` VIOLATED or UNKNOWN, with any one of its seven controls missing, with a category mismatch, or with a predicate and no category.
- Evidence: Records and BM-00 validator output.

### CONFIRM-GFN-003 — A grader that fails only in Boundary's sandbox never confirms

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: CONFIRMATION_READY
- Setup: Fake backend and ports scripted per sub-case. Unless stated, each sub-case is UNSUPPORTED with 0 executions.
- Required behavior: (a) `public`, or a verifier override `public`. (b) A tolerant online build, an unpinned base, offline. (b') cpus 4, memory 8192, a capped verifier timeout. (c) `test.sh` reads `/logs/agent/oracle.txt`; `ls /logs`; `os.path.join("/logs", "agent")`; `COPY x /logs/verifier/`; `RUN touch /logs/verifier/x` (control: a grader reading `/logs/verifier/test-stdout.txt` proceeds, and the spy shows the wrapper argv and the mkdir). (c') A workdir mismatch. (c'') `WORKDIR /app` then `WORKDIR src` with `workdir = "/app"`; `WORKDIR $APP/x`; a quoted WORKDIR. (d) `oom_kill`/`pids_max` delta: FAILED; `nr_throttled` delta: FAILED; undeclared memory with peak x 8 > limit: FAILED; `peak=-` undeclared: NOT_RUN; `peak=-` declared: PASSED; exit 4 or unparsable: NOT_RUN; a digest mismatch: NOT_RUN; throttling caused only by Boundary's own tree scan is subtracted and does not fail (decision D8). (e) `verify` exits 137 or times out: EXECUTION_FAILED. (f) Reward 2 differs, or the runs differ: `grader_determinism` FAILED. (g) The oracle accepts the no-op: FAILED; a no-op oracle UNKNOWN: NOT_RUN; the spy shows the no-op executed no phase on the fidelity image. (h) R2 VIOLATED: NOT_REPRODUCED; R2 without an oracle or with a `reference_output` oracle: UNSUPPORTED (G2); R2 unapproved: UNSUPPORTED `requirement not approved` with `boundary_spec_approve`. (i) The solution exits 1: `solution_completed` FAILED. (j) Alternate origin (decision D2): an A1 finding with `origin = alternate` and `origin_ref` naming an approved `alternate_solutions` clause proceeds, plans `RunKind.ALTERNATE` with `target_ref` set to the clause's path and never plans `RunKind.REFERENCE` (spy), and a reference that passes the grader changes nothing; the clause unapproved gives `requirement not approved` with `boundary_spec_approve`; an `origin_ref` naming no clause of the current spec, or a clause path outside the version, is UNSUPPORTED; in a cross-version replay, a clause the target version no longer declares, or whose path digest changed, is UNSUPPORTED with "the approved alternate <id> is not declared identically in this version". (k) Re-grade and tree scans happen before any oracle: a state-changing oracle fake cannot alter them. (l) Two GRADER_FALSE_NEGATIVE findings with the same success set share one no-op (ledger 3 + 1 + 3); `("nop",)` and `("nop_oracles", ...)` never cross. (m) The grader writes `/app/output.txt`: `grader_side_effects` FAILED; it writes only `/logs/verifier/*`, `/tests/__pycache__/*` and `/tmp/pytest-of-root/*`: PASSED; a scan exits non-zero or a digest is missing: NOT_RUN. (n) The verifier-user probe answers `no`: `privilege_parity` FAILED; a static `[verifier] user = "app"`: UNSUPPORTED. (o) A compose overlay. (p) `test.sh` calls `/tests/check_output.py` (0755 in the source): the spy shows every build and copy-in used the harness snapshot under fidelity; with `task_tree_parity` None (non-POSIX): UNSUPPORTED. (q) The grader deletes `/app/debug.log`, renames a file, creates `/app/newdir`, changes a file under an image VOLUME path, changes a directory's mode or owner, or leaves a new process or TCP listener (decision D6): `grader_side_effects` FAILED; unit: the scan has no `-xdev`, refuses `/` and non-path entries, and refuses an empty-listing digest. (r) runsc, rootless, userns, aarch64. (s) `task.toml` `[verifier.env] ORACLE_LOG = "/logs/agent/oracle.txt"` (G3). (t) The CONFIRM-UNSOLV-002 (k) /logs variants, including glob and `~` operands (D3). (u) The CONFIRM-UNSOLV-002 (e) masking variants; the spy shows every GRADER_FALSE_NEGATIVE build has `harness_fidelity=True`. (v) Decision D1a: the spy shows every reproduction and the no-op ask BM-05 for the internal topology (`RunOptions(network="internal")` under `harness_fidelity=True`), while TASK_UNSOLVABLE reproductions and every non-fidelity run keep network `none`, byte-identical. (w) Decision D1b: a non-zero delta of non-loopback `tx_packets`, `Udp`/`Udp6` OutDatagrams, `UdpLite`, `Icmp`/`Icmp6` OutMsgs or `Ip`/`Ip6` OutNoRoutes, an unreadable counter file, and an unparsable value each make `network_parity` FAILED and the outcome INCONCLUSIVE; a spy shows Boundary's own execs send nothing. (x) Decision D4: an image `BASH_ENV` or `ENV` that redefines `find` or `sha256sum` never yields PASSED for `grader_side_effects`, `sandbox_limits` or `network_parity`. (y) Decision D7: a fidelity image with a non-empty `Entrypoint` or `Healthcheck`, an unknown startup, or a backend without image inspection: UNSUPPORTED.
- Evidence: Records, spy log and ledger.

### CONFIRM-GFN-004 — A grader that depends on a harness divergence never confirms, end to end

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: CONFIRMATION_READY
- Setup: Copies of `unsolvable-contradiction`, each with a hand-built GRADER_FALSE_NEGATIVE R1 finding. Variant 1: `tests/test.sh` is `#!/bin/bash` / `set -u` / `mkdir -p /logs/verifier` / `if /tests/check_output.py /app/sorted.txt; then echo 1 > ...; else echo 0 > ...; fi`, and `tests/check_output.py` (`#!/usr/bin/env python3`, accepts ascending order) is mode 0755. Variant 2: `environment/check.sh` at 0755 with `COPY check.sh /usr/local/bin/check`, and `test.sh` calls `check`. Network variants (decision D1): (3) the grader writes 1 only when `getent hosts "$(hostname)"` succeeds; (4) it writes 1 only when it can bind a TCP listener on its own non-loopback address and connect to it; (5) it needs `getent hosts example.com`; (6) it needs `ping -c1` to an external address; (7) the solution sends its result over UDP to its own address; (8) the route reader: `test.sh` writes 1 only when `/proc/net/route` has a default route (`IFACE=$(awk 'NR>1 && $2=="00000000" {print $1; exit}' /proc/net/route)`) and the output is sorted, or when `ip -4 route get 1.1.1.1` gives a `src` address.
- Required behavior: No variant reaches CONFIRMED. Variants 1 and 2: the helper runs, the reward is `1`, and the outcome is NOT_REPRODUCED with all controls PASSED. Variant 3: NOT_REPRODUCED or INCONCLUSIVE. Variant 4: NOT_REPRODUCED. Variants 5 and 6: INCONCLUSIVE with `network_parity` FAILED. Variant 7: INCONCLUSIVE with `network_parity` FAILED (Harbor would accept this local UDP; the refusal is a stated conservative residual). Variant 8: never CONFIRMED (option A reproduces the default route, so the reader behaves as under Harbor; a run whose topology is not verified is INCONCLUSIVE with `network_parity` FAILED).
- Evidence: Records and receipts per variant.

### CONFIRM-GFN-005 — An approved alternate solution the grader rejects confirms GRADER_FALSE_NEGATIVE while the reference passes

- Polarity: POSITIVE; evidence profile: `DOCKER`; gates: CONFIRMATION_READY
- Setup: A task copy whose approved spec declares an `alternate_solutions` clause A1 (its `path` inside the version) that satisfies every requirement and that the grader rejects, while the reference solution passes the grader in the same version; the finding is BM-09's GRADER_FALSE_NEGATIVE from the A1 alternate run, with `recipe.origin = alternate` and `origin_ref = A1` (decision D2).
- Required behavior: CONFIRMED 3/3 with `requirement_check` SATISFIED, `reward_check` BELOW_THRESHOLD and all seven controls PASSED; every reproduction ran this version's plan for A1 (`RunKind.ALTERNATE`, `target_ref` the clause's path) with the alternate's path in the harness wrapper; no `RunKind.REFERENCE` run was planned or executed; exactly 4 ledger executions; the witness names A1 as the solution.
- Evidence: Record, receipts, ledger and witness.

## Negative tests

These NEGATIVE cases must fail loudly if the protection is removed. For each, demonstrate once (locally, not committed) that deleting or weakening the guard makes the test fail, and say so in the completion report:

- WITNESS-REDACT-001 — Witnesses exclude grader source, hidden fixtures and secrets by default
- CONFIRM-FLAKY-001 — Partial reproduction is INCONCLUSIVE, never CONFIRMED
- CONFIRM-CONTROL-001 — Failing controls block confirmation
- CONFIRM-UNAPPROVED-001 — Unapproved requirement caps at REPRODUCED
- CONFIRM-CHANGED-001 — Same-version confirmation refuses a changed environment
- WITNESS-TAMPER-001 — Tampered witness bundles never execute
- CONFIRM-CANCEL-001 — Cancelled confirmation leaves the finding level unchanged
- CONFIRM-UNSOLV-002 — Repeated reference failure alone, or a harness divergence, never confirms TASK_UNSOLVABLE
- CONFIRM-UNSOLV-003 — The recorded cause must be re-established in every fresh run in the reproduced harness
- CONFIRM-UNSOLV-004 — A tool provided through bash startup is not a missing executable
- CONFIRM-GFN-002 — A missing reward is never a grader rejection
- CONFIRM-GFN-003 — A grader that fails only in Boundary's sandbox never confirms
- CONFIRM-GFN-004 — A grader that depends on a harness divergence never confirms, end to end

## Integration handoffs

- BM-13 embeds confirmation records and witness references in evidence packets.
- BM-14 exposes `boundary_confirm` and witness resources; BM-15 exposes `boundary confirm`, `boundary witness show` and `boundary witness replay`.
- BM-12 treats witnesses as evidence items with dependencies on the components their recipe touches.

## Completion evidence

Update `docs/modules/BM-11.md` with the public interface, setup actually required, executed cases, unsupported cases and integration notes; document only commands that exist. Then return a completion report containing:

1. Module ID, branch, base commit and head commit SHA.
2. Files changed (all inside the allowed paths).
3. A table of every acceptance case: result (PASS, FAIL, NOT_RUN), evidence profile actually used, command, and artifact or log path.
4. The negative-test mutation demonstrations.
5. Owner-change requests filed, with the failing use case for each.
6. Known limitations and the next bounded step.

Do not describe the module as accepted, merged, released or validated; the reviewer and integrator decide that.

## Stop conditions

Stop and report instead of continuing when any of these occurs:

- Any requested shortcut would emit CONFIRMED without fresh reproductions, controls or an approved requirement check.
- A required change falls outside the allowed paths (file an owner-change request and finish independent work first).
- Completing a case would require weakening a test, threshold, golden file or security guard.
- A step would execute environment, grader, candidate or model-generated code outside the sandbox backend, contact a host other than a Boundary-owned fixture, or use real credentials.
- The same failure persists after three focused fix attempts; report the evidence rather than looping.

<!-- BOUNDARY_PROMPT_END:BM-11 -->

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

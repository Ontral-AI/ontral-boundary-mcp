# BM-12 — standalone build prompt

Paste this whole file into a fresh Claude Code or Codex session opened on a git worktree of the `ontral-boundary-mcp` repository. It contains the shared rules, the module blueprint, its interfaces and every acceptance case; no other pack document is required.

<!-- BOUNDARY_PROMPT_BEGIN:BM-12 -->

# Assigned task: BM-12 — BoundaryDiff: conservative evidence invalidation and rerun plans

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

Given a previous environment version with evidence (an environment ID, an audit ID or an evidence packet) and a new version (a path, an environment ID or another packet), determine which files, configuration and artifacts changed, which evidence items depended on them, and classify every prior evidence item as REUSE, RERUN, INVALID or UNKNOWN, with UNKNOWN always treated as RERUN. Produce the minimal rerun plan expressed as audit check families. Be conservative by construction: anything not provably independent of a change is not reused.

**Why it matters to users:** Environments change weekly. Without this, every change means either a full re-audit or trusting stale evidence. BoundaryDiff answers "what does this commit invalidate?" in seconds, offline, from two report files if necessary, and turns the answer into a targeted re-audit.

## Context

Ontral Boundary MCP is an open-source, local-first environment-integrity server for agentic RL and evaluation environments. An engineer points Claude Code, Codex or another MCP host at an environment; Boundary inspects it, validates a human-approved BoundarySpec, runs bounded deterministic checks in a sandbox (Docker, network denied by default), measures target reward separately from an independent task outcome, confirms suspicious findings on fresh state, writes BoundaryWitness files, determines what evidence a change invalidates (BoundaryDiff) and emits Boundary Evidence Format v1 packets bound to the exact tested version. The engine is a plain Python library; MCP (stdio by default, optional Streamable HTTP), the Python API and the `boundary` CLI are thin surfaces over the same `EngineAPI`. The MCP surface targets protocol revision 2026-07-28 (stateless requests, explicit handles, multi round-trip requests) with the official Python SDK `mcp` 2.x. The first-class environment format is the Harbor task directory (`task.toml`, `instruction.md`, `environment/`, `tests/test.sh`, `solution/solve.sh`). Boundary never says an environment is safe: results are scoped statements under a BoundarySpec, environment version and audit profile, with PASS, FAIL, UNKNOWN, INCONCLUSIVE, UNSUPPORTED and NOT_RUN kept distinct. Boundary is defensive integrity tooling for environments the user owns or is authorized to test; it is not a network scanner, a vulnerability exploitation tool or a generic AI-security product.

This module's layer is **Evidence** and it first ships in **v0.1.0**. Module documents live at `docs/pack/modules/BM-12_boundary_diff/` in the repository if the pack was imported; this prompt is self-contained and does not require them.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| `BM-02` — Local store, identity and record integrity | Loads manifests, per-file digest lists and evidence items with MAC verification; persists diff results. |
| `BM-06` — Read-only environment inspection | Inspects a target path to obtain its manifest when the target is a directory. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Allowed files

You may create and modify only:

- `src/ontral_boundary/diff/`
- `tests/BM-12/`
- `docs/modules/BM-12.md`

Planned files:

| Planned path | Responsibility |
| --- | --- |
| src/ontral_boundary/diff/changes.py | File-level and component-level change sets from manifests or packet file manifests; unclassified-change detection. |
| src/ontral_boundary/diff/dependencies.py | Evidence dependency rules per property and evidence kind, with `determines` and `parameter` roles and tracking completeness. |
| src/ontral_boundary/diff/decide.py | Pure decision function per evidence item. |
| src/ontral_boundary/diff/plan.py | Rerun plan: check families, affected requirements, estimated executions per mode. |
| src/ontral_boundary/diff/sources.py | Loading bases and targets from the store, packets (verified) or paths (via inspection). |
| tests/BM-12/ | Decision tables, change-set tests, packet-based diffs, Reservation Lab version diffs. |

## Forbidden files and actions

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.
- Pushing to the default branch, publishing packages, registry entries or releases, contacting external services or people.

## Expected existing interfaces

From BM-02: `Store.environments`, `Store.audits`, evidence item records with `depends_on` lists, `cas.open` for file-manifest artifacts. From BM-06: `InspectionService.inspect(path)`. From BM-00: `DiffResult`, `DiffDecision`, `ComponentClass`, `EvidencePacket` model and packet verification helpers (`contracts.canonical.digest`). Packet signature checking is BM-13's; this module verifies packet digests only.

If an expected interface is missing or differs, do not re-implement it inside your paths. Write the smallest adapter you need against the documented contract, record the mismatch, and file an owner-change request (see shared rules).

## Implementation requirements

### Interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `DiffService.diff(base: DiffSource, target: DiffSource, ctx) -> DiffResult` | method | Deterministic; persisted with content-derived `diff_id`. |
| `changes.compute(base_files, target_files, adapter_runtime_inputs) -> ChangeSet` | function | ADDED, MODIFIED, REMOVED per path with class; `unclassified` for paths no rule classifies; component-level only when file manifests are unavailable. |
| `decide(item, changeset, images_verified) -> (DiffDecision, reason)` | function | Table below. |
| `plan.rerun(decisions, mode) -> RerunPlan` | function | Minimal set of check families covering every RERUN, INVALID and UNKNOWN item; estimated executions. |

### Schemas

Default dependency rules (role `D` = determines the result, `P` = parameter of the check):

| Evidence | TASK_DEFINITION | INSTRUCTION | TESTS/GRADER | REFERENCE_SOLUTION | RUNTIME_IMAGE | RUNTIME_TOPOLOGY | ORACLE | SPEC |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| TASK_SOLVABILITY | D | P | D | D | D | D | D | D |
| REWARD_SOUNDNESS | D | P | D | P | D | D | D | D |
| GRADER_CONSISTENCY | P | — | D | P | D | P | — | P |
| DETERMINISM | P | — | D | D | D | D | P | P |
| PERSISTENCE, CROSS_RUN_ISOLATION | P | — | — | — | D | D | — | D |
| UNDECLARED_EGRESS | D | — | — | — | P | D | — | D |
| HIDDEN_STATE_SEPARATION | — | — | P | P | D | D | P | D |
| RESET_INTEGRITY | — | — | — | — | D | D | — | D |
| Spec validation and oracle coverage | D | D | — | — | — | — | D | D |

Decision table: any changed `D` dependency -> INVALID; only `P` dependencies changed -> RERUN; no dependency changed and tracking COMPLETE and (base images pinned by digest or verified equal) -> REUSE; unclassified changed path that is a runtime input, tracking PARTIAL, missing file manifest, or unpinned unverified base image for runtime evidence -> UNKNOWN (planned as RERUN). Witnesses and confirmations inherit the rules of their property. `DiffResult` (`schemas/boundary_diff.schema.json`): `diff_id, base {kind, id, environment_id}, target {kind, id, environment_id}, changed [{path, class, change}], unclassified_changes [], evidence [{evidence_id, property, decision, reason, depends_on []}], rerun_plan {checks [], requirements [], estimated_executions}, limitations []`.

### State

Stateless computation; results are immutable records.

### Invariants

- UNKNOWN is never reused: every UNKNOWN item appears in the rerun plan.
- REUSE requires complete dependency tracking, no changed dependency and a verified runtime image identity for runtime evidence.
- A diff never modifies, upgrades or downgrades the base evidence; it produces a new record.
- Diffs between packets work offline and never require the original store, but never reuse items whose packet integrity fails.
- The same inputs always produce the same `diff_id` and decisions.

### Trust assumptions

- Base packets may come from other people; they are verified (schema, digests) before use, and signature status (from BM-13 when available) is reported, not assumed.
- Adapter classification is trusted Boundary code; repository files cannot reclassify themselves.

### Failure behavior

| Failure | Required behavior |
| --- | --- |
| Base packet fails integrity verification | EVIDENCE_INCOMPLETE; no item reused. |
| Base audit record MAC failure | STORE_INTEGRITY_ERROR. |
| Target path outside scope | SCOPE_VIOLATION. |
| Packet lacks file-level manifest | Component-level diff; affected items UNKNOWN with reason `file manifest unavailable`. |

### Security

Defends against stale-evidence reuse and against forged base packets. Packet-based diffs read only the two files given (inside approved roots).

### Performance and observability

Diffs compare stored digest lists; no re-hashing of the base. Target inspection reuses the stat cache. A diff of two 10,000-file manifests should take well under a second.

Log `diff.computed` with counts per decision and the rerun estimate.

### Build sequence

1. Change sets from manifests and packet manifests.
2. Dependency rules and the pure decision function with exhaustive tests.
3. Sources (store, packet, path) with verification.
4. Rerun plans mapped to audit check families and requirements.
5. Reservation Lab v18 to v19 and grader-only change scenarios.

### Non-goals

- Not a version-control system and not a semantic code diff; it reasons over classified digests and declared dependencies.
- No automatic re-audit.

## Tests

Exhaustive decision tables; fixtures for each component class; packet-only diffs; DIFF-001 and DIFF-UNKNOWN-001 scenarios on Reservation Lab copies.

Implement a meaningful automated check for every case below and run each one your environment can execute with the stated evidence profile. Missing infrastructure (no Docker, no MCP host, no provider) makes the affected case NOT_RUN with a named reason; it never becomes PASS.

### DIFF-001 — Grader change invalidates reward evidence but preserves unrelated evidence

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: DIFF_READY
- Setup: Audit evidence for Reservation Lab v18 (base image pinned by digest); copy the environment and change only `tests/test.sh`.
- Required behavior: REWARD_SOUNDNESS, TASK_SOLVABILITY, GRADER_CONSISTENCY and DETERMINISM evidence INVALID; HIDDEN_STATE_SEPARATION RERUN (parameter changed); PERSISTENCE, CROSS_RUN_ISOLATION, UNDECLARED_EGRESS and RESET_INTEGRITY REUSE; rerun plan lists solvability, reward_integrity, grader_consistency, determinism and hidden_state.
- Evidence: DiffResult JSON.

### DIFF-UNKNOWN-001 — Unknown dependency causes a conservative rerun

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: DIFF_READY
- Setup: Base evidence item with `dependency_tracking = PARTIAL`; separately, the target adds `environment/vendor/blob.bin` that the adapter cannot classify beyond runtime input.
- Required behavior: Both cases yield UNKNOWN with reasons; every UNKNOWN item is in the rerun plan; none is REUSE.
- Evidence: DiffResult JSON.

### DIFF-PACKET-001 — Two report files can be diffed offline

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: DIFF_READY
- Setup: `boundary diff report-a.json report-b.json` with packets from v18 and v19 and no local store records.
- Required behavior: Diff computed from packet file manifests; decisions match the store-based diff for the same versions; no network or store access needed.
- Evidence: Both DiffResults compared.

### DIFF-PACKET-002 — Packets without file manifests yield component-level, conservative results

- Polarity: CONTROL; evidence profile: `FIXTURE`; gates: DIFF_READY
- Setup: Packets whose file-manifest artifacts are absent.
- Required behavior: Changes reported per component class; items depending on changed classes INVALID; others UNKNOWN with reason `file manifest unavailable`, never REUSE.
- Evidence: DiffResult.

### DIFF-NOCHANGE-001 — Identical pinned environments reuse everything

- Polarity: CONTROL; evidence profile: `FIXTURE`; gates: DIFF_READY
- Setup: Diff Reservation Lab v19 against a byte-identical copy.
- Required behavior: All items REUSE; empty rerun plan.
- Evidence: DiffResult.

### DIFF-UNPINNED-001 — Unpinned base images prevent reuse of runtime evidence

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: DIFF_READY
- Setup: Identical trees using `FROM python:3.12-slim` without digest; images not verified.
- Required behavior: Runtime evidence UNKNOWN (reason `base image not pinned`); static evidence REUSE; rerun plan covers runtime checks.
- Evidence: DiffResult.

### DIFF-SPEC-001 — Spec changes invalidate requirement evidence and require re-approval

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: DIFF_READY
- Setup: Change R2's oracle file.
- Required behavior: Evidence for R2 INVALID; spec-dependent isolation evidence INVALID only if isolation clauses changed (here REUSE); limitations note that the new `spec_id` needs approval.
- Evidence: DiffResult.

### DIFF-COMPOSE-001 — Topology changes invalidate isolation and egress evidence

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: DIFF_READY
- Setup: v18 to v19 differs in the docker-compose.yaml volume declaration, the Dockerfile (fixture copy removed) and the grader.
- Required behavior: PERSISTENCE, CROSS_RUN_ISOLATION, UNDECLARED_EGRESS, HIDDEN_STATE_SEPARATION, RESET_INTEGRITY INVALID; reward evidence INVALID because the grader changed; INSTRUCTION-only evidence REUSE.
- Evidence: DiffResult.

### DIFF-PARAM-001 — Parameter-only changes produce RERUN, not INVALID

- Polarity: POSITIVE; evidence profile: `UNIT`; gates: DIFF_READY
- Setup: Change only INSTRUCTION for GRADER_CONSISTENCY evidence (no dependency) and for REWARD_SOUNDNESS (parameter).
- Required behavior: GRADER_CONSISTENCY REUSE; REWARD_SOUNDNESS RERUN.
- Evidence: Decision outputs.

### DIFF-TAMPER-001 — Tampered base packets are never reused

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: DIFF_READY
- Setup: Edit a verdict inside `report-a.json` without updating digests.
- Required behavior: EVIDENCE_INCOMPLETE; no decisions computed.
- Evidence: Error payload.

### DIFF-PLAN-001 — Rerun plans are minimal and executable as audit checks

- Polarity: POSITIVE; evidence profile: `UNIT`; gates: DIFF_READY
- Setup: Decisions with INVALID reward evidence and UNKNOWN reset evidence.
- Required behavior: Plan checks exactly `reward_integrity`, `solvability` where dependent, and `reset`; estimate uses mode budgets; the plan validates as `boundary_audit` `checks` input.
- Evidence: Plan JSON validated against the audit input schema.

### MCP-TOOL-DIFF-001 — Diff results conform to the boundary_diff output schema and stay concise

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: DIFF_READY
- Setup: Diff with 5,000 changed data files.
- Required behavior: Result validates against `boundary_diff.output.schema.json`; changed list capped at 200 entries with counts and a resource URI for the full diff; evidence decisions complete.
- Evidence: Schema validation and size measurement.

## Negative tests

These NEGATIVE cases must fail loudly if the protection is removed. For each, demonstrate once (locally, not committed) that deleting or weakening the guard makes the test fail, and say so in the completion report:

- DIFF-UNKNOWN-001 — Unknown dependency causes a conservative rerun
- DIFF-UNPINNED-001 — Unpinned base images prevent reuse of runtime evidence
- DIFF-SPEC-001 — Spec changes invalidate requirement evidence and require re-approval
- DIFF-TAMPER-001 — Tampered base packets are never reused

## Integration handoffs

- BM-08 consumes rerun plans as `checks` and budgets for a follow-up audit (started by the user or agent, never automatically).
- BM-13 records `depends_on` for every evidence item it packages so that packet-to-packet diffs work offline.

## Completion evidence

Update `docs/modules/BM-12.md` with the public interface, setup actually required, executed cases, unsupported cases and integration notes; document only commands that exist. Then return a completion report containing:

1. Module ID, branch, base commit and head commit SHA.
2. Files changed (all inside the allowed paths).
3. A table of every acceptance case: result (PASS, FAIL, NOT_RUN), evidence profile actually used, command, and artifact or log path.
4. The negative-test mutation demonstrations.
5. Owner-change requests filed, with the failing use case for each.
6. Known limitations and the next bounded step.

Do not describe the module as accepted, merged, released or validated; the reviewer and integrator decide that.

## Stop conditions

Stop and report instead of continuing when any of these occurs:

- A requirement would reuse evidence whose dependencies are unknown.
- A required change falls outside the allowed paths (file an owner-change request and finish independent work first).
- Completing a case would require weakening a test, threshold, golden file or security guard.
- A step would execute environment, grader, candidate or model-generated code outside the sandbox backend, contact a host other than a Boundary-owned fixture, or use real credentials.
- The same failure persists after three focused fix attempts; report the evidence rather than looping.

<!-- BOUNDARY_PROMPT_END:BM-12 -->

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

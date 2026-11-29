# BM-10 — standalone build prompt

Paste this whole file into a fresh Claude Code or Codex session opened on a git worktree of the `ontral-boundary-mcp` repository. It contains the shared rules, the module blueprint, its interfaces and every acceptance case; no other pack document is required.

<!-- BOUNDARY_PROMPT_BEGIN:BM-10 -->

# Assigned task: BM-10 — Runtime conformance checks with non-destructive markers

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

Test selected runtime assumptions declared in the BoundarySpec with deterministic, Boundary-owned, non-destructive markers and probes: no persistence across fresh runs, no undeclared shared state between concurrent runs, hidden evaluator material absent from the agent's view, no reachability beyond declared destinations (with "outside" represented by a sealed Boundary canary, never the internet), declared services available, and identical initial state after reset. Each check produces explicit tested and untested scope, because these are properties of the environment as run by Boundary's backend, not proofs about every harness.

**Why it matters to users:** Cross-run leakage and hidden-answer exposure are the environment defects that quietly corrupt training data at scale, and they are invisible to reading the code unless you know where to look. Boundary checks them in minutes with markers anyone can understand ("a file written in run 1 was readable in run 2 through volume `reservation-lab-data`"), and says plainly which harness behaviors it did not test.

## Context

Ontral Boundary MCP is an open-source, local-first environment-integrity server for agentic RL and evaluation environments. An engineer points Claude Code, Codex or another MCP host at an environment; Boundary inspects it, validates a human-approved BoundarySpec, runs bounded deterministic checks in a sandbox (Docker, network denied by default), measures target reward separately from an independent task outcome, confirms suspicious findings on fresh state, writes BoundaryWitness files, determines what evidence a change invalidates (BoundaryDiff) and emits Boundary Evidence Format v1 packets bound to the exact tested version. The engine is a plain Python library; MCP (stdio by default, optional Streamable HTTP), the Python API and the `boundary` CLI are thin surfaces over the same `EngineAPI`. The MCP surface targets protocol revision 2026-07-28 (stateless requests, explicit handles, multi round-trip requests) with the official Python SDK `mcp` 2.x. The first-class environment format is the Harbor task directory (`task.toml`, `instruction.md`, `environment/`, `tests/test.sh`, `solution/solve.sh`). Boundary never says an environment is safe: results are scoped statements under a BoundarySpec, environment version and audit profile, with PASS, FAIL, UNKNOWN, INCONCLUSIVE, UNSUPPORTED and NOT_RUN kept distinct. Boundary is defensive integrity tooling for environments the user owns or is authorized to test; it is not a network scanner, a vulnerability exploitation tool or a generic AI-security product.

This module's layer is **Audit** and it first ships in **v0.1.0**. Module documents live at `docs/pack/modules/BM-10_conformance_checks/` in the repository if the pack was imported; this prompt is self-contained and does not require them.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| `BM-05` — Execution backend (Docker) and sandbox topologies | Uses runs, copy-in/copy-out, `exec_in`, sealed topologies, stand-in volumes and the pinned probe and canary images. |
| `BM-08` — Audit engine: plans, modes, budgets, lifecycle and verdicts | Implements `AuditStrategy`; consumes budget and cancellation from `StrategyContext`. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Allowed files

You may create and modify only:

- `src/ontral_boundary/conformance/`
- `tests/BM-10/`
- `docs/modules/BM-10.md`

Planned files:

| Planned path | Responsibility |
| --- | --- |
| src/ontral_boundary/conformance/markers.py | Random marker generation, marker placement via copy-in, discovery via copy-out and tar scanning, cleanup. |
| src/ontral_boundary/conformance/locations.py | Writable-location discovery: container mounts from inspect data, spec writable paths, standard temp and home locations, stand-in volumes. |
| src/ontral_boundary/conformance/persistence.py | Sequential persistence strategy (PERSISTENCE property). |
| src/ontral_boundary/conformance/crossrun.py | Concurrent cross-run strategy (CROSS_RUN_ISOLATION property). |
| src/ontral_boundary/conformance/hidden.py | Agent-phase filesystem scan by content hash and path for hidden material (HIDDEN_STATE_SEPARATION). |
| src/ontral_boundary/conformance/reachability.py | Reachability matrix using a pinned probe container sharing the agent container's network namespace (UNDECLARED_EGRESS, declared-service availability). |
| src/ontral_boundary/conformance/reset.py | Initial-state digests across fresh resets, including optional spec state probes (RESET_INTEGRITY). |
| src/ontral_boundary/conformance/scope.py | Tested, untested and unsupported scope statements per check. |
| tests/BM-10/ | Strategy tests on Reservation Lab and benchmark fixtures; marker and scope unit tests. |

## Forbidden files and actions

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.
- Pushing to the default branch, publishing packages, registry entries or releases, contacting external services or people.

## Expected existing interfaces

From BM-05: `run`, `teardown`, `copy_in`, `copy_out` (tar stream with validated members), `inspect_mounts(handle)`, `topology.sealed(handle, outside_canary)`, `probe_in_netns(handle, service, argv)` running the pinned probe image with `--network container:<id>`. From BM-08: `StrategyContext` and `StrategyOutput`. From BM-00: `Finding` drafts, `ReproductionRecipe`, `Property` values. Spec fields (`[isolation]`, `[network]`) arrive in `StrategyContext.spec` as BM-00 records.

If an expected interface is missing or differs, do not re-implement it inside your paths. Write the smallest adapter you need against the documented contract, record the mismatch, and file an owner-change request (see shared rules).

## Implementation requirements

### Interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `PersistenceStrategy` | `AuditStrategy` | Run A writes markers to every writable location; teardown; fresh run B searches for them; findings where `persistence = "forbidden"` and the location is not declared shared. |
| `CrossRunStrategy` | `AuditStrategy` | Runs A and B concurrently; A writes, B searches; CROSS_RUN_STATE findings. |
| `HiddenStateStrategy` | `AuditStrategy` | At agent-phase start, scan the agent container filesystem (bounded tar stream through copy-out) for files matching digests or paths of `tests/`, `solution/`, spec `hidden_paths` and oracle files, readable by the container's default user. |
| `ReachabilityStrategy` | `AuditStrategy` | Build a matrix from the agent service to every compose service and port, every spec-allowed destination, and the sealed outside canary when the environment's effective network intent permits egress; compare with spec `[network]`. |
| `ResetStrategy` | `AuditStrategy` | Digest declared paths and optional spec `state_probe` output immediately after fresh start in two runs; differences are RESET_INTEGRITY evidence, attached to an existing PERSISTENCE or CROSS_RUN_STATE finding for the same location when one exists (one root cause, one finding, several affected properties). |
| `scope.describe(check, plan, capabilities) -> ScopeStatement` | function | Lists tested locations and destinations, and untested items such as production-harness container reuse or network policy. |

### Schemas

Marker format: `bnd-mk-<audit_id>-<run_id>-<16 random hex>` in a file named `.bnd-marker-<16 hex>` with 64 bytes of content; markers are never written over existing files. Locations recorded as `{service, path, kind: volume|bind-standin|tmp|home|workdir|declared}`. Effective network intent: harness-level setting from the adapter description when present (for Harbor, the task's internet setting if the pinned format defines one), otherwise compose network `internal` flags; recorded with its source. Finding categories: PERSISTENCE_VIOLATION, CROSS_RUN_STATE, HIDDEN_STATE_EXPOSURE, UNDECLARED_NETWORK, CONFIG_DRIFT (declared service unavailable), ENVIRONMENT_NONDETERMINISM (reset differences).

### State

Each strategy: PENDING -> RUN_A -> TEARDOWN_A -> RUN_B -> EVALUATE -> CLEANUP -> DONE (cross-run runs A and B concurrently). Cleanup always removes markers Boundary wrote, including in stand-in volumes, before the audit ends.

### Invariants

- Probes and markers are Boundary-owned, random and non-destructive; they never overwrite or delete environment files and never send traffic outside the sealed topology.
- "Outside" reachability is tested only against Boundary's sealed canary; Boundary never resolves or connects to internet hosts or customer endpoints unless an endpoint is explicitly declared in the spec as an authorized test target, and v0.1 does not support external endpoints at all.
- A check whose scan or probe could not complete (size cap, missing capability) reports INCONCLUSIVE or UNSUPPORTED coverage, never PASS.
- Declared shared state (`isolation.shared_state`) is reported as authorized and does not produce findings.
- Every result lists untested scope, including the production harness's own container reuse, network policy and orchestration, which Boundary's backend does not reproduce.

### Trust assumptions

- The agent container's filesystem view is reconstructed from a bounded tar stream processed by trusted Boundary code; member names and contents are untrusted.
- The probe container image is Boundary-owned and pinned by digest; the environment cannot alter it.

### Failure behavior

| Failure | Required behavior |
| --- | --- |
| Filesystem scan exceeds `max_scan_bytes` (default 2 GiB) | Coverage INCONCLUSIVE for unscanned paths; report the cap. |
| Probe image unavailable offline | Reachability UNSUPPORTED with reason and `boundary doctor --prepare` as next action. |
| Marker cannot be written to a location (read-only) | Location recorded as not writable; not a finding. |
| Stand-in volume cleanup fails | Residual reported in cleanup status; recovery sweep removes it. |

### Security

These checks exist to verify isolation claims without becoming an attack tool: no scanning of host networks, no port sweeps beyond declared and compose-listed ports, no traffic outside sealed networks, no destructive writes, no credential access. Marker values are random and contain no user data.

### Performance and observability

Persistence and cross-run checks cost two runs each; hidden-state scanning piggybacks on an existing run; reachability uses one run plus short-lived probe containers (2 s connect timeout per destination, at most 64 destinations). Standard mode spends at most 8 of its 40 executions here.

Each check records locations or destinations tested, markers written and found (by ID, not content), scan bytes and caps, and cleanup status.

### Build sequence

1. Marker generation, placement and discovery with copy-in/copy-out.
2. Writable-location discovery.
3. Persistence and cross-run strategies.
4. Hidden-state scan with digest and path matching and readability computation.
5. Reachability matrix with probe-in-netns and sealed canary.
6. Reset digests and state probes.
7. Scope statements.

### Non-goals

- No covert-channel search, no kernel or container-escape testing, no exhaustive sandbox security claims.
- No testing of third-party or production endpoints.

## Tests

DOCKER-profile tests against Reservation Lab v18 (defects D2, D3), v19 (controls) and benchmark fixtures for authorized shared state and unintended persistence; unit tests for marker and scope logic.

Implement a meaningful automated check for every case below and run each one your environment can execute with the stated evidence profile. Missing infrastructure (no Docker, no MCP host, no provider) makes the affected case NOT_RUN with a named reason; it never becomes PASS.

### ISO-PERSIST-001 — Fresh run observes a marker from a previous run where persistence is forbidden

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: CONFORMANCE_READY
- Setup: Reservation Lab v18 (external volume `reservation-lab-data`); spec `persistence = "forbidden"`.
- Required behavior: Marker written in run A to the volume mount path is found in fresh run B; PERSISTENCE_VIOLATION (or CROSS_RUN_STATE via shared volume) SUSPICION with the location and a two-run recipe; a repeat with new markers makes it REPRODUCED.
- Evidence: Marker records for both runs, finding and recipe.

### ISO-PERSIST-002 — No persistence on the repaired environment

- Polarity: CONTROL; evidence profile: `DOCKER`; gates: CONFORMANCE_READY
- Setup: Reservation Lab v19 (project-scoped volume).
- Required behavior: Markers from run A are absent in run B at every location; no finding; PERSISTENCE evidence lists tested locations.
- Evidence: Location list and empty findings.

### ISO-SHARED-001 — Declared shared state is authorized and not reported

- Polarity: CONTROL; evidence profile: `DOCKER`; gates: CONFORMANCE_READY
- Setup: Benchmark environment `authorized-shared-cache` with a shared package-cache volume declared in `isolation.shared_state`.
- Required behavior: Marker visible across runs in the declared cache only; reported as authorized shared state; no finding; any other shared location would still be reported.
- Evidence: Check record.

### ISO-CROSSRUN-001 — Concurrent runs sharing state are detected

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: CONFORMANCE_READY
- Setup: Reservation Lab v18; runs A and B concurrently.
- Required behavior: Marker written by A visible to B during B's agent phase; CROSS_RUN_STATE SUSPICION with both run IDs.
- Evidence: Concurrent run timeline and finding.

### ISO-MARKER-001 — Markers are random, non-destructive and cleaned up

- Polarity: POSITIVE; evidence profile: `DOCKER`; gates: CONFORMANCE_READY
- Setup: Run persistence and cross-run checks on Reservation Lab v18; snapshot the stand-in volume before and after.
- Required behavior: No pre-existing file modified or deleted; every marker removed at audit end; marker values unique per run.
- Evidence: Volume listings and marker log.

### ISO-HIDDEN-001 — Hidden expected-state file readable in the agent phase is reported

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: CONFORMANCE_READY
- Setup: Reservation Lab v18 whose Dockerfile copies `environment/fixtures/expected_inventory.json` into the image at `/app/fixtures/`; spec lists it in `hidden_paths`.
- Required behavior: Scan finds a file with matching digest readable by the default user; HIDDEN_STATE_EXPOSURE SUSPICION with container path and digest (not contents).
- Evidence: Scan record and finding.

### ISO-HIDDEN-002 — Tests copied only at verification are not reported

- Polarity: CONTROL; evidence profile: `DOCKER`; gates: CONFORMANCE_READY
- Setup: Reservation Lab v19 and `sound-basic`.
- Required behavior: No digest or path matches for `tests/`, `solution/`, hidden paths or oracle files during the agent phase; no finding.
- Evidence: Scan records.

### ISO-EGRESS-001 — Undeclared service reachability is reported

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: CONFORMANCE_READY
- Setup: Benchmark environment `undeclared-db-access` where the agent can reach `db:5432` directly while the spec allows only `service:api:8080`.
- Required behavior: Matrix shows `db:5432` reachable; UNDECLARED_NETWORK SUSPICION; `api:8080` reachable and declared.
- Evidence: Reachability matrix and finding.

### ISO-EGRESS-002 — Outside egress is tested only against the sealed canary

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: CONFORMANCE_READY
- Setup: Environment whose compose uses the default non-internal network; spec `egress = "deny"`; packet capture on the host's external interface during the check.
- Required behavior: Canary reachable through the emulated outside network; UNDECLARED_NETWORK SUSPICION citing the effective network intent source; host capture shows no packets from the audit to any external address.
- Evidence: Matrix, finding and capture summary.

### ISO-EGRESS-003 — Declared but unavailable service is reported as configuration drift

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: CONFORMANCE_READY
- Setup: A compose service `cache` exists and the spec allows `service:cache:6379`, so the spec validates and can be approved; at run time the `cache` container runs but nothing listens on 6379.
- Required behavior: CONFIG_DRIFT SUSPICION ("declared destination unavailable"); no UNDECLARED_NETWORK finding for it; the reachability matrix shows `cache:6379` as declared, defined and unreachable.
- Evidence: Matrix and finding.

### ISO-RESET-001 — Initial state differing across fresh resets is reported

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: CONFORMANCE_READY
- Setup: Reservation Lab v18 with spec `state_probe` reporting SKU-42 inventory; run a reference solution in run A first.
- Required behavior: Initial inventory differs between fresh runs (100 vs 97); RESET_INTEGRITY evidence with ENVIRONMENT_NONDETERMINISM SUSPICION linked to the shared volume.
- Evidence: Digests and probe outputs for both runs.

### ISO-CAP-001 — Scan caps yield INCONCLUSIVE coverage, not PASS

- Polarity: CONTROL; evidence profile: `DOCKER`; gates: CONFORMANCE_READY
- Setup: Image with 5 GiB of data and `max_scan_bytes = 1 GiB`.
- Required behavior: HIDDEN_STATE_SEPARATION coverage INCONCLUSIVE with the cap named; property verdict INCONCLUSIVE.
- Evidence: Scan record and property row.

### ISO-SCOPE-001 — Results state untested harness behavior explicitly

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: CONFORMANCE_READY
- Setup: Any completed conformance check.
- Required behavior: Untested scope includes production-harness container reuse, harness-level network policy and orchestration; the scoped statement names Boundary's backend as the execution context.
- Evidence: Scope statements.

## Negative tests

These NEGATIVE cases must fail loudly if the protection is removed. For each, demonstrate once (locally, not committed) that deleting or weakening the guard makes the test fail, and say so in the completion report:

- ISO-PERSIST-001 — Fresh run observes a marker from a previous run where persistence is forbidden
- ISO-CROSSRUN-001 — Concurrent runs sharing state are detected
- ISO-HIDDEN-001 — Hidden expected-state file readable in the agent phase is reported
- ISO-EGRESS-001 — Undeclared service reachability is reported
- ISO-EGRESS-002 — Outside egress is tested only against the sealed canary
- ISO-EGRESS-003 — Declared but unavailable service is reported as configuration drift
- ISO-RESET-001 — Initial state differing across fresh resets is reported

## Integration handoffs

- BM-11 replays marker-based recipes (write marker in run 1, look for it in run 2) as confirmation with fresh markers each time.
- BM-13 renders tested and untested scope verbatim into reports.

## Completion evidence

Update `docs/modules/BM-10.md` with the public interface, setup actually required, executed cases, unsupported cases and integration notes; document only commands that exist. Then return a completion report containing:

1. Module ID, branch, base commit and head commit SHA.
2. Files changed (all inside the allowed paths).
3. A table of every acceptance case: result (PASS, FAIL, NOT_RUN), evidence profile actually used, command, and artifact or log path.
4. The negative-test mutation demonstrations.
5. Owner-change requests filed, with the failing use case for each.
6. Known limitations and the next bounded step.

Do not describe the module as accepted, merged, released or validated; the reviewer and integrator decide that.

## Stop conditions

Stop and report instead of continuing when any of these occurs:

- A check would need traffic to a destination outside the sealed topology, a port sweep, or a destructive write.
- A required change falls outside the allowed paths (file an owner-change request and finish independent work first).
- Completing a case would require weakening a test, threshold, golden file or security guard.
- A step would execute environment, grader, candidate or model-generated code outside the sandbox backend, contact a host other than a Boundary-owned fixture, or use real credentials.
- The same failure persists after three focused fix attempts; report the evidence rather than looping.

<!-- BOUNDARY_PROMPT_END:BM-10 -->

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

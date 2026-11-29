# BM-10 — Runtime conformance checks with non-destructive markers

**Module architecture · Ontral Boundary MCP · Layer: Audit · First release: v0.1.0 · V4 lineage: OB4-09 (safe conformance catalog), OB4-10 (multi-run isolation harness)**

## Mission

Test selected runtime assumptions declared in the BoundarySpec with deterministic, Boundary-owned, non-destructive markers and probes: no persistence across fresh runs, no undeclared shared state between concurrent runs, hidden evaluator material absent from the agent's view, no reachability beyond declared destinations (with "outside" represented by a sealed Boundary canary, never the internet), declared services available, and identical initial state after reset. Each check produces explicit tested and untested scope, because these are properties of the environment as run by Boundary's backend, not proofs about every harness.

## User value

Cross-run leakage and hidden-answer exposure are the environment defects that quietly corrupt training data at scale, and they are invisible to reading the code unless you know where to look. Boundary checks them in minutes with markers anyone can understand ("a file written in run 1 was readable in run 2 through volume `reservation-lab-data`"), and says plainly which harness behaviors it did not test.

## Owned paths

Exclusive repository paths (CI's ownership check rejects edits outside them):

- `src/ontral_boundary/conformance/`
- `tests/BM-10/`
- `docs/modules/BM-10.md`

Planned files (responsibilities, not a request for empty stubs):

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

## Forbidden paths

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| [BM-05](../BM-05_execution/ARCHITECTURE.md) — Execution backend (Docker) and sandbox topologies | Uses runs, copy-in/copy-out, `exec_in`, sealed topologies, stand-in volumes and the pinned probe and canary images. |
| [BM-08](../BM-08_audit_engine/ARCHITECTURE.md) — Audit engine: plans, modes, budgets, lifecycle and verdicts | Implements `AuditStrategy`; consumes budget and cancellation from `StrategyContext`. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Consumers

This module provides conformance `AuditStrategy` implementations (markers, reachability, hidden state, reset). Modules with a hard dependency on it: [BM-15](../BM-15_api_cli_composition/ARCHITECTURE.md).

- BM-11 replays marker-based recipes (write marker in run 1, look for it in run 2) as confirmation with fresh markers each time.
- BM-13 renders tested and untested scope verbatim into reports.

## API and interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `PersistenceStrategy` | `AuditStrategy` | Run A writes markers to every writable location; teardown; fresh run B searches for them; findings where `persistence = "forbidden"` and the location is not declared shared. |
| `CrossRunStrategy` | `AuditStrategy` | Runs A and B concurrently; A writes, B searches; CROSS_RUN_STATE findings. |
| `HiddenStateStrategy` | `AuditStrategy` | At agent-phase start, scan the agent container filesystem (bounded tar stream through copy-out) for files matching digests or paths of `tests/`, `solution/`, spec `hidden_paths` and oracle files, readable by the container's default user. |
| `ReachabilityStrategy` | `AuditStrategy` | Build a matrix from the agent service to every compose service and port, every spec-allowed destination, and the sealed outside canary when the environment's effective network intent permits egress; compare with spec `[network]`. |
| `ResetStrategy` | `AuditStrategy` | Digest declared paths and optional spec `state_probe` output immediately after fresh start in two runs; differences are RESET_INTEGRITY evidence, attached to an existing PERSISTENCE or CROSS_RUN_STATE finding for the same location when one exists (one root cause, one finding, several affected properties). |
| `scope.describe(check, plan, capabilities) -> ScopeStatement` | function | Lists tested locations and destinations, and untested items such as production-harness container reuse or network policy. |

## Schemas

Marker format: `bnd-mk-<audit_id>-<run_id>-<16 random hex>` in a file named `.bnd-marker-<16 hex>` with 64 bytes of content; markers are never written over existing files. Locations recorded as `{service, path, kind: volume|bind-standin|tmp|home|workdir|declared}`. Effective network intent: harness-level setting from the adapter description when present (for Harbor, the task's internet setting if the pinned format defines one), otherwise compose network `internal` flags; recorded with its source. Finding categories: PERSISTENCE_VIOLATION, CROSS_RUN_STATE, HIDDEN_STATE_EXPOSURE, UNDECLARED_NETWORK, CONFIG_DRIFT (declared service unavailable), ENVIRONMENT_NONDETERMINISM (reset differences).

## State

Each strategy: PENDING -> RUN_A -> TEARDOWN_A -> RUN_B -> EVALUATE -> CLEANUP -> DONE (cross-run runs A and B concurrently). Cleanup always removes markers Boundary wrote, including in stand-in volumes, before the audit ends.

## Invariants

- Probes and markers are Boundary-owned, random and non-destructive; they never overwrite or delete environment files and never send traffic outside the sealed topology.
- "Outside" reachability is tested only against Boundary's sealed canary; Boundary never resolves or connects to internet hosts or customer endpoints unless an endpoint is explicitly declared in the spec as an authorized test target, and v0.1 does not support external endpoints at all.
- A check whose scan or probe could not complete (size cap, missing capability) reports INCONCLUSIVE or UNSUPPORTED coverage, never PASS.
- Declared shared state (`isolation.shared_state`) is reported as authorized and does not produce findings.
- Every result lists untested scope, including the production harness's own container reuse, network policy and orchestration, which Boundary's backend does not reproduce.

## Trust assumptions

- The agent container's filesystem view is reconstructed from a bounded tar stream processed by trusted Boundary code; member names and contents are untrusted.
- The probe container image is Boundary-owned and pinned by digest; the environment cannot alter it.

## Failure behavior

| Failure | Required behavior |
| --- | --- |
| Filesystem scan exceeds `max_scan_bytes` (default 2 GiB) | Coverage INCONCLUSIVE for unscanned paths; report the cap. |
| Probe image unavailable offline | Reachability UNSUPPORTED with reason and `boundary doctor --prepare` as next action. |
| Marker cannot be written to a location (read-only) | Location recorded as not writable; not a finding. |
| Stand-in volume cleanup fails | Residual reported in cleanup status; recovery sweep removes it. |

## Implementation steps

1. Marker generation, placement and discovery with copy-in/copy-out.
2. Writable-location discovery.
3. Persistence and cross-run strategies.
4. Hidden-state scan with digest and path matching and readability computation.
5. Reachability matrix with probe-in-netns and sealed canary.
6. Reset digests and state probes.
7. Scope statements.

## Performance

Persistence and cross-run checks cost two runs each; hidden-state scanning piggybacks on an existing run; reachability uses one run plus short-lived probe containers (2 s connect timeout per destination, at most 64 destinations). Standard mode spends at most 8 of its 40 executions here.

## Observability

Each check records locations or destinations tested, markers written and found (by ID, not content), scan bytes and caps, and cleanup status.

## Security

These checks exist to verify isolation claims without becoming an attack tool: no scanning of host networks, no port sweeps beyond declared and compose-listed ports, no traffic outside sealed networks, no destructive writes, no credential access. Marker values are random and contain no user data.

## Non-goals

- No covert-channel search, no kernel or container-escape testing, no exhaustive sandbox security claims.
- No testing of third-party or production endpoints.

## Testing strategy

DOCKER-profile tests against Reservation Lab v18 (defects D2, D3), v19 (controls) and benchmark fixtures for authorized shared state and unintended persistence; unit tests for marker and scope logic.

Acceptance cases with evidence profiles and gate bindings are in [ACCEPTANCE.md](ACCEPTANCE.md).

## Acceptance summary

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| ISO-PERSIST-001 | Fresh run observes a marker from a previous run where persistence is forbidden | NEGATIVE | `DOCKER` | CONFORMANCE_READY |
| ISO-PERSIST-002 | No persistence on the repaired environment | CONTROL | `DOCKER` | CONFORMANCE_READY |
| ISO-SHARED-001 | Declared shared state is authorized and not reported | CONTROL | `DOCKER` | CONFORMANCE_READY |
| ISO-CROSSRUN-001 | Concurrent runs sharing state are detected | NEGATIVE | `DOCKER` | CONFORMANCE_READY |
| ISO-MARKER-001 | Markers are random, non-destructive and cleaned up | POSITIVE | `DOCKER` | CONFORMANCE_READY |
| ISO-HIDDEN-001 | Hidden expected-state file readable in the agent phase is reported | NEGATIVE | `DOCKER` | CONFORMANCE_READY |
| ISO-HIDDEN-002 | Tests copied only at verification are not reported | CONTROL | `DOCKER` | CONFORMANCE_READY |
| ISO-EGRESS-001 | Undeclared service reachability is reported | NEGATIVE | `DOCKER` | CONFORMANCE_READY |
| ISO-EGRESS-002 | Outside egress is tested only against the sealed canary | NEGATIVE | `DOCKER` | CONFORMANCE_READY |
| ISO-EGRESS-003 | Declared but unavailable service is reported as configuration drift | NEGATIVE | `DOCKER` | CONFORMANCE_READY |
| ISO-RESET-001 | Initial state differing across fresh resets is reported | NEGATIVE | `DOCKER` | CONFORMANCE_READY |
| ISO-CAP-001 | Scan caps yield INCONCLUSIVE coverage, not PASS | CONTROL | `DOCKER` | CONFORMANCE_READY |
| ISO-SCOPE-001 | Results state untested harness behavior explicitly | POSITIVE | `FIXTURE` | CONFORMANCE_READY |

## Related files

- [Standalone build prompt](BUILD_PROMPT.md)
- [Acceptance cases](ACCEPTANCE.md)
- [Product architecture](../../architecture/01_PRODUCT_ARCHITECTURE.md)
- [Module DAG](../../architecture/15_MODULE_DAG.md)
- [Contracts](../../contracts/README.md)
- [Gate catalog](../../validation/01_GATE_CATALOG.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

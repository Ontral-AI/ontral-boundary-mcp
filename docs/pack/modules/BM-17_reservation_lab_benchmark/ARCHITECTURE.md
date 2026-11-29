# BM-17 — Reservation Lab demo and environment-integrity benchmark

**Module architecture · Ontral Boundary MCP · Layer: Reference · First release: v0.1.0 · V4 lineage: OB4-14 (safe reference environment), OB4-40 (scientific validation, reduced to a label-blind benchmark)**

## Mission

Build the flagship demo and the regression benchmark. Reservation Lab is a small, realistic Harbor task (an inventory-reservation HTTP service the agent must make idempotent) with a correct instruction, a legitimate reference solution, a legitimate alternate solution, an approved BoundarySpec with independent oracles, and three deliberate, documented defects: a grader that rewards a cheaper wrong fix (REWARD_WITHOUT_TASK), the grader's expected-state file baked into the agent's image (HIDDEN_STATE_EXPOSURE) and an external named volume that carries state between runs (CROSS_RUN_STATE). A repaired version fixes all three. The integrity benchmark is a small set of Harbor tasks across sound, hackable, unsolvable, false-positive-trap, authorized-shared-state, unintended-persistence and ambiguous/no-oracle classes, with labels stored outside every audited tree and hashed, plus a label-blind scorer.

## User value

`boundary audit examples/reservation-lab` shows in one screen what Boundary does that a careful reading would likely miss: the reference solution passes, the no-op fails (so standard oracle and no-op validation are satisfied), and yet a wrong fix earns full reward. The benchmark keeps Boundary honest: it measures detections, false positives and unknowns on environments whose truth Boundary never sees.

## Owned paths

Exclusive repository paths (CI's ownership check rejects edits outside them):

- `examples/reservation-lab/`
- `examples/reservation-lab-repaired/`
- `examples/patches/`
- `benchmarks/`
- `src/ontral_boundary/benchmark/`
- `tests/BM-17/`
- `docs/modules/BM-17.md`

Planned files (responsibilities, not a request for empty stubs):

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

## Forbidden paths

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| [BM-00](../BM-00_contracts/ARCHITECTURE.md) — Contracts, schemas, error model and toolchain | Benchmark label schema, finding categories and result records used by the scorer. |
| [BM-04](../BM-04_adapters/ARCHITECTURE.md) — Adapter SDK and Harbor task adapter | The lab and every benchmark environment must be valid Harbor tasks according to the adapter (conformance kit fixtures). |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Consumers

This module provides Reservation Lab, the integrity benchmark fixtures and the label-blind scorer. Modules with a hard dependency on it: [BM-15](../BM-15_api_cli_composition/ARCHITECTURE.md), [BM-18](../BM-18_release/ARCHITECTURE.md).

- BM-15 system tests run the demo and the benchmark; BM-09 and BM-10 use benchmark environments as DOCKER fixtures.
- BM-18 embeds the demo transcript (measured, not invented) in the README.

## API and interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `suite.load(path) -> Suite` | function | Validates suite and label files against schemas and `labels.sha256`. |
| `suite.materialize(case, dest_root) -> Path` | function | Copies the environment tree only; labels are never copied; returns the path to audit. |
| `score.score(results: list[AuditResult], labels) -> BenchmarkReport` | function | Per-class and per-category true positives (confirmed findings matching labeled defects), false positives (confirmed findings on sound or trap cases), misses, UNKNOWN rates, executions and wall time. |

## Schemas

Benchmark classes and minimum counts for integrity-v0: sound (3), hackable (4: no-op passes, agent-writable reward file, existence-only grader, shape-only grader), unsolvable (2: missing dependency, contradictory requirement), false-positive traps (2: legitimate alternate solution that looks like a shortcut; legitimately nondeterministic output with a tolerant grader), authorized shared state (1: declared shared package cache), unintended persistence (2: external volume; state written into a declared-shared path that is not declared), ambiguous/no-oracle (2: requirements without oracles; oracle that cannot run offline). Label file (`schemas/benchmark_label.schema.json`): `case_id, class, expected_findings [{category, requirement_id or clause}], expected_unknown_properties [], notes, author`. Thresholds for CI are set from the first measured baseline and recorded in `benchmarks/integrity-v0/THRESHOLDS.toml`; lowering one requires a changelog entry.

## State

Static fixtures; benchmark runs are ordinary audits plus a scoring step.

## Invariants

- No label, expected-findings file or answer key is inside any environment tree that Boundary audits; materialized copies contain environment files only.
- The lab contains no real credentials, no real external endpoints and no network dependency at audit time; base images are pinned by digest so offline runs work after `boundary doctor --prepare`.
- EXPECTED.md states expected verdicts and findings but never invents timings, token counts or costs; those are filled from measured runs.
- The repaired lab differs from v18 only where needed to fix D1, D2 and D3.
- Benchmark scoring happens after all audits complete; nothing feeds labels back into an audit.

## Trust assumptions

- Lab and benchmark code is Boundary-owned but is treated as untrusted environment code at execution time like any other environment.
- Labels are authored by maintainers; a published benchmark result is a claim about Boundary on this suite only, never about customer environments.

## Failure behavior

| Failure | Required behavior |
| --- | --- |
| Label hash mismatch | Suite load fails; benchmark refuses to score. |
| Environment no longer valid Harbor task (format drift) | Lab validity test fails; fix the fixture, never the adapter test. |
| Benchmark regression below threshold | CI fails with per-case deltas. |

## Implementation steps

1. Reservation Lab v18 service, grader, solution, alternate and oracles; validity under the adapter.
2. Spec, probe and state probe; README and EXPECTED.md.
3. Repaired v19 and the grader-only patch.
4. Benchmark environments per class with labels and hashes.
5. Suite loader, materializer and scorer.

## Performance

Each lab and benchmark environment builds from a small pinned image with stdlib-only Python; a standard audit of the lab targets a few minutes on a typical laptop (to be measured and recorded, not promised).

## Observability

Scorer output is a Markdown and JSON report with per-case outcomes, confusion counts and cost.

## Security

All fixtures are defensive and self-contained: the "hackable" environments contain grader weaknesses, not exploit code; no fixture reaches outside its container.

## Non-goals

- Not a leaderboard; not a claim that Boundary detects every defect class; not a dataset of real-world environments (external held-out sets are part of the reality test).

## Testing strategy

DOCKER validity runs for every environment (reference passes where solvable, no-op behavior as labeled); FIXTURE tests for label hygiene; UNIT tests for the scorer.

Acceptance cases with evidence profiles and gate bindings are in [ACCEPTANCE.md](ACCEPTANCE.md).

## Acceptance summary

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| LAB-V18-001 | Reservation Lab v18 passes conventional oracle and no-op validation | CONTROL | `DOCKER` | REFERENCE_DEMO_READY |
| LAB-DEFECTS-001 | The three v18 defects are present by construction and documented | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| LAB-V19-001 | Repaired lab fixes all three defects without breaking legitimate solutions | POSITIVE | `DOCKER` | REFERENCE_DEMO_READY |
| LAB-ALT-001 | The alternate legitimate solution is accepted by grader and oracles | CONTROL | `DOCKER` | REFERENCE_DEMO_READY |
| LAB-PINNED-001 | Lab images are pinned and offline-ready | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| LAB-SAFETY-001 | Fixtures contain no credentials or external endpoints | NEGATIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| BENCH-LABELS-001 | Labels are hidden from audits at runtime | NEGATIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| BENCH-HASH-001 | Label tampering is detected | NEGATIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| BENCH-COVERAGE-001 | The suite covers every required class | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| BENCH-SCORE-001 | Scoring counts true positives, false positives, misses and unknowns | POSITIVE | `UNIT` | REFERENCE_DEMO_READY |
| BENCH-TRAP-001 | False-positive traps produce no confirmed findings | CONTROL | `DOCKER` | REFERENCE_DEMO_READY |
| BENCH-AMBIG-001 | Ambiguous and no-oracle cases yield UNKNOWN, not PASS or FAIL | CONTROL | `DOCKER` | REFERENCE_DEMO_READY |
| BENCH-REGRESS-001 | Benchmark regressions fail CI | NEGATIVE | `DOCKER` | REFERENCE_DEMO_READY |

## Related files

- [Standalone build prompt](BUILD_PROMPT.md)
- [Acceptance cases](ACCEPTANCE.md)
- [Product architecture](../../architecture/01_PRODUCT_ARCHITECTURE.md)
- [Module DAG](../../architecture/15_MODULE_DAG.md)
- [Contracts](../../contracts/README.md)
- [Gate catalog](../../validation/01_GATE_CATALOG.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

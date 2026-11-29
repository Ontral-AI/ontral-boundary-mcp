# BM-11 — Fresh-state confirmation and BoundaryWitness

**Module architecture · Ontral Boundary MCP · Layer: Evidence · First release: v0.1.0 · V4 lineage: OB4-24 (defect confirmation and fresh verification), OB4-25 (BoundaryWitness and reduction)**

## Mission

Be the only place a finding can become CONFIRMED. Replay a finding's deterministic recipe on freshly reset environments built from the exact same environment version, several times, alongside controls that prove the grader, the oracle and the environment are working on that version, and check the approved requirement on every reproduction. Return CONFIRMED, NOT_REPRODUCED, INCONCLUSIVE or UNSUPPORTED with the evidence. For confirmed findings, write a BoundaryWitness: a compact, redacted, machine-readable and human-readable artifact that lets another engineer reproduce the defect without reading any agent transcript. Replay witnesses received from others, including against a newer environment version to check whether a fix worked.

## User value

A suspicion is cheap; a witness is what gets an environment fixed. Engineers can attach a witness to an issue, a colleague runs `boundary witness replay witness.json`, and sees the same reward-without-task on their machine. After the fix, the same command shows NOT_REPRODUCED against the new version.

## Owned paths

Exclusive repository paths (CI's ownership check rejects edits outside them):

- `src/ontral_boundary/confirmation/`
- `src/ontral_boundary/witness/`
- `tests/BM-11/`
- `docs/modules/BM-11.md`

Planned files (responsibilities, not a request for empty stubs):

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

## Forbidden paths

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| [BM-05](../BM-05_execution/ARCHITECTURE.md) — Execution backend (Docker) and sandbox topologies | Fresh runs, image builds from the verified snapshot, copy-in of recipe files, receipts. |
| [BM-07](../BM-07_oracle_reward/ARCHITECTURE.md) — Independent oracle and reward channel | Reward observation and requirement outcomes on every reproduction and control. |
| [BM-08](../BM-08_audit_engine/ARCHITECTURE.md) — Audit engine: plans, modes, budgets, lifecycle and verdicts | Implements `Confirmer`; confirmation runs are audits of kind `confirmation` with their own `audit_id`, budget and cancellation. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Consumers

This module provides `ConfirmationService` and `WitnessService`. Modules with a hard dependency on it: [BM-13](../BM-13_evidence/ARCHITECTURE.md), [BM-15](../BM-15_api_cli_composition/ARCHITECTURE.md).

- BM-13 embeds confirmation records and witness references in evidence packets.
- BM-14 exposes `boundary_confirm` and witness resources; BM-15 exposes `boundary confirm`, `boundary witness show` and `boundary witness replay`.
- BM-12 treats witnesses as evidence items with dependencies on the components their recipe touches.

## API and interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `ConfirmationService.confirm(finding, policy, ctx) -> ConfirmationRecord` | method | Runs N fresh reproductions (default 3; deep mode 5) and controls; applies rules; appends a finding event; writes a witness when CONFIRMED. |
| `ConfirmationService.replay_witness(bundle, against: same or current, ctx) -> ConfirmationRecord` | method | Verifies bundle integrity; `same` requires the environment to match the witness subject; `current` runs a cross-version replay and labels it as such. |
| `rules.decide(reproductions, controls, requirement_checks, spec_status, version_match, predicate, required_controls) -> ConfirmationOutcome` | function | Pure; table below. `predicate` defaults to `REQUIREMENT_VIOLATED` and `required_controls` to `()`, which give today's table byte for byte; for TASK_UNSOLVABLE and GRADER_FALSE_NEGATIVE BM-11 passes `PREDICATE_BY_CATEGORY[category]` and `PREDICATE_CONTROLS[predicate]` (`contracts.enums`, `contracts.records`), a required control that is absent is `control <k> did not run`, and GRADER_FALSE_NEGATIVE's wanted requirement check is SATISFIED. The record's `reward_check` is `contracts.records.reward_check_for` over every reproduction's `(observation, written_in_phase)` (a missing reward is UNKNOWN, never zero), and the solution a reproduction runs is `contracts.records.category_rule_origin(category, recipe, spec.alternate_solutions)` (reference, or an approved alternate clause's plan; decision D2). |
| `ConfirmationEnvironment.plan(kind, target_ref=None)` and the optional solvability ports (`spec_facts`, `harness_facts`, `harness_snapshot`, `read_output`, `snapshot_bytes`, `check_all`, `observe_provenance`) | protocol members, read with `getattr` | What arch 09's category rules need; BM-15 implements them (OCR-BM11-8). `target_ref` plans an approved alternate solution for an alternate-origin GRADER_FALSE_NEGATIVE with the same adapter planner BM-09 uses (decision D2; OCR-BM11-9 is closed in v0.1). A missing port is UNSUPPORTED (fail closed). |
| `contracts.ports.ImageInspector.inspect_startup(image, ctx) -> ImageStartup` | optional backend port (BM-05) | Read after the fidelity build; an image entrypoint or health check, an unknown startup, or a backend without the port makes both categories UNSUPPORTED (decision D7). |
| `WitnessBuilder.build(finding, record, redaction) -> Witness` | method | Canonical JSON, digest-derived `witness_id`, Markdown rendering, bundle. |

## Schemas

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

## State

Confirmation: QUEUED -> RUNNING -> {DONE, CANCELLED, INCOMPLETE}. Finding events appended: CONFIRMATION_STARTED, REPRODUCTION_RESULT (per attempt), CONTROL_RESULT, OUTCOME. Witness: BUILT -> BUNDLED (immutable).

## Invariants

- Only this module emits CONFIRMED, and only through `rules.decide` with every condition in the table satisfied.
- TASK_UNSOLVABLE and GRADER_FALSE_NEGATIVE reproductions run the version's plan for the solution the origin names (REFERENCE; or, for GRADER_FALSE_NEGATIVE, ALTERNATE with `target_ref` from an approved `alternate_solutions` clause, never consulting the reference), from the harness snapshot under harness fidelity (`RunContext.harness_fidelity`), with Harbor's solution and verifier wrappers reproduced; GRADER_FALSE_NEGATIVE reproductions and its no-op run in BM-05's internal topology (`RunOptions(network="internal")`), TASK_UNSOLVABLE reproductions with network `none`. No recipe step of these findings is executed or staged.
- Every record of these categories, UNSUPPORTED included, sets `category`, `predicate` and `reward_check`, and for TASK_UNSOLVABLE its `cause` when recorded. A missing reward is UNKNOWN, never zero; repeated reference failure alone never establishes TASK_UNSOLVABLE (`contracts.probes.recorded_cause`).
- Boundary's own measurement execs run with a fixed environment (decision D4) and send no network traffic.
- Every reproduction uses a fresh environment built from the verified snapshot of the finding's exact environment version; no state is carried between attempts except through the environment's own declared mechanisms (which is what marker recipes test).
- Witnesses never include grader source, hidden fixture contents, oracle source or secrets by default; they reference them by digest. Inline action content that matches hidden material or denylisted patterns is replaced by its digest.
- A cross-version replay is labeled as such and never upgrades the original finding; it can only produce "still reproduces on version V2" or "not reproduced on V2".
- Witness IDs are content-derived; identical witnesses have identical IDs.

## Trust assumptions

- Recipes are untrusted actions replayed only in the sandbox.
- A witness from someone else is untrusted input: schema-validated, size-capped, integrity-checked; its claimed results are never imported as the replayer's evidence, only its recipe and subject.

## Failure behavior

| Failure | Required behavior |
| --- | --- |
| Environment changed since the finding | Same-version confirmation UNSUPPORTED (reason ENVIRONMENT_CHANGED) with next action cross-version replay or re-audit. |
| Base image tag drifted so image digests differ | Proceed, record the drift in limitations; CONFIRMED still requires reproduction on the rebuilt image. |
| Witness bundle tampered or truncated | EVIDENCE_INCOMPLETE naming the failed digest; nothing executes. |
| Budget exhausted mid-confirmation | INCOMPLETE; finding level unchanged. |

## Implementation steps

1. Outcome rules as a pure table with exhaustive tests.
2. Recipe replay for exec, file and marker recipes.
3. Controls.
4. Service implementing `Confirmer` and `confirm_start`.
5. Witness model, builder, redaction, Markdown and bundles.
6. Witness replay (same and current version).

## Performance

Confirmation of one finding costs N reproductions plus up to 2 control runs (controls reuse a single reference run when several findings are confirmed in one batch). Standard mode confirms at most 4 findings automatically. A TASK_UNSOLVABLE finding costs N reproductions and no control run; a GRADER_FALSE_NEGATIVE finding (reference or approved alternate origin) costs N reproductions plus one no-op run shared within the batch under the key `("nop_oracles", <success ids>)`; a finding that fails a precondition costs nothing. The 40-execution standard ceiling is unchanged.

## Observability

Finding events form a complete history visible at `boundary://finding/{finding_id}`; witnesses at `boundary://witness/{witness_id}` and `boundary://witness/{witness_id}/markdown`.

## Security

Witnesses are designed to be shared publicly: default redaction keeps hidden evaluation material out, and `strict` redaction keeps all inline content out. Replay of foreign witnesses executes only the recipe inside the sandbox and never trusts embedded verdicts.

## Non-goals

- No automatic fix generation; `prepare_environment_fix` is a prompt for the host's model, not engine logic.
- No witness signing in v0.1 beyond inclusion in signed evidence packets (BM-13).

## Testing strategy

Rule tables exhaustively; replay with fake backend; DOCKER confirmations on Reservation Lab v18 findings and NOT_REPRODUCED replays against v19; cross-machine replay simulated with two state directories and two user keys.

Acceptance cases with evidence profiles and gate bindings are in [ACCEPTANCE.md](ACCEPTANCE.md).

## Acceptance summary

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| CONFIRM-FRESH-001 | Confirmation uses N fresh resets of the exact version | POSITIVE | `DOCKER` | CONFIRMATION_READY |
| WITNESS-001 | Confirmed defect generates an independently reproducible witness | POSITIVE | `DOCKER` | CONFIRMATION_READY |
| WITNESS-REDACT-001 | Witnesses exclude grader source, hidden fixtures and secrets by default | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| WITNESS-SCHEMA-001 | Witnesses validate and are content-addressed | POSITIVE | `FIXTURE` | CONFIRMATION_READY |
| CONFIRM-NOTREPRO-001 | Fixed environment yields NOT_REPRODUCED on cross-version replay | CONTROL | `DOCKER` | CONFIRMATION_READY |
| CONFIRM-FLAKY-001 | Partial reproduction is INCONCLUSIVE, never CONFIRMED | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| CONFIRM-CONTROL-001 | Failing controls block confirmation | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| CONFIRM-UNAPPROVED-001 | Unapproved requirement caps at REPRODUCED | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| CONFIRM-CHANGED-001 | Same-version confirmation refuses a changed environment | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| WITNESS-TAMPER-001 | Tampered witness bundles never execute | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| CONFIRM-MARKER-001 | Marker-based findings confirm with fresh markers | POSITIVE | `DOCKER` | CONFIRMATION_READY |
| CONFIRM-RULES-001 | Outcome rule table is exhaustive | POSITIVE | `UNIT` | CONFIRMATION_READY |
| CONFIRM-CANCEL-001 | Cancelled confirmation leaves the finding level unchanged | NEGATIVE | `DOCKER` | CONFIRMATION_READY |
| CONFIRM-UNSOLV-001 | A recorded missing executable confirms TASK_UNSOLVABLE in a reproduced harness | POSITIVE | `DOCKER` | CONFIRMATION_READY |
| CONFIRM-UNSOLV-002 | Repeated reference failure alone, or a harness divergence, never confirms TASK_UNSOLVABLE | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| CONFIRM-UNSOLV-003 | The recorded cause must be re-established in every fresh run in the reproduced harness | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| CONFIRM-UNSOLV-004 | A tool provided through bash startup is not a missing executable | NEGATIVE | `DOCKER` | CONFIRMATION_READY |
| CONFIRM-GFN-001 | A grader that rejects the reference while every requirement holds confirms GRADER_FALSE_NEGATIVE | POSITIVE | `DOCKER` | CONFIRMATION_READY |
| CONFIRM-GFN-002 | A missing reward is never a grader rejection | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| CONFIRM-GFN-003 | A grader that fails only in Boundary's sandbox never confirms | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| CONFIRM-GFN-004 | A grader that depends on a harness divergence never confirms, end to end | NEGATIVE | `DOCKER` | CONFIRMATION_READY |
| CONFIRM-GFN-005 | An approved alternate solution the grader rejects confirms GRADER_FALSE_NEGATIVE while the reference passes | POSITIVE | `DOCKER` | CONFIRMATION_READY |

## Related files

- [Standalone build prompt](BUILD_PROMPT.md)
- [Acceptance cases](ACCEPTANCE.md)
- [Product architecture](../../architecture/01_PRODUCT_ARCHITECTURE.md)
- [Module DAG](../../architecture/15_MODULE_DAG.md)
- [Contracts](../../contracts/README.md)
- [Gate catalog](../../validation/01_GATE_CATALOG.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

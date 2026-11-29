# BM-12 — BoundaryDiff: conservative evidence invalidation and rerun plans

**Module architecture · Ontral Boundary MCP · Layer: Evidence · First release: v0.1.0 · V4 lineage: OB4-31 (BoundaryDiff and change revalidation, reduced to environment versions and evidence dependencies)**

## Mission

Given a previous environment version with evidence (an environment ID, an audit ID or an evidence packet) and a new version (a path, an environment ID or another packet), determine which files, configuration and artifacts changed, which evidence items depended on them, and classify every prior evidence item as REUSE, RERUN, INVALID or UNKNOWN, with UNKNOWN always treated as RERUN. Produce the minimal rerun plan expressed as audit check families. Be conservative by construction: anything not provably independent of a change is not reused.

## User value

Environments change weekly. Without this, every change means either a full re-audit or trusting stale evidence. BoundaryDiff answers "what does this commit invalidate?" in seconds, offline, from two report files if necessary, and turns the answer into a targeted re-audit.

## Owned paths

Exclusive repository paths (CI's ownership check rejects edits outside them):

- `src/ontral_boundary/diff/`
- `tests/BM-12/`
- `docs/modules/BM-12.md`

Planned files (responsibilities, not a request for empty stubs):

| Planned path | Responsibility |
| --- | --- |
| src/ontral_boundary/diff/changes.py | File-level and component-level change sets from manifests or packet file manifests; unclassified-change detection. |
| src/ontral_boundary/diff/dependencies.py | Evidence dependency rules per property and evidence kind, with `determines` and `parameter` roles and tracking completeness. |
| src/ontral_boundary/diff/decide.py | Pure decision function per evidence item. |
| src/ontral_boundary/diff/plan.py | Rerun plan: check families, affected requirements, estimated executions per mode. |
| src/ontral_boundary/diff/sources.py | Loading bases and targets from the store, packets (verified) or paths (via inspection). |
| tests/BM-12/ | Decision tables, change-set tests, packet-based diffs, Reservation Lab version diffs. |

## Forbidden paths

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| [BM-02](../BM-02_store/ARCHITECTURE.md) — Local store, identity and record integrity | Loads manifests, per-file digest lists and evidence items with MAC verification; persists diff results. |
| [BM-06](../BM-06_inspection/ARCHITECTURE.md) — Read-only environment inspection | Inspects a target path to obtain its manifest when the target is a directory. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Consumers

This module provides `DiffService` (evidence dependency index and rerun plans). Modules with a hard dependency on it: [BM-15](../BM-15_api_cli_composition/ARCHITECTURE.md).

- BM-08 consumes rerun plans as `checks` and budgets for a follow-up audit (started by the user or agent, never automatically).
- BM-13 records `depends_on` for every evidence item it packages so that packet-to-packet diffs work offline.

## API and interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `DiffService.diff(base: DiffSource, target: DiffSource, ctx) -> DiffResult` | method | Deterministic; persisted with content-derived `diff_id`. |
| `changes.compute(base_files, target_files, adapter_runtime_inputs) -> ChangeSet` | function | ADDED, MODIFIED, REMOVED per path with class; `unclassified` for paths no rule classifies; component-level only when file manifests are unavailable. |
| `decide(item, changeset, images_verified) -> (DiffDecision, reason)` | function | Table below. |
| `plan.rerun(decisions, mode) -> RerunPlan` | function | Minimal set of check families covering every RERUN, INVALID and UNKNOWN item; estimated executions. |

## Schemas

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

## State

Stateless computation; results are immutable records.

## Invariants

- UNKNOWN is never reused: every UNKNOWN item appears in the rerun plan.
- REUSE requires complete dependency tracking, no changed dependency and a verified runtime image identity for runtime evidence.
- A diff never modifies, upgrades or downgrades the base evidence; it produces a new record.
- Diffs between packets work offline and never require the original store, but never reuse items whose packet integrity fails.
- The same inputs always produce the same `diff_id` and decisions.

## Trust assumptions

- Base packets may come from other people; they are verified (schema, digests) before use, and signature status (from BM-13 when available) is reported, not assumed.
- Adapter classification is trusted Boundary code; repository files cannot reclassify themselves.

## Failure behavior

| Failure | Required behavior |
| --- | --- |
| Base packet fails integrity verification | EVIDENCE_INCOMPLETE; no item reused. |
| Base audit record MAC failure | STORE_INTEGRITY_ERROR. |
| Target path outside scope | SCOPE_VIOLATION. |
| Packet lacks file-level manifest | Component-level diff; affected items UNKNOWN with reason `file manifest unavailable`. |

## Implementation steps

1. Change sets from manifests and packet manifests.
2. Dependency rules and the pure decision function with exhaustive tests.
3. Sources (store, packet, path) with verification.
4. Rerun plans mapped to audit check families and requirements.
5. Reservation Lab v18 to v19 and grader-only change scenarios.

## Performance

Diffs compare stored digest lists; no re-hashing of the base. Target inspection reuses the stat cache. A diff of two 10,000-file manifests should take well under a second.

## Observability

Log `diff.computed` with counts per decision and the rerun estimate.

## Security

Defends against stale-evidence reuse and against forged base packets. Packet-based diffs read only the two files given (inside approved roots).

## Non-goals

- Not a version-control system and not a semantic code diff; it reasons over classified digests and declared dependencies.
- No automatic re-audit.

## Testing strategy

Exhaustive decision tables; fixtures for each component class; packet-only diffs; DIFF-001 and DIFF-UNKNOWN-001 scenarios on Reservation Lab copies.

Acceptance cases with evidence profiles and gate bindings are in [ACCEPTANCE.md](ACCEPTANCE.md).

## Acceptance summary

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| DIFF-001 | Grader change invalidates reward evidence but preserves unrelated evidence | POSITIVE | `FIXTURE` | DIFF_READY |
| DIFF-UNKNOWN-001 | Unknown dependency causes a conservative rerun | NEGATIVE | `FIXTURE` | DIFF_READY |
| DIFF-PACKET-001 | Two report files can be diffed offline | POSITIVE | `FIXTURE` | DIFF_READY |
| DIFF-PACKET-002 | Packets without file manifests yield component-level, conservative results | CONTROL | `FIXTURE` | DIFF_READY |
| DIFF-NOCHANGE-001 | Identical pinned environments reuse everything | CONTROL | `FIXTURE` | DIFF_READY |
| DIFF-UNPINNED-001 | Unpinned base images prevent reuse of runtime evidence | NEGATIVE | `FIXTURE` | DIFF_READY |
| DIFF-SPEC-001 | Spec changes invalidate requirement evidence and require re-approval | NEGATIVE | `FIXTURE` | DIFF_READY |
| DIFF-COMPOSE-001 | Topology changes invalidate isolation and egress evidence | POSITIVE | `FIXTURE` | DIFF_READY |
| DIFF-PARAM-001 | Parameter-only changes produce RERUN, not INVALID | POSITIVE | `UNIT` | DIFF_READY |
| DIFF-TAMPER-001 | Tampered base packets are never reused | NEGATIVE | `FIXTURE` | DIFF_READY |
| DIFF-PLAN-001 | Rerun plans are minimal and executable as audit checks | POSITIVE | `UNIT` | DIFF_READY |
| MCP-TOOL-DIFF-001 | Diff results conform to the boundary_diff output schema and stay concise | POSITIVE | `FIXTURE` | DIFF_READY |

## Related files

- [Standalone build prompt](BUILD_PROMPT.md)
- [Acceptance cases](ACCEPTANCE.md)
- [Product architecture](../../architecture/01_PRODUCT_ARCHITECTURE.md)
- [Module DAG](../../architecture/15_MODULE_DAG.md)
- [Contracts](../../contracts/README.md)
- [Gate catalog](../../validation/01_GATE_CATALOG.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

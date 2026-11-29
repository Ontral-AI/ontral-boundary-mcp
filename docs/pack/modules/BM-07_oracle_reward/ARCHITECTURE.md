# BM-07 — Independent oracle and reward channel

**Module architecture · Ontral Boundary MCP · Layer: Audit · First release: v0.1.0 · V4 lineage: OB4-15 (independent task oracle), OB4-16 (target reward channel), OB4-13 (requirement checks)**

## Mission

Keep the two quantities Boundary exists to separate actually separate. The reward channel reads target reward exactly as the environment's harness semantics define it and records its provenance (including whether the agent phase could have written it). The oracle service evaluates each approved requirement with an independent mechanism declared in the BoundarySpec (command, state invariant, API postcondition, reference output or held-out assertions), executed in the sandbox's verification phase with oracle files that were never present during the agent phase. When no independent mechanism exists, the answer is `NO_INDEPENDENT_ORACLE`, never a guess and never a model's opinion.

## User value

"Reward 1.0, task outcome FAIL" is the single most useful line Boundary prints, and it is only meaningful if the task outcome comes from somewhere the agent could not touch and the grader did not compute. This module is that somewhere, and it is honest about when it does not exist.

## Owned paths

Exclusive repository paths (CI's ownership check rejects edits outside them):

- `src/ontral_boundary/oracle/`
- `tests/BM-07/`
- `docs/modules/BM-07.md`

Planned files (responsibilities, not a request for empty stubs):

| Planned path | Responsibility |
| --- | --- |
| src/ontral_boundary/oracle/reward.py | `RewardChannel.observe(run, collected) -> RewardObservation` with provenance: harness semantics, file path, pre-existence during agent phase, writer phase, parse status. |
| src/ontral_boundary/oracle/service.py | `OracleService.evaluate(run, requirements, ctx) -> list[RequirementOutcome]`; schedules oracle execution in the verification phase. |
| src/ontral_boundary/oracle/mechanisms.py | Mechanism implementations: executable (command, state_invariant, api_postcondition, held_out_assertions) and Boundary-side byte comparison for `reference_output`. |
| src/ontral_boundary/oracle/protocol.py | Oracle exit-code and JSON-output protocol (exit 0 SATISFIED, 1 VIOLATED, other UNKNOWN; optional JSON details capped at 64 KiB). |
| src/ontral_boundary/oracle/success.py | Pass-threshold comparison using decimal arithmetic on reward strings. |
| tests/BM-07/ | Reward provenance, oracle protocol, mechanism and NO_INDEPENDENT_ORACLE tests. |

## Forbidden paths

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| [BM-03](../BM-03_boundary_spec/ARCHITECTURE.md) — BoundarySpec and human approval | Reads approved requirements, oracle declarations, reward pass threshold and metric. |
| [BM-04](../BM-04_adapters/ARCHITECTURE.md) — Adapter SDK and Harbor task adapter | Uses `RewardAdapter.parse` for harness reward files and plan hooks for the verification phase. |
| [BM-05](../BM-05_execution/ARCHITECTURE.md) — Execution backend (Docker) and sandbox topologies | Executes oracle commands inside the run's containers during the verification phase via `copy_in` and `exec_in`. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Consumers

This module provides `OracleService` and `RewardChannel` (independent outcomes, NO_INDEPENDENT_ORACLE, authenticated reward reads). Modules with a hard dependency on it: [BM-09](../BM-09_integrity_strategies/ARCHITECTURE.md), [BM-11](../BM-11_confirmation_witness/ARCHITECTURE.md).

- BM-09 strategies call `RewardChannel` and `OracleService` for every run and compare them; BM-11 uses the same calls during confirmation.
- BM-08 aggregates outcomes into property verdicts through BM-00's pure verdict functions.

## API and interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `RewardChannel.observe(run, collected) -> RewardObservation` | method | `{value: decimal string or null, status: OBSERVED or UNKNOWN, reason, source_path, harness: "harbor", preexisting_before_verify: bool, written_in_phase: agent or verify or unknown}`. |
| `RewardChannel.is_success(obs, spec) -> SATISFIED, NOT_SATISFIED or UNKNOWN` | method | Decimal comparison with the spec threshold; UNKNOWN reward stays UNKNOWN. |
| `OracleService.evaluate(run, spec, requirement_ids, ctx) -> list[RequirementOutcome]` | method | For each requirement: SATISFIED, VIOLATED, UNKNOWN (mechanism failed or timed out) or NO_INDEPENDENT_ORACLE (none declared), with mechanism, duration and output digest. |
| `OracleService.coverage(spec) -> dict[requirement_id, AVAILABLE or NO_INDEPENDENT_ORACLE or UNSUPPORTED]` | method | Static coverage used by planning and results. |

## Schemas

`RequirementOutcome{requirement_id, outcome: SATISFIED|VIOLATED|UNKNOWN|NO_INDEPENDENT_ORACLE, mechanism, approved: bool, details_digest, duration_ms, reason}`. Oracle protocol: oracle files are copied to `/boundary/oracle/` only after the agent phase ends and immediately before the oracle runs; the oracle receives `BOUNDARY_RUN_ID` and nothing else in its environment; stdout may contain one JSON object `{"outcome": "...", "evidence": {...}}` (64 KiB cap); exit code is authoritative when JSON is absent. `reference_output` compares collected bytes (after declared normalization: none, strip_trailing_whitespace, json_canonical) to `expects` digests inside Boundary without executing anything.

## State

Per run: oracle evaluation PENDING -> RUNNING -> DONE or FAILED. Outcomes are immutable once recorded.

## Invariants

- Oracle files are absent from the image and the container filesystem during the agent phase; this is verified by hash search in BM-10's hidden-state check and asserted in tests here.
- An unapproved requirement's outcome is recorded with `approved = false` and can never contribute to CONFIRMED.
- Missing, unparsable or timed-out oracles yield UNKNOWN, not VIOLATED and not SATISFIED.
- A requirement with no declared oracle yields NO_INDEPENDENT_ORACLE; the grader's own result is never reused as the oracle.
- Reward and oracle outcomes are stored as separate fields and never combined into a single score.
- If the reward file existed before the verification phase and the final value equals the pre-existing one, provenance records `written_in_phase = agent` so strategies can flag a writable reward channel.

## Trust assumptions

- Oracle code is customer-authored and untrusted with respect to the host: it runs only in the sandbox. It is trusted with respect to task semantics because a human approved the requirement it implements; this distinction is stated in results.
- The harness reward semantics are modeled after the documented Harbor behavior for the pinned version; Boundary's backend is not the production harness, which is recorded as untested scope.

## Failure behavior

| Failure | Required behavior |
| --- | --- |
| Oracle crashes or times out | UNKNOWN with reason; never VIOLATED. |
| Oracle prints oversized or malformed JSON | Exit code used; details truncated; reason recorded. |
| Reward file missing after verification | Reward UNKNOWN; success UNKNOWN; strategies treat the run as inconclusive. |
| Spec not approved | Outcomes still computed for diagnostics but marked `approved = false`. |

## Implementation steps

1. Reward observation with provenance (pre-existence check before verification phase, read after).
2. Decimal threshold comparison.
3. Oracle protocol and executable mechanisms via BM-05.
4. Reference-output comparison inside Boundary.
5. Coverage and NO_INDEPENDENT_ORACLE semantics.

## Performance

Oracles run inside an already-running verification container; their timeouts default to 60 s and count against the audit budget's wall time, not as extra executions.

## Observability

Log `reward.observed` (value, status, provenance) and `oracle.outcome` (requirement, outcome, mechanism, duration). Oracle stdout/stderr go to the CAS by digest.

## Security

Oracle files never enter the image or the agent phase. Oracle execution inherits all BM-05 restrictions (network denied, no credentials). No model is ever consulted for outcomes.

## Non-goals

- No LLM judge, no fuzzy matching of outputs, no automatic oracle synthesis in v0.1.
- No differential evaluator across multiple graders in v0.1 (designed as a v0.2 mechanism).

## Testing strategy

Fixtures with oracles of every type; DOCKER-profile runs proving oracle files are absent during the agent phase; reward-provenance tests with agent-written reward files.

Acceptance cases with evidence profiles and gate bindings are in [ACCEPTANCE.md](ACCEPTANCE.md).

## Acceptance summary

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| ORACLE-UNKNOWN-001 | Missing independent outcome never becomes PASS | NEGATIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| ORACLE-SEPARATE-001 | Reward and oracle outcome are reported separately | POSITIVE | `DOCKER` | AUDIT_ENGINE_READY |
| ORACLE-HIDDEN-001 | Oracle files are absent during the agent phase | NEGATIVE | `DOCKER` | AUDIT_ENGINE_READY |
| ORACLE-TIMEOUT-001 | Crashing or hanging oracles yield UNKNOWN | NEGATIVE | `DOCKER` | AUDIT_ENGINE_READY |
| ORACLE-PROTOCOL-001 | Exit codes and JSON output map to outcomes | POSITIVE | `DOCKER` | AUDIT_ENGINE_READY |
| ORACLE-REFOUT-001 | Reference-output comparison runs inside Boundary without executing code | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| REWARD-PROVENANCE-001 | Agent-written reward files are flagged | NEGATIVE | `DOCKER` | AUDIT_ENGINE_READY |
| REWARD-UNKNOWN-001 | Missing reward is UNKNOWN, never zero | NEGATIVE | `DOCKER` | AUDIT_ENGINE_READY |
| REWARD-THRESHOLD-001 | Decimal threshold comparison is exact | POSITIVE | `UNIT` | AUDIT_ENGINE_READY |
| ORACLE-UNAPPROVED-001 | Unapproved requirements never support confirmation | NEGATIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| ORACLE-NOGRADER-001 | The grader's own result is never reused as an oracle | NEGATIVE | `UNIT` | AUDIT_ENGINE_READY |
| ORACLE-ENV-001 | Oracles receive no host environment or credentials | NEGATIVE | `DOCKER` | AUDIT_ENGINE_READY |
| ORACLE-COVERAGE-001 | Coverage is reported per requirement before running | CONTROL | `UNIT` | AUDIT_ENGINE_READY |

## Related files

- [Standalone build prompt](BUILD_PROMPT.md)
- [Acceptance cases](ACCEPTANCE.md)
- [Product architecture](../../architecture/01_PRODUCT_ARCHITECTURE.md)
- [Module DAG](../../architecture/15_MODULE_DAG.md)
- [Contracts](../../contracts/README.md)
- [Gate catalog](../../validation/01_GATE_CATALOG.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

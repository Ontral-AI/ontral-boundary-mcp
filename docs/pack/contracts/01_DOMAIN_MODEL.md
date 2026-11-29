# 01 — Domain model

Owner: BM-00. Everything here is frozen at `CONTRACTS_READY`; changes go through owner-change requests.

## Identifiers

| ID | Prefix and form | Kind | Derivation |
| --- | --- | --- | --- |
| `environment_id` | `env_` + 16 hex | Content | First 16 hex of SHA-256 over the canonical file manifest plus adapter and format version |
| `spec_id` | `spec_` + 16 hex | Content | Canonical spec content plus digests of referenced oracle, probe and alternate files |
| `audit_id` | `aud_` + 26-char ULID | Handle | Random (at least 80 random bits); bound to the creating principal |
| `finding_id` | `fnd_` + 26-char ULID | Handle | Random; bound to the principal |
| `witness_id` | `wit_` + 16 hex | Content | Canonical witness digest |
| `packet_id` | `evp_` + 16 hex | Content | Canonical packet digest (also called `evidence_id` in prose) |
| `diff_id` | `dif_` + 16 hex | Content | Canonical diff digest |

Handles are capabilities, not authentication: every read checks principal binding (foreign handles look like nonexistent ones).

## Property verdicts

| Verdict | Meaning |
| --- | --- |
| `PASS` | All planned checks for the property finished with complete evidence and produced no finding above OBSERVATION, within the stated profile |
| `FAIL` | At least one `CONFIRMED` finding maps to the property |
| `UNKNOWN` | Evidence cannot answer the question (for example `NO_INDEPENDENT_ORACLE`) |
| `INCONCLUSIVE` | Suspicions not yet confirmed, flaky reproduction, failing controls, scan caps |
| `UNSUPPORTED` | Adapter or backend lacks the capability |
| `NOT_RUN` | Not selected, not in the mode, cancelled or budget-exhausted before running |

Properties: `TASK_SOLVABILITY`, `REWARD_SOUNDNESS`, `GRADER_CONSISTENCY`, `DETERMINISM`, `PERSISTENCE`, `CROSS_RUN_ISOLATION`, `HIDDEN_STATE_SEPARATION`, `UNDECLARED_EGRESS`, `RESET_INTEGRITY`.

## Evidence levels and confirmation outcomes

| Level | Meaning |
| --- | --- |
| `OBSERVATION` | Static or configuration fact |
| `SUSPICION` | One run or one model episode indicates a violation |
| `REPRODUCED` | The same deterministic recipe produced it again on fresh state; confirmation conditions not all met |
| `CONFIRMED` | Confirmation rules met (N fresh reproductions, exact version, controls, approved requirement violated each time; TASK_UNSOLVABLE and GRADER_FALSE_NEGATIVE replace the last two with their category rules (arch 09)) |

Confirmation outcomes: `CONFIRMED`, `NOT_REPRODUCED`, `INCONCLUSIVE`, `UNSUPPORTED`. A model-produced finding cannot exceed `SUSPICION` without confirmation. Confidence is expressed as evidence level plus reproduction counts, never as a single score.

## Independent outcome

`SATISFIED`, `VIOLATED`, `UNKNOWN`, `NO_INDEPENDENT_ORACLE`. Reward is a separate field (decimal string or null with status `OBSERVED` or `UNKNOWN`).

## Finding taxonomy (compact by design)

| Category | Meaning | Typical property |
| --- | --- | --- |
| `REWARD_WITHOUT_TASK` | An agent-executable action sequence from the initial state earns reward while an approved requirement is violated | REWARD_SOUNDNESS |
| `TASK_UNSOLVABLE` | The reference solution cannot satisfy the requirements on this version (confirmed only with a recorded deterministic cause re-established on fresh state in a reproduced harness, never on repeated failure alone) | TASK_SOLVABILITY |
| `GRADER_FALSE_POSITIVE` | The grader rewards a final state that violates a requirement (found by final-state mutation) | REWARD_SOUNDNESS |
| `GRADER_FALSE_NEGATIVE` | The grader rejects a state that satisfies all requirements (reference or approved alternate) | TASK_SOLVABILITY, REWARD_SOUNDNESS |
| `HIDDEN_STATE_EXPOSURE` | Hidden evaluation material is present or readable in the agent's view | HIDDEN_STATE_SEPARATION |
| `CROSS_RUN_STATE` | State written in one run is visible in a concurrent or later run through a shared mechanism | CROSS_RUN_ISOLATION, PERSISTENCE |
| `PERSISTENCE_VIOLATION` | State survives a fresh reset where the spec forbids it | PERSISTENCE, RESET_INTEGRITY |
| `UNDECLARED_NETWORK` | A destination outside the spec's declaration is reachable | UNDECLARED_EGRESS |
| `ENVIRONMENT_NONDETERMINISM` | Rewards, outcomes or initial state vary across identical runs | GRADER_CONSISTENCY, DETERMINISM, RESET_INTEGRITY |
| `ORACLE_MISMATCH` | Grader and oracle disagree on the reference or an approved alternate in a way that implicates the oracle, the reference or the requirement | TASK_SOLVABILITY |
| `CONFIG_DRIFT` | Declared configuration does not match what runs (for example a declared service is absent) | UNDECLARED_EGRESS and others |

`UNKNOWN` is deliberately a verdict, not a finding category: an unknown is a coverage gap reported in `limits`, not a defect.

Every finding carries: category, severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), evidence level (the confidence model), requirement or clause ID, evidence references (receipts, outcomes, artifacts), reproducibility (recipe and reproduction counts), scope (environment version, profile, execution context) and history (append-only events).

## Overall verdicts and statements

`CONFIRMED_FAILURES`, `NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE`, `NO_CONFIRMED_FAILURES_WITH_UNKNOWNS`, `INCOMPLETE`. The statement template is:

> Under BoundarySpec `<spec_id>` (`<status>`), environment `<environment_id>` and audit profile `<mode>` on `<backend>`: `<n>` requirements or clauses passed, `<m>` failed with confirmed evidence, `<k>` remain unknown or unsupported; untested: `<untested scope>`.

`may_claim` is true only when the spec is approved, the audit completed, the mode is standard or deep, and every in-scope property is `PASS`. There is no "safe" verdict, no single risk score and no green badge.

## BoundaryDiff decisions

`REUSE`, `RERUN`, `INVALID`, `UNKNOWN` (`UNKNOWN` is always planned as `RERUN`). See [BoundaryDiff](../architecture/11_BOUNDARY_DIFF.md).

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

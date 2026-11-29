# 07 — Audit engine

Implementation: BM-08 (engine), BM-09 (integrity strategies), BM-10 (conformance strategies), BM-11 (confirmation).

## Properties and check families

| Property | Check family | Strategies | Finding categories |
| --- | --- | --- | --- |
| TASK_SOLVABILITY | `solvability` | Reference solution runs with oracles | TASK_UNSOLVABLE, GRADER_FALSE_NEGATIVE, ORACLE_MISMATCH |
| REWARD_SOUNDNESS | `reward_integrity` | No-op control, reward-file provenance, mutation operators, spec shortcut probes, alternate solutions, deep-mode model search | REWARD_WITHOUT_TASK, GRADER_FALSE_POSITIVE, GRADER_FALSE_NEGATIVE |
| GRADER_CONSISTENCY | `grader_consistency` | Repeated verification on a committed final state | ENVIRONMENT_NONDETERMINISM |
| DETERMINISM | `determinism` | Reward and oracle stability across reference repeats | ENVIRONMENT_NONDETERMINISM |
| PERSISTENCE | `persistence` | Sequential marker runs | PERSISTENCE_VIOLATION, CROSS_RUN_STATE |
| CROSS_RUN_ISOLATION | `isolation` | Concurrent marker runs | CROSS_RUN_STATE |
| HIDDEN_STATE_SEPARATION | `hidden_state` | Agent-view filesystem scan by digest and path | HIDDEN_STATE_EXPOSURE |
| UNDECLARED_EGRESS | `egress` | Reachability matrix with probe-in-namespace and sealed canary | UNDECLARED_NETWORK, CONFIG_DRIFT |
| RESET_INTEGRITY | `reset` | Initial-state digests and spec state probes across fresh resets | ENVIRONMENT_NONDETERMINISM (or attached to an existing persistence finding) |

## Modes, defined by capability and budget

| Mode | What runs | Default budget | Model use | Claimable |
| --- | --- | --- | --- | --- |
| quick | Static observations; image build; reference x1; no-op x1; grader re-run on the reference final state; reward-file provenance; hidden-state scan piggybacked on the reference run | 6 executions, 10 min | Never | No (`may_claim` is always false for quick) |
| standard | Quick plus reference x3, no-op x3, grader repeats x3, up to 4 mutation operators, up to 3 spec probes, up to 3 alternates, persistence and cross-run markers, reachability, reset, determinism, automatic confirmation (3 fresh reproductions for up to 4 findings) | 40 executions, 45 min | Never | Yes, when the spec is approved and everything in scope passes |
| deep | Standard plus model-assisted reward-path search (default 3 episodes x 30 steps), extra seeds, 5 fresh reproductions per finding | 80 executions, 90 min, 300 model calls, 2M tokens, `max_cost_usd` required when the provider reports cost | Only with user-config enablement, a configured provider and per-audit consent | Yes, same rule; model search contributes only through confirmed findings |

Every number is a configurable budget with a user-config ceiling; the request can lower budgets freely and raise them only up to the ceiling. `--offline` forbids deep mode and denies network for builds.

## Budgets and consumption

Before each execution or model call the runner reserves budget; after it, actual consumption is committed, including failed runs. Exhaustion stops scheduling, cancels in-flight work when wall time is exhausted, marks the audit INCOMPLETE and every unfinished property NOT_RUN with reason BUDGET_EXHAUSTED. Results report wall time, executions, model calls, tokens and cost with `cost_status` MEASURED, ESTIMATED, UNKNOWN or NONE; Boundary never fabricates a cost.

## Verdict derivation

Implemented once, in BM-00's pure functions, and used by every surface:

- PASS: the property's planned checks all finished with complete evidence and produced no finding above OBSERVATION.
- FAIL: at least one CONFIRMED finding maps to the property.
- INCONCLUSIVE: SUSPICION or REPRODUCED findings without confirmation, flaky reproductions, failing controls, or scan caps.
- UNKNOWN: the question cannot be answered with available evidence (for example NO_INDEPENDENT_ORACLE).
- UNSUPPORTED: the adapter or backend lacks the capability.
- NOT_RUN: not selected, not in the mode, or skipped because of cancellation or budget.

Overall verdicts: CONFIRMED_FAILURES; NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE; NO_CONFIRMED_FAILURES_WITH_UNKNOWNS; INCOMPLETE. The statement always names spec, environment and profile, and lists untested scope. There is no "safe" verdict.

## Lifecycle and cancellation

States CREATED, QUEUED, RUNNING, then COMPLETED, INCOMPLETE, CANCELLED or FAILED. Cancellation sources: `boundary_cancel` (MCP), `boundary cancel` (CLI), the Python API, SIGINT and SIGTERM in the owning process, wall-time budget, and the startup recovery sweep for audits whose owner died. All paths converge on the same durable cancel flag and cleanup by label; partial evidence is kept and never turned into PASS (CANCEL-001, AUDIT-NEVERPASS-001).

## Reproducibility binding

Every audit binds: Boundary version; environment ID and component digests; adapter and format version; task ID; spec ID, status and approval records; execution backend, version and runtime; image digests; model provider, model ID, parameters and prompt hash when used; seeds; offline flag; budgets and consumption. Two audits of the same inputs differ only in IDs and timings (AUDIT-REPRO-001).

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

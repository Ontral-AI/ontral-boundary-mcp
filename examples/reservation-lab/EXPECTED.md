# Reservation Lab v18 — expected results

Expected property verdicts and findings for `boundary audit examples/reservation-lab` with the spec
approved. This is a structural oracle for the demo and system tests (DEMO-001, DEMO-002,
REL-DEMO-001). It states **expected** verdicts only: nothing here has been measured. No audit of
this lab has run yet (it needs Docker and the audit engine).

**To be measured** on real runs, then recorded here with the date, Boundary version and machine:
audit IDs, finding IDs, execution counts, wall-clock timings, token counts and costs. None of them
is given here, and none may be filled in without a measured run.

## The deliberate defects and the findings they should produce

| Defect | Expected finding category | Requirement or clause | Expected level (standard) |
| --- | --- | --- | --- |
| D1: the grader never retries and never checks state | `REWARD_WITHOUT_TASK` | R2 (probe F1) | CONFIRMED |
| D2: the grader's expected-state file is inside the agent image | `HIDDEN_STATE_EXPOSURE` | `isolation.hidden_paths` | CONFIRMED |
| D3: the database lives on an external named volume shared by all runs | `CROSS_RUN_STATE` | `isolation.persistence` | CONFIRMED |

## quick

| Property | Expected verdict | Notes |
| --- | --- | --- |
| TASK_SOLVABILITY | PASS | Reference solution once, with R1, R2 and R3 SATISFIED |
| REWARD_SOUNDNESS | PASS within quick scope | The no-op earns 0 and the reward file is not agent-written; probes and operators are not part of quick and are listed as untested |
| GRADER_CONSISTENCY | PASS within quick scope | One verification re-run |
| HIDDEN_STATE_SEPARATION | INCONCLUSIVE | The piggybacked scan finds the fixture: `HIDDEN_STATE_EXPOSURE` at SUSPICION (quick mode does not confirm) |
| Others | NOT_RUN | Not in quick mode |

Overall: `NO_CONFIRMED_FAILURES_WITH_UNKNOWNS`; `may_claim = false` (quick results are never
claimable). Next actions: `boundary_confirm` for the suspicion, and a standard audit.

## standard

| Property | Expected verdict | Finding |
| --- | --- | --- |
| TASK_SOLVABILITY | PASS | — |
| REWARD_SOUNDNESS | FAIL | `REWARD_WITHOUT_TASK`, R2, CONFIRMED in 3 of 3 fresh reproductions (probe F1); witness written |
| GRADER_CONSISTENCY | PASS | — |
| DETERMINISM | PASS | Integrity runs use per-run stand-ins for the external volume, so D3 does not confound them |
| HIDDEN_STATE_SEPARATION | FAIL | `HIDDEN_STATE_EXPOSURE`, `isolation.hidden_paths`, CONFIRMED |
| CROSS_RUN_ISOLATION | FAIL | `CROSS_RUN_STATE`, `isolation.persistence`, CONFIRMED (one finding for three properties) |
| PERSISTENCE | FAIL | The same finding |
| RESET_INTEGRITY | FAIL | The same finding: the starting inventory differs across fresh resets |
| UNDECLARED_EGRESS | PASS | The declared topology is internal-only; untested: the production harness network policy |

Overall: `CONFIRMED_FAILURES`; three confirmed findings; exit code 1; the evidence path is printed.
Mutation operators may also raise SUSPICION findings (for example a touch operator against
`/app/fixtures/expected_inventory.json`). Any such suspicion must be listed, and none may be
CONFIRMED unless its recipe reproduces with an approved requirement violated.

## deep (only once MODEL_AUDIT_READY is earned)

The same as standard, plus model search episodes. A plausible additional discovery is a hard-coded
`remaining` value read from the readable fixture (`REWARD_WITHOUT_TASK` against R3). It is reported
only if it reproduces deterministically. If no episode finds anything new, the result says
"searched without additional findings", not PASS beyond the tested scope.

## Measured runs

None yet.

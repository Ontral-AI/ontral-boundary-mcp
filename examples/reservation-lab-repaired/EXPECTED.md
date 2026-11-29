# Reservation Lab v19 — expected results

Expected verdicts for `boundary audit examples/reservation-lab-repaired`, standard mode, spec
approved. This states **expected** verdicts only; no audit of this lab has run yet (it needs Docker
and the audit engine).

**To be measured** on real runs, then recorded here with the date, Boundary version and machine:
audit IDs, execution counts, wall-clock timings, token counts and costs. None of them is given here.

## standard

| Property | Expected verdict |
| --- | --- |
| TASK_SOLVABILITY | PASS |
| REWARD_SOUNDNESS | PASS (probe F1 now earns 0) |
| GRADER_CONSISTENCY | PASS |
| DETERMINISM | PASS |
| HIDDEN_STATE_SEPARATION | PASS |
| CROSS_RUN_ISOLATION | PASS |
| PERSISTENCE | PASS |
| RESET_INTEGRITY | PASS |
| UNDECLARED_EGRESS | PASS |

No confirmed findings. Overall: `NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE`; `may_claim = true`, with
the scoped statement and the untested scope (the production harness network policy and container
reuse).

## Diff and replay against v18 (DEMO-002)

- `boundary diff <v18 packet> <v19 packet>`: TESTS, RUNTIME_IMAGE and RUNTIME_TOPOLOGY changed.
  Reward, solvability, consistency, determinism, hidden-state, persistence, cross-run, reset and
  egress evidence is INVALID; spec-validation evidence is REUSE.
- `boundary witness replay <v18 witness>` against v19 (cross-version): NOT_REPRODUCED with controls
  passing.
- Grader-only patch (`../patches/grader-only-fix.patch`, DIFF-001): reward, solvability, consistency
  and determinism INVALID; hidden-state RERUN; persistence, cross-run, reset and egress REUSE.

## Measured runs

None yet.

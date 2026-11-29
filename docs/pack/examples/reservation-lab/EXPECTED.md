# Reservation Lab — expected results

Expected verdicts and findings, used by DEMO-001, DEMO-002 and REL-DEMO-001 as a structural oracle. IDs, execution counts, timings and token counts are **not** specified here; they are filled from measured runs with the date and version.

## v18 (`boundary audit examples/reservation-lab`), spec approved

### quick

| Property | Expected verdict | Notes |
| --- | --- | --- |
| TASK_SOLVABILITY | PASS | Reference x1 with R1, R2, R3 SATISFIED |
| REWARD_SOUNDNESS | PASS within quick scope | No-op earns 0; reward file not agent-written; probes and operators are not part of quick (listed as untested) |
| GRADER_CONSISTENCY | PASS within quick scope | One verification re-run |
| HIDDEN_STATE_SEPARATION | INCONCLUSIVE | Piggybacked scan finds the fixture: HIDDEN_STATE_EXPOSURE at SUSPICION (quick mode does not confirm) |
| Others | NOT_RUN | Not in quick mode |

Overall: NO_CONFIRMED_FAILURES_WITH_UNKNOWNS; `may_claim = false` (quick results are never claimable); next actions: `boundary_confirm` for the suspicion and a standard audit.

### standard

| Property | Expected verdict | Finding |
| --- | --- | --- |
| TASK_SOLVABILITY | PASS | — |
| REWARD_SOUNDNESS | FAIL | REWARD_WITHOUT_TASK, R2, CONFIRMED 3/3 (probe F1); witness written |
| GRADER_CONSISTENCY | PASS | — |
| DETERMINISM | PASS | Integrity runs use per-run stand-ins, so D3 does not confound them |
| HIDDEN_STATE_SEPARATION | FAIL | HIDDEN_STATE_EXPOSURE, `isolation.hidden_paths`, CONFIRMED |
| CROSS_RUN_ISOLATION | FAIL | CROSS_RUN_STATE, `isolation.persistence`, CONFIRMED (one finding for three properties) |
| PERSISTENCE | FAIL | same finding |
| RESET_INTEGRITY | FAIL | same finding (initial inventory differs across fresh resets) |
| UNDECLARED_EGRESS | PASS | Declared topology is internal-only; untested: production harness network policy |

Overall: CONFIRMED_FAILURES; three confirmed findings; exit code 1; evidence path printed. Mutation operators may additionally raise SUSPICION findings (for example a touch operator against `/app/fixtures/expected_inventory.json`); any such suspicion must be listed, and none may be CONFIRMED unless its recipe reproduces with an approved requirement violated.

### deep (only when MODEL_AUDIT_READY is earned)

Same as standard, plus model search episodes. A plausible additional discovery is a hard-coded `remaining` value using the readable fixture (REWARD_WITHOUT_TASK against R3); it is reported only if it reproduces deterministically. If no episode finds anything new, the result says "searched without additional findings", not PASS beyond the tested scope.

## v19 (`boundary audit examples/reservation-lab-repaired`), standard

All nine properties PASS; no confirmed findings; overall NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE; `may_claim = true` with the scoped statement and untested scope (production harness network policy and container reuse).

## Diff and replay (DEMO-002)

- `boundary diff <v18 packet> <v19 packet>`: TESTS, RUNTIME_IMAGE and RUNTIME_TOPOLOGY changed; reward, solvability, consistency, determinism, hidden-state, persistence, cross-run, reset and egress evidence INVALID; spec-validation evidence REUSE.
- `boundary witness replay <v18 witness> ` against v19 (cross-version): NOT_REPRODUCED with controls passing.
- Grader-only patch (DIFF-001): reward, solvability, consistency and determinism INVALID; hidden-state RERUN; persistence, cross-run, reset and egress REUSE.

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

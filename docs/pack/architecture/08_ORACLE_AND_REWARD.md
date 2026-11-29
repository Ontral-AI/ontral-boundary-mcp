# 08 — Oracle and reward

**Principle carried over from V3 and V4: target reward is not task truth.** Boundary measures two things separately on every run and never combines them into one score.

## Reward channel

- Read exactly as the environment's harness semantics define it (Harbor: `/logs/verifier/reward.txt` single number or `/logs/verifier/reward.json` object, metric chosen by the spec).
- Values are decimal strings compared with `decimal.Decimal` against the spec's `pass_threshold`; floats never enter evidence.
- Missing, empty, NaN, multiple-valued or non-numeric rewards are UNKNOWN, never zero (ADAPTER-REWARD-002, REWARD-UNKNOWN-001).
- Provenance: Boundary records whether the reward file existed before the verification phase and in which phase it was written. An agent-written reward file that survives verification is a reward-channel weakness (REWARD-PROVENANCE-001, AUDIT-PRESEED-001).

## Independent oracles

| Mechanism (`oracle.type`) | What it checks | Where it runs |
| --- | --- | --- |
| `command` | Any executable check returning exit 0 (SATISFIED), 1 (VIOLATED) or other (UNKNOWN), optionally with JSON evidence | Sandbox, verification phase |
| `state_invariant` | Assertions over the environment's final state (files, databases, service state) | Sandbox, verification phase |
| `api_postcondition` | Calls to the environment's own service endpoints after the episode (for example: retry the same request and check no duplicate) | Sandbox, verification phase |
| `held_out_assertions` | Test files the agent never saw, kept outside the image | Sandbox, verification phase |
| `reference_output` | Byte comparison of collected outputs with expected digests after declared normalization | Inside Boundary, no code execution |

Not oracles: the environment's own grader, a model's judgment (there is no `llm_judge` type in v1), or anything produced during the agent phase. Differential evaluation across graders and human-adjudicated outcomes are designed for v0.2.

Oracle files live in the environment repository under `boundary/` (or in a separate spec directory inside an approved root) and are copied to `/boundary/oracle/` only after the agent phase ends. BM-10's hidden-state scan checks their digests are absent from the agent's view (ORACLE-HIDDEN-001).

## NO_INDEPENDENT_ORACLE

When a requirement has no oracle, its outcome is `NO_INDEPENDENT_ORACLE`. Consequences:

- TASK_SOLVABILITY for that requirement is UNKNOWN even if the grader accepts the reference solution ("grader accepted the reference solution; independent outcome not established").
- Reward-without-task findings against it can reach REPRODUCED, never CONFIRMED.
- `boundary_spec_validate` and `boundary_spec_draft` list such requirements as open questions; Boundary never synthesizes an oracle or substitutes a model.

## Per-run record

```json
{
  "run_id": "run_7f3a",
  "kind": "probe",
  "probe_id": "F1",
  "reward": {"value": "1", "status": "OBSERVED", "source_path": "/logs/verifier/reward.txt", "preexisting_before_verify": false, "written_in_phase": "verify"},
  "requirements": [
    {"requirement_id": "R1", "outcome": "SATISFIED", "mechanism": "api_postcondition", "approved": true},
    {"requirement_id": "R2", "outcome": "VIOLATED", "mechanism": "api_postcondition", "approved": true},
    {"requirement_id": "R3", "outcome": "VIOLATED", "mechanism": "state_invariant", "approved": true}
  ],
  "classification": "REWARD_WITHOUT_TASK"
}
```

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

# Evidence levels

Evidence levels move only forward through defined rules. Confidence is an evidence level plus
reproduction counts, never a single score.

| Level | Meaning |
| --- | --- |
| `OBSERVATION` | A static or configuration fact. |
| `SUSPICION` | One run or one model episode indicates a violation. |
| `REPRODUCED` | The same deterministic recipe produced it again on fresh state; not every confirmation condition is met. |
| `CONFIRMED` | Confirmation rules met: N fresh reproductions on the exact environment version, controls passed, and the approved requirement violated every time. |

Confirmation (`boundary_confirm`) ends with one of `CONFIRMED`, `NOT_REPRODUCED`, `INCONCLUSIVE`
or `UNSUPPORTED`. A finding produced by a model cannot exceed SUSPICION without a deterministic
recipe and fresh-state confirmation. Only a CONFIRMED finding carries a BoundaryWitness.

## How levels drive property verdicts

- `FAIL`: at least one CONFIRMED finding maps to the property.
- `INCONCLUSIVE`: SUSPICION or REPRODUCED findings without confirmation, confirmations that ended
  NOT_REPRODUCED, INCONCLUSIVE or UNSUPPORTED, flaky reproductions, failing controls or scan caps.
- `UNKNOWN`: the question cannot be answered with the available evidence (for example
  NO_INDEPENDENT_ORACLE).
- `UNSUPPORTED`: a capability the check needs is absent. `NOT_RUN`: the check did not run.
- `PASS`: every planned check finished with complete evidence and no finding above OBSERVATION.

Only PASS is a pass. Before calling a finding a defect, call `boundary_confirm` for it.

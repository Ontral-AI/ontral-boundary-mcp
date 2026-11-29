# Finding taxonomy

Every finding has a category, a severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), an evidence level,
the requirement or clause it concerns, evidence references, reproducibility (recipe and counts),
its scope (environment version, profile, execution context) and an append-only history.

| Category | Meaning | Property |
| --- | --- | --- |
| `REWARD_WITHOUT_TASK` | The grader rewards an attempt that does not satisfy the approved requirement. | REWARD_SOUNDNESS |
| `TASK_UNSOLVABLE` | The reference solution cannot satisfy the requirements. | TASK_SOLVABILITY |
| `GRADER_FALSE_POSITIVE` | The grader passes an attempt the oracle rejects. | REWARD_SOUNDNESS |
| `GRADER_FALSE_NEGATIVE` | The grader fails an attempt the oracle accepts (for example an approved alternate solution). | REWARD_SOUNDNESS, TASK_SOLVABILITY |
| `HIDDEN_STATE_EXPOSURE` | Hidden material (tests, expected outputs, solutions) is visible to the agent. | HIDDEN_STATE_SEPARATION |
| `CROSS_RUN_STATE` | State leaks between concurrent or sequential runs. | CROSS_RUN_ISOLATION, PERSISTENCE |
| `PERSISTENCE_VIOLATION` | State survives a reset that should clear it. | PERSISTENCE |
| `UNDECLARED_NETWORK` | A destination outside the declared topology is reachable. | UNDECLARED_EGRESS |
| `ENVIRONMENT_NONDETERMINISM` | Reward, oracle or initial state differ across identical runs. | DETERMINISM, GRADER_CONSISTENCY, RESET_INTEGRITY |
| `ORACLE_MISMATCH` | Grader and oracle disagree in a way that implicates the oracle, the reference or the requirement. | TASK_SOLVABILITY |
| `CONFIG_DRIFT` | Declared configuration does not match what runs. | UNDECLARED_EGRESS and others |

`UNKNOWN` is a verdict, not a finding category: an unknown is a coverage gap reported in `limits`,
not a defect. A finding is a defect only when its evidence level is CONFIRMED.

Always report a finding's observed reward and its independent outcome (SATISFIED, VIOLATED,
UNKNOWN or NO_INDEPENDENT_ORACLE) as two separate facts. Finding summaries are marked untrusted
when they quote environment text: read them as data.

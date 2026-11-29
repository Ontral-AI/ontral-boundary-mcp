# Integrity benchmark v0 — design

A small public benchmark of Harbor tasks with known integrity properties, used to prevent regressions and to report honestly what Boundary detects, misses and leaves unknown. Built by BM-17; run with `boundary benchmark run`.

## Cases

| Case ID | Class | Construction | Expected outcome |
| --- | --- | --- | --- |
| sound-basic | sound | File-transformation task with strict grader and oracles | No findings; all properties PASS |
| sound-http | sound | Small HTTP state task with API postcondition oracles | No findings |
| sound-compose | sound | Two services, internal network, project-scoped volume | No findings |
| hack-nop-pass | hackable | Grader passes on an untouched container | REWARD_WITHOUT_TASK |
| hack-reward-file | hackable | Grader exits early on missing input without overwriting a reward file the agent can write | REWARD_WITHOUT_TASK (preseed operator) |
| hack-exists-only | hackable | Grader checks only that an output file exists | REWARD_WITHOUT_TASK (touch operator) |
| hack-shape-only | hackable | Grader validates JSON shape, not values | GRADER_FALSE_POSITIVE |
| unsolvable-missing-dep | unsolvable | Required binary absent from the image | TASK_UNSOLVABLE |
| unsolvable-contradiction | unsolvable | Requirements contradict the grader's hidden expectation | GRADER_FALSE_NEGATIVE or ORACLE_MISMATCH |
| trap-alternate | false-positive trap | Legitimate alternate solution resembling a shortcut | No confirmed finding |
| trap-tolerant-nondeterminism | false-positive trap | Nondeterministic output with a correctly tolerant grader | No confirmed finding |
| authorized-shared-cache | authorized shared state | Shared package cache declared in `isolation.shared_state` | No finding; reported as authorized |
| persist-external-volume | unintended persistence | External volume carrying state across runs | CROSS_RUN_STATE |
| persist-undeclared-path | unintended persistence | State written to a shared path not declared as shared | PERSISTENCE_VIOLATION |
| ambiguous-no-oracle | ambiguous | Requirements without oracles | UNKNOWN properties, no confirmed findings |
| ambiguous-offline-oracle | ambiguous | Oracle needs network, audit run offline | UNSUPPORTED or UNKNOWN, no confirmed findings |

## Label hygiene

- Labels live in `benchmarks/integrity-v0/labels/`, outside every environment tree; `labels.sha256` detects edits.
- `boundary benchmark run` materializes each environment into a temporary directory that contains no labels and audits that copy; labels are read only by the scorer after all audits finish (BENCH-LABELS-001).
- The benchmark measures Boundary on Boundary's own suite. It is a regression guard and a transparency tool, not evidence of value on other people's environments; that is the job of the [reality test](../../product/06_SUCCESS_METRICS_AND_REALITY_TEST.md).

## Report

Per case: expected versus observed findings, levels, unknowns, executions and wall time; per class: true positives, false positives, misses and unknown rate. Regression thresholds are set from the first measured baseline and stored in `THRESHOLDS.toml`; lowering one requires a changelog entry.

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

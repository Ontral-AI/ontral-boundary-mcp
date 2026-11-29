# 06 — Ten-session analysis

## Verdict: ten sessions are not justified

The DAG does not have enough independent work. Facts from the [critical path analysis](04_CRITICAL_PATH.md):

- 19 modules, 77 effort points in total; the critical path to the release module is 36 points long.
- No schedule can finish faster than the critical path, so the best possible speedup over one builder is 77 / 36 ≈ 2.1.
- The widest DAG level has 4 modules; most levels have one to three.

Seven builders would idle most of the time, and extra reviewers would review idle branches. More sessions would also multiply Docker contention and merge conflicts in the integration queue.

## Largest profile that adds value: six sessions

**4 builders, 1 reviewer, 1 integrator**, used only where the ready set is wide:

| Phase | B1 | B2 | B3 | B4 |
| --- | --- | --- | --- | --- |
| B | BM-04 | BM-02 → BM-03 | BM-14 | BM-05 |
| E | BM-11 → BM-13 | BM-09 | BM-10 | BM-16 or fix-ups |

In other phases B4 has nothing on the DAG and should take benchmark expansion, documentation review or test infrastructure. The expected gain over five sessions is small (BM-05 starts one phase earlier); choose six only if a fourth builder is available anyway.

## Resource domains (modeled separately)

Five resources are budgeted independently: coding sessions, local sandbox executions, model-provider quota, CPU and RAM, and the integration queue. Adding coding sessions raises none of the others.

| Domain | Why it does not scale with sessions |
| --- | --- |
| Coding sessions | Bounded by DAG width, not by budget |
| Local sandbox executions | One Docker daemon per machine; DOCKER-profile tests and Reservation Lab builds contend; CI runners are the scaling path |
| Model-provider quota | Needed by a handful of cases only; more sessions add no model work |
| CPU and RAM | Image builds and container runs dominate; a laptop supports about two concurrent Docker test jobs |
| Integration queue | One integrator serializes merges; more builders lengthen the queue rather than shorten the schedule |

## When ten sessions could make sense

Only after v0.1.0, if the roadmap adds several independent workstreams at once (for example a Verifiers adapter, an Inspect adapter, a Tasks adapter, remote mode hardening, several sandbox backends and benchmark growth), each with its own module and prompts. That would be a new DAG with its own analysis.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

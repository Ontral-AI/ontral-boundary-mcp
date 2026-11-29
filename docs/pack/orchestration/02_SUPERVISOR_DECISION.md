# 02 — Build supervisor decision

## Question

V4 specified BUILD-00, a custom build supervisor with attempt manifests, protected gate compilation, worktree snapshots and fault tests, for 42 modules and up to ten concurrent sessions. Is a custom supervisor justified for a 19-module open-source project built by about five sessions?

## Decision: no custom supervisor

Use ordinary tools:

| Need | Mechanism |
| --- | --- |
| Isolation between builders | `git worktree` per module branch (`bm-NN-<slug>`) based on `integration` |
| Who may edit what | `orchestration/dag.json` owned paths, enforced in CI by `tools/check_ownership.py` (BM-00) |
| What can start now | `tools/ready_set.py` prints modules whose dependencies are merged into `integration` |
| What a builder must do | The standalone `BUILD_PROMPT.md` per module, hashed in the prompt manifest |
| Whether a module is done | Reviewer session re-runs the module's acceptance cases on the merge candidate; CI green |
| Integration | One integrator session merges into `integration` in DAG order and runs system tests |
| Release | `main` receives `integration` at release points; release workflow with manual approval |
| Gate status | A gates table in the repository (`docs/gates.md`) updated by the reviewer with links to CI runs |

## Why this is enough

- The DAG is small (19 nodes, peak ready-set width 4) and its order fits on one page ([five-session plan](05_FIVE_SESSION_PLAN.md)).
- Humans (or one orchestrating person) start sessions and paste prompts; there is no unattended fleet that needs a control plane.
- CI already provides the protected checks a supervisor would compile: ownership, schema drift, prompt hashes, tests by evidence profile, coverage.
- Every hour spent building and debugging a supervisor is an hour not spent on the product, and the supervisor itself would need tests, reviews and maintenance: infrastructure theater for this scale.

## What would change the decision

- More than about eight concurrent builders, or unattended overnight runs with automatic retries.
- Repeated integration failures caused by ownership drift that CI does not catch.
- Several independent products sharing contracts.

If any occurs, the minimal supervisor would be: a ready-set scheduler reading `dag.json`, a worktree allocator, a receipt collector that re-runs acceptance cases in a clean checkout, and a merge queue. Nothing else from BUILD-00 carries over.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

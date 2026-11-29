# 01 — Operating model

How to build Ontral Boundary MCP from this pack with Claude Code or Codex sessions, without a custom supervisor ([decision](02_SUPERVISOR_DECISION.md)).

## Roles

| Role | Sessions | Does | Does not |
| --- | --- | --- | --- |
| Builder | 3 (B1 to B3) in the five-session profile | Implements one module at a time from its standalone build prompt in its own worktree; returns a completion report | Edit other modules' paths, merge, publish |
| Reviewer | 1 | Re-runs the module's acceptance cases on the merge candidate, reviews the diff against the prompt, records gate status, approves owner-change requests | Implement features |
| Integrator | 1 | Maintains `integration`, merges reviewed branches in DAG order, runs system tests, builds BM-15 and BM-18 | Weaken tests or thresholds to merge |
| Human owner | — | Approves releases, publishing, registry entries and any external action; runs MCP_HOST and EXTERNAL evidence with the right people | — |

## Bootstrap

1. Create the repository with `main` and `integration` branches. Import this pack under `docs/pack/` (owned by BM-00).
2. Run BM-00 first (it creates `pyproject.toml`, CI, contracts, schemas, `orchestration/dag.json` and the ownership tooling). Nothing else starts until BM-00 is merged and `CONTRACTS_READY` holds.

## Loop per module

```bash
python tools/ready_set.py
```

```bash
git worktree add ../wt-bm-04 -b bm-04-adapters integration
```

1. Open a fresh Claude Code or Codex session in the worktree; paste `docs/pack/modules/<ID>_<slug>/BUILD_PROMPT.md` in full.
2. The builder implements, runs its cases, updates `docs/modules/<ID>.md` and returns the completion report (template: `templates/COMPLETION_REPORT_TEMPLATE.md` in the pack).
3. CI runs on the branch: ownership, lint, types, unit and fixture tests on three OSes, Docker tests on Linux, schema drift, prompt hashes.
4. The reviewer re-runs every acceptance case the profile allows, compares behavior with the prompt, and either approves or returns a list of concrete failures.
5. The integrator merges into `integration` and runs the system tests that exist so far.
6. `tools/ready_set.py` now shows newly unblocked modules.

## Owner-change requests

A builder that needs a change in another module's paths records it in its own `docs/modules/<ID>.md` and finishes independent work. The reviewer decides; the owning module's next session (or a short fix session using the owner's prompt plus the request) makes the change. Contracts after `CONTRACTS_READY` change only this way.

## Evidence profiles in practice

- `UNIT` and `FIXTURE`: every CI run.
- `DOCKER`: Linux CI job (and locally on builders' machines with Docker).
- `MCP_HOST`: run by a person with the real host (Claude Code, another agent CLI, MCP Inspector) before release; transcripts committed under `tests/compat/results/`.
- `MODEL_PROVIDER`: run once per release candidate with a budget approved by the human owner.
- `REMOTE_HTTP`: run when BM-16 is in scope, with a local authorization server.
- `EXTERNAL`: run by people outside the build team after release.

## Stop rules for sessions

A session stops and reports when its prompt's stop conditions trigger, when a required change is outside its paths, or after three failed attempts at the same failure. Sessions never push to `main` or `integration`, never publish, and never contact external services.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

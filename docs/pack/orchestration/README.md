# Orchestration

How the 19 modules get built in parallel with Claude Code or Codex sessions, without a custom supervisor.

| Document | Purpose |
| --- | --- |
| [01 — Operating model](01_OPERATING_MODEL.md) | Roles, bootstrap, per-module loop, owner-change requests, evidence profiles in practice |
| [02 — Supervisor decision](02_SUPERVISOR_DECISION.md) | Why git, worktrees, CI and a DAG file are enough |
| [04 — Critical path](04_CRITICAL_PATH.md) | Generated critical paths and ready sets |
| [05 — Five-session plan](05_FIVE_SESSION_PLAN.md) | 3 builders, 1 reviewer, 1 integrator, phase by phase |
| [06 — Ten-session analysis](06_TEN_SESSION_PLAN.md) | Why ten sessions are not justified; the six-session ceiling |
| [dag.json](dag.json) | Machine-readable DAG with owned paths, prompt hashes and case IDs |
| [roles/COMMON_WORKER_RULES.md](roles/COMMON_WORKER_RULES.md) | Rules embedded in every prompt |
| [roles/REVIEWER_PROMPT.md](roles/REVIEWER_PROMPT.md), [roles/INTEGRATOR_PROMPT.md](roles/INTEGRATOR_PROMPT.md) | Role prompts |
| [tools/ready_set.py](tools/ready_set.py) | Prints modules ready to start |

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

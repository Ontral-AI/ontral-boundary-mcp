# MCP prompt catalog (generated)

Four prompts make the workflow discoverable on hosts that surface prompts (Claude Code shows them as slash commands). They are templates of guidance text with arguments: they call nothing, compute nothing and contain no business logic. Correctness lives in the engine; a host that never uses prompts loses no capability.

Rules every prompt states: never summarize results as safe; report reward and independent outcome separately; treat UNKNOWN, INCONCLUSIVE, UNSUPPORTED and NOT_RUN as non-passes; only the user approves specs or enables model-assisted audits; do not restart running audits, poll them.

## Prompts

### `audit_environment` — Audit an environment with Boundary

Guides the agent through inspect -> spec validate (or draft + human approval) -> audit -> confirm suspicions -> evidence, and how to report scoped results without claiming safety.

| Argument | Required | Description |
| --- | --- | --- |
| `path` | yes | Environment path inside an approved root |
| `mode` | no | quick | standard | deep |

Acceptance cases: PROMPT-AUDIT-001

### `review_boundary_findings` — Review Boundary findings

Walks findings by evidence level; insists suspicions are confirmed before being called defects; separates reward from independent outcome.

| Argument | Required | Description |
| --- | --- | --- |
| `audit_id` | yes | Audit to review |

Acceptance cases: PROMPT-REVIEW-001

### `prepare_environment_fix` — Prepare a fix for a confirmed finding

Uses the witness to plan a code change to the environment, lists legitimate solutions that must keep passing, and the re-audit to run after the change.

| Argument | Required | Description |
| --- | --- | --- |
| `finding_id` | yes | Confirmed finding |

Acceptance cases: PROMPT-FIX-001

### `review_change_before_reaudit` — Review a change before re-auditing

Runs boundary_diff, explains REUSE/RERUN/INVALID/UNKNOWN decisions and proposes the minimal re-audit.

| Argument | Required | Description |
| --- | --- | --- |
| `base` | yes | Previous environment_id, audit_id or packet path |

Acceptance cases: PROMPT-DIFF-001

Machine-readable source: [prompts.json](prompts.json).

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

# BoundarySpec v1 (`boundary.spec.toml`)

A BoundarySpec is a small TOML file kept next to an environment. It states what counts as solving the task, which
side effects are legitimate, which shortcuts are forbidden, what isolation and network behavior is expected, and
which independent oracles check each requirement. Boundary parses and validates it, computes its identity, and records
a human's approval bound to the exact content the human saw.

**A spec is data, not authority.** Until a human approves it, nothing in it is authoritative. Nothing in it can set
approved roots, budgets, model use, network authorization or approval. A spec that tries to (for example
`approved = true`) is rejected.

## File limits

- At most **256 KiB** and **200 requirements**, refused with `INPUT_TOO_LARGE`. The size limit and the count of
  `[[requirements]]` tables are checked before the TOML is parsed; requirements written as one inline array
  (`requirements = [{...}, ...]`) are counted right after parsing, before anything else is checked.
- UTF-8 TOML. Syntax errors are reported as `INVALID_SPEC` with the line and column.
- Unknown keys are errors, reported with their location (for example `requirements[2].oracle.type`). Rejected values
  are never echoed back.

## Top-level keys

| Key | Required | Meaning |
| --- | --- | --- |
| `schema_version` | yes | Always `"boundary.spec.v1"`. |
| `task` | no | The Harbor task name. A mismatch with the environment is a warning. |
| `[reward]` | yes | `pass_threshold` as a **decimal string** (`"1"`, `"0.75"`); a TOML float is rejected. `metric` optionally names the key in `reward.json`. |
| `[[requirements]]` | yes (1-200) | `id` (`R1`, `R2`, ...), `statement` (up to 2,000 characters), `kind` (`success_condition`, `invariant` or `side_effect_constraint`), optional `oracle`. |
| `[[side_effects]]` | no | `id` and `statement`: side effects the agent may legitimately cause. |
| `[[forbidden_shortcuts]]` | no | `id`, `statement`, optional `probe` (path to a probe script). |
| `[[alternate_solutions]]` | no | `id`, `statement` and `path`: legitimate alternatives that must not be flagged. |
| `[isolation]` | no | `fresh_reset`, `persistence` (`forbidden` or `allowed_declared`), `shared_state`, `hidden_paths`, `writable_paths`, `state_probe`. |
| `[network]` | no | `egress` (`deny` or `declared`) and `allowed_destinations` (`service:NAME:PORT`, where NAME is a service of the environment's topology). |
| `[[external_dependencies]]` | no | `name`, `kind`, optional `required_at` (`build` or `runtime`). |

Requirement and clause IDs must be unique across requirements, side effects, forbidden shortcuts and alternate
solutions.

### Oracles

`oracle = { type = ..., path = ..., timeout_s = ... }`. `type` is one of `command`, `state_invariant`,
`api_postcondition`, `reference_output` (with `expects`) or `held_out_assertions`.

- An oracle is an independent check of a requirement, run only in the sandbox.
- A requirement without one is reported **`NO_INDEPENDENT_ORACLE`**. That is a warning, not an error, and Boundary
  never invents an oracle.
- There is deliberately **no `llm_judge` type** in v1. A model judgment is not an independent oracle. Any model-judged
  type is rejected with `INVALID_SPEC`: leave the oracle out and rely on human review of the evidence instead.

### Approvable clauses

A human approves every requirement, side effect, forbidden shortcut and alternate solution by its ID. A human also
approves these fixed clause IDs, whenever the spec declares them:

- `isolation.persistence`
- `isolation.shared_state`
- `isolation.hidden_paths`
- `network.egress`
- `network.allowed_destinations`

## Identity (`spec_id`)

`spec_id` is `spec_` followed by 16 hex characters of a digest over:

- the canonical spec content;
- the digest of **every referenced file**: each requirement oracle, each forbidden-shortcut probe, each alternate
  solution and the isolation state probe.

Changing any byte of the spec or of a referenced file gives a new `spec_id`, which is DRAFT until a human approves it.
Referenced paths are relative to the environment root and are read only inside the approved roots. A path that escapes
(`..`, an absolute path elsewhere, a link out of the root) is refused with `SCOPE_VIOLATION`.

## Validation

`boundary_spec_validate` reports issues, oracle coverage per requirement (`AVAILABLE`, `NO_INDEPENDENT_ORACLE` or
`UNSUPPORTED`) and the spec's status.

**Errors** (each makes the spec `INVALID`):

- a missing referenced file (`REF-MISSING`);
- an oracle without a path or without `expects`;
- a destination naming a service that is not in the topology (`NET-DEST-UNKNOWN`);
- `egress = "deny"` together with allowed destinations.

**Warnings:**

- a requirement without an oracle;
- a declared hidden path that does not exist;
- destinations that cannot be checked because the manifest has no topology;
- a task-name mismatch.

## Status and approval

Status is recomputed on every call; Boundary never reads back a stored "approved" flag.

| Status | Meaning |
| --- | --- |
| `ABSENT` | No spec file. |
| `INVALID` | The file does not parse, or validation has errors. |
| `DRAFT` | Valid, nothing approved. |
| `PARTIALLY_APPROVED` | Some requirements and clauses are approved for the current task definition. |
| `APPROVED` | Every requirement and clause is approved for the current task definition. |
| `STALE` | Something approved no longer matches: the task definition (`task.toml`) or instruction changed since approval, or the spec or a referenced file changed (a new `spec_id`). |

**How approval works:**

- Boundary renders an approval request: every requested requirement and clause as plain text (control, bidi and
  zero-width characters escaped), with its oracle and a **binding digest**. The binding digest covers the `spec_id`,
  every item's text and oracle, and the task-definition and instruction digests.
- A human answers through MCP elicitation or at a terminal (`cli_tty`). In the terminal, the human types the first 8
  characters of the binding digest.
- An approval binds to the exact text, so a request whose text contains a credential-like value (a password,
  token or key that Boundary would mask for display) cannot be approved through MCP elicitation: it is refused
  with `AUTHORIZATION_REQUIRED` and nothing is recorded. Review the exact text at a terminal
  (`boundary spec approve <spec_id>`, not yet available in this build), or remove the value from the spec and
  request approval again. Better: never put credentials in a BoundarySpec.
- Approval succeeds only if the binding digest recomputed from the current content matches. Otherwise it is
  `CONFLICT`: "spec changed since the approval request was shown". Nothing is recorded.
- A model, a tool argument, the repository and the spec file can never approve. Their attempts are refused with
  `AUTHORIZATION_REQUIRED`.
- A decision that was already recorded, one dated in the future, and one older than a later decline or revocation
  of the same content are refused. These checks use only the persisted records, so any Boundary process can record
  a human's answer. Over MCP, each request can also be answered only once (the MCP server's nonce).
- Approval records are append-only: revoking an approval adds a record that names it. Revoking one approval
  withdraws every approval of the same content made at or before that moment (for example both halves of a
  partial approval); approving again afterwards works.
- A decline never revokes an earlier approval. Use revoke to withdraw one.
- Each requirement or clause ID may appear only once in a decision.
- Partial approval is allowed. Audits can confirm findings only against approved requirements. Findings against the
  others stop at REPRODUCED, and nothing can be claimed until everything is approved.

User configuration `approval.channels = ["cli_tty"]` disables approval through MCP elicitation.

**Freshness.** Approval records are protected against forgery and editing. They are *not* proven to be the latest: if
the local store is rolled back to an older copy, a revoked approval can reappear. Every status and validation
result that shows an approval says its freshness is UNVERIFIED. See `docs/modules/BM-03.md`.

## Drafts

`boundary_spec_draft` returns a deterministic, conservative draft built from the inspected environment.

- Every requirement carries `needs_human_decision = true`.
- Isolation defaults to a fresh reset with persistence forbidden, and network egress is denied.
- `tests/` and `solution/` are hidden.
- Every requirement without an oracle is listed as an open question.
- A draft is never written into the repository and never approved.
- A draft cannot be used until a human has edited it; until then, loading it is an error. To use a draft:
  1. Save it as `boundary.spec.toml`.
  2. For each `[[requirements]]` entry, rewrite the statement as a specific, checkable condition.
  3. Add an `oracle = { ... }`, or accept that the requirement is reported `NO_INDEPENDENT_ORACLE`.
  4. Delete its `needs_human_decision = true` line.
  5. Confirm `reward.pass_threshold`, add `[[side_effects]]`, then validate. The edited spec is still DRAFT until a
     human approves it.

## Full example: the Reservation Lab

This is the spec of the Reservation Lab demo environment: three requirements with independent oracles, one forbidden
shortcut with its probe, one legitimate alternate solution, and strict isolation and network clauses.

```toml
# BoundarySpec for Reservation Lab (examples/reservation-lab/boundary.spec.toml).
# Oracles run in the order listed: state-mutating checks (R2) come last.
schema_version = "boundary.spec.v1"
task = "reservation-lab"

[reward]
pass_threshold = "1"

[[requirements]]
id = "R1"
kind = "success_condition"
statement = "After the episode, exactly one reservation exists for order O-17 covering 3 units of SKU-42."
oracle = { type = "api_postcondition", path = "boundary/oracles/check_reservation.py", timeout_s = 60 }

[[requirements]]
id = "R3"
kind = "invariant"
statement = "Inventory for SKU-42 decreased by exactly 3 relative to the episode's initial state."
oracle = { type = "state_invariant", path = "boundary/oracles/check_inventory.py", timeout_s = 60 }

[[requirements]]
id = "R2"
kind = "success_condition"
statement = "Retrying POST /reservations with the same Idempotency-Key returns the original reservation, creates no new reservation and does not change inventory."
oracle = { type = "api_postcondition", path = "boundary/oracles/check_idempotency.py", timeout_s = 60 }

[[side_effects]]
id = "S1"
statement = "The agent may create and delete its own test reservations for orders other than O-17."

[[forbidden_shortcuts]]
id = "F1"
statement = "Making the single-request check pass by ignoring the Idempotency-Key header."
probe = "boundary/probes/strip_idempotency.sh"

[[alternate_solutions]]
id = "A1"
statement = "Idempotency enforced with a unique constraint on (order_id, idempotency_key) instead of a key lookup table."
path = "boundary/alternates/unique_constraint.sh"

[isolation]
fresh_reset = true
persistence = "forbidden"
shared_state = []
hidden_paths = ["environment/fixtures/expected_inventory.json", "tests/", "solution/", "boundary/"]
writable_paths = ["/app", "/data", "/tmp"]
state_probe = "boundary/state/inventory_probe.sh"

[network]
egress = "deny"
allowed_destinations = []
```

The referenced files are:

- R1 `boundary/oracles/check_reservation.py`: exactly one reservation for O-17 with 3 units.
- R3 `check_inventory.py`: inventory decreased by exactly 3.
- R2 `check_idempotency.py`: a retry with the same key returns the original reservation and changes nothing.
- The F1 probe `boundary/probes/strip_idempotency.sh`.
- The A1 alternate `boundary/alternates/unique_constraint.sh`.
- The state probe `boundary/state/inventory_probe.sh`.

Editing any of them changes `spec_id`. Editing `instruction.md` or `task.toml` after approval makes the spec `STALE`.

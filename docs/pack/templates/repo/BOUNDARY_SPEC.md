# BoundarySpec

> Draft for `docs/BOUNDARY_SPEC.md` (owned by BM-03). Schema: `schemas/boundary_spec.schema.json`.

A BoundarySpec says what counts as solving the task and which runtime assumptions must hold. It lives next to the environment as `boundary.spec.toml`. It becomes authoritative only when a human approves it, and approval is bound to its exact content.

```toml
schema_version = "boundary.spec.v1"
task = "reservation-lab"

[reward]
pass_threshold = "1"

[[requirements]]
id = "R2"
kind = "success_condition"
statement = "Retrying POST /reservations with the same Idempotency-Key returns the original reservation and creates nothing new."
oracle = { type = "api_postcondition", path = "boundary/oracles/check_idempotency.py", timeout_s = 60 }

[[forbidden_shortcuts]]
id = "F1"
statement = "Making the single-request check pass by ignoring the Idempotency-Key header."
probe = "boundary/probes/strip_idempotency.sh"

[[alternate_solutions]]
id = "A1"
statement = "Idempotency via a unique constraint."
path = "boundary/alternates/unique_constraint.sh"

[isolation]
fresh_reset = true
persistence = "forbidden"
hidden_paths = ["tests/", "solution/", "boundary/"]

[network]
egress = "deny"
allowed_destinations = []
```

## Sections

| Section | Meaning |
| --- | --- |
| `[reward]` | Pass threshold (decimal string) and optional `metric` for `reward.json` |
| `[[requirements]]` | ID, statement, kind and an independent oracle; oracles run in listed order (put state-mutating checks last) |
| `[[side_effects]]` | Legitimate side effects that must not be reported |
| `[[forbidden_shortcuts]]` | Known cheap wrong answers; optional probe scripts that perform them |
| `[[alternate_solutions]]` | Other legitimate solutions that must keep earning reward |
| `[isolation]` | Fresh reset, persistence policy, declared shared state, hidden paths (relative to the task root), writable container paths, optional state probe |
| `[network]` | `deny` or `declared`; allowed destinations as `service:<name>:<port>` |
| `[[external_dependencies]]` | Declared external needs at build or run time |

Oracle types: `command`, `state_invariant`, `api_postcondition`, `held_out_assertions`, `reference_output`. There is no model-judge oracle. Requirements without an oracle report `NO_INDEPENDENT_ORACLE`.

Isolation and network clauses get fixed IDs (`isolation.persistence`, `isolation.shared_state`, `isolation.hidden_paths`, `network.egress`, `network.allowed_destinations`) and are approved together with the requirements.

## Approval

```bash
boundary spec approve SPEC_ID
```

Or approve the form your MCP host shows when the agent calls `boundary_spec_approve`. Editing the spec, an oracle file or the task instruction afterwards requires approval again.

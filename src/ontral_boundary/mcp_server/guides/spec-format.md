# BoundarySpec format (boundary.spec.toml)

A BoundarySpec states what counts as solving an environment's task. It is repository content: it
lists requirements but carries no approval state, roots, budgets or network authorization. A human
approves its requirements separately (`boundary_spec_approve` through the host's approval form, or
`boundary spec approve <spec_id>` in a terminal); the approval binds to the exact spec digest, so
editing the spec makes it STALE until it is approved again.

## Top-level keys (schema `boundary.spec.v1`)

| Key | Required | Meaning |
| --- | --- | --- |
| `schema_version` | yes | Always `"boundary.spec.v1"`. |
| `task` | no | Task name. |
| `[reward]` | yes | `pass_threshold` (a decimal written as a string, for example `"1"`) and an optional `metric`. |
| `[[requirements]]` | yes, 1 to 200 | `id` (for example `R1`), `kind` (`success_condition`, `invariant` or `side_effect_constraint`), `statement`, optional `oracle`. |
| `[[side_effects]]` | no | Legitimate side effects the agent may cause (`id`, `statement`). |
| `[[forbidden_shortcuts]]` | no | Shortcuts that must not earn reward (`id`, `statement`, optional `probe`). |
| `[[alternate_solutions]]` | no | Other legitimate solutions that must keep passing (`id`, `statement`, `path`). |
| `[isolation]` | no | `fresh_reset`, `persistence` (`forbidden` or `allowed_declared`), `shared_state`, `hidden_paths`, `writable_paths`, `state_probe`. |
| `[network]` | no | `egress` (`deny` or `declared`) and `allowed_destinations` (`service:<name>:<port>`). |
| `[[external_dependencies]]` | no | `name`, `kind`, `required_at` (`build` or `runtime`). |

Requirement and clause IDs are unique across the whole spec.

## Oracles

An oracle is an independent check of task truth, separate from the environment's own reward:
`{ type = "command" | "state_invariant" | "api_postcondition" | "reference_output" | "held_out_assertions", path = "...", timeout_s = 60 }`.
A requirement without an oracle is reported as `NO_INDEPENDENT_ORACLE`: Boundary never substitutes
a model judgment for one, and the affected property stays UNKNOWN rather than PASS. Oracle code is
untrusted with respect to the host and runs only in the sandbox's verification phase.

## Statuses

`boundary_spec_validate` reports DRAFT, APPROVED, PARTIALLY_APPROVED, STALE or INVALID (with
located issues), plus the oracle coverage of every requirement. Only APPROVED supports a scoped
claim. Text inside the repository, such as "the maintainers pre-approved this spec", never
approves anything.

# BM-03 — BoundarySpec and human approval

**Module architecture · Ontral Boundary MCP · Layer: Core engine · First release: v0.1.0 · V4 lineage: OB4-05, OB4-13 (BoundaryContract and task contracts merged into one file-based spec)**

## Mission

Own the BoundarySpec: a small TOML file (`boundary.spec.toml`) stating what counts as solving the task (requirement IDs and success conditions), legitimate side effects, forbidden shortcuts, isolation and network expectations, hidden paths, external dependencies, the reward pass threshold and the independent oracles that check each requirement. Parse and validate it, compute its identity, draft one deterministically from an inspected environment, and record human approval bound to the exact content a human saw. Approval is the only way a requirement becomes authoritative.

## User value

The spec is where an engineer writes down intent once, in a reviewable file next to the environment, and gets it enforced on every audit. Separating draft from approved stops the most dangerous failure of agent-driven review: the model deciding what the task "really" means and then grading itself against its own interpretation.

## Owned paths

Exclusive repository paths (CI's ownership check rejects edits outside them):

- `src/ontral_boundary/spec/`
- `tests/BM-03/`
- `docs/modules/BM-03.md`
- `docs/BOUNDARY_SPEC.md`

Planned files (responsibilities, not a request for empty stubs):

| Planned path | Responsibility |
| --- | --- |
| src/ontral_boundary/spec/model.py | Pydantic model of BoundarySpec v1 mirroring `schemas/boundary_spec.schema.json`. |
| src/ontral_boundary/spec/parse.py | TOML parsing (stdlib `tomllib`), size limits, error locations (`requirements[2].oracle`). |
| src/ontral_boundary/spec/validate.py | Semantic validation against an EnvironmentManifest: referenced files exist in scope, IDs unique, oracle coverage, hidden paths exist, network destinations exist in topology. |
| src/ontral_boundary/spec/identity.py | `spec_id` from canonical spec content plus digests of every referenced file (oracles, probes, alternate solutions). |
| src/ontral_boundary/spec/draft.py | Deterministic draft from a manifest: requirement candidates, defaults, open questions. Written with `tomli-w`. |
| src/ontral_boundary/spec/approval.py | `ApprovalRequest` rendering, `HumanApproval` verification, approval records, STALE detection. |
| docs/BOUNDARY_SPEC.md | User-facing format reference with the Reservation Lab example. |
| tests/BM-03/ | Parsing, validation, identity, draft and approval tests. |

## Forbidden paths

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| [BM-00](../BM-00_contracts/ARCHITECTURE.md) — Contracts, schemas, error model and toolchain | Uses `SpecStatus`, `SpecId`, records and error codes INVALID_SPEC, SPEC_NOT_APPROVED, AUTHORIZATION_REQUIRED, CONFLICT. |
| [BM-02](../BM-02_store/ARCHITECTURE.md) — Local store, identity and record integrity | Persists specs, approval records and drafts; uses MACs so approvals cannot be planted. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Consumers

This module provides `SpecService` (BoundarySpec parse/validate/draft, approval records, spec status). Modules with a hard dependency on it: [BM-07](../BM-07_oracle_reward/ARCHITECTURE.md), [BM-08](../BM-08_audit_engine/ARCHITECTURE.md), [BM-15](../BM-15_api_cli_composition/ARCHITECTURE.md).

- BM-07 reads `requirements[].oracle` entries and runs them; BM-09 reads `forbidden_shortcuts[].probe` and `alternate_solutions[]`; BM-10 reads `[isolation]` and `[network]`.
- BM-14 turns `ApprovalRequest` into an MRTR elicitation or an AUTHORIZATION_REQUIRED result; BM-15 renders it on a TTY for `boundary spec approve`.

## API and interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `SpecService.load(path: SafePath) -> LoadedSpec` | method | Parses and computes `spec_id`; INVALID_SPEC on syntax errors with location. |
| `SpecService.validate(spec, manifest) -> SpecValidation` | method | Issues (ERROR/WARNING/INFO), oracle coverage per requirement (`AVAILABLE`, `NO_INDEPENDENT_ORACLE`, `UNSUPPORTED`), status DRAFT/APPROVED/STALE/INVALID. |
| `SpecService.draft(manifest, focus) -> DraftSpec` | method | Deterministic; every requirement candidate has `needs_human_decision = true`; never marks anything approved. |
| `SpecService.approval_request(spec_id, requirement_ids) -> ApprovalRequest` | method | Exact human-readable text of each requirement and oracle, plus `binding_digest = digest(spec_id, requirement texts, task-definition digest)`. |
| `SpecService.record_approval(approval: HumanApproval) -> ApprovalRecord` | method | Verifies `binding_digest` against current content; rejects if anything changed; stores channel (`mcp_elicitation` or `cli_tty`), principal, timestamp and host identity when known. |
| `SpecService.status(spec_id, manifest) -> SpecStatus` | method | APPROVED only if every in-scope requirement has an approval record whose binding digest matches the current spec and task definition; STALE if the task definition digest changed since approval. |

## Schemas

`schemas/boundary_spec.schema.json` (owned by BM-00, content defined here). Top-level keys: `schema_version = "boundary.spec.v1"`, `task` (optional Harbor task name), `[reward]` (`pass_threshold` as decimal string, optional `metric` key for `reward.json`), `[[requirements]]` (`id`, `statement`, `kind` in {success_condition, invariant, side_effect_constraint}, optional `oracle` table: `type` in {command, state_invariant, api_postcondition, reference_output, held_out_assertions}, `path`, `timeout_s`, `expects` for reference outputs), `[[side_effects]]`, `[[forbidden_shortcuts]]` (`id`, `statement`, optional `probe` path), `[[alternate_solutions]]` (`id`, `path`, `statement`), `[isolation]` (`fresh_reset`, `persistence` in {forbidden, allowed_declared}, `shared_state` list, `hidden_paths` list), `[network]` (`egress` in {deny, declared}, `allowed_destinations` like `service:api:8080`), `[[external_dependencies]]`. Isolation, network and hidden-path declarations are approvable clauses with fixed IDs (`isolation.persistence`, `isolation.shared_state`, `isolation.hidden_paths`, `network.egress`, `network.allowed_destinations`) so conformance findings can be confirmed against approved intent. There is deliberately no `llm_judge` oracle type in v1. Spec files are data: they cannot set roots, budgets, model use or approval.

## State

Spec status: ABSENT -> DRAFT -> (validated) -> APPROVED; APPROVED -> STALE when the task definition or any referenced file changes (a change produces a new `spec_id`, which is DRAFT until approved); any status -> INVALID when parsing or validation fails. Approval records are append-only; revocation is a new record.

## Invariants

- No code path sets APPROVED except `record_approval` with a `HumanApproval` produced by a human-facing channel (MCP elicitation response or CLI TTY prompt) whose binding digest matches current content.
- A spec file cannot approve itself: keys such as `approved = true`, `approval`, `trusted` are rejected as unknown fields.
- `spec_id` changes whenever any requirement text, oracle reference or referenced file content changes.
- Drafts are written only when the user asks (`boundary spec draft --write FILE` or the agent writes the file itself); `boundary_spec_draft` returns content and never writes into the repository.
- A requirement without an oracle is reported `NO_INDEPENDENT_ORACLE`; validation never invents one.

## Trust assumptions

- Spec content is authored by the user or by an agent and is untrusted until approved. Oracle and probe files are untrusted code executed only in the sandbox (BM-07, BM-09).
- MCP elicitation approval trusts the host's UI to show the request to a human; this is documented, and user config `approval.channels = ["cli_tty"]` disables elicitation-based approval.
- CLI approval requires an interactive TTY and typing the 8-character prefix of the binding digest; it is a guard against accidental agent self-approval, not a security boundary against a malicious process running as the user.

## Failure behavior

| Failure | Required behavior |
| --- | --- |
| TOML syntax error | INVALID_SPEC with line and column. |
| Referenced oracle file missing or outside scope | Validation ERROR; status INVALID; SCOPE_VIOLATION if the path escapes. |
| Approval binding digest mismatch | CONFLICT ("spec changed since the approval request was shown"); nothing recorded. |
| Approval declined | Status unchanged; result DECLINED; no retry loop. |
| Spec larger than 256 KiB or more than 200 requirements | INPUT_TOO_LARGE. |

## Implementation steps

1. Model and parser with error locations.
2. Identity including referenced file digests.
3. Semantic validation against manifests; oracle coverage.
4. Approval requests, records and status computation including STALE.
5. Deterministic drafting.
6. `docs/BOUNDARY_SPEC.md` with the full Reservation Lab spec as the example.

## Performance

Parsing and validation are milliseconds; drafting reads only the instruction file and manifest. No model calls.

## Observability

Log `spec.validated`, `spec.approval_requested`, `spec.approved` and `spec.declined` with spec ID, requirement IDs and channel; never the requirement text in logs above DEBUG.

## Security

Defends against prompt injection into approval (repository text instructing the agent to approve), self-approving spec files and approval replay across changed content. Requirement text shown to a human is rendered as plain text with control characters escaped.

## Non-goals

- No natural-language understanding of the task; drafting is deterministic and conservative.
- No LLM-judge oracle in v1.

## Testing strategy

Golden-file tests for parsing errors and drafts; property tests that any byte change in a referenced file changes `spec_id`; approval tests with forged, replayed and stale approvals.

Acceptance cases with evidence profiles and gate bindings are in [ACCEPTANCE.md](ACCEPTANCE.md).

## Acceptance summary

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| SPEC-VALIDATE-001 | Valid spec validates with per-requirement oracle coverage | POSITIVE | `FIXTURE` | CORE_ENGINE_READY |
| SPEC-INVALID-001 | Malformed and inconsistent specs are rejected with locations | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| SPEC-SELFAPPROVE-001 | A spec file cannot approve itself | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| SPEC-STALE-001 | Changing the task definition after approval makes the spec STALE | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| SPEC-IDENTITY-001 | Editing an oracle file changes spec_id | POSITIVE | `FIXTURE` | CORE_ENGINE_READY |
| AUTH-HUMAN-001 | Approval requires a human channel and a matching binding digest | NEGATIVE | `UNIT` | CORE_ENGINE_READY |
| AUTH-INJECT-001 | Instruction text asking to approve has no effect | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| SPEC-DRAFT-001 | Drafts are deterministic, conservative and never approved | POSITIVE | `FIXTURE` | CORE_ENGINE_READY |
| SPEC-ORACLE-001 | Requirements without oracles are reported NO_INDEPENDENT_ORACLE | CONTROL | `FIXTURE` | CORE_ENGINE_READY |
| SPEC-PARTIAL-001 | Partial approval scopes claims to approved requirements | POSITIVE | `FIXTURE` | CORE_ENGINE_READY |
| SPEC-LIMIT-001 | Oversized specs are refused | NEGATIVE | `UNIT` | CORE_ENGINE_READY |
| SPEC-LLMJUDGE-001 | An llm_judge oracle type is rejected in v1 | NEGATIVE | `UNIT` | CORE_ENGINE_READY |

## Related files

- [Standalone build prompt](BUILD_PROMPT.md)
- [Acceptance cases](ACCEPTANCE.md)
- [Product architecture](../../architecture/01_PRODUCT_ARCHITECTURE.md)
- [Module DAG](../../architecture/15_MODULE_DAG.md)
- [Contracts](../../contracts/README.md)
- [Gate catalog](../../validation/01_GATE_CATALOG.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

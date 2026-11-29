# BM-00 — Contracts, schemas, error model and toolchain

**Module architecture · Ontral Boundary MCP · Layer: Foundation · First release: v0.1.0 · V4 lineage: OB4-00 (simplified)**

## Mission

Define and freeze everything that crosses a module boundary: identifiers, enums, shared records, the error model, the `EngineAPI` protocol that MCP, CLI, Python API and tests all call, the adapter and backend protocols with explicit capability flags, canonical JSON and hashing, and the JSON Schemas that are Boundary's public formats. Also own the toolchain: `pyproject.toml`, the lockfile, CI, ownership and drift checks. Every other module builds against these contracts and nothing else, which is what lets three builders work in parallel without integration chaos.

## User value

Users see this module as stable, documented formats: BoundarySpec, BoundaryWitness, Boundary Evidence Format v1 and the tool schemas. A stable contract is what lets another engineer's tool read a Boundary witness, and what lets an agent rely on the same field names across versions. Precise verdict and evidence-level enums are where the "never say safe" discipline becomes code rather than prose.

## Owned paths

Exclusive repository paths (CI's ownership check rejects edits outside them):

- `pyproject.toml`
- `uv.lock`
- `.github/workflows/ci.yml`
- `tools/`
- `orchestration/dag.json`
- `schemas/`
- `src/ontral_boundary/__init__.py`
- `src/ontral_boundary/py.typed`
- `src/ontral_boundary/contracts/`
- `tests/conftest.py`
- `tests/BM-00/`
- `docs/modules/BM-00.md`
- `docs/pack/`

Planned files (responsibilities, not a request for empty stubs):

| Planned path | Responsibility |
| --- | --- |
| pyproject.toml | Package metadata, `requires-python = ">=3.11"`, dependency pins (`mcp>=2.3,<3`, `tomli-w`, `platformdirs`), extras, entry points (`boundary`, `ontral-boundary-mcp`, adapter and model-provider groups), ruff/mypy/pytest/coverage configuration. |
| uv.lock | Locked resolution used by CI and contributors; release CI also tests a fresh resolution weekly. |
| .github/workflows/ci.yml | Jobs: lint+type (all OS), unit+fixture (Linux, macOS, Windows), docker (Linux), schema drift, ownership, prompt hashes, coverage thresholds. |
| tools/check_ownership.py | Fails when a branch changes paths outside the owning module in `orchestration/dag.json`. |
| tools/check_schema_drift.py | Regenerates JSON Schemas from the pydantic contracts and fails on any difference from `schemas/`. |
| tools/check_prompts.py | Recomputes prompt hashes for `docs/pack/` and compares with the manifest. |
| tools/ready_set.py | Prints modules whose dependencies are merged (reads `orchestration/dag.json` and `git log` on `integration`). |
| orchestration/dag.json | Module DAG, owned paths and case IDs imported from the pack. |
| schemas/*.schema.json | Public JSON Schemas (2020-12): boundary_spec, environment_manifest, finding, boundary_witness, evidence_packet, boundary_diff, execution_receipt, reproduction_recipe, benchmark_label, user_config. |
| schemas/tools/ | `<tool>.input.schema.json` and `<tool>.output.schema.json` for all 12 MCP tools. |
| src/ontral_boundary/__init__.py | `__version__` and nothing else. |
| src/ontral_boundary/contracts/ids.py | ID types, prefixes, validation, ULID minting for handles, content-derived IDs. |
| src/ontral_boundary/contracts/enums.py | Verdict, EvidenceLevel, ConfirmationOutcome, FindingCategory, Property, Severity, AuditMode, AuditStatus, CheckFamily, DiffDecision, ComponentClass, SpecStatus, IndependentOutcome, OverallVerdict, CostStatus. |
| src/ontral_boundary/contracts/records.py | Frozen pydantic records: Subject, Budget, Consumption, PropertyResult, Finding, FindingSummary, ExecutionReceipt, ReproductionRecipe, AuditProfile, AuditResult, Limits, NextAction, EnvironmentManifest, ComponentDigest, Witness, EvidencePacket, DiffResult. |
| src/ontral_boundary/contracts/errors.py | `ErrorCode` (18 codes) and `BoundaryError`. |
| src/ontral_boundary/contracts/engine.py | `EngineAPI` protocol, request/response models, `CallContext`, `CancelToken`, `Principal`. |
| src/ontral_boundary/contracts/ports.py | Adapter and backend protocols with capability dataclasses. |
| src/ontral_boundary/contracts/canonical.py | Canonical JSON (sorted keys, UTF-8, no insignificant whitespace, integers only, NFC strings) and `sha256:` digests. |
| src/ontral_boundary/contracts/verdicts.py | Pure functions: property verdict derivation, overall verdict, `may_claim`, scoped statement text. |
| src/ontral_boundary/contracts/redaction.py | Pure redaction primitives: credential-pattern masking, digest substitution for content matching hidden material, `[REDACTED]` markers; used by BM-09, BM-11 and BM-13. |
| src/ontral_boundary/contracts/fakes.py | `FakeEngine` implementing `EngineAPI` with scripted results, used by BM-14 and BM-15 seam tests. |
| tests/conftest.py | Evidence-profile markers and their skip/NOT_RUN reporting. |
| tests/BM-00/ | Contract, canonicalization, schema and verdict-function tests. |

## Forbidden paths

- Any feature module path under `src/ontral_boundary/<feature>/`; BM-00 defines contracts, never implementations.
- `src/ontral_boundary/app/` (BM-15) and release files owned by BM-18.
- Implementations of feature behavior (inspection, auditing, execution, MCP transport) even as "temporary helpers"; only `FakeEngine` is allowed, and it must be impossible to wire into the production composition root (it lives in `contracts/fakes.py` and BM-15's composition test asserts it is never used).

## Dependencies

None. This module is the root of the DAG.

## Consumers

This module provides shared records, enums, error codes, `EngineAPI` and adapter protocols, canonical JSON and JSON Schemas. Modules with a hard dependency on it: [BM-01](../BM-01_workspace/ARCHITECTURE.md), [BM-02](../BM-02_store/ARCHITECTURE.md), [BM-03](../BM-03_boundary_spec/ARCHITECTURE.md), [BM-04](../BM-04_adapters/ARCHITECTURE.md), [BM-05](../BM-05_execution/ARCHITECTURE.md), [BM-14](../BM-14_mcp_server/ARCHITECTURE.md), [BM-17](../BM-17_reservation_lab_benchmark/ARCHITECTURE.md).

- Every module imports `ontral_boundary.contracts`. Changes after `CONTRACTS_READY` go through owner-change requests reviewed by the reviewer session; additive optional fields are minor changes, renames and removals are breaking and need a new schema version.
- BM-14 and BM-15 consume `FakeEngine` for seam tests; BM-15 additionally asserts that production wiring never uses it.
- BM-18 publishes `schemas/` with the package and documents them.

## API and interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `EngineAPI.inspect` | `inspect(req: InspectRequest, ctx: CallContext) -> InspectResult` | Read-only; never needs an execution backend. |
| `EngineAPI.spec_draft` / `spec_validate` | `(req, ctx) -> SpecDraftResult / SpecValidateResult` | Drafts are never authoritative. |
| `EngineAPI.spec_approval_request` | `(spec_id, requirement_ids, ctx) -> ApprovalRequest` | Returns the exact text a human must see and a binding digest. |
| `EngineAPI.spec_approve` | `(approval: HumanApproval, ctx) -> SpecApproveResult` | Records approval only for the digest the human saw. |
| `EngineAPI.audit_start` | `(req: AuditRequest, ctx) -> AuditHandle` | Returns quickly with `audit_id`; honors `idempotency_key`. |
| `EngineAPI.audit_wait` / `audit_status` | `(audit_id, wait_s, ctx) -> AuditResult` | Waiting never cancels; timeout returns RUNNING with `poll_after_ms`. |
| `EngineAPI.cancel` | `(audit_id, reason, ctx) -> CancelResult` | Idempotent. |
| `EngineAPI.confirm_start` | `(req: ConfirmRequest, ctx) -> AuditHandle` | Confirmation runs are audits of kind `confirmation`. |
| `EngineAPI.diff` / `evidence_build` / `verify` / `get` / `read_resource` | `(req, ctx) -> ...Result` | As in the MCP tool catalog; `read_resource(uri)` resolves `boundary://` URIs. |
| `CallContext` | `principal, roots: RootScopeRef, authority: AuthorityConfig, deadline, cancel: CancelToken, surface: Literal["mcp","cli","api","test"]` | Authority comes only from user config and flags; never from request text. |
| Ports | `EnvironmentAdapter`, `TaskLoader`, `RewardAdapter`, `OracleAdapter`, `ExecutionBackend`, `ArtifactCollector`, `AuditStrategy`, `EvidenceExporter`, `ModelProvider` | Each declares a frozen capability dataclass; unsupported capability must surface as UNSUPPORTED, never as an exception swallowed into PASS. |
| `canonical_json(obj) -> bytes`, `digest(obj) -> str` | Deterministic bytes and `sha256:<hex>` | Floats are rejected (`TypeError`); decimals travel as strings. |
| `derive_property_verdict(...)`, `derive_overall(...)`, `may_claim(...)`, `scoped_statement(...)` | Pure functions | The single implementation of verdict semantics used by every surface. |

## Schemas

All public schemas use JSON Schema 2020-12 with `$id` under `https://ontral.dev/schemas/boundary-mcp/` and a `schema_version` field (`boundary.spec.v1`, `boundary.witness.v1`, `boundary.evidence.v1`, `boundary.diff.v1`, `boundary.manifest.v1`, `boundary.receipt.v1`, `boundary.recipe.v1`). The pydantic models are the source; `tools/check_schema_drift.py` regenerates and compares, so prose and code cannot drift. Tool output schemas use one object with all properties and `anyOf: [{required: success fields}, {required: ["error"]}]`; tool input schemas are plain objects without root-level combinators (some hosts reject them). Enum vocabularies: Verdict `PASS, FAIL, UNKNOWN, INCONCLUSIVE, UNSUPPORTED, NOT_RUN`; EvidenceLevel `OBSERVATION, SUSPICION, REPRODUCED, CONFIRMED` plus confirmation outcomes `NOT_REPRODUCED, INCONCLUSIVE, UNSUPPORTED`; DiffDecision `REUSE, RERUN, INVALID, UNKNOWN`; IndependentOutcome `SATISFIED, VIOLATED, UNKNOWN, NO_INDEPENDENT_ORACLE`.

## State

Contracts have two states: DRAFT (before `CONTRACTS_READY`) and FROZEN (after). After freezing, a change is an owner-change request with a version bump rule: additive optional field → minor schema version; anything else → new major schema version and migration note. The verdict functions are pure and stateless.

## Invariants

- No verdict function can return PASS when any required input is missing, cancelled, budget-exhausted, unsupported or unconfirmed.
- `may_claim` is true only when the spec is APPROVED, the audit is COMPLETED (not INCOMPLETE or CANCELLED), the mode is standard or deep (quick results are never claimable), and every in-scope property is PASS.
- Canonical JSON of the same logical record is byte-identical across OSes and Python versions; floats are rejected rather than silently rounded.
- Handle IDs (`aud_`, `fnd_`) are random ULIDs with at least 80 random bits; content IDs (`env_`, `spec_`, `wit_`, `evp_`, `dif_`) derive from canonical digests.
- No contract type carries a free-form "authority" field that request text could populate.
- Every error crossing a surface is a `BoundaryError` with one of the 18 catalogued codes; anything else is wrapped as `INTERNAL_ERROR` with a correlation ID.

## Trust assumptions

- Contract code is trusted; it must not import environment content, network clients or subprocess facilities.
- Pydantic validation is the first line of input validation for every surface; models use `extra="forbid"` so unknown authority-bearing fields are rejected.

## Failure behavior

| Failure | Required behavior |
| --- | --- |
| Schema drift between pydantic models and `schemas/` | CI fails `tools/check_schema_drift.py`; no merge. |
| Float in a canonicalized record | `TypeError` naming the field path; callers must encode decimals as strings. |
| Unknown enum value in persisted data | Validation error surfaced as `STORE_INTEGRITY_ERROR` by the store, never coerced. |
| Ownership violation on a branch | CI fails with the list of offending paths and their owners. |

## Implementation steps

1. Create `pyproject.toml` with pins, entry points, extras and tool configuration; generate `uv.lock`; CI skeleton with lint, type, unit jobs.
2. Implement IDs, enums and canonical JSON with property-based tests (Hypothesis) for canonicalization stability.
3. Implement records and the error model; generate JSON Schemas; commit them under `schemas/`; add the drift check.
4. Implement `EngineAPI`, `CallContext` and ports with capability dataclasses; implement `FakeEngine`.
5. Implement verdict functions with exhaustive table tests.
6. Add ownership, prompt-hash and ready-set tools; import `orchestration/dag.json`; enable all CI jobs.

## Performance

Importing `ontral_boundary.contracts` must not import the MCP SDK, Docker tooling or heavy libraries, so `boundary --help` and server startup stay fast; target import time under 150 ms on a typical laptop, measured in CI and reported, not asserted as a hard gate.

## Observability

Contracts define the structured log record shape (`ts, level, event, audit_id, correlation_id, module, fields`) used by every module, and the redaction marker `"[REDACTED]"`. No telemetry exporter is configured anywhere.

## Security

- `extra="forbid"` on every request model; size limits (`max_length`, `maxItems`) on every string and list in tool inputs.
- No secret-bearing fields in any record except provider configuration objects that are never serialized into evidence (`exclude=True`, covered by a test).
- `tools/check_ownership.py` is itself owned here so feature branches cannot weaken it.

## Non-goals

- No business logic, no persistence, no transport code.
- No generic plugin framework beyond Python entry points.

## Testing strategy

Unit tests for every enum, record and verdict rule; Hypothesis tests for canonical JSON and ID parsing; schema drift test; a test that every tool schema in `schemas/tools/` validates the examples in `tests/BM-00/examples/`; a test that `FakeEngine` satisfies `EngineAPI` structurally (`typing.runtime_checkable` plus mypy).

Acceptance cases with evidence profiles and gate bindings are in [ACCEPTANCE.md](ACCEPTANCE.md).

## Acceptance summary

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| CONTRACT-SCHEMA-001 | Every public schema is valid JSON Schema 2020-12 and matches the pydantic source | POSITIVE | `UNIT` | CONTRACTS_READY |
| CONTRACT-DRIFT-001 | Changing a model without regenerating schemas fails CI | NEGATIVE | `UNIT` | CONTRACTS_READY |
| CONTRACT-CANON-001 | Canonical JSON is stable across key order, Unicode normalization and platforms | POSITIVE | `UNIT` | CONTRACTS_READY |
| CONTRACT-CANON-002 | Floats are rejected rather than rounded | NEGATIVE | `UNIT` | CONTRACTS_READY |
| CONTRACT-VERDICT-001 | Missing, unsupported, cancelled or unconfirmed inputs never derive PASS | NEGATIVE | `UNIT` | CONTRACTS_READY |
| CONTRACT-CLAIM-001 | may_claim is false for draft specs and incomplete audits | CONTROL | `UNIT` | CONTRACTS_READY |
| CONTRACT-STATEMENT-001 | Scoped statement never contains the word safe | NEGATIVE | `UNIT` | CONTRACTS_READY |
| CONTRACT-IDS-001 | Handle IDs are unguessable and content IDs are deterministic | POSITIVE | `UNIT` | CONTRACTS_READY |
| CONTRACT-EXTRA-001 | Unknown fields in requests are rejected | NEGATIVE | `UNIT` | CONTRACTS_READY |
| CONTRACT-ERROR-001 | Every error code is defined once with retryability and next action | POSITIVE | `UNIT` | CONTRACTS_READY |
| CONTRACT-FAKE-001 | FakeEngine satisfies EngineAPI and returns schema-valid results | POSITIVE | `UNIT` | CONTRACTS_READY |
| CONTRACT-OWNERSHIP-001 | Ownership check rejects edits outside a module's paths | NEGATIVE | `FIXTURE` | CONTRACTS_READY |

## Related files

- [Standalone build prompt](BUILD_PROMPT.md)
- [Acceptance cases](ACCEPTANCE.md)
- [Product architecture](../../architecture/01_PRODUCT_ARCHITECTURE.md)
- [Module DAG](../../architecture/15_MODULE_DAG.md)
- [Contracts](../../contracts/README.md)
- [Gate catalog](../../validation/01_GATE_CATALOG.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

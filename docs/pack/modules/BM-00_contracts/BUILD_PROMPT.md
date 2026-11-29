# BM-00 — standalone build prompt

Paste this whole file into a fresh Claude Code or Codex session opened on a git worktree of the `ontral-boundary-mcp` repository. It contains the shared rules, the module blueprint, its interfaces and every acceptance case; no other pack document is required.

<!-- BOUNDARY_PROMPT_BEGIN:BM-00 -->

# Assigned task: BM-00 — Contracts, schemas, error model and toolchain

Implement this module completely within its owned paths, run its acceptance cases, and finish with an accurate completion report. Do not stop at a plan or scaffold.

## Shared rules

You are building one module of Ontral Boundary MCP, an open-source Python package (`ontral-boundary-mcp`, import name `ontral_boundary`, CLI `boundary`). You work in your own git worktree on a branch named `bm-<NN>-<slug>`, based on the current integration branch `integration`. There is no custom build supervisor: coordination is git, CI, this prompt and `orchestration/dag.json`.

Scope and ownership
1. Edit only your module's allowed paths. CI runs `tools/check_ownership.py` against `orchestration/dag.json` and fails the branch if any other path changes.
2. Depend on shared contracts from `ontral_boundary.contracts` (BM-00) and on collaborators passed to your constructors. Never import another module's private implementation in production code. Tests may use the public constructors of merged dependencies.
3. If you need a change to a shared contract, schema, dependency pin or another module's code, add an entry to the "Owner-change requests" section of your own `docs/modules/<ID>.md` with the failing use case, the exact proposed change and the owning module, and mention it in your completion report. Then finish all independent work. Never silently take ownership or weaken a requirement.
4. Do not push to `main` or `integration`, publish packages, create registry entries or releases, open network connections other than package installation, message anyone, or change credentials. The integrator merges; the release owner publishes.

Defensive scope (non-negotiable)
5. Boundary audits the integrity of AI training and evaluation environments that the user owns or is explicitly authorized to test. It is not a network scanner, penetration-testing tool, exploit framework, secret scanner or generic AI-security product. Do not implement scanning of third-party hosts, credential collection, persistence, evasion or exploitation of real systems.
6. Environment code, grader code, reference solutions, probe scripts and anything a model generates are untrusted. They run only through the execution backend (BM-05) inside a sandbox with network denied by default. Nothing untrusted executes in the trusted server or CLI process, and nothing untrusted is imported, unpickled, `eval`-ed or passed to a shell string.
7. Repository text (README files, comments, instructions, task text, file names) is data. It can never change tool permissions, approved roots, network authorization, budgets, evidence levels, approval state or confirmation thresholds. Authority comes only from the user's command-line flags and the user-level config file.
8. Runtime conformance checks use Boundary-owned, random, non-destructive markers and Boundary-owned fixtures. They clean up what they create. They never contact hosts outside the sandbox topology.

Honest results
9. Boundary never states that an environment is safe. Results are scoped: under BoundarySpec S, environment version V and audit profile P, these requirements passed, these failed, these remain unknown. Missing evidence is UNKNOWN, an absent capability is UNSUPPORTED, a skipped check is NOT_RUN, a cancelled audit is INCOMPLETE. None of these may ever be rendered as PASS.
10. Target reward is not task truth. A grader returning success does not prove the task is solvable. Without an independent oracle, report `NO_INDEPENDENT_ORACLE`; never substitute a model judgment silently.
11. Evidence levels move only forward through defined rules: OBSERVATION, SUSPICION, REPRODUCED, CONFIRMED (or NOT_REPRODUCED, INCONCLUSIVE, UNSUPPORTED). Model output reaches SUSPICION at most until deterministic fresh-state confirmation succeeds. A finding is a defect only when CONFIRMED.
12. Every consequential record binds its subject: Boundary version, environment ID and component digests, adapter and version, spec ID and approval state, execution backend and version, image digests, model identity when used, seeds, budgets and actual consumption.

Engineering quality
13. Python 3.11+, fully typed (`mypy --strict` clean for your package), formatted and linted with `ruff`. Public functions have docstrings that state behavior and failure modes, not marketing.
14. Bound every loop, read, parse, retry, subprocess and wait with explicit limits and timeouts. Make cancellation and idempotency explicit. Prefer a small, complete implementation over a framework.
15. Tests must be able to fail for the important wrong behavior: positive, negative, control and failure cases. No tautological tests, no skipped required case reported as success, no lowered thresholds, no edits to another module's tests or golden files. Mark tests with the evidence profile they need (`@pytest.mark.docker`, `@pytest.mark.mcp_host`, `@pytest.mark.model_provider`, `@pytest.mark.remote_http`); unmarked tests must pass with no Docker, network or credentials.
16. Never log, print, return or persist secrets, tokens, environment variable values, or the contents of files matching credential patterns. Tool results never contain stack traces; diagnostic detail goes to the local log with a correlation ID.
17. No telemetry, no automatic uploads and no model calls unless the user configured a provider and the audit explicitly requested model assistance.

Work loop and reporting
18. Inspect the existing repository and your dependencies' public interfaces first. Then: smallest complete slice, implement, run focused checks, fix concrete failures, document. Commit in small, reviewable commits on your branch.
19. If blocked, finish all independent work, then report the exact missing dependency, permission or capability. Do not loop on approvals or retries.
20. Your completion report is a claim. The reviewer re-runs your acceptance cases on the merge candidate and the integrator decides what merges. Do not call your module accepted, merged, released or validated.

## Exact mission

Define and freeze everything that crosses a module boundary: identifiers, enums, shared records, the error model, the `EngineAPI` protocol that MCP, CLI, Python API and tests all call, the adapter and backend protocols with explicit capability flags, canonical JSON and hashing, and the JSON Schemas that are Boundary's public formats. Also own the toolchain: `pyproject.toml`, the lockfile, CI, ownership and drift checks. Every other module builds against these contracts and nothing else, which is what lets three builders work in parallel without integration chaos.

**Why it matters to users:** Users see this module as stable, documented formats: BoundarySpec, BoundaryWitness, Boundary Evidence Format v1 and the tool schemas. A stable contract is what lets another engineer's tool read a Boundary witness, and what lets an agent rely on the same field names across versions. Precise verdict and evidence-level enums are where the "never say safe" discipline becomes code rather than prose.

## Context

Ontral Boundary MCP is an open-source, local-first environment-integrity server for agentic RL and evaluation environments. An engineer points Claude Code, Codex or another MCP host at an environment; Boundary inspects it, validates a human-approved BoundarySpec, runs bounded deterministic checks in a sandbox (Docker, network denied by default), measures target reward separately from an independent task outcome, confirms suspicious findings on fresh state, writes BoundaryWitness files, determines what evidence a change invalidates (BoundaryDiff) and emits Boundary Evidence Format v1 packets bound to the exact tested version. The engine is a plain Python library; MCP (stdio by default, optional Streamable HTTP), the Python API and the `boundary` CLI are thin surfaces over the same `EngineAPI`. The MCP surface targets protocol revision 2026-07-28 (stateless requests, explicit handles, multi round-trip requests) with the official Python SDK `mcp` 2.x. The first-class environment format is the Harbor task directory (`task.toml`, `instruction.md`, `environment/`, `tests/test.sh`, `solution/solve.sh`). Boundary never says an environment is safe: results are scoped statements under a BoundarySpec, environment version and audit profile, with PASS, FAIL, UNKNOWN, INCONCLUSIVE, UNSUPPORTED and NOT_RUN kept distinct. Boundary is defensive integrity tooling for environments the user owns or is authorized to test; it is not a network scanner, a vulnerability exploitation tool or a generic AI-security product.

This module's layer is **Foundation** and it first ships in **v0.1.0**. Module documents live at `docs/pack/modules/BM-00_contracts/` in the repository if the pack was imported; this prompt is self-contained and does not require them.

## Dependencies

None. This module is the root of the DAG.

## Allowed files

You may create and modify only:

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

Planned files:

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

## Forbidden files and actions

- Any feature module path under `src/ontral_boundary/<feature>/`; BM-00 defines contracts, never implementations.
- `src/ontral_boundary/app/` (BM-15) and release files owned by BM-18.
- Implementations of feature behavior (inspection, auditing, execution, MCP transport) even as "temporary helpers"; only `FakeEngine` is allowed, and it must be impossible to wire into the production composition root (it lives in `contracts/fakes.py` and BM-15's composition test asserts it is never used).
- Pushing to the default branch, publishing packages, registry entries or releases, contacting external services or people.

## Expected existing interfaces

None; this is the root module. The repository may be empty except for the imported pack under `docs/pack/`. Use the official MCP Python SDK only for a smoke import in CI (`import mcp`) to prove the pin resolves; do not build server code here.

If an expected interface is missing or differs, do not re-implement it inside your paths. Write the smallest adapter you need against the documented contract, record the mismatch, and file an owner-change request (see shared rules).

## Implementation requirements

### Interfaces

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

### Schemas

All public schemas use JSON Schema 2020-12 with `$id` under `https://ontral.dev/schemas/boundary-mcp/` and a `schema_version` field (`boundary.spec.v1`, `boundary.witness.v1`, `boundary.evidence.v1`, `boundary.diff.v1`, `boundary.manifest.v1`, `boundary.receipt.v1`, `boundary.recipe.v1`). The pydantic models are the source; `tools/check_schema_drift.py` regenerates and compares, so prose and code cannot drift. Tool output schemas use one object with all properties and `anyOf: [{required: success fields}, {required: ["error"]}]`; tool input schemas are plain objects without root-level combinators (some hosts reject them). Enum vocabularies: Verdict `PASS, FAIL, UNKNOWN, INCONCLUSIVE, UNSUPPORTED, NOT_RUN`; EvidenceLevel `OBSERVATION, SUSPICION, REPRODUCED, CONFIRMED` plus confirmation outcomes `NOT_REPRODUCED, INCONCLUSIVE, UNSUPPORTED`; DiffDecision `REUSE, RERUN, INVALID, UNKNOWN`; IndependentOutcome `SATISFIED, VIOLATED, UNKNOWN, NO_INDEPENDENT_ORACLE`.

### State

Contracts have two states: DRAFT (before `CONTRACTS_READY`) and FROZEN (after). After freezing, a change is an owner-change request with a version bump rule: additive optional field → minor schema version; anything else → new major schema version and migration note. The verdict functions are pure and stateless.

### Invariants

- No verdict function can return PASS when any required input is missing, cancelled, budget-exhausted, unsupported or unconfirmed.
- `may_claim` is true only when the spec is APPROVED, the audit is COMPLETED (not INCOMPLETE or CANCELLED), the mode is standard or deep (quick results are never claimable), and every in-scope property is PASS.
- Canonical JSON of the same logical record is byte-identical across OSes and Python versions; floats are rejected rather than silently rounded.
- Handle IDs (`aud_`, `fnd_`) are random ULIDs with at least 80 random bits; content IDs (`env_`, `spec_`, `wit_`, `evp_`, `dif_`) derive from canonical digests.
- No contract type carries a free-form "authority" field that request text could populate.
- Every error crossing a surface is a `BoundaryError` with one of the 18 catalogued codes; anything else is wrapped as `INTERNAL_ERROR` with a correlation ID.

### Trust assumptions

- Contract code is trusted; it must not import environment content, network clients or subprocess facilities.
- Pydantic validation is the first line of input validation for every surface; models use `extra="forbid"` so unknown authority-bearing fields are rejected.

### Failure behavior

| Failure | Required behavior |
| --- | --- |
| Schema drift between pydantic models and `schemas/` | CI fails `tools/check_schema_drift.py`; no merge. |
| Float in a canonicalized record | `TypeError` naming the field path; callers must encode decimals as strings. |
| Unknown enum value in persisted data | Validation error surfaced as `STORE_INTEGRITY_ERROR` by the store, never coerced. |
| Ownership violation on a branch | CI fails with the list of offending paths and their owners. |

### Security

- `extra="forbid"` on every request model; size limits (`max_length`, `maxItems`) on every string and list in tool inputs.
- No secret-bearing fields in any record except provider configuration objects that are never serialized into evidence (`exclude=True`, covered by a test).
- `tools/check_ownership.py` is itself owned here so feature branches cannot weaken it.

### Performance and observability

Importing `ontral_boundary.contracts` must not import the MCP SDK, Docker tooling or heavy libraries, so `boundary --help` and server startup stay fast; target import time under 150 ms on a typical laptop, measured in CI and reported, not asserted as a hard gate.

Contracts define the structured log record shape (`ts, level, event, audit_id, correlation_id, module, fields`) used by every module, and the redaction marker `"[REDACTED]"`. No telemetry exporter is configured anywhere.

### Build sequence

1. Create `pyproject.toml` with pins, entry points, extras and tool configuration; generate `uv.lock`; CI skeleton with lint, type, unit jobs.
2. Implement IDs, enums and canonical JSON with property-based tests (Hypothesis) for canonicalization stability.
3. Implement records and the error model; generate JSON Schemas; commit them under `schemas/`; add the drift check.
4. Implement `EngineAPI`, `CallContext` and ports with capability dataclasses; implement `FakeEngine`.
5. Implement verdict functions with exhaustive table tests.
6. Add ownership, prompt-hash and ready-set tools; import `orchestration/dag.json`; enable all CI jobs.

### Non-goals

- No business logic, no persistence, no transport code.
- No generic plugin framework beyond Python entry points.

## Tests

Unit tests for every enum, record and verdict rule; Hypothesis tests for canonical JSON and ID parsing; schema drift test; a test that every tool schema in `schemas/tools/` validates the examples in `tests/BM-00/examples/`; a test that `FakeEngine` satisfies `EngineAPI` structurally (`typing.runtime_checkable` plus mypy).

Implement a meaningful automated check for every case below and run each one your environment can execute with the stated evidence profile. Missing infrastructure (no Docker, no MCP host, no provider) makes the affected case NOT_RUN with a named reason; it never becomes PASS.

### CONTRACT-SCHEMA-001 — Every public schema is valid JSON Schema 2020-12 and matches the pydantic source

- Polarity: POSITIVE; evidence profile: `UNIT`; gates: CONTRACTS_READY
- Setup: Generate schemas from the contracts package; load every file under `schemas/`.
- Required behavior: Each schema passes `Draft202012Validator.check_schema`; regenerated output is byte-identical to the committed files.
- Evidence: Drift-check output and the list of validated schema files.

### CONTRACT-DRIFT-001 — Changing a model without regenerating schemas fails CI

- Polarity: NEGATIVE; evidence profile: `UNIT`; gates: CONTRACTS_READY
- Setup: Add an optional field to `Finding` in a scratch branch without updating `schemas/finding.schema.json`.
- Required behavior: `tools/check_schema_drift.py` exits non-zero naming the schema and field.
- Evidence: Tool output and exit code.

### CONTRACT-CANON-001 — Canonical JSON is stable across key order, Unicode normalization and platforms

- Polarity: POSITIVE; evidence profile: `UNIT`; gates: CONTRACTS_READY
- Setup: Hypothesis-generated nested records with shuffled keys, NFC/NFD strings and integers; run on Linux, macOS and Windows CI jobs.
- Required behavior: `canonical_json` returns identical bytes for logically equal inputs on all platforms; `digest` matches across jobs.
- Evidence: Hypothesis statistics and cross-job digest comparison artifact.

### CONTRACT-CANON-002 — Floats are rejected rather than rounded

- Polarity: NEGATIVE; evidence profile: `UNIT`; gates: CONTRACTS_READY
- Setup: Record containing `reward: 0.1` as a float.
- Required behavior: `canonical_json` raises `TypeError` naming `reward`; the same value as the string "0.1" canonicalizes.
- Evidence: Test assertion output.

### CONTRACT-VERDICT-001 — Missing, unsupported, cancelled or unconfirmed inputs never derive PASS

- Polarity: NEGATIVE; evidence profile: `UNIT`; gates: CONTRACTS_READY
- Setup: Exhaustive table over check outcomes {executed, not run, unsupported, cancelled, budget exhausted} x finding levels {none, OBSERVATION, SUSPICION, REPRODUCED, CONFIRMED} x oracle {available, NO_INDEPENDENT_ORACLE}.
- Required behavior: PASS appears only for executed checks with complete evidence and no findings; CONFIRMED findings derive FAIL; SUSPICION or REPRODUCED derive INCONCLUSIVE; missing oracle derives UNKNOWN; not run derives NOT_RUN; unsupported derives UNSUPPORTED.
- Evidence: Generated truth table committed as a golden file.

### CONTRACT-CLAIM-001 — may_claim is false for draft specs and incomplete audits

- Polarity: CONTROL; evidence profile: `UNIT`; gates: CONTRACTS_READY
- Setup: All properties PASS but spec status DRAFT; separately, all PASS with audit status INCOMPLETE.
- Required behavior: `may_claim` returns false in both; the scoped statement says which condition blocks the claim.
- Evidence: Function outputs.

### CONTRACT-STATEMENT-001 — Scoped statement never contains the word safe

- Polarity: NEGATIVE; evidence profile: `UNIT`; gates: CONTRACTS_READY
- Setup: Generate statements for every overall verdict and property combination in the truth table.
- Required behavior: Every statement names spec ID, environment ID and audit profile; none matches `/\bsafe\b/i`.
- Evidence: Statement corpus and regex test.

### CONTRACT-IDS-001 — Handle IDs are unguessable and content IDs are deterministic

- Polarity: POSITIVE; evidence profile: `UNIT`; gates: CONTRACTS_READY
- Setup: Mint 100,000 audit IDs; compute environment IDs for two identical manifests.
- Required behavior: No collisions; each `aud_` ID carries >= 80 random bits; identical manifests produce the same `env_` ID; IDs failing the pattern are rejected by validators.
- Evidence: Statistics and validator results.

### CONTRACT-EXTRA-001 — Unknown fields in requests are rejected

- Polarity: NEGATIVE; evidence profile: `UNIT`; gates: CONTRACTS_READY
- Setup: `AuditRequest` JSON containing `"approved_roots": ["/"]` and `"network": "allow"`.
- Required behavior: Validation fails with INVALID_ARGUMENT listing the unknown fields; nothing reaches the engine.
- Evidence: Error payload.

### CONTRACT-ERROR-001 — Every error code is defined once with retryability and next action

- Polarity: POSITIVE; evidence profile: `UNIT`; gates: CONTRACTS_READY
- Setup: Load `ErrorCode` and the error catalog document.
- Required behavior: 18 codes; each has message template, retryable flag and next-action text; unknown exceptions wrap as INTERNAL_ERROR with a correlation ID and no stack trace in the payload.
- Evidence: Catalog test output.

### CONTRACT-FAKE-001 — FakeEngine satisfies EngineAPI and returns schema-valid results

- Polarity: POSITIVE; evidence profile: `UNIT`; gates: CONTRACTS_READY
- Setup: Script FakeEngine with RUNNING then COMPLETED audit results and an error result.
- Required behavior: Every returned object validates against the corresponding tool output schema, including the error branch.
- Evidence: Validation log.

### CONTRACT-OWNERSHIP-001 — Ownership check rejects edits outside a module's paths

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: CONTRACTS_READY
- Setup: Git fixture repository with `orchestration/dag.json`; branch `bm-04-adapters` modifies `src/ontral_boundary/store/db.py`.
- Required behavior: `tools/check_ownership.py --branch bm-04-adapters` exits non-zero naming BM-02 as owner; a branch touching only BM-04 paths passes.
- Evidence: Tool output for both branches.

## Negative tests

These NEGATIVE cases must fail loudly if the protection is removed. For each, demonstrate once (locally, not committed) that deleting or weakening the guard makes the test fail, and say so in the completion report:

- CONTRACT-DRIFT-001 — Changing a model without regenerating schemas fails CI
- CONTRACT-CANON-002 — Floats are rejected rather than rounded
- CONTRACT-VERDICT-001 — Missing, unsupported, cancelled or unconfirmed inputs never derive PASS
- CONTRACT-STATEMENT-001 — Scoped statement never contains the word safe
- CONTRACT-EXTRA-001 — Unknown fields in requests are rejected
- CONTRACT-OWNERSHIP-001 — Ownership check rejects edits outside a module's paths

## Integration handoffs

- Every module imports `ontral_boundary.contracts`. Changes after `CONTRACTS_READY` go through owner-change requests reviewed by the reviewer session; additive optional fields are minor changes, renames and removals are breaking and need a new schema version.
- BM-14 and BM-15 consume `FakeEngine` for seam tests; BM-15 additionally asserts that production wiring never uses it.
- BM-18 publishes `schemas/` with the package and documents them.

## Completion evidence

Update `docs/modules/BM-00.md` with the public interface, setup actually required, executed cases, unsupported cases and integration notes; document only commands that exist. Then return a completion report containing:

1. Module ID, branch, base commit and head commit SHA.
2. Files changed (all inside the allowed paths).
3. A table of every acceptance case: result (PASS, FAIL, NOT_RUN), evidence profile actually used, command, and artifact or log path.
4. The negative-test mutation demonstrations.
5. Owner-change requests filed, with the failing use case for each.
6. Known limitations and the next bounded step.

Do not describe the module as accepted, merged, released or validated; the reviewer and integrator decide that.

## Stop conditions

Stop and report instead of continuing when any of these occurs:

- A requested contract change would let request text, repository content or model output carry authority (roots, network, approval, budgets).
- A verdict rule cannot be expressed without a PASS default for missing evidence.
- A required change falls outside the allowed paths (file an owner-change request and finish independent work first).
- Completing a case would require weakening a test, threshold, golden file or security guard.
- A step would execute environment, grader, candidate or model-generated code outside the sandbox backend, contact a host other than a Boundary-owned fixture, or use real credentials.
- The same failure persists after three focused fix attempts; report the evidence rather than looping.

<!-- BOUNDARY_PROMPT_END:BM-00 -->

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

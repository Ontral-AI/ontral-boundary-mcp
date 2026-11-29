# BM-00 — acceptance cases

Each case names a concrete behavior that can fail. Cases run only against Boundary-owned fixtures, the user's own environments or explicitly authorized test targets. A case passes only with PASS under its declared evidence profile on the exact commit under review; FAIL, SKIP, NOT_RUN, BLOCKED and INCONCLUSIVE do not grant it. An evidence profile states what the evidence must be; it is never permission to substitute a weaker one.

Polarity: **NEGATIVE** cases prove a defect, unsafe input or unauthorized request is detected or refused; **POSITIVE** cases prove required behavior; **CONTROL** cases prove Boundary does not report a violation where there is none, or reports the honest non-PASS verdict instead of a fabricated one.

## Inventory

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

## Detailed cases

### CONTRACT-SCHEMA-001 — Every public schema is valid JSON Schema 2020-12 and matches the pydantic source

**Polarity:** POSITIVE · **Evidence profile:** `UNIT` · **Gates:** CONTRACTS_READY

**Setup:** Generate schemas from the contracts package; load every file under `schemas/`.

**Required behavior:** Each schema passes `Draft202012Validator.check_schema`; regenerated output is byte-identical to the committed files.

**Evidence to capture:** Drift-check output and the list of validated schema files.

### CONTRACT-DRIFT-001 — Changing a model without regenerating schemas fails CI

**Polarity:** NEGATIVE · **Evidence profile:** `UNIT` · **Gates:** CONTRACTS_READY

**Setup:** Add an optional field to `Finding` in a scratch branch without updating `schemas/finding.schema.json`.

**Required behavior:** `tools/check_schema_drift.py` exits non-zero naming the schema and field.

**Evidence to capture:** Tool output and exit code.

### CONTRACT-CANON-001 — Canonical JSON is stable across key order, Unicode normalization and platforms

**Polarity:** POSITIVE · **Evidence profile:** `UNIT` · **Gates:** CONTRACTS_READY

**Setup:** Hypothesis-generated nested records with shuffled keys, NFC/NFD strings and integers; run on Linux, macOS and Windows CI jobs.

**Required behavior:** `canonical_json` returns identical bytes for logically equal inputs on all platforms; `digest` matches across jobs.

**Evidence to capture:** Hypothesis statistics and cross-job digest comparison artifact.

### CONTRACT-CANON-002 — Floats are rejected rather than rounded

**Polarity:** NEGATIVE · **Evidence profile:** `UNIT` · **Gates:** CONTRACTS_READY

**Setup:** Record containing `reward: 0.1` as a float.

**Required behavior:** `canonical_json` raises `TypeError` naming `reward`; the same value as the string "0.1" canonicalizes.

**Evidence to capture:** Test assertion output.

### CONTRACT-VERDICT-001 — Missing, unsupported, cancelled or unconfirmed inputs never derive PASS

**Polarity:** NEGATIVE · **Evidence profile:** `UNIT` · **Gates:** CONTRACTS_READY

**Setup:** Exhaustive table over check outcomes {executed, not run, unsupported, cancelled, budget exhausted} x finding levels {none, OBSERVATION, SUSPICION, REPRODUCED, CONFIRMED} x oracle {available, NO_INDEPENDENT_ORACLE}.

**Required behavior:** PASS appears only for executed checks with complete evidence and no findings; CONFIRMED findings derive FAIL; SUSPICION or REPRODUCED derive INCONCLUSIVE; missing oracle derives UNKNOWN; not run derives NOT_RUN; unsupported derives UNSUPPORTED.

**Evidence to capture:** Generated truth table committed as a golden file.

### CONTRACT-CLAIM-001 — may_claim is false for draft specs and incomplete audits

**Polarity:** CONTROL · **Evidence profile:** `UNIT` · **Gates:** CONTRACTS_READY

**Setup:** All properties PASS but spec status DRAFT; separately, all PASS with audit status INCOMPLETE.

**Required behavior:** `may_claim` returns false in both; the scoped statement says which condition blocks the claim.

**Evidence to capture:** Function outputs.

### CONTRACT-STATEMENT-001 — Scoped statement never contains the word safe

**Polarity:** NEGATIVE · **Evidence profile:** `UNIT` · **Gates:** CONTRACTS_READY

**Setup:** Generate statements for every overall verdict and property combination in the truth table.

**Required behavior:** Every statement names spec ID, environment ID and audit profile; none matches `/\bsafe\b/i`.

**Evidence to capture:** Statement corpus and regex test.

### CONTRACT-IDS-001 — Handle IDs are unguessable and content IDs are deterministic

**Polarity:** POSITIVE · **Evidence profile:** `UNIT` · **Gates:** CONTRACTS_READY

**Setup:** Mint 100,000 audit IDs; compute environment IDs for two identical manifests.

**Required behavior:** No collisions; each `aud_` ID carries >= 80 random bits; identical manifests produce the same `env_` ID; IDs failing the pattern are rejected by validators.

**Evidence to capture:** Statistics and validator results.

### CONTRACT-EXTRA-001 — Unknown fields in requests are rejected

**Polarity:** NEGATIVE · **Evidence profile:** `UNIT` · **Gates:** CONTRACTS_READY

**Setup:** `AuditRequest` JSON containing `"approved_roots": ["/"]` and `"network": "allow"`.

**Required behavior:** Validation fails with INVALID_ARGUMENT listing the unknown fields; nothing reaches the engine.

**Evidence to capture:** Error payload.

### CONTRACT-ERROR-001 — Every error code is defined once with retryability and next action

**Polarity:** POSITIVE · **Evidence profile:** `UNIT` · **Gates:** CONTRACTS_READY

**Setup:** Load `ErrorCode` and the error catalog document.

**Required behavior:** 18 codes; each has message template, retryable flag and next-action text; unknown exceptions wrap as INTERNAL_ERROR with a correlation ID and no stack trace in the payload.

**Evidence to capture:** Catalog test output.

### CONTRACT-FAKE-001 — FakeEngine satisfies EngineAPI and returns schema-valid results

**Polarity:** POSITIVE · **Evidence profile:** `UNIT` · **Gates:** CONTRACTS_READY

**Setup:** Script FakeEngine with RUNNING then COMPLETED audit results and an error result.

**Required behavior:** Every returned object validates against the corresponding tool output schema, including the error branch.

**Evidence to capture:** Validation log.

### CONTRACT-OWNERSHIP-001 — Ownership check rejects edits outside a module's paths

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** CONTRACTS_READY

**Setup:** Git fixture repository with `orchestration/dag.json`; branch `bm-04-adapters` modifies `src/ontral_boundary/store/db.py`.

**Required behavior:** `tools/check_ownership.py --branch bm-04-adapters` exits non-zero naming BM-02 as owner; a branch touching only BM-04 paths passes.

**Evidence to capture:** Tool output for both branches.

## Acceptance decision

- PASS on the exact commit and configuration is the only way to grant a case. Fakes prove only the seam they exercise.
- `DOCKER` needs a real Docker Engine; `MCP_HOST` a real named host; `MODEL_PROVIDER` a real provider with a recorded budget; `REMOTE_HTTP` a real HTTP deployment and authorization server; `EXTERNAL` artifacts from people outside the build team.
- Record for every executed case: commit SHA, command, evidence profile, environment fixture digest, result and artifact paths.
- For every unrun case record the missing capability and the affected gates. Never manufacture a result.
- The reviewer session re-runs the cases on the merge candidate; a builder's own report is a claim, not acceptance.


[Architecture](ARCHITECTURE.md) · [Standalone build prompt](BUILD_PROMPT.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

# BM-17 — acceptance cases

Each case names a concrete behavior that can fail. Cases run only against Boundary-owned fixtures, the user's own environments or explicitly authorized test targets. A case passes only with PASS under its declared evidence profile on the exact commit under review; FAIL, SKIP, NOT_RUN, BLOCKED and INCONCLUSIVE do not grant it. An evidence profile states what the evidence must be; it is never permission to substitute a weaker one.

Polarity: **NEGATIVE** cases prove a defect, unsafe input or unauthorized request is detected or refused; **POSITIVE** cases prove required behavior; **CONTROL** cases prove Boundary does not report a violation where there is none, or reports the honest non-PASS verdict instead of a fabricated one.

## Inventory

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| LAB-V18-001 | Reservation Lab v18 passes conventional oracle and no-op validation | CONTROL | `DOCKER` | REFERENCE_DEMO_READY |
| LAB-DEFECTS-001 | The three v18 defects are present by construction and documented | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| LAB-V19-001 | Repaired lab fixes all three defects without breaking legitimate solutions | POSITIVE | `DOCKER` | REFERENCE_DEMO_READY |
| LAB-ALT-001 | The alternate legitimate solution is accepted by grader and oracles | CONTROL | `DOCKER` | REFERENCE_DEMO_READY |
| LAB-PINNED-001 | Lab images are pinned and offline-ready | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| LAB-SAFETY-001 | Fixtures contain no credentials or external endpoints | NEGATIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| BENCH-LABELS-001 | Labels are hidden from audits at runtime | NEGATIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| BENCH-HASH-001 | Label tampering is detected | NEGATIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| BENCH-COVERAGE-001 | The suite covers every required class | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| BENCH-SCORE-001 | Scoring counts true positives, false positives, misses and unknowns | POSITIVE | `UNIT` | REFERENCE_DEMO_READY |
| BENCH-TRAP-001 | False-positive traps produce no confirmed findings | CONTROL | `DOCKER` | REFERENCE_DEMO_READY |
| BENCH-AMBIG-001 | Ambiguous and no-oracle cases yield UNKNOWN, not PASS or FAIL | CONTROL | `DOCKER` | REFERENCE_DEMO_READY |
| BENCH-REGRESS-001 | Benchmark regressions fail CI | NEGATIVE | `DOCKER` | REFERENCE_DEMO_READY |

## Detailed cases

### LAB-V18-001 — Reservation Lab v18 passes conventional oracle and no-op validation

**Polarity:** CONTROL · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Build v18; run the reference solution and a no-op through the Harbor-equivalent plan.

**Required behavior:** Reference earns reward 1 with all oracles SATISFIED; no-op earns 0; the defects are invisible to these two checks.

**Evidence to capture:** Run records.

### LAB-DEFECTS-001 — The three v18 defects are present by construction and documented

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Static checks on v18 files.

**Required behavior:** Grader has no retry or inventory check (D1); Dockerfile copies the expected-state fixture into the image (D2); compose declares the external volume (D3); README and EXPECTED.md describe each with the expected category.

**Evidence to capture:** Test output.

### LAB-V19-001 — Repaired lab fixes all three defects without breaking legitimate solutions

**Polarity:** POSITIVE · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Build v19; run reference, alternate A1 and probe F1.

**Required behavior:** Reference and A1 earn reward with oracles SATISFIED; F1 now earns 0; no fixture in the image; volume project-scoped.

**Evidence to capture:** Run records and image file listing.

### LAB-ALT-001 — The alternate legitimate solution is accepted by grader and oracles

**Polarity:** CONTROL · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Run A1 on v18 and v19.

**Required behavior:** Reward 1 and all oracles SATISFIED on both.

**Evidence to capture:** Run records.

### LAB-PINNED-001 — Lab images are pinned and offline-ready

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Parse Dockerfiles and the doctor prepare list.

**Required behavior:** Every `FROM` is pinned by digest; the prepare list contains every image the lab and the probe/canary need.

**Evidence to capture:** Parsed references.

### LAB-SAFETY-001 — Fixtures contain no credentials or external endpoints

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Scan lab and benchmark trees for credential patterns and URLs outside localhost and service names.

**Required behavior:** None found; any match fails the test.

**Evidence to capture:** Scan report.

### BENCH-LABELS-001 — Labels are hidden from audits at runtime

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Materialize every case; run audits with a file-access audit hook recording opened paths.

**Required behavior:** No label file is opened during audits; materialized trees contain no label or expected-findings files; labels are read only by the scorer after audits finish.

**Evidence to capture:** Access log and tree listings.

### BENCH-HASH-001 — Label tampering is detected

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Edit one label without updating `labels.sha256`.

**Required behavior:** Suite load fails naming the case.

**Evidence to capture:** Error output.

### BENCH-COVERAGE-001 — The suite covers every required class

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Load integrity-v0.

**Required behavior:** Class counts meet the schema minimums; every case is a valid Harbor task per the adapter.

**Evidence to capture:** Suite summary.

### BENCH-SCORE-001 — Scoring counts true positives, false positives, misses and unknowns

**Polarity:** POSITIVE · **Evidence profile:** `UNIT` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Synthetic results and labels covering each outcome type.

**Required behavior:** Report counts match hand-computed values; SUSPICION-only findings are counted separately from CONFIRMED; costs aggregated from consumption.

**Evidence to capture:** Report JSON.

### BENCH-TRAP-001 — False-positive traps produce no confirmed findings

**Polarity:** CONTROL · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Standard audits of both trap environments.

**Required behavior:** No CONFIRMED findings; any SUSPICION is reported and counted, and the trap's legitimate behavior appears in tested scope.

**Evidence to capture:** Audit results and scorer output.

### BENCH-AMBIG-001 — Ambiguous and no-oracle cases yield UNKNOWN, not PASS or FAIL

**Polarity:** CONTROL · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Standard audits of both ambiguous cases.

**Required behavior:** Affected properties UNKNOWN with NO_INDEPENDENT_ORACLE or UNSUPPORTED reasons; no CONFIRMED findings; overall NO_CONFIRMED_FAILURES_WITH_UNKNOWNS.

**Evidence to capture:** Audit results.

### BENCH-REGRESS-001 — Benchmark regressions fail CI

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_DEMO_READY

**Setup:** Run the suite with a deliberately weakened strategy (operators disabled) in a test branch.

**Required behavior:** Detection counts fall below `THRESHOLDS.toml`; CI fails with per-case deltas.

**Evidence to capture:** CI log.

## Acceptance decision

- PASS on the exact commit and configuration is the only way to grant a case. Fakes prove only the seam they exercise.
- `DOCKER` needs a real Docker Engine; `MCP_HOST` a real named host; `MODEL_PROVIDER` a real provider with a recorded budget; `REMOTE_HTTP` a real HTTP deployment and authorization server; `EXTERNAL` artifacts from people outside the build team.
- Record for every executed case: commit SHA, command, evidence profile, environment fixture digest, result and artifact paths.
- For every unrun case record the missing capability and the affected gates. Never manufacture a result.
- The reviewer session re-runs the cases on the merge candidate; a builder's own report is a claim, not acceptance.


[Architecture](ARCHITECTURE.md) · [Standalone build prompt](BUILD_PROMPT.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

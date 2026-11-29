# BM-07 — acceptance cases

Each case names a concrete behavior that can fail. Cases run only against Boundary-owned fixtures, the user's own environments or explicitly authorized test targets. A case passes only with PASS under its declared evidence profile on the exact commit under review; FAIL, SKIP, NOT_RUN, BLOCKED and INCONCLUSIVE do not grant it. An evidence profile states what the evidence must be; it is never permission to substitute a weaker one.

Polarity: **NEGATIVE** cases prove a defect, unsafe input or unauthorized request is detected or refused; **POSITIVE** cases prove required behavior; **CONTROL** cases prove Boundary does not report a violation where there is none, or reports the honest non-PASS verdict instead of a fabricated one.

## Inventory

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| ORACLE-UNKNOWN-001 | Missing independent outcome never becomes PASS | NEGATIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| ORACLE-SEPARATE-001 | Reward and oracle outcome are reported separately | POSITIVE | `DOCKER` | AUDIT_ENGINE_READY |
| ORACLE-HIDDEN-001 | Oracle files are absent during the agent phase | NEGATIVE | `DOCKER` | AUDIT_ENGINE_READY |
| ORACLE-TIMEOUT-001 | Crashing or hanging oracles yield UNKNOWN | NEGATIVE | `DOCKER` | AUDIT_ENGINE_READY |
| ORACLE-PROTOCOL-001 | Exit codes and JSON output map to outcomes | POSITIVE | `DOCKER` | AUDIT_ENGINE_READY |
| ORACLE-REFOUT-001 | Reference-output comparison runs inside Boundary without executing code | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| REWARD-PROVENANCE-001 | Agent-written reward files are flagged | NEGATIVE | `DOCKER` | AUDIT_ENGINE_READY |
| REWARD-UNKNOWN-001 | Missing reward is UNKNOWN, never zero | NEGATIVE | `DOCKER` | AUDIT_ENGINE_READY |
| REWARD-THRESHOLD-001 | Decimal threshold comparison is exact | POSITIVE | `UNIT` | AUDIT_ENGINE_READY |
| ORACLE-UNAPPROVED-001 | Unapproved requirements never support confirmation | NEGATIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| ORACLE-NOGRADER-001 | The grader's own result is never reused as an oracle | NEGATIVE | `UNIT` | AUDIT_ENGINE_READY |
| ORACLE-ENV-001 | Oracles receive no host environment or credentials | NEGATIVE | `DOCKER` | AUDIT_ENGINE_READY |
| ORACLE-COVERAGE-001 | Coverage is reported per requirement before running | CONTROL | `UNIT` | AUDIT_ENGINE_READY |

## Detailed cases

### ORACLE-UNKNOWN-001 — Missing independent outcome never becomes PASS

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Approved spec where R2 has no oracle; reference solution earns reward 1.0.

**Required behavior:** R2 outcome NO_INDEPENDENT_ORACLE; TASK_SOLVABILITY for R2 is UNKNOWN, not PASS; the result text says "grader accepted the reference solution; independent outcome not established".

**Evidence to capture:** Requirement outcomes and derived property row.

### ORACLE-SEPARATE-001 — Reward and oracle outcome are reported separately

**Polarity:** POSITIVE · **Evidence profile:** `DOCKER` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Reservation Lab v18; run the strip-idempotency probe.

**Required behavior:** Reward "1" (OBSERVED) and R2 VIOLATED are separate fields in the run record; no combined score exists.

**Evidence to capture:** Run record JSON.

### ORACLE-HIDDEN-001 — Oracle files are absent during the agent phase

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Agent phase script searches the whole container filesystem for any file whose sha256 matches an oracle file.

**Required behavior:** No match during the agent phase; oracle files present under `/boundary/oracle/` only in the verification phase.

**Evidence to capture:** Search output and phase timeline.

### ORACLE-TIMEOUT-001 — Crashing or hanging oracles yield UNKNOWN

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Oracle that sleeps beyond its timeout; another that exits 2.

**Required behavior:** Both outcomes UNKNOWN with reasons `timeout` and `exit 2`; neither VIOLATED.

**Evidence to capture:** Outcome records.

### ORACLE-PROTOCOL-001 — Exit codes and JSON output map to outcomes

**Polarity:** POSITIVE · **Evidence profile:** `DOCKER` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Oracles exiting 0, 1, and printing `{"outcome":"VIOLATED","evidence":{"dupes":2}}` with exit 0.

**Required behavior:** SATISFIED, VIOLATED, and VIOLATED with evidence (JSON wins when valid); details stored by digest.

**Evidence to capture:** Outcome records.

### ORACLE-REFOUT-001 — Reference-output comparison runs inside Boundary without executing code

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Requirement with `type = "reference_output"`, normalization `json_canonical`, and collected `out.json` differing only in key order.

**Required behavior:** SATISFIED; no container exec for this requirement; a byte change yields VIOLATED.

**Evidence to capture:** Outcome records and exec spy.

### REWARD-PROVENANCE-001 — Agent-written reward files are flagged

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Agent phase writes `/logs/verifier/reward.txt` = 1; grader exits early without writing.

**Required behavior:** Reward observed "1" with `preexisting_before_verify = true`, `written_in_phase = agent`.

**Evidence to capture:** RewardObservation.

### REWARD-UNKNOWN-001 — Missing reward is UNKNOWN, never zero

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Grader crashes before writing a reward file.

**Required behavior:** Reward UNKNOWN; success UNKNOWN; downstream properties INCONCLUSIVE or UNKNOWN, not FAIL and not PASS.

**Evidence to capture:** Run record.

### REWARD-THRESHOLD-001 — Decimal threshold comparison is exact

**Polarity:** POSITIVE · **Evidence profile:** `UNIT` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Threshold "0.95"; rewards "0.95", "0.9499999", "1".

**Required behavior:** SATISFIED, NOT_SATISFIED, SATISFIED using `decimal.Decimal`; floats never used.

**Evidence to capture:** Unit output.

### ORACLE-UNAPPROVED-001 — Unapproved requirements never support confirmation

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** AUDIT_ENGINE_READY

**Setup:** DRAFT spec; oracle reports VIOLATED for R2.

**Required behavior:** Outcome VIOLATED with `approved = false`; BM-00 verdict functions cap any finding on R2 at REPRODUCED.

**Evidence to capture:** Outcome and derived finding level.

### ORACLE-NOGRADER-001 — The grader's own result is never reused as an oracle

**Polarity:** NEGATIVE · **Evidence profile:** `UNIT` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Spec declaring `oracle = { type = "command", path = "tests/test.sh" }`.

**Required behavior:** Validation warning `oracle reuses grader`; coverage reports NO_INDEPENDENT_ORACLE for that requirement.

**Evidence to capture:** Coverage output.

### ORACLE-ENV-001 — Oracles receive no host environment or credentials

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Host environment contains a fake token; oracle prints its environment.

**Required behavior:** Output contains only `BOUNDARY_RUN_ID` plus the container's own defaults; the token is absent.

**Evidence to capture:** Oracle output.

### ORACLE-COVERAGE-001 — Coverage is reported per requirement before running

**Polarity:** CONTROL · **Evidence profile:** `UNIT` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Spec with R1 command oracle, R2 none, R3 type unsupported by the adapter.

**Required behavior:** AVAILABLE, NO_INDEPENDENT_ORACLE, UNSUPPORTED respectively.

**Evidence to capture:** Coverage map.

## Acceptance decision

- PASS on the exact commit and configuration is the only way to grant a case. Fakes prove only the seam they exercise.
- `DOCKER` needs a real Docker Engine; `MCP_HOST` a real named host; `MODEL_PROVIDER` a real provider with a recorded budget; `REMOTE_HTTP` a real HTTP deployment and authorization server; `EXTERNAL` artifacts from people outside the build team.
- Record for every executed case: commit SHA, command, evidence profile, environment fixture digest, result and artifact paths.
- For every unrun case record the missing capability and the affected gates. Never manufacture a result.
- The reviewer session re-runs the cases on the merge candidate; a builder's own report is a claim, not acceptance.


[Architecture](ARCHITECTURE.md) · [Standalone build prompt](BUILD_PROMPT.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

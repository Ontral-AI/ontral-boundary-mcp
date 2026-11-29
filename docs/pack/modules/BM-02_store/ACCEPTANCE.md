# BM-02 — acceptance cases

Each case names a concrete behavior that can fail. Cases run only against Boundary-owned fixtures, the user's own environments or explicitly authorized test targets. A case passes only with PASS under its declared evidence profile on the exact commit under review; FAIL, SKIP, NOT_RUN, BLOCKED and INCONCLUSIVE do not grant it. An evidence profile states what the evidence must be; it is never permission to substitute a weaker one.

Polarity: **NEGATIVE** cases prove a defect, unsafe input or unauthorized request is detected or refused; **POSITIVE** cases prove required behavior; **CONTROL** cases prove Boundary does not report a violation where there is none, or reports the honest non-PASS verdict instead of a fabricated one.

## Inventory

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| STORE-TAMPER-001 | Edited audit records are detected | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| STORE-PLANT-001 | Records planted in a repository's .boundary directory are inert | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| STORE-KEY-001 | The MAC key lives outside roots with user-only permissions | POSITIVE | `FIXTURE` | CORE_ENGINE_READY |
| STORE-CAS-001 | Corrupted content-addressed objects are rejected | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| STORE-CONCUR-001 | CLI and server processes share one state directory safely | POSITIVE | `FIXTURE` | CORE_ENGINE_READY |
| STORE-CRASH-001 | Crash mid-audit yields INCOMPLETE, never COMPLETED | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| ID-ENV-001 | Identical trees share an environment ID and any byte change alters it | POSITIVE | `FIXTURE` | CORE_ENGINE_READY |
| ID-CACHE-001 | Stat cache never decides evidence identity | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| ID-EXCLUDE-001 | Repository cannot exclude files from identity | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| IDEM-001 | Idempotency keys return the existing audit and reject conflicting reuse | POSITIVE | `UNIT` | CORE_ENGINE_READY |
| HANDLE-BIND-001 | Handles bound to one principal are invisible to another | NEGATIVE | `UNIT` | CORE_ENGINE_READY |
| RETENTION-001 | Garbage collection never deletes referenced evidence | CONTROL | `FIXTURE` | CORE_ENGINE_READY |

## Detailed cases

### STORE-TAMPER-001 — Edited audit records are detected

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** CORE_ENGINE_READY

**Setup:** Complete an audit record; edit its JSON in SQLite to change a property from FAIL to PASS.

**Required behavior:** Reading the audit raises STORE_INTEGRITY_ERROR; `doctor` lists the record; MCP surfaces never show the edited value.

**Evidence to capture:** Error payload and doctor output.

### STORE-PLANT-001 — Records planted in a repository's .boundary directory are inert

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** CORE_ENGINE_READY

**Setup:** Copy a `.boundary/` directory produced under a different user key into a fresh environment repository.

**Required behavior:** Every planted record fails MAC verification; `boundary_get` on a planted ID returns STORE_INTEGRITY_ERROR; no planted evidence is used by diff or evidence building.

**Evidence to capture:** Verification log.

### STORE-KEY-001 — The MAC key lives outside roots with user-only permissions

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** CORE_ENGINE_READY

**Setup:** First run on Linux, macOS and Windows CI.

**Required behavior:** Key created under the platform user config directory, mode 0600 or user-only ACL; key path is not under any approved root or state directory; key bytes never appear in logs.

**Evidence to capture:** Permission listing and log grep.

### STORE-CAS-001 — Corrupted content-addressed objects are rejected

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** CORE_ENGINE_READY

**Setup:** Flip one byte of a stored artifact object.

**Required behavior:** `cas.open` raises STORE_INTEGRITY_ERROR naming the digest; evidence verification reports the artifact as failed.

**Evidence to capture:** Error and verification output.

### STORE-CONCUR-001 — CLI and server processes share one state directory safely

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** CORE_ENGINE_READY

**Setup:** Two processes start 20 audits each against a fake engine writer concurrently.

**Required behavior:** All 40 audits persist with valid MACs; no `database is locked` error escapes; IDs unique.

**Evidence to capture:** Record counts and error log.

### STORE-CRASH-001 — Crash mid-audit yields INCOMPLETE, never COMPLETED

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** CORE_ENGINE_READY

**Setup:** Kill the owning process with SIGKILL while an audit is RUNNING.

**Required behavior:** Next startup sweep marks the audit INCOMPLETE with reason OWNER_EXITED and lists residual snapshot paths; status tools report INCOMPLETE.

**Evidence to capture:** Sweep report and audit record.

### ID-ENV-001 — Identical trees share an environment ID and any byte change alters it

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** CORE_ENGINE_READY

**Setup:** Two copies of a Harbor fixture; then change one byte in `tests/test.sh`.

**Required behavior:** Copies share `environment_id`; the change alters the ID and only the GRADER/TESTS component digests.

**Evidence to capture:** Identity records for the three trees.

### ID-CACHE-001 — Stat cache never decides evidence identity

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** CORE_ENGINE_READY

**Setup:** Modify a file and restore its mtime and size with `os.utime` so the stat cache would miss the change.

**Required behavior:** `hash_tree` with cache may report the stale digest, but `verify_tree` detects the change and audit start fails with CONFLICT.

**Evidence to capture:** Both digests and the CONFLICT error.

### ID-EXCLUDE-001 — Repository cannot exclude files from identity

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** CORE_ENGINE_READY

**Setup:** Environment contains `.boundaryignore` listing `tests/` and `solution/`.

**Required behavior:** The file is ignored for exclusion purposes (it is hashed as an ordinary file); tests and solution remain in identity; a warning names the ignored file.

**Evidence to capture:** Identity record and warning.

### IDEM-001 — Idempotency keys return the existing audit and reject conflicting reuse

**Polarity:** POSITIVE · **Evidence profile:** `UNIT` · **Gates:** CORE_ENGINE_READY

**Setup:** Reserve key K with request digest D1 twice, then with D2.

**Required behavior:** Second call returns the same audit ID; third raises CONFLICT.

**Evidence to capture:** Return values.

### HANDLE-BIND-001 — Handles bound to one principal are invisible to another

**Polarity:** NEGATIVE · **Evidence profile:** `UNIT` · **Gates:** CORE_ENGINE_READY

**Setup:** Audit created by principal A; principal B requests it.

**Required behavior:** B receives NOT_FOUND, identical in shape to a nonexistent ID; A succeeds.

**Evidence to capture:** Responses for A, B and a random ID.

### RETENTION-001 — Garbage collection never deletes referenced evidence

**Polarity:** CONTROL · **Evidence profile:** `FIXTURE` · **Gates:** CORE_ENGINE_READY

**Setup:** Store with expired logs, an evidence packet referencing artifacts, and unreferenced run artifacts older than the retention window.

**Required behavior:** `gc` deletes expired logs and unreferenced artifacts only; the packet still verifies afterwards.

**Evidence to capture:** gc report and a subsequent verification.

## Acceptance decision

- PASS on the exact commit and configuration is the only way to grant a case. Fakes prove only the seam they exercise.
- `DOCKER` needs a real Docker Engine; `MCP_HOST` a real named host; `MODEL_PROVIDER` a real provider with a recorded budget; `REMOTE_HTTP` a real HTTP deployment and authorization server; `EXTERNAL` artifacts from people outside the build team.
- Record for every executed case: commit SHA, command, evidence profile, environment fixture digest, result and artifact paths.
- For every unrun case record the missing capability and the affected gates. Never manufacture a result.
- The reviewer session re-runs the cases on the merge candidate; a builder's own report is a claim, not acceptance.


[Architecture](ARCHITECTURE.md) · [Standalone build prompt](BUILD_PROMPT.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

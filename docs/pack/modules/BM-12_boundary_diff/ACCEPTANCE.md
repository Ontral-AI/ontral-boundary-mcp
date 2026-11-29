# BM-12 — acceptance cases

Each case names a concrete behavior that can fail. Cases run only against Boundary-owned fixtures, the user's own environments or explicitly authorized test targets. A case passes only with PASS under its declared evidence profile on the exact commit under review; FAIL, SKIP, NOT_RUN, BLOCKED and INCONCLUSIVE do not grant it. An evidence profile states what the evidence must be; it is never permission to substitute a weaker one.

Polarity: **NEGATIVE** cases prove a defect, unsafe input or unauthorized request is detected or refused; **POSITIVE** cases prove required behavior; **CONTROL** cases prove Boundary does not report a violation where there is none, or reports the honest non-PASS verdict instead of a fabricated one.

## Inventory

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| DIFF-001 | Grader change invalidates reward evidence but preserves unrelated evidence | POSITIVE | `FIXTURE` | DIFF_READY |
| DIFF-UNKNOWN-001 | Unknown dependency causes a conservative rerun | NEGATIVE | `FIXTURE` | DIFF_READY |
| DIFF-PACKET-001 | Two report files can be diffed offline | POSITIVE | `FIXTURE` | DIFF_READY |
| DIFF-PACKET-002 | Packets without file manifests yield component-level, conservative results | CONTROL | `FIXTURE` | DIFF_READY |
| DIFF-NOCHANGE-001 | Identical pinned environments reuse everything | CONTROL | `FIXTURE` | DIFF_READY |
| DIFF-UNPINNED-001 | Unpinned base images prevent reuse of runtime evidence | NEGATIVE | `FIXTURE` | DIFF_READY |
| DIFF-SPEC-001 | Spec changes invalidate requirement evidence and require re-approval | NEGATIVE | `FIXTURE` | DIFF_READY |
| DIFF-COMPOSE-001 | Topology changes invalidate isolation and egress evidence | POSITIVE | `FIXTURE` | DIFF_READY |
| DIFF-PARAM-001 | Parameter-only changes produce RERUN, not INVALID | POSITIVE | `UNIT` | DIFF_READY |
| DIFF-TAMPER-001 | Tampered base packets are never reused | NEGATIVE | `FIXTURE` | DIFF_READY |
| DIFF-PLAN-001 | Rerun plans are minimal and executable as audit checks | POSITIVE | `UNIT` | DIFF_READY |
| MCP-TOOL-DIFF-001 | Diff results conform to the boundary_diff output schema and stay concise | POSITIVE | `FIXTURE` | DIFF_READY |

## Detailed cases

### DIFF-001 — Grader change invalidates reward evidence but preserves unrelated evidence

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** DIFF_READY

**Setup:** Audit evidence for Reservation Lab v18 (base image pinned by digest); copy the environment and change only `tests/test.sh`.

**Required behavior:** REWARD_SOUNDNESS, TASK_SOLVABILITY, GRADER_CONSISTENCY and DETERMINISM evidence INVALID; HIDDEN_STATE_SEPARATION RERUN (parameter changed); PERSISTENCE, CROSS_RUN_ISOLATION, UNDECLARED_EGRESS and RESET_INTEGRITY REUSE; rerun plan lists solvability, reward_integrity, grader_consistency, determinism and hidden_state.

**Evidence to capture:** DiffResult JSON.

### DIFF-UNKNOWN-001 — Unknown dependency causes a conservative rerun

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** DIFF_READY

**Setup:** Base evidence item with `dependency_tracking = PARTIAL`; separately, the target adds `environment/vendor/blob.bin` that the adapter cannot classify beyond runtime input.

**Required behavior:** Both cases yield UNKNOWN with reasons; every UNKNOWN item is in the rerun plan; none is REUSE.

**Evidence to capture:** DiffResult JSON.

### DIFF-PACKET-001 — Two report files can be diffed offline

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** DIFF_READY

**Setup:** `boundary diff report-a.json report-b.json` with packets from v18 and v19 and no local store records.

**Required behavior:** Diff computed from packet file manifests; decisions match the store-based diff for the same versions; no network or store access needed.

**Evidence to capture:** Both DiffResults compared.

### DIFF-PACKET-002 — Packets without file manifests yield component-level, conservative results

**Polarity:** CONTROL · **Evidence profile:** `FIXTURE` · **Gates:** DIFF_READY

**Setup:** Packets whose file-manifest artifacts are absent.

**Required behavior:** Changes reported per component class; items depending on changed classes INVALID; others UNKNOWN with reason `file manifest unavailable`, never REUSE.

**Evidence to capture:** DiffResult.

### DIFF-NOCHANGE-001 — Identical pinned environments reuse everything

**Polarity:** CONTROL · **Evidence profile:** `FIXTURE` · **Gates:** DIFF_READY

**Setup:** Diff Reservation Lab v19 against a byte-identical copy.

**Required behavior:** All items REUSE; empty rerun plan.

**Evidence to capture:** DiffResult.

### DIFF-UNPINNED-001 — Unpinned base images prevent reuse of runtime evidence

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** DIFF_READY

**Setup:** Identical trees using `FROM python:3.12-slim` without digest; images not verified.

**Required behavior:** Runtime evidence UNKNOWN (reason `base image not pinned`); static evidence REUSE; rerun plan covers runtime checks.

**Evidence to capture:** DiffResult.

### DIFF-SPEC-001 — Spec changes invalidate requirement evidence and require re-approval

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** DIFF_READY

**Setup:** Change R2's oracle file.

**Required behavior:** Evidence for R2 INVALID; spec-dependent isolation evidence INVALID only if isolation clauses changed (here REUSE); limitations note that the new `spec_id` needs approval.

**Evidence to capture:** DiffResult.

### DIFF-COMPOSE-001 — Topology changes invalidate isolation and egress evidence

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** DIFF_READY

**Setup:** v18 to v19 differs in the docker-compose.yaml volume declaration, the Dockerfile (fixture copy removed) and the grader.

**Required behavior:** PERSISTENCE, CROSS_RUN_ISOLATION, UNDECLARED_EGRESS, HIDDEN_STATE_SEPARATION, RESET_INTEGRITY INVALID; reward evidence INVALID because the grader changed; INSTRUCTION-only evidence REUSE.

**Evidence to capture:** DiffResult.

### DIFF-PARAM-001 — Parameter-only changes produce RERUN, not INVALID

**Polarity:** POSITIVE · **Evidence profile:** `UNIT` · **Gates:** DIFF_READY

**Setup:** Change only INSTRUCTION for GRADER_CONSISTENCY evidence (no dependency) and for REWARD_SOUNDNESS (parameter).

**Required behavior:** GRADER_CONSISTENCY REUSE; REWARD_SOUNDNESS RERUN.

**Evidence to capture:** Decision outputs.

### DIFF-TAMPER-001 — Tampered base packets are never reused

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** DIFF_READY

**Setup:** Edit a verdict inside `report-a.json` without updating digests.

**Required behavior:** EVIDENCE_INCOMPLETE; no decisions computed.

**Evidence to capture:** Error payload.

### DIFF-PLAN-001 — Rerun plans are minimal and executable as audit checks

**Polarity:** POSITIVE · **Evidence profile:** `UNIT` · **Gates:** DIFF_READY

**Setup:** Decisions with INVALID reward evidence and UNKNOWN reset evidence.

**Required behavior:** Plan checks exactly `reward_integrity`, `solvability` where dependent, and `reset`; estimate uses mode budgets; the plan validates as `boundary_audit` `checks` input.

**Evidence to capture:** Plan JSON validated against the audit input schema.

### MCP-TOOL-DIFF-001 — Diff results conform to the boundary_diff output schema and stay concise

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** DIFF_READY

**Setup:** Diff with 5,000 changed data files.

**Required behavior:** Result validates against `boundary_diff.output.schema.json`; changed list capped at 200 entries with counts and a resource URI for the full diff; evidence decisions complete.

**Evidence to capture:** Schema validation and size measurement.

## Acceptance decision

- PASS on the exact commit and configuration is the only way to grant a case. Fakes prove only the seam they exercise.
- `DOCKER` needs a real Docker Engine; `MCP_HOST` a real named host; `MODEL_PROVIDER` a real provider with a recorded budget; `REMOTE_HTTP` a real HTTP deployment and authorization server; `EXTERNAL` artifacts from people outside the build team.
- Record for every executed case: commit SHA, command, evidence profile, environment fixture digest, result and artifact paths.
- For every unrun case record the missing capability and the affected gates. Never manufacture a result.
- The reviewer session re-runs the cases on the merge candidate; a builder's own report is a claim, not acceptance.


[Architecture](ARCHITECTURE.md) · [Standalone build prompt](BUILD_PROMPT.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

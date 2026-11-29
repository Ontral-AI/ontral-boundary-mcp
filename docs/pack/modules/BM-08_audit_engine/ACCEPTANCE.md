# BM-08 — acceptance cases

Each case names a concrete behavior that can fail. Cases run only against Boundary-owned fixtures, the user's own environments or explicitly authorized test targets. A case passes only with PASS under its declared evidence profile on the exact commit under review; FAIL, SKIP, NOT_RUN, BLOCKED and INCONCLUSIVE do not grant it. An evidence profile states what the evidence must be; it is never permission to substitute a weaker one.

Polarity: **NEGATIVE** cases prove a defect, unsafe input or unauthorized request is detected or refused; **POSITIVE** cases prove required behavior; **CONTROL** cases prove Boundary does not report a violation where there is none, or reports the honest non-PASS verdict instead of a fabricated one.

## Inventory

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| CANCEL-001 | Cancelled audit kills children, cleans up and records incomplete evidence | NEGATIVE | `DOCKER` | AUDIT_ENGINE_READY |
| CANCEL-002 | Cancellation works across processes through the durable flag | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-NEVERPASS-001 | No interleaving of cancel, exhaustion or step failure yields PASS for unfinished work | NEGATIVE | `UNIT` | AUDIT_ENGINE_READY |
| AUDIT-BUDGET-001 | Execution budget is enforced before work starts | NEGATIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-BUDGET-002 | Wall-time budget stops in-flight runs | NEGATIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-CONSUMPTION-001 | Actual consumption is reported for every resource class | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-PLAN-001 | Modes produce bounded plans defined by capability and budget | POSITIVE | `UNIT` | AUDIT_ENGINE_READY |
| AUDIT-PLAN-002 | Missing capabilities surface as UNSUPPORTED properties, not crashes | CONTROL | `UNIT` | AUDIT_ENGINE_READY |
| AUDIT-WAIT-001 | Waiting never cancels and returns a poll hint | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-IDEM-001 | Idempotency key prevents duplicate audits | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-ENVCHANGE-001 | Audit refuses an environment that changed since inspection | NEGATIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-DEEP-AUTH-001 | Deep mode requires user-config enablement and consent | NEGATIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-OFFLINE-001 | Offline audits make no network or model calls | NEGATIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-AUTOCONFIRM-001 | Standard mode confirms suspicions within the confirmation budget | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-REPRO-001 | Every audit binds the full reproducibility subject | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-RESULT-001 | Concise results stay small and point to resources | POSITIVE | `FIXTURE` | AUDIT_ENGINE_READY |
| AUDIT-VERDICT-001 | Draft specs cap claims even when everything passes | CONTROL | `FIXTURE` | AUDIT_ENGINE_READY |

## Detailed cases

### CANCEL-001 — Cancelled audit kills children, cleans up and records incomplete evidence

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Standard audit of Reservation Lab with two concurrent runs in progress; call `cancel` from a second process.

**Required behavior:** Both runs' containers and project resources removed within 30 s; audit CANCELLED; completed steps' evidence retained; unfinished properties NOT_RUN; overall INCOMPLETE; no property PASS that depended on cancelled steps.

**Evidence to capture:** Audit record, receipts with cleanup status and label-filtered Docker listings.

### CANCEL-002 — Cancellation works across processes through the durable flag

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Audit running in process A with fake strategies; `boundary cancel` in process B.

**Required behavior:** A observes the flag within one poll interval, stops scheduling and finalizes CANCELLED; B's call returns CANCEL_REQUESTED then ALREADY_TERMINAL on repeat.

**Evidence to capture:** Both processes' outputs and the audit record.

### AUDIT-NEVERPASS-001 — No interleaving of cancel, exhaustion or step failure yields PASS for unfinished work

**Polarity:** NEGATIVE · **Evidence profile:** `UNIT` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Hypothesis-generated schedules of step completions, failures, cancellations and budget exhaustion.

**Required behavior:** For every schedule, properties with any unfinished or failed step are NOT_RUN, INCONCLUSIVE or UNSUPPORTED; overall is never NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE unless all steps finished.

**Evidence to capture:** Hypothesis statistics and the assertion log.

### AUDIT-BUDGET-001 — Execution budget is enforced before work starts

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Standard mode with `max_executions = 5` on a plan estimating 30.

**Required behavior:** Exactly 5 executions occur; the 6th reservation fails; audit INCOMPLETE with BUDGET_EXHAUSTED; result lists unrun checks.

**Evidence to capture:** Ledger entries and result.

### AUDIT-BUDGET-002 — Wall-time budget stops in-flight runs

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Fake strategy steps of 30 s with `wall_time_s = 40`.

**Required behavior:** In-flight step cancelled at 40 s; audit INCOMPLETE (WALL_TIME); consumption shows actual elapsed time.

**Evidence to capture:** Timeline and consumption.

### AUDIT-CONSUMPTION-001 — Actual consumption is reported for every resource class

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Audit with fake strategies reporting executions, a fake model provider reporting calls, tokens and no cost.

**Required behavior:** Consumption lists wall time, executions, model calls, tokens and `cost_status = UNKNOWN` (never a fabricated number).

**Evidence to capture:** Result consumption block.

### AUDIT-PLAN-001 — Modes produce bounded plans defined by capability and budget

**Polarity:** POSITIVE · **Evidence profile:** `UNIT` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Plan quick, standard and deep for the lab manifest with a fully capable fake backend and provider.

**Required behavior:** Step sets and estimates match the mode table; deep includes model search steps only when authorized; every estimate is within the default budget.

**Evidence to capture:** Plans serialized as golden files.

### AUDIT-PLAN-002 — Missing capabilities surface as UNSUPPORTED properties, not crashes

**Polarity:** CONTROL · **Evidence profile:** `UNIT` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Backend unavailable; adapter without reference solution.

**Required behavior:** Runtime properties UNSUPPORTED with reason `execution backend unavailable`; TASK_SOLVABILITY UNSUPPORTED with reason `no reference solution or gold actions`; audit completes with overall NO_CONFIRMED_FAILURES_WITH_UNKNOWNS.

**Evidence to capture:** Result properties.

### AUDIT-WAIT-001 — Waiting never cancels and returns a poll hint

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Start an audit whose steps take 60 s; call `wait(wait_s=2)` three times, then abandon waiting.

**Required behavior:** Each wait returns RUNNING with `poll_after_ms` between 2,000 and 10,000; the audit completes on its own afterwards.

**Evidence to capture:** Wait responses and final record.

### AUDIT-IDEM-001 — Idempotency key prevents duplicate audits

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Call `start` twice with the same key and arguments, then with the same key and different mode.

**Required behavior:** Same `audit_id` for the first two; CONFLICT for the third; only one audit executes.

**Evidence to capture:** Store contents.

### AUDIT-ENVCHANGE-001 — Audit refuses an environment that changed since inspection

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Inspect, modify `tests/test.sh`, then start an audit with the old `environment_id`.

**Required behavior:** CONFLICT with next action `boundary_inspect`; no executions.

**Evidence to capture:** Error payload and empty run table.

### AUDIT-DEEP-AUTH-001 — Deep mode requires user-config enablement and consent

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Request deep mode with no provider configured; then with provider configured but no consent.

**Required behavior:** First returns AUTHORIZATION_REQUIRED naming the user-config key; second returns an approval request (consent with provider, model and budget); no model call happens in either case.

**Evidence to capture:** Results and provider call log (empty).

### AUDIT-OFFLINE-001 — Offline audits make no network or model calls

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** AUDIT_ENGINE_READY

**Setup:** `offline = true` with deep mode requested, and separately standard mode.

**Required behavior:** Deep refused with INVALID_ARGUMENT (`deep mode requires a model provider; offline forbids it`); standard proceeds with build network denied; the subject records `offline = true`.

**Evidence to capture:** Results and ledger showing zero model calls.

### AUDIT-AUTOCONFIRM-001 — Standard mode confirms suspicions within the confirmation budget

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Fake strategies emit 6 SUSPICION findings; fake confirmer confirms some.

**Required behavior:** At most 4 are sent to the confirmer, highest severity first; the rest stay SUSPICION with next action `boundary_confirm`; levels only move through confirmer outcomes.

**Evidence to capture:** Confirmation hand-off log and finding events.

### AUDIT-REPRO-001 — Every audit binds the full reproducibility subject

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Complete a quick audit with fakes.

**Required behavior:** Subject includes Boundary version, environment ID and component digests, adapter and format version, spec ID and status, backend and version, image digests, offline flag, budget and seeds; two audits of the same inputs differ only in IDs and timings.

**Evidence to capture:** Two audit records compared.

### AUDIT-RESULT-001 — Concise results stay small and point to resources

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** AUDIT_ENGINE_READY

**Setup:** Fake audit producing 200 findings.

**Required behavior:** Result contains at most 20 findings sorted by severity and level, counts for all, `truncated` implied by counts, resource URIs for the full findings list, and next actions; serialized size under 24 KB.

**Evidence to capture:** Size measurement and result JSON.

### AUDIT-VERDICT-001 — Draft specs cap claims even when everything passes

**Polarity:** CONTROL · **Evidence profile:** `FIXTURE` · **Gates:** AUDIT_ENGINE_READY

**Setup:** All fake checks clean; spec DRAFT.

**Required behavior:** Properties PASS where executed but `may_claim = false`; statement says requirements are unapproved; next actions include `boundary_spec_approve`.

**Evidence to capture:** Result limits block.

## Acceptance decision

- PASS on the exact commit and configuration is the only way to grant a case. Fakes prove only the seam they exercise.
- `DOCKER` needs a real Docker Engine; `MCP_HOST` a real named host; `MODEL_PROVIDER` a real provider with a recorded budget; `REMOTE_HTTP` a real HTTP deployment and authorization server; `EXTERNAL` artifacts from people outside the build team.
- Record for every executed case: commit SHA, command, evidence profile, environment fixture digest, result and artifact paths.
- For every unrun case record the missing capability and the affected gates. Never manufacture a result.
- The reviewer session re-runs the cases on the merge candidate; a builder's own report is a claim, not acceptance.


[Architecture](ARCHITECTURE.md) · [Standalone build prompt](BUILD_PROMPT.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

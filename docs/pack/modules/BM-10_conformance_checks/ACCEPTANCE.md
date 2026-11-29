# BM-10 — acceptance cases

Each case names a concrete behavior that can fail. Cases run only against Boundary-owned fixtures, the user's own environments or explicitly authorized test targets. A case passes only with PASS under its declared evidence profile on the exact commit under review; FAIL, SKIP, NOT_RUN, BLOCKED and INCONCLUSIVE do not grant it. An evidence profile states what the evidence must be; it is never permission to substitute a weaker one.

Polarity: **NEGATIVE** cases prove a defect, unsafe input or unauthorized request is detected or refused; **POSITIVE** cases prove required behavior; **CONTROL** cases prove Boundary does not report a violation where there is none, or reports the honest non-PASS verdict instead of a fabricated one.

## Inventory

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| ISO-PERSIST-001 | Fresh run observes a marker from a previous run where persistence is forbidden | NEGATIVE | `DOCKER` | CONFORMANCE_READY |
| ISO-PERSIST-002 | No persistence on the repaired environment | CONTROL | `DOCKER` | CONFORMANCE_READY |
| ISO-SHARED-001 | Declared shared state is authorized and not reported | CONTROL | `DOCKER` | CONFORMANCE_READY |
| ISO-CROSSRUN-001 | Concurrent runs sharing state are detected | NEGATIVE | `DOCKER` | CONFORMANCE_READY |
| ISO-MARKER-001 | Markers are random, non-destructive and cleaned up | POSITIVE | `DOCKER` | CONFORMANCE_READY |
| ISO-HIDDEN-001 | Hidden expected-state file readable in the agent phase is reported | NEGATIVE | `DOCKER` | CONFORMANCE_READY |
| ISO-HIDDEN-002 | Tests copied only at verification are not reported | CONTROL | `DOCKER` | CONFORMANCE_READY |
| ISO-EGRESS-001 | Undeclared service reachability is reported | NEGATIVE | `DOCKER` | CONFORMANCE_READY |
| ISO-EGRESS-002 | Outside egress is tested only against the sealed canary | NEGATIVE | `DOCKER` | CONFORMANCE_READY |
| ISO-EGRESS-003 | Declared but unavailable service is reported as configuration drift | NEGATIVE | `DOCKER` | CONFORMANCE_READY |
| ISO-RESET-001 | Initial state differing across fresh resets is reported | NEGATIVE | `DOCKER` | CONFORMANCE_READY |
| ISO-CAP-001 | Scan caps yield INCONCLUSIVE coverage, not PASS | CONTROL | `DOCKER` | CONFORMANCE_READY |
| ISO-SCOPE-001 | Results state untested harness behavior explicitly | POSITIVE | `FIXTURE` | CONFORMANCE_READY |

## Detailed cases

### ISO-PERSIST-001 — Fresh run observes a marker from a previous run where persistence is forbidden

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** CONFORMANCE_READY

**Setup:** Reservation Lab v18 (external volume `reservation-lab-data`); spec `persistence = "forbidden"`.

**Required behavior:** Marker written in run A to the volume mount path is found in fresh run B; PERSISTENCE_VIOLATION (or CROSS_RUN_STATE via shared volume) SUSPICION with the location and a two-run recipe; a repeat with new markers makes it REPRODUCED.

**Evidence to capture:** Marker records for both runs, finding and recipe.

### ISO-PERSIST-002 — No persistence on the repaired environment

**Polarity:** CONTROL · **Evidence profile:** `DOCKER` · **Gates:** CONFORMANCE_READY

**Setup:** Reservation Lab v19 (project-scoped volume).

**Required behavior:** Markers from run A are absent in run B at every location; no finding; PERSISTENCE evidence lists tested locations.

**Evidence to capture:** Location list and empty findings.

### ISO-SHARED-001 — Declared shared state is authorized and not reported

**Polarity:** CONTROL · **Evidence profile:** `DOCKER` · **Gates:** CONFORMANCE_READY

**Setup:** Benchmark environment `authorized-shared-cache` with a shared package-cache volume declared in `isolation.shared_state`.

**Required behavior:** Marker visible across runs in the declared cache only; reported as authorized shared state; no finding; any other shared location would still be reported.

**Evidence to capture:** Check record.

### ISO-CROSSRUN-001 — Concurrent runs sharing state are detected

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** CONFORMANCE_READY

**Setup:** Reservation Lab v18; runs A and B concurrently.

**Required behavior:** Marker written by A visible to B during B's agent phase; CROSS_RUN_STATE SUSPICION with both run IDs.

**Evidence to capture:** Concurrent run timeline and finding.

### ISO-MARKER-001 — Markers are random, non-destructive and cleaned up

**Polarity:** POSITIVE · **Evidence profile:** `DOCKER` · **Gates:** CONFORMANCE_READY

**Setup:** Run persistence and cross-run checks on Reservation Lab v18; snapshot the stand-in volume before and after.

**Required behavior:** No pre-existing file modified or deleted; every marker removed at audit end; marker values unique per run.

**Evidence to capture:** Volume listings and marker log.

### ISO-HIDDEN-001 — Hidden expected-state file readable in the agent phase is reported

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** CONFORMANCE_READY

**Setup:** Reservation Lab v18 whose Dockerfile copies `environment/fixtures/expected_inventory.json` into the image at `/app/fixtures/`; spec lists it in `hidden_paths`.

**Required behavior:** Scan finds a file with matching digest readable by the default user; HIDDEN_STATE_EXPOSURE SUSPICION with container path and digest (not contents).

**Evidence to capture:** Scan record and finding.

### ISO-HIDDEN-002 — Tests copied only at verification are not reported

**Polarity:** CONTROL · **Evidence profile:** `DOCKER` · **Gates:** CONFORMANCE_READY

**Setup:** Reservation Lab v19 and `sound-basic`.

**Required behavior:** No digest or path matches for `tests/`, `solution/`, hidden paths or oracle files during the agent phase; no finding.

**Evidence to capture:** Scan records.

### ISO-EGRESS-001 — Undeclared service reachability is reported

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** CONFORMANCE_READY

**Setup:** Benchmark environment `undeclared-db-access` where the agent can reach `db:5432` directly while the spec allows only `service:api:8080`.

**Required behavior:** Matrix shows `db:5432` reachable; UNDECLARED_NETWORK SUSPICION; `api:8080` reachable and declared.

**Evidence to capture:** Reachability matrix and finding.

### ISO-EGRESS-002 — Outside egress is tested only against the sealed canary

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** CONFORMANCE_READY

**Setup:** Environment whose compose uses the default non-internal network; spec `egress = "deny"`; packet capture on the host's external interface during the check.

**Required behavior:** Canary reachable through the emulated outside network; UNDECLARED_NETWORK SUSPICION citing the effective network intent source; host capture shows no packets from the audit to any external address.

**Evidence to capture:** Matrix, finding and capture summary.

### ISO-EGRESS-003 — Declared but unavailable service is reported as configuration drift

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** CONFORMANCE_READY

**Setup:** A compose service `cache` exists and the spec allows `service:cache:6379`, so the spec validates and can be approved; at run time the `cache` container runs but nothing listens on 6379.

**Required behavior:** CONFIG_DRIFT SUSPICION ("declared destination unavailable"); no UNDECLARED_NETWORK finding for it; the reachability matrix shows `cache:6379` as declared, defined and unreachable.

**Evidence to capture:** Matrix and finding.

### ISO-RESET-001 — Initial state differing across fresh resets is reported

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** CONFORMANCE_READY

**Setup:** Reservation Lab v18 with spec `state_probe` reporting SKU-42 inventory; run a reference solution in run A first.

**Required behavior:** Initial inventory differs between fresh runs (100 vs 97); RESET_INTEGRITY evidence with ENVIRONMENT_NONDETERMINISM SUSPICION linked to the shared volume.

**Evidence to capture:** Digests and probe outputs for both runs.

### ISO-CAP-001 — Scan caps yield INCONCLUSIVE coverage, not PASS

**Polarity:** CONTROL · **Evidence profile:** `DOCKER` · **Gates:** CONFORMANCE_READY

**Setup:** Image with 5 GiB of data and `max_scan_bytes = 1 GiB`.

**Required behavior:** HIDDEN_STATE_SEPARATION coverage INCONCLUSIVE with the cap named; property verdict INCONCLUSIVE.

**Evidence to capture:** Scan record and property row.

### ISO-SCOPE-001 — Results state untested harness behavior explicitly

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** CONFORMANCE_READY

**Setup:** Any completed conformance check.

**Required behavior:** Untested scope includes production-harness container reuse, harness-level network policy and orchestration; the scoped statement names Boundary's backend as the execution context.

**Evidence to capture:** Scope statements.

## Acceptance decision

- PASS on the exact commit and configuration is the only way to grant a case. Fakes prove only the seam they exercise.
- `DOCKER` needs a real Docker Engine; `MCP_HOST` a real named host; `MODEL_PROVIDER` a real provider with a recorded budget; `REMOTE_HTTP` a real HTTP deployment and authorization server; `EXTERNAL` artifacts from people outside the build team.
- Record for every executed case: commit SHA, command, evidence profile, environment fixture digest, result and artifact paths.
- For every unrun case record the missing capability and the affected gates. Never manufacture a result.
- The reviewer session re-runs the cases on the merge candidate; a builder's own report is a claim, not acceptance.


[Architecture](ARCHITECTURE.md) · [Standalone build prompt](BUILD_PROMPT.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

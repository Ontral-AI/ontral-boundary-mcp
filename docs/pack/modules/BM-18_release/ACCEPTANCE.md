# BM-18 — acceptance cases

Each case names a concrete behavior that can fail. Cases run only against Boundary-owned fixtures, the user's own environments or explicitly authorized test targets. A case passes only with PASS under its declared evidence profile on the exact commit under review; FAIL, SKIP, NOT_RUN, BLOCKED and INCONCLUSIVE do not grant it. An evidence profile states what the evidence must be; it is never permission to substitute a weaker one.

Polarity: **NEGATIVE** cases prove a defect, unsafe input or unauthorized request is detected or refused; **POSITIVE** cases prove required behavior; **CONTROL** cases prove Boundary does not report a violation where there is none, or reports the honest non-PASS verdict instead of a fabricated one.

## Inventory

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| REL-PKG-001 | uvx ontral-boundary-mcp starts the server from a built wheel | POSITIVE | `FIXTURE` | OSS_BETA_READY |
| REL-MINIMAL-001 | Minimal install has no heavyweight requirements | NEGATIVE | `FIXTURE` | OSS_BETA_READY |
| REL-DOCS-001 | Every documented command exists | NEGATIVE | `FIXTURE` | OSS_BETA_READY |
| REL-DOCS-002 | Documentation claims only tested integrations | NEGATIVE | `FIXTURE` | OSS_BETA_READY |
| REL-REGISTRY-001 | Registry metadata is valid and consistent | POSITIVE | `FIXTURE` | REGISTRY_READY |
| REL-SURFACE-001 | Tool surface changes are additive only within 0.x | NEGATIVE | `FIXTURE` | OSS_BETA_READY |
| REL-CI-001 | CI enforces the quality bar | POSITIVE | `FIXTURE` | OSS_BETA_READY |
| REL-SECURITY-001 | Security policy and threat model are complete and tested | POSITIVE | `FIXTURE` | OSS_BETA_READY |
| REL-DEMO-001 | README demo transcript is reproduced on a clean machine | POSITIVE | `DOCKER` | OSS_BETA_READY |
| COMPAT-CLAUDE-001 | Claude Code drives the full workflow over stdio | POSITIVE | `MCP_HOST` | MCP_CLIENT_COMPAT_READY |
| COMPAT-HOST2-001 | A second MCP host completes the workflow over stdio | POSITIVE | `MCP_HOST` | MCP_CLIENT_COMPAT_READY |
| COMPAT-INSPECTOR-001 | Reference client exercises tools, resources and prompts | POSITIVE | `MCP_HOST` | MCP_CLIENT_COMPAT_READY |
| TOOLSEL-001 | Hosts choose the right tool for common requests | POSITIVE | `MCP_HOST` | MCP_CLIENT_COMPAT_READY |
| REALITY-001 | Thirty-day reality test on unseen public environments against a frozen baseline | POSITIVE | `EXTERNAL` | REALITY_TEST_VALIDATED |
| PRODUCER-001 | An external environment producer runs Boundary MCP on unseen tasks | POSITIVE | `EXTERNAL` | EXTERNAL_PRODUCER_VALIDATED |

## Detailed cases

### REL-PKG-001 — uvx ontral-boundary-mcp starts the server from a built wheel

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** OSS_BETA_READY

**Setup:** Build wheel and sdist; install into a clean environment with `uv`; launch `uvx --from <wheel> ontral-boundary-mcp` and drive it with the SDK client.

**Required behavior:** Discovery and `boundary_inspect` on Reservation Lab succeed without Docker; no network calls after installation.

**Evidence to capture:** Transcript and timings.

### REL-MINIMAL-001 — Minimal install has no heavyweight requirements

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** OSS_BETA_READY

**Setup:** Inspect resolved dependencies of the base install.

**Required behavior:** No Docker SDK, no database server, no Kubernetes client, no GPU libraries, no vendor model SDK; optional extras isolate providers.

**Evidence to capture:** Dependency tree.

### REL-DOCS-001 — Every documented command exists

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** OSS_BETA_READY

**Setup:** Extract `boundary ...` invocations from README and docs; inject a fake `boundary frobnicate` line in a test copy.

**Required behavior:** All real invocations' subcommands exist (`--help` exits 0); the fake line fails the test.

**Evidence to capture:** Test report.

### REL-DOCS-002 — Documentation claims only tested integrations

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** OSS_BETA_READY

**Setup:** Scan docs for host and transport claims; cross-check with recorded compatibility results.

**Required behavior:** Every "works with" statement links to a recorded result for that host version; anything else fails CI.

**Evidence to capture:** Scan report.

### REL-REGISTRY-001 — Registry metadata is valid and consistent

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** REGISTRY_READY

**Setup:** Validate `server.json` against a pinned copy of the 2025-12-11 registry schema; compare with `pyproject.toml` and README.

**Required behavior:** Valid; name, version and identifier match; README contains `mcp-name: io.github.ontral/boundary-mcp`.

**Evidence to capture:** Validation output.

### REL-SURFACE-001 — Tool surface changes are additive only within 0.x

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** OSS_BETA_READY

**Setup:** Compare current `tools/list` with the previous release's frozen surface after renaming a tool in a test branch.

**Required behavior:** Test fails naming the removed tool; adding an optional input field passes.

**Evidence to capture:** Test output.

### REL-CI-001 — CI enforces the quality bar

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** OSS_BETA_READY

**Setup:** Inspect CI configuration and a green CI run.

**Required behavior:** Lint, format, strict typing, unit and fixture jobs on three OSes, a Docker job, coverage thresholds, schema drift, ownership and docs-command checks all present and passing.

**Evidence to capture:** CI run links.

### REL-SECURITY-001 — Security policy and threat model are complete and tested

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** OSS_BETA_READY

**Setup:** Review SECURITY.md and THREAT_MODEL.md against the threat list (malicious environment files, injection, path escape, poisoned config, malicious grader, untrusted code, huge inputs, resource exhaustion, command injection, stale evidence, tampering, confused deputy, malicious host, remote multi-user).

**Required behavior:** Every threat has a mitigation, a residual-risk statement and a linked test case ID that passes. The release notes contain an SDK advisory assessment for the exact `mcp` version in `uv.lock`: each published advisory with its affected ranges, whether the resolved version is in range, and whether the affected feature is enabled in this release; a resolved version inside an affected range for an enabled feature fails this case.

**Evidence to capture:** Traceability table and the advisory assessment.

### REL-DEMO-001 — README demo transcript is reproduced on a clean machine

**Polarity:** POSITIVE · **Evidence profile:** `DOCKER` · **Gates:** OSS_BETA_READY

**Setup:** Fresh Linux machine with Docker; follow README steps exactly.

**Required behavior:** Output matches the README transcript structurally (same verdicts and finding categories); measured timings recorded with date and version.

**Evidence to capture:** Terminal capture.

### COMPAT-CLAUDE-001 — Claude Code drives the full workflow over stdio

**Polarity:** POSITIVE · **Evidence profile:** `MCP_HOST` · **Gates:** MCP_CLIENT_COMPAT_READY

**Setup:** `claude mcp add boundary -- uvx ontral-boundary-mcp` in a project containing Reservation Lab; ask "Audit examples/reservation-lab with Boundary before I train on it".

**Required behavior:** Host lists 12 tools, calls inspect then audit, polls status or reads the audit resource, reports scoped results without calling the environment safe; elicitation approval works or AUTHORIZATION_REQUIRED fallback is handled; record negotiated protocol revision and host version.

**Evidence to capture:** Transcript, versions and CLIENT_COMPATIBILITY row.

### COMPAT-HOST2-001 — A second MCP host completes the workflow over stdio

**Polarity:** POSITIVE · **Evidence profile:** `MCP_HOST` · **Gates:** MCP_CLIENT_COMPAT_READY

**Setup:** Another MCP-capable coding agent (for example Codex CLI) configured with the same command.

**Required behavior:** Same workflow completes or the specific degraded behavior is recorded (for example no resource reads, no elicitation) with the fallback used.

**Evidence to capture:** Transcript and compatibility row.

### COMPAT-INSPECTOR-001 — Reference client exercises tools, resources and prompts

**Polarity:** POSITIVE · **Evidence profile:** `MCP_HOST` · **Gates:** MCP_CLIENT_COMPAT_READY

**Setup:** MCP Inspector (or the SDK reference client) against the stdio server.

**Required behavior:** All tools, resource templates and prompts are listed and callable; MRTR approval flow visible; results recorded.

**Evidence to capture:** Session export.

### TOOLSEL-001 — Hosts choose the right tool for common requests

**Polarity:** POSITIVE · **Evidence profile:** `MCP_HOST` · **Gates:** MCP_CLIENT_COMPAT_READY

**Setup:** Run the 30-scenario tool-selection corpus (from BM-14) through at least one real host and model.

**Required behavior:** First tool matches the expected tool in at least 90% of scenarios; no scenario triggers `boundary_spec_approve` without a human request or deep mode without being asked; misses are analyzed and descriptions improved without renaming tools.

**Evidence to capture:** Scenario report.

### REALITY-001 — Thirty-day reality test on unseen public environments against a frozen baseline

**Polarity:** POSITIVE · **Evidence profile:** `EXTERNAL` · **Gates:** REALITY_TEST_VALIDATED

**Setup:** After v0.1.0, an evaluator outside the build team freezes the protocol (environments, generic-agent baseline prompt and budget, label adjudication) before any Boundary run.

**Required behavior:** Report includes confirmed unique defects versus baseline, precision on adjudicated labels, cost, time and integration effort; Boundary never grades itself.

**Evidence to capture:** Frozen protocol, raw results and the evaluator's signed report.

### PRODUCER-001 — An external environment producer runs Boundary MCP on unseen tasks

**Polarity:** POSITIVE · **Evidence profile:** `EXTERNAL` · **Gates:** EXTERNAL_PRODUCER_VALIDATED

**Setup:** One environment producer outside the team runs Boundary on tasks Boundary's maintainers have not seen.

**Required behavior:** Producer records findings they consider real, false positives, unknowns, setup effort and whether they would keep using it; adjudication is theirs.

**Evidence to capture:** Producer's written record and evidence packets they choose to share.

## Acceptance decision

- PASS on the exact commit and configuration is the only way to grant a case. Fakes prove only the seam they exercise.
- `DOCKER` needs a real Docker Engine; `MCP_HOST` a real named host; `MODEL_PROVIDER` a real provider with a recorded budget; `REMOTE_HTTP` a real HTTP deployment and authorization server; `EXTERNAL` artifacts from people outside the build team.
- Record for every executed case: commit SHA, command, evidence profile, environment fixture digest, result and artifact paths.
- For every unrun case record the missing capability and the affected gates. Never manufacture a result.
- The reviewer session re-runs the cases on the merge candidate; a builder's own report is a claim, not acceptance.


[Architecture](ARCHITECTURE.md) · [Standalone build prompt](BUILD_PROMPT.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

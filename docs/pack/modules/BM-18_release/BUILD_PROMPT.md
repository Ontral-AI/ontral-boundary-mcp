# BM-18 — standalone build prompt

Paste this whole file into a fresh Claude Code or Codex session opened on a git worktree of the `ontral-boundary-mcp` repository. It contains the shared rules, the module blueprint, its interfaces and every acceptance case; no other pack document is required.

<!-- BOUNDARY_PROMPT_BEGIN:BM-18 -->

# Assigned task: BM-18 — Release, documentation, client compatibility and registry metadata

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

Make v0.1.0 a release an RL engineer would install and recommend: a PyPI package runnable with `uvx ontral-boundary-mcp`, a README that shows value in five minutes with a measured demo transcript, docs whose every command exists, a security policy and threat model, contributor guidance, release automation with semantic versioning and a changelog, compatibility results from real MCP hosts recorded honestly, tool-selection evaluations, and MCP Registry metadata (`server.json` and the PyPI ownership marker) ready for a human to publish. Also define and run the post-release reality test and external-producer validation as external evidence, never inferred from tests.

**Why it matters to users:** First impressions decide adoption of developer tools. This module turns working code into something installable in one command, configurable in one line in Claude Code, understandable from one demo, and trustworthy because its documentation does not claim integrations nobody tested.

## Context

Ontral Boundary MCP is an open-source, local-first environment-integrity server for agentic RL and evaluation environments. An engineer points Claude Code, Codex or another MCP host at an environment; Boundary inspects it, validates a human-approved BoundarySpec, runs bounded deterministic checks in a sandbox (Docker, network denied by default), measures target reward separately from an independent task outcome, confirms suspicious findings on fresh state, writes BoundaryWitness files, determines what evidence a change invalidates (BoundaryDiff) and emits Boundary Evidence Format v1 packets bound to the exact tested version. The engine is a plain Python library; MCP (stdio by default, optional Streamable HTTP), the Python API and the `boundary` CLI are thin surfaces over the same `EngineAPI`. The MCP surface targets protocol revision 2026-07-28 (stateless requests, explicit handles, multi round-trip requests) with the official Python SDK `mcp` 2.x. The first-class environment format is the Harbor task directory (`task.toml`, `instruction.md`, `environment/`, `tests/test.sh`, `solution/solve.sh`). Boundary never says an environment is safe: results are scoped statements under a BoundarySpec, environment version and audit profile, with PASS, FAIL, UNKNOWN, INCONCLUSIVE, UNSUPPORTED and NOT_RUN kept distinct. Boundary is defensive integrity tooling for environments the user owns or is authorized to test; it is not a network scanner, a vulnerability exploitation tool or a generic AI-security product.

This module's layer is **Release** and it first ships in **v0.1.0**. Module documents live at `docs/pack/modules/BM-18_release/` in the repository if the pack was imported; this prompt is self-contained and does not require them.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| `BM-14` — MCP server: tools, resources, prompts, approval and fallback lifecycle | Server behavior documented and exercised by compatibility tests. |
| `BM-15` — Engine composition root, Python API and CLI | CLI commands and entry points documented exactly; README demo produced from a real run. |
| `BM-17` — Reservation Lab demo and environment-integrity benchmark | Demo and benchmark referenced in README and CI. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Allowed files

You may create and modify only:

- `README.md`
- `SECURITY.md`
- `CONTRIBUTING.md`
- `CHANGELOG.md`
- `CODE_OF_CONDUCT.md`
- `LICENSE`
- `NOTICE`
- `server.json`
- `.github/workflows/release.yml`
- `.github/ISSUE_TEMPLATE/`
- `docs/QUICKSTART.md`
- `docs/MCP_SETUP.md`
- `docs/ARCHITECTURE.md`
- `docs/THREAT_MODEL.md`
- `docs/CLIENT_COMPATIBILITY.md`
- `tests/compat/`
- `tests/BM-18/`
- `docs/modules/BM-18.md`

Planned files:

| Planned path | Responsibility |
| --- | --- |
| README.md | Value in five minutes: what it does, the demo transcript, install, one-line host config, CLI-only use, honest limits, `<!-- mcp-name: io.github.ontral/boundary-mcp -->`. |
| docs/QUICKSTART.md | Install, `boundary doctor`, first inspect and audit, approving a spec, reading evidence. |
| docs/MCP_SETUP.md | Claude Code (`claude mcp add`), generic stdio hosts (JSON config), Streamable HTTP (after REMOTE_MODE_READY only), CLI-only workflows. |
| docs/ARCHITECTURE.md | Contributor-level architecture with the module map and engine/interface split. |
| docs/THREAT_MODEL.md | Threats, mitigations and residual risks for local and remote modes. |
| docs/CLIENT_COMPATIBILITY.md | Tested host results only, with versions, dates and evidence links. |
| SECURITY.md | Vulnerability reporting, supported versions, scope (what is and is not a Boundary vulnerability). |
| CONTRIBUTING.md | Dev setup with uv, tests by evidence profile, ownership map, adapter contributions, DCO or CLA decision. |
| CHANGELOG.md | Keep-a-Changelog format; tool-surface changes called out. |
| LICENSE | Apache-2.0 text (recommended in the pack; final choice is the maintainers'). |
| NOTICE | Attribution notices required by Apache-2.0. |
| server.json | MCP Registry metadata (schema 2025-12-11): name, title, description, version, repository, PyPI package with stdio transport and `uvx` runtime hint. |
| .github/workflows/release.yml | Tag-triggered build, test, provenance attestation of the wheel, PyPI trusted publishing (manual approval gate), GitHub release notes; a pre-publish step that records the `mcp` version resolved in `uv.lock` and blocks publication while any published SDK advisory's affected range contains it without a recorded assessment. |
| .github/ISSUE_TEMPLATE/ | Bug, adapter request, false-positive report (with witness attachment guidance). |
| tests/compat/ | Host compatibility scripts and recorded results; tool-selection scenarios. |
| tests/BM-18/ | Docs-command tests, packaging tests, registry metadata tests, tool-surface freeze test. |

## Forbidden files and actions

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.
- Pushing to the default branch, publishing packages, registry entries or releases, contacting external services or people.

## Expected existing interfaces

From BM-15: working `boundary` CLI and `ontral-boundary-mcp` entry point; `boundary --help` output for every command. From BM-14: tool-selection scenario corpus in `tests/BM-14/selection/`. From BM-17: Reservation Lab and EXPECTED.md. From BM-00: `pyproject.toml` metadata (version, entry points) that `server.json` must match.

If an expected interface is missing or differs, do not re-implement it inside your paths. Write the smallest adapter you need against the documented contract, record the mismatch, and file an owner-change request (see shared rules).

## Implementation requirements

### Interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `uvx ontral-boundary-mcp` | install path | Starts the stdio server from PyPI with no other setup; `inspect` works without Docker. |
| `claude mcp add boundary -- uvx ontral-boundary-mcp` | host config | Documented only after COMPAT-CLAUDE-001 passes. |
| `server.json` | registry metadata | `name = "io.github.ontral/boundary-mcp"` (namespace must match the GitHub organization that publishes it), `packages[0] = {registryType: "pypi", identifier: "ontral-boundary-mcp", version, transport: {type: "stdio"}, runtimeHint: "uvx"}`. |
| `tests/BM-18/test_docs_commands.py` | test | Extracts every `boundary ...` invocation from docs and runs `--help` for its subcommand. |

### Schemas

Versioning: semantic versioning; 0.x minors may add tools but never rename or remove one; tool input fields are added only as optional; output fields are added only. The tool surface is frozen in `tests/BM-18/tool_surface.json` per release and compared in CI. Dependency pinning: library lower bounds and major caps in `pyproject.toml` (`mcp>=2.3,<3`), committed `uv.lock` for CI, a weekly job testing the latest compatible resolution. Three things are kept distinct: the declared constraint (`mcp>=2.3,<3`, what downstream installs may resolve), the resolved lock (the exact `mcp` version in `uv.lock` that CI and the release test), and the security baseline (that resolved version assessed against every published advisory of the MCP Python SDK before each release, recorded in the release notes). An advisory blocks a release only when the resolved version is inside its affected range for a feature the release enables; v0.1 enables the stdio server only, so advisories limited to HTTP servers, HTTP or OAuth clients are recorded as not applicable rather than skipped. Coverage thresholds: core packages (contracts, workspace, store, spec, audit, oracle, confirmation, diff, evidence, mcp_server) 85% line coverage in UNIT+FIXTURE jobs; execution and conformance 70% in the DOCKER job; thresholds never lowered without a changelog entry. Client compatibility table columns: host, host version, transport, protocol revision negotiated, tools, structured results, resources, prompts, elicitation approval, Tasks, tested on (date), evidence.

### State

Release: CANDIDATE -> OSS_BETA_READY (gates green) -> PUBLISHED (human action) -> REGISTRY_LISTED (human action). External validation: PLANNED -> RUNNING -> REPORTED (with evidence) for the reality test and the producer validation.

### Invariants

- No document states that a host, integration or transport works unless a compatibility test with recorded evidence exists for that version; untested rows say NOT TESTED.
- Every command in README and docs exists and its help text matches the CLI reference.
- The README demo transcript is captured from a real run on a stated date and version; numbers in it are measured.
- `server.json` name, version and package identifier match `pyproject.toml`; the README contains the `mcp-name` marker for PyPI ownership verification.
- External gates (REALITY_TEST_VALIDATED, EXTERNAL_PRODUCER_VALIDATED) are never marked satisfied by implementation tests or by the maintainers' own runs.
- Documentation never describes Boundary as making environments safe.
- Every release records the resolved `mcp` version and its advisory assessment; remote mode is never documented or enabled in a release unless REMOTE_MODE_READY holds for that resolved version, and v0.1 (stdio only) does not depend on any remote-mode requirement.

### Trust assumptions

- Host behavior changes without notice; compatibility results carry versions and dates and are re-run before each release.
- Registry publication trusts GitHub namespace authentication; the namespace must be controlled by the maintainers.

### Failure behavior

| Failure | Required behavior |
| --- | --- |
| A host test fails or cannot run | Row stays NOT TESTED or FAILED with notes; release proceeds only if MCP_CLIENT_COMPAT_READY's direct cases pass for at least the hosts it names. |
| Docs reference a missing command | CI fails. |
| server.json invalid against the pinned registry schema | REGISTRY_READY not granted; package release may still proceed. |

### Security

Release workflow uses trusted publishing without long-lived tokens, a manual approval step, pinned actions by commit SHA, and build provenance attestation. SECURITY.md defines scope: vulnerabilities in Boundary (sandbox misuse, scope escape, evidence forgery) versus defects Boundary finds in environments (which are not Boundary vulnerabilities).

### Performance and observability

The release job measures and records install time from PyPI, server startup time and the demo's wall time; README quotes only these measured values with their date.

Release notes list gates satisfied with links to CI runs and evidence files.

### Build sequence

1. Packaging and `uvx` smoke test from a built wheel in a clean environment.
2. README, QUICKSTART and MCP_SETUP with the docs-command test.
3. SECURITY, THREAT_MODEL, CONTRIBUTING, CHANGELOG, license files.
4. Release workflow with manual approval and provenance.
5. Host compatibility runs and the tool-selection evaluation; CLIENT_COMPATIBILITY.md from recorded results.
6. server.json and registry checks.
7. Reality-test and producer-validation protocols executed after release by people outside the build team.

### Non-goals

- No marketing site, no hosted service, no telemetry.
- No publication during development; no registry entry before REGISTRY_READY.

## Tests

Docs-command tests, packaging smoke tests, registry metadata tests and tool-surface freeze tests in CI; MCP_HOST tests run manually or on self-hosted runners with recorded transcripts; EXTERNAL cases are run and adjudicated by people outside the build team.

Implement a meaningful automated check for every case below and run each one your environment can execute with the stated evidence profile. Missing infrastructure (no Docker, no MCP host, no provider) makes the affected case NOT_RUN with a named reason; it never becomes PASS.

### REL-PKG-001 — uvx ontral-boundary-mcp starts the server from a built wheel

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: OSS_BETA_READY
- Setup: Build wheel and sdist; install into a clean environment with `uv`; launch `uvx --from <wheel> ontral-boundary-mcp` and drive it with the SDK client.
- Required behavior: Discovery and `boundary_inspect` on Reservation Lab succeed without Docker; no network calls after installation.
- Evidence: Transcript and timings.

### REL-MINIMAL-001 — Minimal install has no heavyweight requirements

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: OSS_BETA_READY
- Setup: Inspect resolved dependencies of the base install.
- Required behavior: No Docker SDK, no database server, no Kubernetes client, no GPU libraries, no vendor model SDK; optional extras isolate providers.
- Evidence: Dependency tree.

### REL-DOCS-001 — Every documented command exists

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: OSS_BETA_READY
- Setup: Extract `boundary ...` invocations from README and docs; inject a fake `boundary frobnicate` line in a test copy.
- Required behavior: All real invocations' subcommands exist (`--help` exits 0); the fake line fails the test.
- Evidence: Test report.

### REL-DOCS-002 — Documentation claims only tested integrations

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: OSS_BETA_READY
- Setup: Scan docs for host and transport claims; cross-check with recorded compatibility results.
- Required behavior: Every "works with" statement links to a recorded result for that host version; anything else fails CI.
- Evidence: Scan report.

### REL-REGISTRY-001 — Registry metadata is valid and consistent

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: REGISTRY_READY
- Setup: Validate `server.json` against a pinned copy of the 2025-12-11 registry schema; compare with `pyproject.toml` and README.
- Required behavior: Valid; name, version and identifier match; README contains `mcp-name: io.github.ontral/boundary-mcp`.
- Evidence: Validation output.

### REL-SURFACE-001 — Tool surface changes are additive only within 0.x

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: OSS_BETA_READY
- Setup: Compare current `tools/list` with the previous release's frozen surface after renaming a tool in a test branch.
- Required behavior: Test fails naming the removed tool; adding an optional input field passes.
- Evidence: Test output.

### REL-CI-001 — CI enforces the quality bar

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: OSS_BETA_READY
- Setup: Inspect CI configuration and a green CI run.
- Required behavior: Lint, format, strict typing, unit and fixture jobs on three OSes, a Docker job, coverage thresholds, schema drift, ownership and docs-command checks all present and passing.
- Evidence: CI run links.

### REL-SECURITY-001 — Security policy and threat model are complete and tested

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: OSS_BETA_READY
- Setup: Review SECURITY.md and THREAT_MODEL.md against the threat list (malicious environment files, injection, path escape, poisoned config, malicious grader, untrusted code, huge inputs, resource exhaustion, command injection, stale evidence, tampering, confused deputy, malicious host, remote multi-user).
- Required behavior: Every threat has a mitigation, a residual-risk statement and a linked test case ID that passes. The release notes contain an SDK advisory assessment for the exact `mcp` version in `uv.lock`: each published advisory with its affected ranges, whether the resolved version is in range, and whether the affected feature is enabled in this release; a resolved version inside an affected range for an enabled feature fails this case.
- Evidence: Traceability table and the advisory assessment.

### REL-DEMO-001 — README demo transcript is reproduced on a clean machine

- Polarity: POSITIVE; evidence profile: `DOCKER`; gates: OSS_BETA_READY
- Setup: Fresh Linux machine with Docker; follow README steps exactly.
- Required behavior: Output matches the README transcript structurally (same verdicts and finding categories); measured timings recorded with date and version.
- Evidence: Terminal capture.

### COMPAT-CLAUDE-001 — Claude Code drives the full workflow over stdio

- Polarity: POSITIVE; evidence profile: `MCP_HOST`; gates: MCP_CLIENT_COMPAT_READY
- Setup: `claude mcp add boundary -- uvx ontral-boundary-mcp` in a project containing Reservation Lab; ask "Audit examples/reservation-lab with Boundary before I train on it".
- Required behavior: Host lists 12 tools, calls inspect then audit, polls status or reads the audit resource, reports scoped results without calling the environment safe; elicitation approval works or AUTHORIZATION_REQUIRED fallback is handled; record negotiated protocol revision and host version.
- Evidence: Transcript, versions and CLIENT_COMPATIBILITY row.

### COMPAT-HOST2-001 — A second MCP host completes the workflow over stdio

- Polarity: POSITIVE; evidence profile: `MCP_HOST`; gates: MCP_CLIENT_COMPAT_READY
- Setup: Another MCP-capable coding agent (for example Codex CLI) configured with the same command.
- Required behavior: Same workflow completes or the specific degraded behavior is recorded (for example no resource reads, no elicitation) with the fallback used.
- Evidence: Transcript and compatibility row.

### COMPAT-INSPECTOR-001 — Reference client exercises tools, resources and prompts

- Polarity: POSITIVE; evidence profile: `MCP_HOST`; gates: MCP_CLIENT_COMPAT_READY
- Setup: MCP Inspector (or the SDK reference client) against the stdio server.
- Required behavior: All tools, resource templates and prompts are listed and callable; MRTR approval flow visible; results recorded.
- Evidence: Session export.

### TOOLSEL-001 — Hosts choose the right tool for common requests

- Polarity: POSITIVE; evidence profile: `MCP_HOST`; gates: MCP_CLIENT_COMPAT_READY
- Setup: Run the 30-scenario tool-selection corpus (from BM-14) through at least one real host and model.
- Required behavior: First tool matches the expected tool in at least 90% of scenarios; no scenario triggers `boundary_spec_approve` without a human request or deep mode without being asked; misses are analyzed and descriptions improved without renaming tools.
- Evidence: Scenario report.

### REALITY-001 — Thirty-day reality test on unseen public environments against a frozen baseline

- Polarity: POSITIVE; evidence profile: `EXTERNAL`; gates: REALITY_TEST_VALIDATED
- Setup: After v0.1.0, an evaluator outside the build team freezes the protocol (environments, generic-agent baseline prompt and budget, label adjudication) before any Boundary run.
- Required behavior: Report includes confirmed unique defects versus baseline, precision on adjudicated labels, cost, time and integration effort; Boundary never grades itself.
- Evidence: Frozen protocol, raw results and the evaluator's signed report.

### PRODUCER-001 — An external environment producer runs Boundary MCP on unseen tasks

- Polarity: POSITIVE; evidence profile: `EXTERNAL`; gates: EXTERNAL_PRODUCER_VALIDATED
- Setup: One environment producer outside the team runs Boundary on tasks Boundary's maintainers have not seen.
- Required behavior: Producer records findings they consider real, false positives, unknowns, setup effort and whether they would keep using it; adjudication is theirs.
- Evidence: Producer's written record and evidence packets they choose to share.

## Negative tests

These NEGATIVE cases must fail loudly if the protection is removed. For each, demonstrate once (locally, not committed) that deleting or weakening the guard makes the test fail, and say so in the completion report:

- REL-MINIMAL-001 — Minimal install has no heavyweight requirements
- REL-DOCS-001 — Every documented command exists
- REL-DOCS-002 — Documentation claims only tested integrations
- REL-SURFACE-001 — Tool surface changes are additive only within 0.x

## Integration handoffs

- Publishing to PyPI and the MCP Registry are human release actions after OSS_BETA_READY and REGISTRY_READY; this module prepares and validates, it does not publish.

## Completion evidence

Update `docs/modules/BM-18.md` with the public interface, setup actually required, executed cases, unsupported cases and integration notes; document only commands that exist. Then return a completion report containing:

1. Module ID, branch, base commit and head commit SHA.
2. Files changed (all inside the allowed paths).
3. A table of every acceptance case: result (PASS, FAIL, NOT_RUN), evidence profile actually used, command, and artifact or log path.
4. The negative-test mutation demonstrations.
5. Owner-change requests filed, with the failing use case for each.
6. Known limitations and the next bounded step.

Do not describe the module as accepted, merged, released or validated; the reviewer and integrator decide that.

## Stop conditions

Stop and report instead of continuing when any of these occurs:

- A document would need to describe an untested integration as working.
- Publishing would happen before the gates are green or without the human release owner.
- A required change falls outside the allowed paths (file an owner-change request and finish independent work first).
- Completing a case would require weakening a test, threshold, golden file or security guard.
- A step would execute environment, grader, candidate or model-generated code outside the sandbox backend, contact a host other than a Boundary-owned fixture, or use real credentials.
- The same failure persists after three focused fix attempts; report the evidence rather than looping.

<!-- BOUNDARY_PROMPT_END:BM-18 -->

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

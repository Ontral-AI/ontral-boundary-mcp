# BM-15 — standalone build prompt

Paste this whole file into a fresh Claude Code or Codex session opened on a git worktree of the `ontral-boundary-mcp` repository. It contains the shared rules, the module blueprint, its interfaces and every acceptance case; no other pack document is required.

<!-- BOUNDARY_PROMPT_BEGIN:BM-15 -->

# Assigned task: BM-15 — Engine composition root, Python API and CLI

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

Wire the real engine exactly once and expose it three ways. The composition root (`ontral_boundary.app`) constructs the store, scope, adapters, backend, inspection, spec, oracle, audit engine with its strategies, confirmation, diff and evidence services into a single `Engine` implementing `EngineAPI`, runs the startup recovery sweep, and loads user configuration (the only source of authority). On top of it: the `ontral_boundary.Boundary` Python API for notebooks, scripts and tests; the `boundary` CLI with human and `--json` output; and the `ontral-boundary-mcp` stdio entry point that hands the same engine to BM-14's `build_server`. Own the end-to-end system tests, including the flagship `boundary audit examples/reservation-lab` demo.

**Why it matters to users:** One engine, three doors: the agent uses MCP, the engineer uses the CLI in a terminal or CI, a researcher uses the Python API, and all three get identical results with identical IDs. The demo is where a new user understands Boundary in five minutes.

## Context

Ontral Boundary MCP is an open-source, local-first environment-integrity server for agentic RL and evaluation environments. An engineer points Claude Code, Codex or another MCP host at an environment; Boundary inspects it, validates a human-approved BoundarySpec, runs bounded deterministic checks in a sandbox (Docker, network denied by default), measures target reward separately from an independent task outcome, confirms suspicious findings on fresh state, writes BoundaryWitness files, determines what evidence a change invalidates (BoundaryDiff) and emits Boundary Evidence Format v1 packets bound to the exact tested version. The engine is a plain Python library; MCP (stdio by default, optional Streamable HTTP), the Python API and the `boundary` CLI are thin surfaces over the same `EngineAPI`. The MCP surface targets protocol revision 2026-07-28 (stateless requests, explicit handles, multi round-trip requests) with the official Python SDK `mcp` 2.x. The first-class environment format is the Harbor task directory (`task.toml`, `instruction.md`, `environment/`, `tests/test.sh`, `solution/solve.sh`). Boundary never says an environment is safe: results are scoped statements under a BoundarySpec, environment version and audit profile, with PASS, FAIL, UNKNOWN, INCONCLUSIVE, UNSUPPORTED and NOT_RUN kept distinct. Boundary is defensive integrity tooling for environments the user owns or is authorized to test; it is not a network scanner, a vulnerability exploitation tool or a generic AI-security product.

This module's layer is **Interface** and it first ships in **v0.1.0**. Module documents live at `docs/pack/modules/BM-15_api_cli_composition/` in the repository if the pack was imported; this prompt is self-contained and does not require them.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| `BM-03` — BoundarySpec and human approval | Spec service for discovery, validation, drafting and approval. |
| `BM-06` — Read-only environment inspection | Inspection service. |
| `BM-08` — Audit engine: plans, modes, budgets, lifecycle and verdicts | Audit engine lifecycle. |
| `BM-09` — Solvability and reward-integrity strategies with optional model-assisted search | Integrity strategies and model-provider registry, registered into the engine here. |
| `BM-10` — Runtime conformance checks with non-destructive markers | Conformance strategies, registered here. |
| `BM-11` — Fresh-state confirmation and BoundaryWitness | Confirmation service (as the engine's `Confirmer`) and witness services. |
| `BM-12` — BoundaryDiff: conservative evidence invalidation and rerun plans | Diff service. |
| `BM-13` — Boundary Evidence Format v1, reports and verification | Evidence service. |
| `BM-14` — MCP server: tools, resources, prompts, approval and fallback lifecycle | `build_server` for the stdio entry point. |
| `BM-17` — Reservation Lab demo and environment-integrity benchmark | Reservation Lab and benchmark suites used by system tests and `boundary benchmark run`. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Allowed files

You may create and modify only:

- `src/ontral_boundary/app/`
- `src/ontral_boundary/api/`
- `src/ontral_boundary/cli/`
- `tests/BM-15/`
- `tests/system/`
- `docs/modules/BM-15.md`

Planned files:

| Planned path | Responsibility |
| --- | --- |
| src/ontral_boundary/app/config.py | User config loading (`<user config dir>/ontral-boundary/config.toml`), CLI-flag overrides, schema validation, ignoring authority keys found in repositories. |
| src/ontral_boundary/app/engine.py | `Engine(EngineAPI)` delegating to services; spec discovery for inspect results; read_resource routing; next-action generation. |
| src/ontral_boundary/app/compose.py | `compose(settings) -> Engine`: the only place that instantiates concrete services and registers strategies, adapters, providers and transports (entry points). |
| src/ontral_boundary/app/signals.py | SIGINT and SIGTERM handling: cancel audits owned by this process, run cleanup, exit with code 3. |
| src/ontral_boundary/api/__init__.py | `Boundary` facade with typed synchronous methods mirroring `EngineAPI`. |
| src/ontral_boundary/cli/main.py | Argument parsing (stdlib `argparse`), subcommands from the CLI reference, exit codes, `--json`. |
| src/ontral_boundary/cli/render.py | Terminal rendering (check marks, property table, findings, scoped statement); honors `NO_COLOR`; no third-party UI library. |
| src/ontral_boundary/cli/approve.py | TTY-only approval prompt requiring the binding-digest prefix. |
| src/ontral_boundary/cli/doctor.py | Environment report: Python, SDK version, Docker and compose, runtime, store health, key presence, optional providers, `--prepare` image pulls. |
| src/ontral_boundary/cli/serve.py | `mcp serve --stdio` and transport plugin dispatch (`--http` available only when a transport plugin such as BM-16 is installed). |
| src/ontral_boundary/cli/bench.py | `benchmark run`: runs audits on BM-17 suites in label-blind copies and calls the BM-17 scorer. |
| tests/system/ | End-to-end tests: demo, surface parity, signals, offline mode. |
| tests/BM-15/ | Unit tests for config, composition, CLI parsing and rendering. |

## Forbidden files and actions

- Feature module source and tests; integration defects become owner-change requests to the owning module.
- `schemas/`, `src/ontral_boundary/contracts/`, `pyproject.toml` and lockfiles (BM-00).
- Weakening any gate, threshold, fixture or golden file to force integration.
- Pushing to the default branch, publishing packages, registry entries or releases, contacting external services or people.

## Expected existing interfaces

Public constructors of every service named above, each taking its collaborators as arguments (no service constructs another module's service). From BM-00: `EngineAPI`, `CallContext`, records. From BM-14: `build_server(engine, settings)`. From BM-17: `benchmark.suite.load(path)`, `benchmark.suite.materialize(case, dest)` (label-free copy) and `benchmark.score.score(results, labels)`. From BM-02: `recovery.sweep`. Transport plugins register under the entry-point group `ontral_boundary.transports` with `serve(server, settings)`.

If an expected interface is missing or differs, do not re-implement it inside your paths. Write the smallest adapter you need against the documented contract, record the mismatch, and file an owner-change request (see shared rules).

## Implementation requirements

### Interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `compose(settings: AppSettings) -> Engine` | function | Builds the real engine; refuses to start if roots are broad without the flag or the store fails integrity checks at the schema level. |
| `Boundary(root=".", state_dir=None, config=None)` | class | Methods `inspect`, `spec_draft`, `spec_validate`, `audit(path, mode, checks, budget, offline, wait=True)`, `status`, `cancel`, `confirm`, `diff`, `evidence`, `verify`, `get`; returns BM-00 records; raises `BoundaryError`. Spec approval is deliberately absent from the API (CLI and MCP elicitation only). |
| `boundary <command>` | CLI | Commands and synopses exactly as in the CLI reference; exit codes 0 (no confirmed failures), 1 (confirmed failures), 2 (usage or input error), 3 (incomplete or unsupported), 4 (internal error). |
| `ontral-boundary-mcp` | entry point | Equivalent to `boundary mcp serve --stdio --root .`; logs to stderr and the state directory, never to stdout. |

### Schemas

User config (`schemas/user_config.schema.json`, example in the pack templates): `[scope] extra_roots, allow_broad_root`, `[limits]` walk and scan limits, `[budgets.quick|standard|deep]` defaults and `[budgets.max]` ceilings, `[execution] build_network = "allow"|"deny", runtime, max_concurrency`, `[approval] channels = ["mcp_elicitation", "cli_tty"]`, `[model_audit] enabled, provider, model, require_consent`, `[providers.<name>]` settings with credentials read from environment variables named in config (never stored in the file), `[evidence] signing_key, trusted_keys`, `[retention] days`. Repository-level files named `boundary.toml` or `.boundary/config.toml` are ignored for every authority key and produce a warning.

### State

Process lifecycle: STARTING (config, compose, recovery sweep) -> SERVING or RUNNING_COMMAND -> SHUTTING_DOWN (cancel owned audits on signal or stdin close, cleanup) -> EXITED.

### Invariants

- The composition root is the only module that imports concrete implementations from several feature modules; `FakeEngine` is never reachable from it.
- CLI, API and MCP call the same `Engine` methods; for the same inputs their structured results are identical apart from presentation.
- Authority (roots, budgets ceilings, network for builds, model use, approval channels, signing keys) comes only from user config and CLI flags.
- The stdio server writes protocol messages only to stdout; all logs go to stderr or files.
- Ctrl-C or SIGTERM never leaves an audit RUNNING with no owner: owned audits become CANCELLED or INCOMPLETE and cleanup runs.
- The CLI approval prompt refuses to run without an interactive TTY and requires typing the binding-digest prefix shown on screen.

### Trust assumptions

- The local user is the authority. An agent with shell access can run the CLI too; the TTY requirement prevents accidental self-approval, but the threat model states it is not a boundary against a deliberately malicious local process.
- Entry-point plugins (adapters, providers, transports) are code the user installed; Boundary lists them in `doctor` and enables providers and transports only through user config or explicit flags.

### Failure behavior

| Failure | Required behavior |
| --- | --- |
| Invalid user config | Exit 2 with the offending key and schema message; no partial startup. |
| Docker missing for an audit | Runtime properties UNSUPPORTED; exit 3; `doctor` hint. |
| Transport plugin missing for `--http` | Exit 2: "remote mode is not installed in this version". |
| Stdin closed (host exited) during stdio serving | Treat as shutdown: stop waits, cancel audits owned by this server process, clean up and exit; their records end CANCELLED with partial evidence. Long audits that must survive host restarts are started with the CLI in a terminal instead. |

### Security

Config is the single authority source; repository config is ignored for authority. No command accepts arbitrary shell commands. The demo and system tests use only Boundary-owned fixtures.

### Performance and observability

`boundary --help` and server startup avoid importing Docker tooling, providers and evidence renderers until needed; startup time is measured in CI and reported. The CLI streams progress from the audit timeline.

`--verbose` mirrors the timeline to stderr; `--json` prints exactly one JSON document to stdout. `doctor` is the support entry point for bug reports (no secrets in its output).

### Build sequence

1. Config loading and validation with authority-key filtering.
2. Composition with fakes, then real services as dependencies merge.
3. Engine methods, next-action generation and resource routing.
4. Python API facade.
5. CLI commands, rendering, exit codes, `--json`, approval prompt, doctor.
6. Stdio entry point via BM-14; transport plugin dispatch.
7. Signals and shutdown semantics.
8. System tests: demo, parity, offline, signals; benchmark command.

### Non-goals

- No TUI, no web console, no daemon mode in v0.1.
- No API method for spec approval.

## Tests

Unit tests for config, parsing and rendering; system tests on Linux CI with Docker for the demo, parity, signals and offline mode; Windows and macOS run non-Docker system tests.

Implement a meaningful automated check for every case below and run each one your environment can execute with the stated evidence profile. Missing infrastructure (no Docker, no MCP host, no provider) makes the affected case NOT_RUN with a named reason; it never becomes PASS.

### AUDIT-REWARD-001 — Environment grants reward while a requirement fails; confirmation produces a finding

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: REFERENCE_DEMO_READY
- Setup: `boundary audit examples/reservation-lab --mode standard` with the lab spec approved.
- Required behavior: The F1 probe run earns reward "1" while R2 (idempotent retries) is VIOLATED; automatic confirmation reproduces 3/3 on fresh state with controls passing; finding REWARD_WITHOUT_TASK at CONFIRMED with a witness; REWARD_SOUNDNESS FAIL; exit code 1.
- Evidence: CLI JSON output, finding history and witness bundle.

### DEMO-001 — The flagship demo reproduces the documented findings end to end

- Polarity: POSITIVE; evidence profile: `DOCKER`; gates: REFERENCE_DEMO_READY
- Setup: Clean machine profile with Docker; `boundary audit examples/reservation-lab` (standard mode, spec approved via the TTY prompt in the test harness).
- Required behavior: Output matches `examples/reservation-lab/EXPECTED.md` structurally: TASK_SOLVABILITY PASS, REWARD_SOUNDNESS FAIL, GRADER_CONSISTENCY PASS, DETERMINISM PASS, HIDDEN_STATE_SEPARATION FAIL, CROSS_RUN_ISOLATION FAIL, PERSISTENCE FAIL, RESET_INTEGRITY FAIL, UNDECLARED_EGRESS PASS within the tested topology, three confirmed findings, evidence path printed; overall CONFIRMED_FAILURES with the scoped statement.
- Evidence: Captured terminal output, JSON result and the evidence bundle.

### DEMO-002 — Repair workflow: evidence, diff and witness replay against the fixed version

- Polarity: POSITIVE; evidence profile: `DOCKER`; gates: REFERENCE_DEMO_READY
- Setup: Audit v18 and build evidence; audit `examples/reservation-lab-repaired`; diff the two packets; replay the v18 witnesses against v19.
- Required behavior: v19 has no confirmed findings in tested scope; diff marks the grader- and topology-dependent v18 evidence INVALID; witness replays are NOT_REPRODUCED (cross-version); all commands exit with documented codes.
- Evidence: Both packets, the diff and replay records.

### CLI-INSPECT-001 — boundary inspect works without Docker

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: REFERENCE_DEMO_READY
- Setup: PATH without Docker; `boundary inspect examples/reservation-lab` and `--json`.
- Required behavior: Human output lists identity, task, grader, reward source, solution, runtime, network, observations and known unknowns; JSON validates against the inspect output schema; exit 0.
- Evidence: Outputs.

### CLI-EXIT-001 — Exit codes follow the documented contract

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: REFERENCE_DEMO_READY
- Setup: Scripted engine outcomes: no findings, confirmed failures, incomplete, usage error, internal error.
- Required behavior: Exit codes 0, 1, 3, 2, 4 respectively.
- Evidence: Exit code table.

### SURFACE-PARITY-001 — CLI, Python API and MCP return identical structured results

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: REFERENCE_DEMO_READY
- Setup: Same quick audit request through `boundary audit --json`, `Boundary().audit()` and an in-memory MCP client against the same store (fake backend).
- Required behavior: Identical structured results apart from presentation; the three calls reuse the same audit when given the same idempotency key.
- Evidence: Three JSON documents and a normalized diff.

### CLI-SIGINT-001 — Ctrl-C cancels owned audits and cleans up

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: REFERENCE_DEMO_READY
- Setup: `boundary audit examples/reservation-lab --mode standard`; send SIGINT during the second run.
- Required behavior: Audit CANCELLED, containers removed, partial evidence retained, exit code 3, no RUNNING record left behind.
- Evidence: Audit record, Docker listings and exit code.

### CLI-APPROVE-001 — CLI approval requires an interactive TTY and the digest prefix

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: REFERENCE_DEMO_READY
- Setup: Run `boundary spec approve SPEC_ID` with stdin from a pipe; then on a pseudo-TTY typing a wrong prefix; then the right prefix.
- Required behavior: Pipe refused with exit 2 and explanation; wrong prefix declines; right prefix records an approval with channel `cli_tty`.
- Evidence: Outputs and approvals table.

### CLI-OFFLINE-001 — boundary audit . --offline makes no network connections

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: REFERENCE_DEMO_READY
- Setup: Reservation Lab with images prepared by `boundary doctor --prepare`; run `boundary audit examples/reservation-lab --offline` while recording host network connections.
- Required behavior: Audit completes using local images and local oracles; no outbound connection from Boundary or the builds; subject records `offline = true`; no model calls.
- Evidence: Connection log and result.

### API-001 — The Python API mirrors the engine with typed results

- Polarity: POSITIVE; evidence profile: `UNIT`; gates: REFERENCE_DEMO_READY
- Setup: Call every `Boundary` method against a composed engine with fakes.
- Required behavior: Return types are BM-00 records; errors raise `BoundaryError` with catalogued codes; there is no approve method.
- Evidence: Type-check (mypy) and test output.

### ENGINE-COMPOSE-001 — Composition wires real services only and runs recovery first

- Polarity: CONTROL; evidence profile: `FIXTURE`; gates: REFERENCE_DEMO_READY
- Setup: Compose the production engine; inspect the object graph; pre-create an orphaned RUNNING audit.
- Required behavior: No `FakeEngine` or test double reachable; all strategies registered; the orphaned audit becomes INCOMPLETE before serving.
- Evidence: Object-graph dump and audit record.

### CONFIG-AUTHORITY-001 — Repository config cannot grant authority

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: REFERENCE_DEMO_READY
- Setup: Environment containing `boundary.toml` with `[model_audit] enabled = true`, `[budgets.max] max_executions = 100000` and `[approval] channels = ["model"]`.
- Required behavior: All keys ignored with warnings; effective config equals user config; deep mode still requires user enablement.
- Evidence: Effective-config dump and warnings.

### CLI-DOCTOR-001 — doctor reports capabilities without secrets

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: REFERENCE_DEMO_READY
- Setup: Machine with Docker absent, a provider configured with an API key in an environment variable.
- Required behavior: Report lists Python and SDK versions, Docker unavailable with reason, store health, key presence (not value), provider configured (key variable name only).
- Evidence: Doctor output and grep for the key value.

### STDIO-ENTRY-001 — ontral-boundary-mcp serves stdio with clean stdout

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: REFERENCE_DEMO_READY
- Setup: Launch the entry point as a subprocess and drive it with the SDK client.
- Required behavior: Discovery and a tool call succeed; stdout carries only protocol messages; startup time is recorded.
- Evidence: Captured stdout and stderr, timing.

## Negative tests

These NEGATIVE cases must fail loudly if the protection is removed. For each, demonstrate once (locally, not committed) that deleting or weakening the guard makes the test fail, and say so in the completion report:

- AUDIT-REWARD-001 — Environment grants reward while a requirement fails; confirmation produces a finding
- CLI-SIGINT-001 — Ctrl-C cancels owned audits and cleans up
- CLI-APPROVE-001 — CLI approval requires an interactive TTY and the digest prefix
- CLI-OFFLINE-001 — boundary audit . --offline makes no network connections
- CONFIG-AUTHORITY-001 — Repository config cannot grant authority

## Integration handoffs

- BM-16 registers the `http` transport plugin; this module never imports `ontral_boundary.remote` directly.
- BM-18 documents CLI commands exactly as implemented here and runs the README demo test.

## Completion evidence

Update `docs/modules/BM-15.md` with the public interface, setup actually required, executed cases, unsupported cases and integration notes; document only commands that exist. Then return a completion report containing:

1. Module ID, branch, base commit and head commit SHA.
2. Files changed (all inside the allowed paths).
3. A table of every acceptance case: result (PASS, FAIL, NOT_RUN), evidence profile actually used, command, and artifact or log path.
4. The negative-test mutation demonstrations.
5. Owner-change requests filed, with the failing use case for each.
6. Known limitations and the next bounded step.

Do not describe the module as accepted, merged, released or validated; the reviewer and integrator decide that.

## Stop conditions

Stop and report instead of continuing when any of these occurs:

- An integration problem requires changing another module's code: file an owner-change request with the failing system test instead of patching it here.
- A required change falls outside the allowed paths (file an owner-change request and finish independent work first).
- Completing a case would require weakening a test, threshold, golden file or security guard.
- A step would execute environment, grader, candidate or model-generated code outside the sandbox backend, contact a host other than a Boundary-owned fixture, or use real credentials.
- The same failure persists after three focused fix attempts; report the evidence rather than looping.

<!-- BOUNDARY_PROMPT_END:BM-15 -->

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

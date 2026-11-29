# BM-15 — Engine composition root, Python API and CLI

**Module architecture · Ontral Boundary MCP · Layer: Interface · First release: v0.1.0 · V4 lineage: OB4-35 (API, SDK and CLI), OB4-37 (production composition)**

## Mission

Wire the real engine exactly once and expose it three ways. The composition root (`ontral_boundary.app`) constructs the store, scope, adapters, backend, inspection, spec, oracle, audit engine with its strategies, confirmation, diff and evidence services into a single `Engine` implementing `EngineAPI`, runs the startup recovery sweep, and loads user configuration (the only source of authority). On top of it: the `ontral_boundary.Boundary` Python API for notebooks, scripts and tests; the `boundary` CLI with human and `--json` output; and the `ontral-boundary-mcp` stdio entry point that hands the same engine to BM-14's `build_server`. Own the end-to-end system tests, including the flagship `boundary audit examples/reservation-lab` demo.

## User value

One engine, three doors: the agent uses MCP, the engineer uses the CLI in a terminal or CI, a researcher uses the Python API, and all three get identical results with identical IDs. The demo is where a new user understands Boundary in five minutes.

## Owned paths

Exclusive repository paths (CI's ownership check rejects edits outside them):

- `src/ontral_boundary/app/`
- `src/ontral_boundary/api/`
- `src/ontral_boundary/cli/`
- `tests/BM-15/`
- `tests/system/`
- `docs/modules/BM-15.md`

Planned files (responsibilities, not a request for empty stubs):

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

## Forbidden paths

- Feature module source and tests; integration defects become owner-change requests to the owning module.
- `schemas/`, `src/ontral_boundary/contracts/`, `pyproject.toml` and lockfiles (BM-00).
- Weakening any gate, threshold, fixture or golden file to force integration.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| [BM-03](../BM-03_boundary_spec/ARCHITECTURE.md) — BoundarySpec and human approval | Spec service for discovery, validation, drafting and approval. |
| [BM-06](../BM-06_inspection/ARCHITECTURE.md) — Read-only environment inspection | Inspection service. |
| [BM-08](../BM-08_audit_engine/ARCHITECTURE.md) — Audit engine: plans, modes, budgets, lifecycle and verdicts | Audit engine lifecycle. |
| [BM-09](../BM-09_integrity_strategies/ARCHITECTURE.md) — Solvability and reward-integrity strategies with optional model-assisted search | Integrity strategies and model-provider registry, registered into the engine here. |
| [BM-10](../BM-10_conformance_checks/ARCHITECTURE.md) — Runtime conformance checks with non-destructive markers | Conformance strategies, registered here. |
| [BM-11](../BM-11_confirmation_witness/ARCHITECTURE.md) — Fresh-state confirmation and BoundaryWitness | Confirmation service (as the engine's `Confirmer`) and witness services. |
| [BM-12](../BM-12_boundary_diff/ARCHITECTURE.md) — BoundaryDiff: conservative evidence invalidation and rerun plans | Diff service. |
| [BM-13](../BM-13_evidence/ARCHITECTURE.md) — Boundary Evidence Format v1, reports and verification | Evidence service. |
| [BM-14](../BM-14_mcp_server/ARCHITECTURE.md) — MCP server: tools, resources, prompts, approval and fallback lifecycle | `build_server` for the stdio entry point. |
| [BM-17](../BM-17_reservation_lab_benchmark/ARCHITECTURE.md) — Reservation Lab demo and environment-integrity benchmark | Reservation Lab and benchmark suites used by system tests and `boundary benchmark run`. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Consumers

This module provides the composition root, `ontral_boundary.Boundary` Python API and the `boundary` CLI. Modules with a hard dependency on it: [BM-18](../BM-18_release/ARCHITECTURE.md).

- BM-16 registers the `http` transport plugin; this module never imports `ontral_boundary.remote` directly.
- BM-18 documents CLI commands exactly as implemented here and runs the README demo test.

## API and interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `compose(settings: AppSettings) -> Engine` | function | Builds the real engine; refuses to start if roots are broad without the flag or the store fails integrity checks at the schema level. |
| `Boundary(root=".", state_dir=None, config=None)` | class | Methods `inspect`, `spec_draft`, `spec_validate`, `audit(path, mode, checks, budget, offline, wait=True)`, `status`, `cancel`, `confirm`, `diff`, `evidence`, `verify`, `get`; returns BM-00 records; raises `BoundaryError`. Spec approval is deliberately absent from the API (CLI and MCP elicitation only). |
| `boundary <command>` | CLI | Commands and synopses exactly as in the CLI reference; exit codes 0 (no confirmed failures), 1 (confirmed failures), 2 (usage or input error), 3 (incomplete or unsupported), 4 (internal error). |
| `ontral-boundary-mcp` | entry point | Equivalent to `boundary mcp serve --stdio --root .`; logs to stderr and the state directory, never to stdout. |

## Schemas

User config (`schemas/user_config.schema.json`, example in the pack templates): `[scope] extra_roots, allow_broad_root`, `[limits]` walk and scan limits, `[budgets.quick|standard|deep]` defaults and `[budgets.max]` ceilings, `[execution] build_network = "allow"|"deny", runtime, max_concurrency`, `[approval] channels = ["mcp_elicitation", "cli_tty"]`, `[model_audit] enabled, provider, model, require_consent`, `[providers.<name>]` settings with credentials read from environment variables named in config (never stored in the file), `[evidence] signing_key, trusted_keys`, `[retention] days`. Repository-level files named `boundary.toml` or `.boundary/config.toml` are ignored for every authority key and produce a warning.

## State

Process lifecycle: STARTING (config, compose, recovery sweep) -> SERVING or RUNNING_COMMAND -> SHUTTING_DOWN (cancel owned audits on signal or stdin close, cleanup) -> EXITED.

## Invariants

- The composition root is the only module that imports concrete implementations from several feature modules; `FakeEngine` is never reachable from it.
- CLI, API and MCP call the same `Engine` methods; for the same inputs their structured results are identical apart from presentation.
- Authority (roots, budgets ceilings, network for builds, model use, approval channels, signing keys) comes only from user config and CLI flags.
- The stdio server writes protocol messages only to stdout; all logs go to stderr or files.
- Ctrl-C or SIGTERM never leaves an audit RUNNING with no owner: owned audits become CANCELLED or INCOMPLETE and cleanup runs.
- The CLI approval prompt refuses to run without an interactive TTY and requires typing the binding-digest prefix shown on screen.

## Trust assumptions

- The local user is the authority. An agent with shell access can run the CLI too; the TTY requirement prevents accidental self-approval, but the threat model states it is not a boundary against a deliberately malicious local process.
- Entry-point plugins (adapters, providers, transports) are code the user installed; Boundary lists them in `doctor` and enables providers and transports only through user config or explicit flags.

## Failure behavior

| Failure | Required behavior |
| --- | --- |
| Invalid user config | Exit 2 with the offending key and schema message; no partial startup. |
| Docker missing for an audit | Runtime properties UNSUPPORTED; exit 3; `doctor` hint. |
| Transport plugin missing for `--http` | Exit 2: "remote mode is not installed in this version". |
| Stdin closed (host exited) during stdio serving | Treat as shutdown: stop waits, cancel audits owned by this server process, clean up and exit; their records end CANCELLED with partial evidence. Long audits that must survive host restarts are started with the CLI in a terminal instead. |

## Implementation steps

1. Config loading and validation with authority-key filtering.
2. Composition with fakes, then real services as dependencies merge.
3. Engine methods, next-action generation and resource routing.
4. Python API facade.
5. CLI commands, rendering, exit codes, `--json`, approval prompt, doctor.
6. Stdio entry point via BM-14; transport plugin dispatch.
7. Signals and shutdown semantics.
8. System tests: demo, parity, offline, signals; benchmark command.

## Performance

`boundary --help` and server startup avoid importing Docker tooling, providers and evidence renderers until needed; startup time is measured in CI and reported. The CLI streams progress from the audit timeline.

## Observability

`--verbose` mirrors the timeline to stderr; `--json` prints exactly one JSON document to stdout. `doctor` is the support entry point for bug reports (no secrets in its output).

## Security

Config is the single authority source; repository config is ignored for authority. No command accepts arbitrary shell commands. The demo and system tests use only Boundary-owned fixtures.

## Non-goals

- No TUI, no web console, no daemon mode in v0.1.
- No API method for spec approval.

## Testing strategy

Unit tests for config, parsing and rendering; system tests on Linux CI with Docker for the demo, parity, signals and offline mode; Windows and macOS run non-Docker system tests.

Acceptance cases with evidence profiles and gate bindings are in [ACCEPTANCE.md](ACCEPTANCE.md).

## Acceptance summary

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| AUDIT-REWARD-001 | Environment grants reward while a requirement fails; confirmation produces a finding | NEGATIVE | `DOCKER` | REFERENCE_DEMO_READY |
| DEMO-001 | The flagship demo reproduces the documented findings end to end | POSITIVE | `DOCKER` | REFERENCE_DEMO_READY |
| DEMO-002 | Repair workflow: evidence, diff and witness replay against the fixed version | POSITIVE | `DOCKER` | REFERENCE_DEMO_READY |
| CLI-INSPECT-001 | boundary inspect works without Docker | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| CLI-EXIT-001 | Exit codes follow the documented contract | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| SURFACE-PARITY-001 | CLI, Python API and MCP return identical structured results | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| CLI-SIGINT-001 | Ctrl-C cancels owned audits and cleans up | NEGATIVE | `DOCKER` | REFERENCE_DEMO_READY |
| CLI-APPROVE-001 | CLI approval requires an interactive TTY and the digest prefix | NEGATIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| CLI-OFFLINE-001 | boundary audit . --offline makes no network connections | NEGATIVE | `DOCKER` | REFERENCE_DEMO_READY |
| API-001 | The Python API mirrors the engine with typed results | POSITIVE | `UNIT` | REFERENCE_DEMO_READY |
| ENGINE-COMPOSE-001 | Composition wires real services only and runs recovery first | CONTROL | `FIXTURE` | REFERENCE_DEMO_READY |
| CONFIG-AUTHORITY-001 | Repository config cannot grant authority | NEGATIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| CLI-DOCTOR-001 | doctor reports capabilities without secrets | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |
| STDIO-ENTRY-001 | ontral-boundary-mcp serves stdio with clean stdout | POSITIVE | `FIXTURE` | REFERENCE_DEMO_READY |

## Related files

- [Standalone build prompt](BUILD_PROMPT.md)
- [Acceptance cases](ACCEPTANCE.md)
- [Product architecture](../../architecture/01_PRODUCT_ARCHITECTURE.md)
- [Module DAG](../../architecture/15_MODULE_DAG.md)
- [Contracts](../../contracts/README.md)
- [Gate catalog](../../validation/01_GATE_CATALOG.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

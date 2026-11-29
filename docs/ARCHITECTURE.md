# Architecture

Boundary is one Python package, `ontral_boundary`, built as 19 modules (BM-00 to BM-18) with owned paths and dependencies recorded in `orchestration/dag.json`. This page is the contributor-level map; each module's detail is in `docs/modules/<ID>.md`.

## One engine, three surfaces

```mermaid
flowchart LR
  Host["MCP host"] -->|stdio| MCP["mcp_server (BM-14)"]
  Remote["HTTP client + OAuth 2.1"] -->|Streamable HTTP| RemoteMode["remote (BM-16)"]
  RemoteMode --> MCP
  CLI["cli (BM-15)"] --> Engine
  API["api (BM-15)"] --> Engine
  MCP --> Engine["EngineAPI: app composition root (BM-15)"]
  Engine --> Inspection["inspection (BM-06)"]
  Inspection --> Adapters["adapters: Harbor (BM-04)"]
  Engine --> Spec["spec + human approval (BM-03)"]
  Engine --> Audit["audit engine (BM-08)"]
  Audit --> Integrity["integrity strategies + model providers (BM-09)"]
  Audit --> Conformance["conformance checks (BM-10)"]
  Audit --> Confirmation["confirmation + witness (BM-11)"]
  Integrity --> Oracle["oracle + reward channel (BM-07)"]
  Confirmation --> Oracle
  Audit --> Execution["execution backend: Docker (BM-05)"]
  Oracle --> Execution
  Conformance --> Execution
  Engine --> Diff["diff (BM-12)"]
  Engine --> Evidence["evidence format v1 (BM-13)"]
  Engine --> Store["store: SQLite + content-addressed files + MACs (BM-02)"]
  Inspection --> Workspace["workspace: approved roots, no-follow paths (BM-01)"]
  Execution -.->|"untrusted code runs only here"| Containers[("containers, network denied by default")]
  Contracts["contracts, schemas, errors (BM-00)"] -.-> Engine
```

The MCP server, the CLI and the Python API are thin surfaces over the same `EngineAPI`. Only the composition root (`ontral_boundary.app`, BM-15) wires implementations together. Every other module depends on `ontral_boundary.contracts` (BM-00) and receives its collaborators through its constructor, so modules never import each other's private code.

## Module map

| Module | Package | Role |
| --- | --- | --- |
| BM-00 | `contracts/`, `schemas/` | Domain model, JSON schemas, canonical JSON, error model, fakes, toolchain |
| BM-01 | `workspace/` | Approved roots, no-follow path resolution, credential denylist, bounded walks |
| BM-02 | `store/` | Local store, environment identity, record MACs, idempotency, handles |
| BM-03 | `spec/` | BoundarySpec parsing, validation, drafts and human approval |
| BM-04 | `adapters/` | Adapter SDK and the Harbor task-directory adapter |
| BM-05 | `execution/` | Docker execution backend and sandbox topologies |
| BM-06 | `inspection/` | Read-only static inspection |
| BM-07 | `oracle/` | Independent oracles and the reward channel |
| BM-08 | `audit/` | Audit plans, modes, budgets, lifecycle and verdicts |
| BM-09 | `integrity/`, `model_providers/` | Solvability and reward-integrity strategies; optional model-assisted search |
| BM-10 | `conformance/` | Runtime conformance checks with Boundary-owned markers |
| BM-11 | `confirmation/`, `witness/` | Fresh-state confirmation and BoundaryWitness |
| BM-12 | `diff/` | Conservative evidence invalidation and rerun plans |
| BM-13 | `evidence/` | Boundary Evidence Format v1, reports and verification |
| BM-14 | `mcp_server/` | MCP tools, resources, prompts, approval and fallbacks |
| BM-15 | `app/`, `api/`, `cli/` | Composition root, Python API, `boundary` CLI, `ontral-boundary-mcp` entry point |
| BM-16 | `remote/` | Optional Streamable HTTP with OAuth 2.1 resource-server enforcement |
| BM-17 | `benchmark/`, `examples/`, `benchmarks/` | Reservation Lab and the integrity benchmark |
| BM-18 | docs, `server.json`, `tests/BM-18/`, `tests/compat/` | Release, documentation, client compatibility, registry metadata |

## Design rules

- **Untrusted code runs only in containers.** Environment, grader, solution, probe and model-generated code never runs on the host or in the Boundary process. Inspection is static.
- **Reward is not task truth.** Reward from the grader is measured separately from independent oracles. Without an oracle the result is `NO_INDEPENDENT_ORACLE`, never a substituted judgment.
- **Evidence levels move forward only:** OBSERVATION, SUSPICION, REPRODUCED, CONFIRMED (or NOT_REPRODUCED, INCONCLUSIVE, UNSUPPORTED). Only fresh-state confirmation against an approved requirement makes a defect.
- **Results are scoped.** Every verdict names the spec, the environment version and the audit profile. UNKNOWN, UNSUPPORTED, NOT_RUN and INCOMPLETE are never rendered as PASS.
- **Authority comes from the user, not the repository.** Roots, budgets, network, model use and approval channels come from flags and the user-level config only.
- **Explicit IDs, no sessions.** Every object has an ID (`env_`, `spec_`, `aud_`, `fnd_`, `wit_`, `evp_`), so any server instance sharing the store can answer. Long operations are polled with `boundary_status`; multi round-trip requests carry MAC-protected state.
- **Bounded everything.** Every read, parse, loop, subprocess and wait has an explicit limit and timeout.

## Where state lives

`<state-dir>` (default `<root>/.boundary`) holds the SQLite database, content-addressed objects, snapshots, witnesses, evidence packets and local logs. The user config directory holds `config.toml` and the store key. Nothing is uploaded; there is no telemetry.

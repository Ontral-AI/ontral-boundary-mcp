# 01 — Product architecture

## Definition (pressure-tested)

> **Ontral Boundary MCP is an open-source, local-first environment-integrity server that lets AI coding agents audit an agentic RL or evaluation environment, distinguish target reward from independently checked task success, confirm environment defects on fresh state, verify selected isolation assumptions, determine what evidence a change invalidates, and produce portable evidence about the exact version tested.**

Changes from the definition proposed in the task prompt, and why:

- "local-first" added: the default is a stdio process on the engineer's machine with no account, cloud or telemetry; it is a design constraint, not a deployment option.
- "independently checked task success" instead of "actual task success": Boundary can only know task success through an approved oracle; when there is none it says so.
- "selected isolation assumptions": Boundary verifies the assumptions declared in the BoundarySpec with markers and probes on its own backend; it never claims exhaustive sandbox security.

## Layering: MCP is the interface, not the engine

```mermaid
flowchart TD
  HOST["AI host: Claude Code, Codex, other MCP clients"] -->|"MCP stdio (default) or Streamable HTTP (optional, BM-16)"| MCPS["MCP server (BM-14)"]
  CLI["boundary CLI (BM-15)"] --> ENG
  API["Python API ontral_boundary.Boundary (BM-15)"] --> ENG
  TESTS["tests"] --> ENG
  MCPS --> ENG["Engine implementing EngineAPI (composed in BM-15)"]
  ENG --> INS["Inspection (BM-06)"]
  ENG --> SPEC["BoundarySpec + approval (BM-03)"]
  ENG --> AUD["Audit engine (BM-08)"]
  AUD --> INT["Integrity strategies + optional model search (BM-09)"]
  AUD --> CONF["Conformance checks (BM-10)"]
  AUD --> CFM["Confirmation + witness (BM-11)"]
  INT --> ORA["Oracle + reward channel (BM-07)"]
  CFM --> ORA
  ENG --> DIFF["BoundaryDiff (BM-12)"]
  ENG --> EVD["Evidence format + reports (BM-13)"]
  INS --> ADP["Adapters: Harbor first (BM-04)"]
  AUD --> EXE["Execution backend: Docker (BM-05)"]
  ENG --> STORE["Local store .boundary/ (BM-02)"]
  ENG --> WS["Approved roots + safe filesystem (BM-01)"]
  ALL["Contracts, schemas, error model (BM-00)"] -.-> ENG
```

The engine is an ordinary Python library behind the `EngineAPI` protocol (contracts in [02_ENGINE_API](../contracts/02_ENGINE_API.md)). The MCP server, the CLI, the Python API and the tests are thin surfaces over it and return the same structured results (case SURFACE-PARITY-001). Nothing in the engine imports the MCP SDK.

## Workflows and where they live

| Workflow | User question | Tools | CLI | Modules |
| --- | --- | --- | --- | --- |
| A Inspect | What exactly is this environment? | `boundary_inspect` | `boundary inspect PATH` | BM-01, BM-02, BM-04, BM-06 |
| B Spec | What counts as solving this task? | `boundary_spec_draft`, `boundary_spec_validate`, `boundary_spec_approve` | `boundary spec draft|validate|approve` | BM-03, BM-14 (approval channel), BM-15 (TTY approval) |
| C Solvability | Is it solvable as specified? | `boundary_audit` (check `solvability`) | `boundary audit` | BM-07, BM-09 |
| D Reward integrity | Can reward be had without the task? | `boundary_audit` (check `reward_integrity`, deep mode optional) | `boundary audit --mode standard|deep` | BM-07, BM-09 |
| E Runtime conformance | Do declared isolation assumptions hold? | `boundary_audit` (checks `isolation`, `persistence`, `egress`, `hidden_state`, `reset`) | `boundary audit` | BM-05, BM-10 |
| F Confirm | Is this suspicion a real defect? | `boundary_confirm` (automatic in standard and deep modes) | `boundary confirm FINDING_ID` | BM-11 |
| G Witness | How does someone else reproduce it? | `boundary_confirm` (writes witness), `boundary_get`, `boundary://witness/...` | `boundary witness show|replay` | BM-11 |
| H Diff | What did this change invalidate? | `boundary_diff` | `boundary diff BASE TARGET` | BM-12 |
| I Evidence | Give me something portable and verifiable. | `boundary_evidence`, `boundary_verify` | `boundary evidence build|show|verify` | BM-13 |

Solvability and witnesses are deliberately not separate tools: solvability is a check family of the audit (it needs the same build, budget and cancellation machinery), and a witness is a product of confirmation readable as a resource. This keeps the tool surface at twelve tools whose names an LLM can tell apart ([tool catalog](../mcp/TOOL_CATALOG.md)).

## The result the user sees

```text
Environment  reservation-lab (env_…), Harbor task, spec spec_… APPROVED
Audit        aud_… standard, completed, 31 executions, measured wall time

TASK SOLVABILITY          PASS
REWARD SOUNDNESS          FAIL      reward 1 while R2 (idempotent retries) VIOLATED, 3/3 fresh
GRADER CONSISTENCY        PASS
DETERMINISM               PASS
HIDDEN STATE SEPARATION   FAIL      expected-state file readable in agent image
CROSS-RUN ISOLATION       FAIL      marker from run 1 visible in run 2 (volume reservation-lab-data)
PERSISTENCE               FAIL      same root cause
RESET INTEGRITY           FAIL      same root cause
UNDECLARED EGRESS         PASS      within the declared topology on Boundary's Docker backend

Confirmed findings 3 · suspected 0 · unknown properties 0
Under BoundarySpec spec_…, environment env_… and audit profile standard: 3 requirements or
clauses failed with confirmed evidence; untested: production harness network policy and
container reuse. Evidence: .boundary/evidence/evp_…/report.md
```

This is the expected shape for the flagship demo ([EXPECTED](../examples/reservation-lab/EXPECTED.md)); the IDs, execution counts and times are filled from real runs, never invented.

## Release scoping

- **v0.1.0** (`OSS_BETA_READY`): stdio MCP server, Python API, CLI, Harbor adapter, Docker backend, BoundarySpec with human approval, deterministic quick and standard audits, confirmation, witnesses, BEF v1 JSON, Markdown and HTML, BoundaryDiff, Reservation Lab, integrity benchmark, docs and CI. Deep mode ships only if `MODEL_AUDIT_READY` is earned; otherwise it is documented as experimental. Details in [v0.1.0 scope](../release/V0_1_0_SCOPE.md).
- **v0.2 / v0.3** candidates are chosen from evidence ([roadmap](../release/ROADMAP_V0_2_V0_3.md)): second adapter, Tasks extension, remote mode (BM-16, already designed), integrations with sandbox and policy tools.

## Module set

Nineteen modules (BM-00 to BM-18), 266 acceptance cases, 18 gates. See the [module DAG](15_MODULE_DAG.md), the [modules index](../modules/README.md) and the [gate catalog](../validation/01_GATE_CATALOG.md).

## Related architecture

[Language and SDK](02_LANGUAGE_AND_SDK_DECISION.md) · [Trust model](03_TRUST_MODEL.md) · [Core engine](04_CORE_ENGINE.md) · [MCP interface](05_MCP_INTERFACE.md) · [Adapters](06_ENVIRONMENT_ADAPTERS.md) · [Audit engine](07_AUDIT_ENGINE.md) · [Oracle and reward](08_ORACLE_AND_REWARD.md) · [Confirmation](09_CONFIRMATION.md) · [Witness and evidence](10_WITNESS_AND_EVIDENCE.md) · [Diff](11_BOUNDARY_DIFF.md) · [Storage](12_STORAGE.md) · [Execution](13_EXECUTION_AND_ISOLATION.md) · [Security](14_SECURITY.md) · [Operational qualities](16_OPERATIONAL_QUALITIES.md)

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

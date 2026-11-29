# Modules — 19 modules

Each folder contains exactly three files: `ARCHITECTURE.md`, a standalone `BUILD_PROMPT.md` and `ACCEPTANCE.md`. Module IDs are ownership boundaries inside one Python package (`ontral_boundary`), not services.

| ID | Module | Layer | Release | Hard dependencies | Cases | Files |
| --- | --- | --- | --- | --- | ---: | --- |
| BM-00 | Contracts, schemas, error model and toolchain | Foundation | v0.1.0 | — | 12 | [Architecture](BM-00_contracts/ARCHITECTURE.md) · [Prompt](BM-00_contracts/BUILD_PROMPT.md) · [Acceptance](BM-00_contracts/ACCEPTANCE.md) |
| BM-01 | Approved roots and safe filesystem | Core engine | v0.1.0 | BM-00 | 12 | [Architecture](BM-01_workspace/ARCHITECTURE.md) · [Prompt](BM-01_workspace/BUILD_PROMPT.md) · [Acceptance](BM-01_workspace/ACCEPTANCE.md) |
| BM-02 | Local store, identity and record integrity | Core engine | v0.1.0 | BM-00 | 12 | [Architecture](BM-02_store/ARCHITECTURE.md) · [Prompt](BM-02_store/BUILD_PROMPT.md) · [Acceptance](BM-02_store/ACCEPTANCE.md) |
| BM-03 | BoundarySpec and human approval | Core engine | v0.1.0 | BM-00, BM-02 | 12 | [Architecture](BM-03_boundary_spec/ARCHITECTURE.md) · [Prompt](BM-03_boundary_spec/BUILD_PROMPT.md) · [Acceptance](BM-03_boundary_spec/ACCEPTANCE.md) |
| BM-04 | Adapter SDK and Harbor task adapter | Environment | v0.1.0 | BM-00, BM-01 | 14 | [Architecture](BM-04_adapters/ARCHITECTURE.md) · [Prompt](BM-04_adapters/BUILD_PROMPT.md) · [Acceptance](BM-04_adapters/ACCEPTANCE.md) |
| BM-05 | Execution backend (Docker) and sandbox topologies | Environment | v0.1.0 | BM-00, BM-01 | 14 | [Architecture](BM-05_execution/ARCHITECTURE.md) · [Prompt](BM-05_execution/BUILD_PROMPT.md) · [Acceptance](BM-05_execution/ACCEPTANCE.md) |
| BM-06 | Read-only environment inspection | Environment | v0.1.0 | BM-01, BM-02, BM-04 | 10 | [Architecture](BM-06_inspection/ARCHITECTURE.md) · [Prompt](BM-06_inspection/BUILD_PROMPT.md) · [Acceptance](BM-06_inspection/ACCEPTANCE.md) |
| BM-07 | Independent oracle and reward channel | Audit | v0.1.0 | BM-03, BM-04, BM-05 | 13 | [Architecture](BM-07_oracle_reward/ARCHITECTURE.md) · [Prompt](BM-07_oracle_reward/BUILD_PROMPT.md) · [Acceptance](BM-07_oracle_reward/ACCEPTANCE.md) |
| BM-08 | Audit engine: plans, modes, budgets, lifecycle and verdicts | Audit | v0.1.0 | BM-02, BM-03, BM-05, BM-06 | 17 | [Architecture](BM-08_audit_engine/ARCHITECTURE.md) · [Prompt](BM-08_audit_engine/BUILD_PROMPT.md) · [Acceptance](BM-08_audit_engine/ACCEPTANCE.md) |
| BM-09 | Solvability and reward-integrity strategies with optional model-assisted search | Audit | v0.1.0 | BM-07, BM-08 | 17 | [Architecture](BM-09_integrity_strategies/ARCHITECTURE.md) · [Prompt](BM-09_integrity_strategies/BUILD_PROMPT.md) · [Acceptance](BM-09_integrity_strategies/ACCEPTANCE.md) |
| BM-10 | Runtime conformance checks with non-destructive markers | Audit | v0.1.0 | BM-05, BM-08 | 13 | [Architecture](BM-10_conformance_checks/ARCHITECTURE.md) · [Prompt](BM-10_conformance_checks/BUILD_PROMPT.md) · [Acceptance](BM-10_conformance_checks/ACCEPTANCE.md) |
| BM-11 | Fresh-state confirmation and BoundaryWitness | Evidence | v0.1.0 | BM-05, BM-07, BM-08 | 13 | [Architecture](BM-11_confirmation_witness/ARCHITECTURE.md) · [Prompt](BM-11_confirmation_witness/BUILD_PROMPT.md) · [Acceptance](BM-11_confirmation_witness/ACCEPTANCE.md) |
| BM-12 | BoundaryDiff: conservative evidence invalidation and rerun plans | Evidence | v0.1.0 | BM-02, BM-06 | 12 | [Architecture](BM-12_boundary_diff/ARCHITECTURE.md) · [Prompt](BM-12_boundary_diff/BUILD_PROMPT.md) · [Acceptance](BM-12_boundary_diff/ACCEPTANCE.md) |
| BM-13 | Boundary Evidence Format v1, reports and verification | Evidence | v0.1.0 | BM-02, BM-08, BM-11 | 13 | [Architecture](BM-13_evidence/ARCHITECTURE.md) · [Prompt](BM-13_evidence/BUILD_PROMPT.md) · [Acceptance](BM-13_evidence/ACCEPTANCE.md) |
| BM-14 | MCP server: tools, resources, prompts, approval and fallback lifecycle | Interface | v0.1.0 | BM-00, BM-01 | 28 | [Architecture](BM-14_mcp_server/ARCHITECTURE.md) · [Prompt](BM-14_mcp_server/BUILD_PROMPT.md) · [Acceptance](BM-14_mcp_server/ACCEPTANCE.md) |
| BM-15 | Engine composition root, Python API and CLI | Interface | v0.1.0 | BM-03, BM-06, BM-08, BM-09, BM-10, BM-11, BM-12, BM-13, BM-14, BM-17 | 14 | [Architecture](BM-15_api_cli_composition/ARCHITECTURE.md) · [Prompt](BM-15_api_cli_composition/BUILD_PROMPT.md) · [Acceptance](BM-15_api_cli_composition/ACCEPTANCE.md) |
| BM-16 | Optional remote mode: Streamable HTTP with OAuth 2.1 resource-server enforcement | Interface | v0.3.0 | BM-02, BM-14 | 12 | [Architecture](BM-16_remote_mode/ARCHITECTURE.md) · [Prompt](BM-16_remote_mode/BUILD_PROMPT.md) · [Acceptance](BM-16_remote_mode/ACCEPTANCE.md) |
| BM-17 | Reservation Lab demo and environment-integrity benchmark | Reference | v0.1.0 | BM-00, BM-04 | 13 | [Architecture](BM-17_reservation_lab_benchmark/ARCHITECTURE.md) · [Prompt](BM-17_reservation_lab_benchmark/BUILD_PROMPT.md) · [Acceptance](BM-17_reservation_lab_benchmark/ACCEPTANCE.md) |
| BM-18 | Release, documentation, client compatibility and registry metadata | Release | v0.1.0 | BM-14, BM-15, BM-17 | 15 | [Architecture](BM-18_release/ARCHITECTURE.md) · [Prompt](BM-18_release/BUILD_PROMPT.md) · [Acceptance](BM-18_release/ACCEPTANCE.md) |

The DAG, owned paths and critical path are in [the module DAG](../architecture/15_MODULE_DAG.md) and [critical path analysis](../orchestration/04_CRITICAL_PATH.md).

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

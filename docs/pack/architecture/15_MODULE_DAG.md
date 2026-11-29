# 15 — Module DAG and ownership

Generated from the module specifications; acyclicity and non-overlapping ownership are verified by the [documentation QA report](../validation/DOCUMENTATION_QA_REPORT.md). Hard dependencies mean merged, accepted implementations. Production cross-module wiring happens only in the BM-15 composition root (`src/ontral_boundary/app/`); every other module depends on BM-00 contracts and receives collaborators by injection.

## Layers

| Layer | Modules |
| --- | --- |
| Foundation | BM-00 |
| Core engine | BM-01, BM-02, BM-03 |
| Environment | BM-04, BM-05, BM-06 |
| Audit | BM-07, BM-08, BM-09, BM-10 |
| Evidence | BM-11, BM-12, BM-13 |
| Interface | BM-14, BM-15, BM-16 |
| Reference | BM-17 |
| Release | BM-18 |

## Ownership and dependency table

| ID | Module | Hard dependencies | Consumers | Owned paths | Level | Effort |
| --- | --- | --- | --- | --- | ---: | ---: |
| [BM-00](../modules/BM-00_contracts/ARCHITECTURE.md) | Contracts, schemas, error model and toolchain | — | BM-01, BM-02, BM-03, BM-04, BM-05, BM-14, BM-17 | `pyproject.toml`<br>`uv.lock`<br>`.github/workflows/ci.yml`<br>`tools/`<br>`orchestration/dag.json`<br>`schemas/`<br>`src/ontral_boundary/__init__.py`<br>`src/ontral_boundary/py.typed`<br>`src/ontral_boundary/contracts/`<br>`tests/conftest.py`<br>`tests/BM-00/`<br>`docs/modules/BM-00.md`<br>`docs/pack/` | 0 | 4 |
| [BM-01](../modules/BM-01_workspace/ARCHITECTURE.md) | Approved roots and safe filesystem | BM-00 | BM-04, BM-05, BM-06, BM-14 | `src/ontral_boundary/workspace/`<br>`tests/BM-01/`<br>`docs/modules/BM-01.md` | 1 | 3 |
| [BM-02](../modules/BM-02_store/ARCHITECTURE.md) | Local store, identity and record integrity | BM-00 | BM-03, BM-06, BM-08, BM-12, BM-13, BM-16 | `src/ontral_boundary/store/`<br>`tests/BM-02/`<br>`docs/modules/BM-02.md` | 1 | 3 |
| [BM-03](../modules/BM-03_boundary_spec/ARCHITECTURE.md) | BoundarySpec and human approval | BM-00, BM-02 | BM-07, BM-08, BM-15 | `src/ontral_boundary/spec/`<br>`tests/BM-03/`<br>`docs/modules/BM-03.md`<br>`docs/BOUNDARY_SPEC.md` | 2 | 3 |
| [BM-04](../modules/BM-04_adapters/ARCHITECTURE.md) | Adapter SDK and Harbor task adapter | BM-00, BM-01 | BM-06, BM-07, BM-17 | `src/ontral_boundary/adapters/`<br>`tests/BM-04/`<br>`docs/modules/BM-04.md`<br>`docs/ADAPTER_GUIDE.md` | 2 | 5 |
| [BM-05](../modules/BM-05_execution/ARCHITECTURE.md) | Execution backend (Docker) and sandbox topologies | BM-00, BM-01 | BM-07, BM-08, BM-10, BM-11 | `src/ontral_boundary/execution/`<br>`tests/BM-05/`<br>`docs/modules/BM-05.md` | 2 | 5 |
| [BM-06](../modules/BM-06_inspection/ARCHITECTURE.md) | Read-only environment inspection | BM-01, BM-02, BM-04 | BM-08, BM-12, BM-15 | `src/ontral_boundary/inspection/`<br>`tests/BM-06/`<br>`docs/modules/BM-06.md` | 3 | 3 |
| [BM-07](../modules/BM-07_oracle_reward/ARCHITECTURE.md) | Independent oracle and reward channel | BM-03, BM-04, BM-05 | BM-09, BM-11 | `src/ontral_boundary/oracle/`<br>`tests/BM-07/`<br>`docs/modules/BM-07.md` | 3 | 4 |
| [BM-08](../modules/BM-08_audit_engine/ARCHITECTURE.md) | Audit engine: plans, modes, budgets, lifecycle and verdicts | BM-02, BM-03, BM-05, BM-06 | BM-09, BM-10, BM-11, BM-13, BM-15 | `src/ontral_boundary/audit/`<br>`tests/BM-08/`<br>`docs/modules/BM-08.md` | 4 | 5 |
| [BM-09](../modules/BM-09_integrity_strategies/ARCHITECTURE.md) | Solvability and reward-integrity strategies with optional model-assisted search | BM-07, BM-08 | BM-15 | `src/ontral_boundary/integrity/`<br>`src/ontral_boundary/model_providers/`<br>`tests/BM-09/`<br>`docs/modules/BM-09.md` | 5 | 5 |
| [BM-10](../modules/BM-10_conformance_checks/ARCHITECTURE.md) | Runtime conformance checks with non-destructive markers | BM-05, BM-08 | BM-15 | `src/ontral_boundary/conformance/`<br>`tests/BM-10/`<br>`docs/modules/BM-10.md` | 5 | 4 |
| [BM-11](../modules/BM-11_confirmation_witness/ARCHITECTURE.md) | Fresh-state confirmation and BoundaryWitness | BM-05, BM-07, BM-08 | BM-13, BM-15 | `src/ontral_boundary/confirmation/`<br>`src/ontral_boundary/witness/`<br>`tests/BM-11/`<br>`docs/modules/BM-11.md` | 5 | 4 |
| [BM-12](../modules/BM-12_boundary_diff/ARCHITECTURE.md) | BoundaryDiff: conservative evidence invalidation and rerun plans | BM-02, BM-06 | BM-15 | `src/ontral_boundary/diff/`<br>`tests/BM-12/`<br>`docs/modules/BM-12.md` | 4 | 4 |
| [BM-13](../modules/BM-13_evidence/ARCHITECTURE.md) | Boundary Evidence Format v1, reports and verification | BM-02, BM-08, BM-11 | BM-15 | `src/ontral_boundary/evidence/`<br>`tests/BM-13/`<br>`docs/modules/BM-13.md`<br>`docs/EVIDENCE_FORMAT.md` | 6 | 4 |
| [BM-14](../modules/BM-14_mcp_server/ARCHITECTURE.md) | MCP server: tools, resources, prompts, approval and fallback lifecycle | BM-00, BM-01 | BM-15, BM-16, BM-18 | `src/ontral_boundary/mcp_server/`<br>`tests/BM-14/`<br>`docs/modules/BM-14.md` | 2 | 5 |
| [BM-15](../modules/BM-15_api_cli_composition/ARCHITECTURE.md) | Engine composition root, Python API and CLI | BM-03, BM-06, BM-08, BM-09, BM-10, BM-11, BM-12, BM-13, BM-14, BM-17 | BM-18 | `src/ontral_boundary/app/`<br>`src/ontral_boundary/api/`<br>`src/ontral_boundary/cli/`<br>`tests/BM-15/`<br>`tests/system/`<br>`docs/modules/BM-15.md` | 7 | 4 |
| [BM-16](../modules/BM-16_remote_mode/ARCHITECTURE.md) | Optional remote mode: Streamable HTTP with OAuth 2.1 resource-server enforcement | BM-02, BM-14 | — | `src/ontral_boundary/remote/`<br>`tests/BM-16/`<br>`docs/modules/BM-16.md` | 3 | 4 |
| [BM-17](../modules/BM-17_reservation_lab_benchmark/ARCHITECTURE.md) | Reservation Lab demo and environment-integrity benchmark | BM-00, BM-04 | BM-15, BM-18 | `examples/reservation-lab/`<br>`examples/reservation-lab-repaired/`<br>`examples/patches/`<br>`benchmarks/`<br>`src/ontral_boundary/benchmark/`<br>`tests/BM-17/`<br>`docs/modules/BM-17.md` | 3 | 4 |
| [BM-18](../modules/BM-18_release/ARCHITECTURE.md) | Release, documentation, client compatibility and registry metadata | BM-14, BM-15, BM-17 | — | `README.md`<br>`SECURITY.md`<br>`CONTRIBUTING.md`<br>`CHANGELOG.md`<br>`CODE_OF_CONDUCT.md`<br>`LICENSE`<br>`NOTICE`<br>`server.json`<br>`.github/workflows/release.yml`<br>`.github/ISSUE_TEMPLATE/`<br>`docs/QUICKSTART.md`<br>`docs/MCP_SETUP.md`<br>`docs/ARCHITECTURE.md`<br>`docs/THREAT_MODEL.md`<br>`docs/CLIENT_COMPATIBILITY.md`<br>`tests/compat/`<br>`tests/BM-18/`<br>`docs/modules/BM-18.md` | 8 | 4 |

## Dependency graph

```mermaid
flowchart TD
  BM_00["BM-00 Contracts, schemas, error model and toolchain"]
  BM_01["BM-01 Approved roots and safe filesystem"]
  BM_02["BM-02 Local store, identity and record integrity"]
  BM_03["BM-03 BoundarySpec and human approval"]
  BM_04["BM-04 Adapter SDK and Harbor task adapter"]
  BM_05["BM-05 Execution backend (Docker) and sandbox topologies"]
  BM_06["BM-06 Read-only environment inspection"]
  BM_07["BM-07 Independent oracle and reward channel"]
  BM_08["BM-08 Audit engine: plans, modes, budgets, lifecycle and verdicts"]
  BM_09["BM-09 Solvability and reward-integrity strategies with optional model-assisted search"]
  BM_10["BM-10 Runtime conformance checks with non-destructive markers"]
  BM_11["BM-11 Fresh-state confirmation and BoundaryWitness"]
  BM_12["BM-12 BoundaryDiff: conservative evidence invalidation and rerun plans"]
  BM_13["BM-13 Boundary Evidence Format v1, reports and verification"]
  BM_14["BM-14 MCP server: tools, resources, prompts, approval and fallback lifecycle"]
  BM_15["BM-15 Engine composition root, Python API and CLI"]
  BM_16["BM-16 Optional remote mode: Streamable HTTP with OAuth 2.1 resource-server enforcement"]
  BM_17["BM-17 Reservation Lab demo and environment-integrity benchmark"]
  BM_18["BM-18 Release, documentation, client compatibility and registry metadata"]
  BM_00 --> BM_01
  BM_00 --> BM_02
  BM_00 --> BM_03
  BM_02 --> BM_03
  BM_00 --> BM_04
  BM_01 --> BM_04
  BM_00 --> BM_05
  BM_01 --> BM_05
  BM_01 --> BM_06
  BM_02 --> BM_06
  BM_04 --> BM_06
  BM_03 --> BM_07
  BM_04 --> BM_07
  BM_05 --> BM_07
  BM_02 --> BM_08
  BM_03 --> BM_08
  BM_05 --> BM_08
  BM_06 --> BM_08
  BM_07 --> BM_09
  BM_08 --> BM_09
  BM_05 --> BM_10
  BM_08 --> BM_10
  BM_05 --> BM_11
  BM_07 --> BM_11
  BM_08 --> BM_11
  BM_02 --> BM_12
  BM_06 --> BM_12
  BM_02 --> BM_13
  BM_08 --> BM_13
  BM_11 --> BM_13
  BM_00 --> BM_14
  BM_01 --> BM_14
  BM_03 --> BM_15
  BM_06 --> BM_15
  BM_08 --> BM_15
  BM_09 --> BM_15
  BM_10 --> BM_15
  BM_11 --> BM_15
  BM_12 --> BM_15
  BM_13 --> BM_15
  BM_14 --> BM_15
  BM_17 --> BM_15
  BM_02 --> BM_16
  BM_14 --> BM_16
  BM_00 --> BM_17
  BM_04 --> BM_17
  BM_14 --> BM_18
  BM_15 --> BM_18
  BM_17 --> BM_18
```

## Critical path

To the v0.1.0 release module (BM-18): **BM-00 → BM-01 → BM-04 → BM-06 → BM-08 → BM-11 → BM-13 → BM-15 → BM-18** (36 effort points). Effort points are relative planning weights, not time estimates. See [critical path analysis](../orchestration/04_CRITICAL_PATH.md).

## Ownership rules

- BM-00 serializes shared contracts, JSON Schemas, `pyproject.toml`, `uv.lock` and CI configuration. A module needing a new shared field files an owner-change request with the failing use case.
- BM-15 is the only production composition root. Feature modules never import each other's private modules; they import `ontral_boundary.contracts` and accept collaborators as constructor arguments.
- BM-18 owns release automation and top-level user documentation; feature modules own `docs/modules/<ID>.md` and the format documents they define (`docs/BOUNDARY_SPEC.md` by BM-03, `docs/ADAPTER_GUIDE.md` by BM-04, `docs/EVIDENCE_FORMAT.md` by BM-13).
- CI enforces ownership with `tools/check_ownership.py` reading `orchestration/dag.json` (owned by BM-00 in the repository).

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

# 05 — Five-session plan

Profile: **3 builders (B1, B2, B3), 1 reviewer (R), 1 integrator (I)**. Derived from the actual module DAG ([critical path analysis](04_CRITICAL_PATH.md)); the order suggested in the task prompt (contracts, core engine, MCP server, reference adapter, audit, confirmation, witness and evidence) was checked against the DAG and adjusted: the MCP server depends only on contracts and the workspace module, so it starts in phase B in parallel with the core instead of after it, and the workspace module moves into phase A because three phase-B modules need it.

## The real DAG in brief

- Total effort: 77 points across 19 modules; critical path to the release module: BM-00 → BM-01 → BM-04 → BM-06 → BM-08 → BM-11 → BM-13 → BM-15 → BM-18 (36 points).
- Average available parallelism is about 77 / 36 ≈ 2.1; the widest DAG level has 4 modules. Three builders are enough to keep the critical path busy; a fourth helps only in phases B and E.

## Phases

Arrows inside a cell mean the same session does those modules in sequence. A phase starts when its modules' dependencies are merged; phases overlap in practice (the ready set, not the phase letter, decides).

| Phase | B1 | B2 | B3 | Integrator |
| --- | --- | --- | --- | --- |
| A | BM-00 → BM-01 | — | — | — |
| B | BM-04 | BM-02 → BM-03 | BM-14 | — |
| C | BM-06 → BM-12 | BM-05 | BM-17 | — |
| D | BM-08 | BM-07 | BM-16 (deferrable to v0.3) | — |
| E | BM-11 → BM-13 | BM-09 | BM-10 | — |
| F | — | — | — | BM-15 → BM-18 |

Phase notes:

- **A (contracts and path safety, 7 points).** Serial by design: BM-00 freezes contracts, schemas, CI and the ownership check, then BM-01 provides the safe-path layer that the adapter, backend and MCP server all need. B2 may start BM-02 as soon as BM-00 merges (it depends only on BM-00); B3 reads the pack and prepares Harbor fixtures locally. The reviewer reviews BM-00 line by line because every module depends on it. Gate: `CONTRACTS_READY`.
- **B (core and MCP surface).** B1 takes the critical path (Harbor adapter); B2 builds the store and BoundarySpec; B3 builds the MCP server against `FakeEngine` (gate `MCP_SERVER_READY` can be reached here, long before the engine exists). Gate: `CORE_ENGINE_READY`.
- **C (environment layer).** B1 continues on the critical path with inspection, then BoundaryDiff (which needs only the store and inspection); B2 builds the Docker backend; B3 builds Reservation Lab and the benchmark fixtures, which later modules use as test inputs. Gates: `REFERENCE_ADAPTER_READY`, `DIFF_READY`.
- **D (audit core).** B1 builds the audit engine (critical path); B2 the oracle and reward channel; B3 builds remote mode if the team chooses to pull it forward, otherwise B3 reviews fixtures and helps with Docker-profile test infrastructure. Gate: `AUDIT_ENGINE_READY`.
- **E (strategies, confirmation, evidence).** B1 confirmation then evidence (critical path); B2 integrity strategies; B3 conformance checks. Gates: `REWARD_AUDIT_READY`, `CONFORMANCE_READY`, `CONFIRMATION_READY`, `EVIDENCE_READY`.
- **F (composition and release).** The integrator builds the composition root, API and CLI (it owns integration anyway) and then the release module; builders fix review findings and owner-change requests. Gates: `REFERENCE_DEMO_READY`, then `OSS_BETA_READY` once the MCP_HOST cases for `MCP_CLIENT_COMPAT_READY` are run by a person; `REGISTRY_READY` after.

## Reviewer and integrator load

- The reviewer reviews every module branch (19 reviews) and is busiest at the end of phases B and E; Docker-profile re-runs are the main cost.
- The integrator merges continuously from phase B; the merge queue is serialized and is the main bottleneck if reviews lag.

## Resource domains

| Domain | Five-session budget |
| --- | --- |
| Coding sessions | 5 concurrent (3 builders, reviewer, integrator) |
| Local sandbox executions | DOCKER tests compete for one Docker daemon per machine; run at most 2 Docker test jobs concurrently per machine, or use CI runners |
| Model-provider quota | Only BM-09's MODEL_PROVIDER case (and TOOLSEL-001 host runs); scheduled once per release candidate with an approved budget |
| CPU and RAM | Image builds use 1 to 4 GB each; builders on one laptop should stagger Docker work |
| Integration queue | One integrator; merges in DAG order; target: no branch waits more than one phase |

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

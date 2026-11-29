# 04 — Core engine

## Shape

The engine is a set of services with explicit constructor dependencies, composed once in `ontral_boundary.app.compose` (BM-15) into an `Engine` that implements the `EngineAPI` protocol from BM-00. Every surface (MCP, CLI, Python API, tests) calls `EngineAPI`; no surface reaches past it.

| Service | Module | Responsibility |
| --- | --- | --- |
| `RootScope`, `SafePath`, `Snapshot` | BM-01 | Approved roots, safe paths, bounded reads, verified snapshots |
| `Store` | BM-02 | SQLite + CAS + MACs, identity hashing, handles, idempotency, recovery |
| `SpecService` | BM-03 | Parse, validate, draft, approval records, status |
| Adapter registry, `HarborAdapter` | BM-04 | Detect, describe, plan, parse reward |
| `DockerBackend` | BM-05 | Build, run, copy, topologies, cleanup, receipts |
| `InspectionService` | BM-06 | Manifests and static observations |
| `RewardChannel`, `OracleService` | BM-07 | Reward with provenance; independent outcomes |
| `AuditEngine` | BM-08 | Plans, budgets, runner, lifecycle, aggregation |
| Integrity strategies, provider registry | BM-09 | Solvability, reward integrity, consistency, determinism, model search |
| Conformance strategies | BM-10 | Persistence, cross-run, hidden state, reachability, reset |
| `ConfirmationService`, `WitnessBuilder` | BM-11 | Fresh-state confirmation; witnesses |
| `DiffService` | BM-12 | Evidence invalidation and rerun plans |
| `EvidenceService` | BM-13 | BEF v1 packets, reports, verification, signatures |

## EngineAPI operations

`inspect`, `spec_draft`, `spec_validate`, `spec_approval_request`, `spec_approve`, `audit_start`, `audit_wait`, `audit_status`, `cancel`, `confirm_start`, `diff`, `evidence_build`, `verify`, `get`, `read_resource`. Signatures and models are in [the EngineAPI contract](../contracts/02_ENGINE_API.md). Every operation takes a `CallContext` carrying the principal, the root scope, the authority configuration, a deadline, a cancel token and the calling surface.

## Concurrency model

- The engine is synchronous at its API and thread-safe; long work runs in the audit runner's bounded worker pool (default two concurrent runs per audit, configurable up to a user ceiling).
- Async surfaces (the MCP server) call the engine through `anyio.to_thread`, so a slow inspection never blocks a status call.
- Cross-process coordination goes through the store: a CLI process and an MCP server process can share one state directory; cancellation uses a durable flag polled by the owning runner plus an in-process event.
- Each RUNNING audit has an owner (process ID and boot identifier) and a heartbeat; the startup recovery sweep converts audits with dead owners to INCOMPLETE and cleans their labeled resources.

## Request walk-through: `boundary_audit` in standard mode

1. BM-14 validates arguments, builds `CallContext` from settings and the transport, and calls `audit_start`.
2. BM-08 loads the manifest (BM-06), re-verifies identity by full hash (BM-02), checks spec status (BM-03), checks authorization for the mode, reserves the idempotency key, plans steps against backend and adapter capabilities, persists CREATED, schedules, and returns `audit_id`.
3. BM-14 calls `audit_wait` for up to `wait_s`, streaming progress if requested.
4. The runner builds the image once from a verified snapshot (BM-01, BM-05) and executes strategy steps (BM-09, BM-10), each run producing a receipt and, where relevant, reward observations and oracle outcomes (BM-07).
5. Suspicions go to the confirmer (BM-11) within the confirmation budget; confirmed findings get witnesses.
6. Aggregation (BM-00 verdict functions) produces properties, the overall verdict, limits and the scoped statement; the record becomes terminal.
7. BM-14 returns either RUNNING with `poll_after_ms`, or the concise terminal result with resource links.

## Why not a workflow engine, queue or service mesh

V4 had a durable workflow ledger, a supervisor and multiple services. For a local tool with one user and bounded audits measured in minutes, a thread pool, SQLite and labeled containers give the needed durability (crash recovery, cancellation from any process, idempotency) with nothing to operate. The [V4 map](../migration/V4_TO_MCP_MAP.md) records each simplification.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

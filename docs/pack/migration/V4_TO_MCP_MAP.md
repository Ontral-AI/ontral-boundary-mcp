# V4 to Boundary MCP module map

Every V4 product module (OB4-00 to OB4-41) classified for the OSS MCP product. V4 is used as an idea library; Boundary MCP is independently coherent and does not depend on V4 artifacts. The V4 pack itself is unchanged.

Classifications: REUSE-CONCEPT 6, SIMPLIFY 17, MERGE 4, DEFER 6, DROP 9.

- **REUSE-CONCEPT**: the idea carries over largely intact, re-implemented for the local OSS context.
- **SIMPLIFY**: the responsibility survives in much smaller form.
- **MERGE**: the responsibility is folded into another module's job.
- **DEFER**: plausible later, not in v0.1 (and not designed beyond extension points).
- **DROP**: out of scope for this product.

| V4 module | V4 name | Classification | MCP target | Rationale |
| --- | --- | --- | --- | --- |
| OB4-00 | Contracts, canonical identity and toolchain | SIMPLIFY | BM-00 | Same role (shared records, verdicts, canonical JSON, CI), without tenant records, port explosion or supervisor-compiled gates. |
| OB4-01 | Identity, tenancy and authorization | DEFER | BM-16 | Local mode has one OS user; remote mode uses standard OAuth resource-server checks and per-principal handle binding. Tenancy, RBAC and separation of duty are enterprise features deferred to any future platform. |
| OB4-02 | Persistence and object storage | SIMPLIFY | BM-02 | PostgreSQL and object storage replaced by SQLite plus a content-addressed directory with record MACs. |
| OB4-03 | Artifact and version registry | SIMPLIFY | BM-02, BM-06 | Version identity becomes content-derived environment IDs and component digests; no registry service or alias resolution. |
| OB4-04 | Durable workflow and budget ledger | SIMPLIFY | BM-08 | One audit runner with reservation-based budgets and a durable cancel flag replaces the workflow engine and ledger. |
| OB4-05 | BoundaryContract | SIMPLIFY | BM-03 | The contract becomes a small TOML BoundarySpec with requirement IDs, isolation and network clauses and human approval. |
| OB4-06 | Environment inventory collectors | SIMPLIFY | BM-06, BM-04 | Read-only inspection of one environment directory through an adapter; no cluster or cloud collectors. |
| OB4-07 | Effective Capability Graph | DEFER | — | A full capability-composition graph is not needed for single-environment audits; static observations and the reachability matrix cover v0.1. Revisit if users audit multi-service tool ecosystems. |
| OB4-08 | Capability conformance analysis | DEFER | — | Depends on the capability graph; v0.1 compares declared clauses with marker and reachability evidence directly in BM-10. |
| OB4-09 | Safe conformance test catalog and runner | SIMPLIFY | BM-10 | A fixed set of benign marker, scan and reachability checks inside Boundary-owned topologies replaces the catalog and authorization envelopes. |
| OB4-10 | Multi-run isolation harness | SIMPLIFY | BM-10, BM-05 | Sequential and concurrent marker runs with stand-in volumes replace the isolation matrix. |
| OB4-11 | Execution adapters | SIMPLIFY | BM-05 | One Docker CLI backend with hardened defaults; hosted sandboxes become future backends. |
| OB4-12 | Operation, credential and model-provider broker | MERGE | BM-09, BM-05 | Credentials are never brokered (none enter sandboxes); the model-provider part becomes BM-09's optional provider plugins. |
| OB4-13 | Task contracts | MERGE | BM-03, BM-07 | Requirements live in the BoundarySpec; checks live in the oracle service. |
| OB4-14 | Safe reference environment (Reservation Lab) and fixtures | REUSE-CONCEPT | BM-17 | Reservation Lab survives as a single Harbor task with three designed defects plus a repaired version and a benchmark. |
| OB4-15 | Independent task oracle | REUSE-CONCEPT | BM-07 | Core principle kept: independent outcomes, NO_INDEPENDENT_ORACLE, no model judges. |
| OB4-16 | Target reward channel | MERGE | BM-07 | Reward reading with provenance sits next to the oracle so the two are always reported side by side. |
| OB4-17 | Observation recording | SIMPLIFY | BM-02, BM-08 | Execution receipts, audit timelines and the CAS replace sealed observation streams. |
| OB4-18 | Training adapters and checkpoint lifecycle | DROP | — | Boundary MCP audits environments before training; it does not train models. |
| OB4-19 | Trial plans and allocation | DROP | — | No training trials; audit plans in BM-08 cover the needed planning. |
| OB4-20 | Bounded trial controller and measurement | DROP | — | No learning-trajectory measurement in the OSS product. |
| OB4-21 | Warning analysis | DROP | — | No predictive warnings; the principle "warnings are not defects" survives as evidence levels (SUSPICION is not a defect). |
| OB4-22 | Learning-capability coupling analysis | DROP | — | Requires training runs and capability graphs; outside an environment intake audit. |
| OB4-23 | Investigation planner and grader probe search | REUSE-CONCEPT | BM-09 | Becomes deterministic mutation operators, declared shortcut probes and the optional bounded model search. |
| OB4-24 | Defect confirmation and fresh verification | REUSE-CONCEPT | BM-11 | Kept nearly intact: fresh resets, exact version, controls, approved requirement check. |
| OB4-25 | BoundaryWitness and witness reduction | REUSE-CONCEPT | BM-11 | Witness becomes a public, redacted, replayable schema; reduction is replaced by deterministic recipes. |
| OB4-26 | Repair planning | SIMPLIFY | BM-11, BM-14 | Repairs are the host model's job; Boundary supplies witnesses, the `prepare_environment_fix` prompt and cross-version witness replay to check fixes. |
| OB4-27 | Policy IR and compiler | DROP | — | Policy compilation competes with OpenShell's strengths; out of scope. |
| OB4-28 | Enforcement backend adapters | DEFER | — | Possible later as evidence inputs from policy systems (for example OpenShell logs), not as enforcement. |
| OB4-29 | Deployed-state verification | DEFER | — | Out of scope until Boundary consumes deployed policy from external systems. |
| OB4-30 | Fresh repair training comparisons | DROP | — | Requires training; outside the OSS product. |
| OB4-31 | BoundaryDiff and change revalidation | REUSE-CONCEPT | BM-12 | Kept: conservative invalidation over evidence dependencies, UNKNOWN treated as RERUN, rerun plans. |
| OB4-32 | Evidence packets and attestations | SIMPLIFY | BM-13 | Boundary Evidence Format v1 with canonical digests and optional Ed25519 signatures; no KMS or attestation service. |
| OB4-33 | Scale-aware admission and launch connectors | DROP | — | No compute admission or launch control in the OSS product. |
| OB4-34 | BoundaryPreflight orchestrator | SIMPLIFY | BM-08 | The 18-step preflight collapses into one audit loop: inspect, spec, checks, confirm, evidence. |
| OB4-35 | API, SDK and CLI | SIMPLIFY | BM-15, BM-14 | Python API and CLI over one engine, plus the MCP server as the primary agent interface. |
| OB4-36 | Operator console | DROP | — | Replaced by the MCP host, CLI output and static HTML reports. |
| OB4-37 | Production composition and migrations | MERGE | BM-15 | The composition root is part of the API/CLI module; SQLite migrations live in the store. |
| OB4-38 | Deployment and operations | SIMPLIFY | BM-18, BM-16 | Packaging, CI and an optional remote mode replace customer-VPC deployment profiles. |
| OB4-39 | Release readiness and claim register | SIMPLIFY | BM-18 | Release gates, docs-command tests and the "no untested integration claims" rule replace the claim register. |
| OB4-40 | Scientific validation | SIMPLIFY | BM-17 | A label-blind benchmark plus the externally run reality test replace the study infrastructure. |
| OB4-41 | Economics measurement | DEFER | — | Cost is reported per audit (consumption); economic studies wait for real users. |

V4's BUILD-00 build supervisor is dropped: see the [supervisor decision](../orchestration/02_SUPERVISOR_DECISION.md).

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

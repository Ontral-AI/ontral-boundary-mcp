# BM-02 — Local store, identity and record integrity

**Module architecture · Ontral Boundary MCP · Layer: Core engine · First release: v0.1.0 · V4 lineage: OB4-02, OB4-03, OB4-17 (simplified to SQLite + content-addressed files)**

## Mission

Provide Boundary's local, inspectable state: a `.boundary/` directory holding an SQLite database, a content-addressed object store, evidence and witness files and per-audit JSONL logs. Mint IDs, record every object with a MAC under a user-level key so that untrusted repository content cannot plant or alter evidence, compute environment identity hashes with a stat cache, enforce retention, and recover cleanly from crashes (orphaned audits, containers, snapshots).

## User value

Everything Boundary says is backed by records a user can open with `sqlite3` and `jq`, without an account or server. Because records are MAC-protected with a key that never lives in the repository, an engineer can trust that an evidence packet in `.boundary/` was produced by their own Boundary, not committed by someone else to make an environment look clean.

## Owned paths

Exclusive repository paths (CI's ownership check rejects edits outside them):

- `src/ontral_boundary/store/`
- `tests/BM-02/`
- `docs/modules/BM-02.md`

Planned files (responsibilities, not a request for empty stubs):

| Planned path | Responsibility |
| --- | --- |
| src/ontral_boundary/store/layout.py | State directory layout, creation with 0700 permissions, `--state-dir` handling, `.gitignore` entry. |
| src/ontral_boundary/store/db.py | SQLite connection management (WAL, busy timeout, foreign keys), migrations, typed repositories. |
| src/ontral_boundary/store/schema.sql | Tables: environments, components, specs, approvals, audits, runs, receipts, findings, finding_events, witnesses, packets, diffs, artifacts, idempotency_keys, handles, stat_cache, schema_migrations. |
| src/ontral_boundary/store/cas.py | Content-addressed object store `objects/sha256/ab/<hex>` with atomic writes and verification on read. |
| src/ontral_boundary/store/mac.py | User key management (`<user config dir>/ontral-boundary/store.key`, 0600), HMAC-SHA256 over canonical record bytes, verification. |
| src/ontral_boundary/store/identity.py | Tree hashing with stat cache; component digests by class; environment ID derivation. |
| src/ontral_boundary/store/recovery.py | Startup sweep: audits whose owner process is gone become INCOMPLETE (reason OWNER_EXITED); orphaned snapshots and labeled containers are reported for cleanup. |
| src/ontral_boundary/store/retention.py | `gc` policy: keep evidence and witnesses, expire logs and run artifacts after N days, never delete referenced objects. |
| tests/BM-02/ | Store, MAC, identity, concurrency and recovery tests. |

## Forbidden paths

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| [BM-00](../BM-00_contracts/ARCHITECTURE.md) — Contracts, schemas, error model and toolchain | Uses records, IDs, canonical JSON, `ComponentClass` and error codes STORE_INTEGRITY_ERROR, NOT_FOUND, HANDLE_EXPIRED, CONFLICT. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Consumers

This module provides `Store` (SQLite + content-addressed objects + record MACs), ID minting and environment identity hashing. Modules with a hard dependency on it: [BM-03](../BM-03_boundary_spec/ARCHITECTURE.md), [BM-06](../BM-06_inspection/ARCHITECTURE.md), [BM-08](../BM-08_audit_engine/ARCHITECTURE.md), [BM-12](../BM-12_boundary_diff/ARCHITECTURE.md), [BM-13](../BM-13_evidence/ARCHITECTURE.md), [BM-16](../BM-16_remote_mode/ARCHITECTURE.md).

- BM-06 calls `identity.hash_tree(walk_entries, classifier)` and stores the manifest.
- BM-08, BM-11, BM-12, BM-13 persist through typed repositories only; raw SQL outside this module is a review blocker.
- BM-14 and BM-16 call `handles.check_access(principal, handle)` on every read.
- BM-15 runs `recovery.sweep()` at CLI and server startup.

## API and interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `Store.open(state_dir, key_provider) -> Store` | constructor | Creates layout if absent; runs migrations; verifies key availability. |
| `store.<repo>.put(record)` / `get(id)` / `query(...)` | typed repositories | Every row stores `record_json`, `record_mac`, `schema_version`; `get` verifies the MAC and raises STORE_INTEGRITY_ERROR on mismatch. |
| `cas.put(bytes | stream) -> Digest`, `cas.open(digest)` | functions | Atomic temp+rename; size and digest verified on read. |
| `identity.hash_tree(entries, classifier) -> EnvironmentIdentity` | function | Returns per-file sha256, per-class component digests and `environment_id`; uses stat cache keyed by (path, size, mtime_ns, inode/file-id). |
| `identity.verify_tree(identity) -> list[Change]` | function | Full re-hash without the cache; used at audit start and before evidence finalization. |
| `handles.bind(handle, principal)` / `handles.check_access(principal, handle)` | functions | Local mode binds to the OS user; remote mode to OAuth subject+issuer; mismatch returns NOT_FOUND (not "forbidden") to avoid handle probing. |
| `idempotency.reserve(key, principal, request_digest) -> existing_id | None` | function | Same key + same request digest returns the existing audit ID; different digest raises CONFLICT. |
| `recovery.sweep(now) -> SweepReport` | function | Marks dead-owner audits INCOMPLETE, lists orphaned containers (by label) and snapshot directories. |

## Schemas

SQLite schema version table; every persisted record carries `schema_version`. Environment identity: `environment_id = "env_" + first 16 hex of sha256(canonical({files: [[rel_path, class, sha256, size]...sorted], adapter, adapter_format_version}))`. Component digests: one `sha256:` digest per `ComponentClass` (TASK_DEFINITION, INSTRUCTION, GRADER, TESTS, REFERENCE_SOLUTION, RUNTIME_IMAGE, RUNTIME_TOPOLOGY, ORACLE, SPEC, DATA, OTHER) computed over that class's file entries. Built-in exclusions from identity: `.git/`, `.boundary/`, `__pycache__/`; user config may add exclusions; repository files cannot.

## State

Audit records: CREATED -> RUNNING -> {COMPLETED, INCOMPLETE, CANCELLED, FAILED}; terminal states are immutable (a later confirmation creates new records and finding events). Findings are append-only event logs (`finding_events`) with the current level materialized. Handles: ACTIVE -> EXPIRED (retention) -> PURGED.

## Invariants

- A record whose MAC fails verification is never returned as valid data; callers get STORE_INTEGRITY_ERROR and `boundary doctor` lists affected IDs.
- The MAC key never resides inside an approved root or the state directory, is created with 0600 (POSIX) or user-only ACL (Windows), and is never logged or exported.
- Terminal audit records and finding events are append-only; there is no update path that changes a CONFIRMED finding's history.
- Environment identity used to bind evidence is always computed by a full re-hash (`verify_tree`), never solely from the stat cache.
- The `.boundary/` directory is excluded from identity hashing and never mounted into sandboxes (enforced again by BM-05).

## Trust assumptions

- The state directory may live inside a repository and may therefore contain attacker-planted files; MAC verification is what makes planted records inert.
- Records are protected for integrity, not confidentiality; the threat model documents that a local process running as the user can read them.

## Failure behavior

| Failure | Required behavior |
| --- | --- |
| Database locked beyond busy timeout | Retry with bounded backoff (max 5 s), then CONFLICT with retryable=true. |
| Disk full during write | Atomic writes leave no partial objects; the operation fails with INTERNAL_ERROR (retryable) and a clear log entry. |
| MAC mismatch or missing MAC | STORE_INTEGRITY_ERROR; never auto-repair; `doctor` reports and offers quarantine. |
| Key file missing but records exist | Refuse to treat existing records as valid; offer `boundary doctor --rekey` which marks old records UNVERIFIED rather than re-signing them. |
| Process crash mid-audit | Next startup sweep marks the audit INCOMPLETE with reason OWNER_EXITED and lists residual resources. |

## Implementation steps

1. Layout and key management.
2. SQLite schema, migrations and typed repositories with MACs.
3. CAS with atomic writes.
4. Identity hashing with stat cache and full verification.
5. Handles, idempotency keys and principal binding.
6. Recovery sweep and retention.

## Performance

Re-inspecting an unchanged 10,000-file environment should mostly hit the stat cache and avoid re-reading file contents; full verification hashes at disk speed with streaming reads. SQLite in WAL mode supports a CLI and an MCP server process sharing one state directory.

## Observability

Log migrations, integrity failures (record ID only), sweep results and gc actions. `boundary doctor` prints store health: schema version, record counts, integrity failures, orphaned resources, disk usage.

## Security

Defends against audit-result tampering, planted evidence and stale-evidence confusion. Uses only `sqlite3`, `hashlib`, `hmac` and `secrets` from the standard library. No pickle anywhere; all records are JSON validated by pydantic on read.

## Non-goals

- No server database, no replication, no multi-host coordination.
- No encryption at rest in v0.1 (documented; users can place the state directory on an encrypted volume).

## Testing strategy

Unit tests with temporary directories; concurrency tests with two processes writing; tamper tests editing SQLite rows and CAS files directly; crash tests killing a writer process mid-transaction.

Acceptance cases with evidence profiles and gate bindings are in [ACCEPTANCE.md](ACCEPTANCE.md).

## Acceptance summary

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| STORE-TAMPER-001 | Edited audit records are detected | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| STORE-PLANT-001 | Records planted in a repository's .boundary directory are inert | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| STORE-KEY-001 | The MAC key lives outside roots with user-only permissions | POSITIVE | `FIXTURE` | CORE_ENGINE_READY |
| STORE-CAS-001 | Corrupted content-addressed objects are rejected | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| STORE-CONCUR-001 | CLI and server processes share one state directory safely | POSITIVE | `FIXTURE` | CORE_ENGINE_READY |
| STORE-CRASH-001 | Crash mid-audit yields INCOMPLETE, never COMPLETED | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| ID-ENV-001 | Identical trees share an environment ID and any byte change alters it | POSITIVE | `FIXTURE` | CORE_ENGINE_READY |
| ID-CACHE-001 | Stat cache never decides evidence identity | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| ID-EXCLUDE-001 | Repository cannot exclude files from identity | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| IDEM-001 | Idempotency keys return the existing audit and reject conflicting reuse | POSITIVE | `UNIT` | CORE_ENGINE_READY |
| HANDLE-BIND-001 | Handles bound to one principal are invisible to another | NEGATIVE | `UNIT` | CORE_ENGINE_READY |
| RETENTION-001 | Garbage collection never deletes referenced evidence | CONTROL | `FIXTURE` | CORE_ENGINE_READY |

## Related files

- [Standalone build prompt](BUILD_PROMPT.md)
- [Acceptance cases](ACCEPTANCE.md)
- [Product architecture](../../architecture/01_PRODUCT_ARCHITECTURE.md)
- [Module DAG](../../architecture/15_MODULE_DAG.md)
- [Contracts](../../contracts/README.md)
- [Gate catalog](../../validation/01_GATE_CATALOG.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

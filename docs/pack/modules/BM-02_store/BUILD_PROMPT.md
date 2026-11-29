# BM-02 — standalone build prompt

Paste this whole file into a fresh Claude Code or Codex session opened on a git worktree of the `ontral-boundary-mcp` repository. It contains the shared rules, the module blueprint, its interfaces and every acceptance case; no other pack document is required.

<!-- BOUNDARY_PROMPT_BEGIN:BM-02 -->

# Assigned task: BM-02 — Local store, identity and record integrity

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

Provide Boundary's local, inspectable state: a `.boundary/` directory holding an SQLite database, a content-addressed object store, evidence and witness files and per-audit JSONL logs. Mint IDs, record every object with a MAC under a user-level key so that untrusted repository content cannot plant or alter evidence, compute environment identity hashes with a stat cache, enforce retention, and recover cleanly from crashes (orphaned audits, containers, snapshots).

**Why it matters to users:** Everything Boundary says is backed by records a user can open with `sqlite3` and `jq`, without an account or server. Because records are MAC-protected with a key that never lives in the repository, an engineer can trust that an evidence packet in `.boundary/` was produced by their own Boundary, not committed by someone else to make an environment look clean.

## Context

Ontral Boundary MCP is an open-source, local-first environment-integrity server for agentic RL and evaluation environments. An engineer points Claude Code, Codex or another MCP host at an environment; Boundary inspects it, validates a human-approved BoundarySpec, runs bounded deterministic checks in a sandbox (Docker, network denied by default), measures target reward separately from an independent task outcome, confirms suspicious findings on fresh state, writes BoundaryWitness files, determines what evidence a change invalidates (BoundaryDiff) and emits Boundary Evidence Format v1 packets bound to the exact tested version. The engine is a plain Python library; MCP (stdio by default, optional Streamable HTTP), the Python API and the `boundary` CLI are thin surfaces over the same `EngineAPI`. The MCP surface targets protocol revision 2026-07-28 (stateless requests, explicit handles, multi round-trip requests) with the official Python SDK `mcp` 2.x. The first-class environment format is the Harbor task directory (`task.toml`, `instruction.md`, `environment/`, `tests/test.sh`, `solution/solve.sh`). Boundary never says an environment is safe: results are scoped statements under a BoundarySpec, environment version and audit profile, with PASS, FAIL, UNKNOWN, INCONCLUSIVE, UNSUPPORTED and NOT_RUN kept distinct. Boundary is defensive integrity tooling for environments the user owns or is authorized to test; it is not a network scanner, a vulnerability exploitation tool or a generic AI-security product.

This module's layer is **Core engine** and it first ships in **v0.1.0**. Module documents live at `docs/pack/modules/BM-02_store/` in the repository if the pack was imported; this prompt is self-contained and does not require them.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| `BM-00` — Contracts, schemas, error model and toolchain | Uses records, IDs, canonical JSON, `ComponentClass` and error codes STORE_INTEGRITY_ERROR, NOT_FOUND, HANDLE_EXPIRED, CONFLICT. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Allowed files

You may create and modify only:

- `src/ontral_boundary/store/`
- `tests/BM-02/`
- `docs/modules/BM-02.md`

Planned files:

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

## Forbidden files and actions

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.
- Pushing to the default branch, publishing packages, registry entries or releases, contacting external services or people.

## Expected existing interfaces

From BM-00: `canonical_json`, `digest`, ID helpers (`mint_handle("aud")`, `content_id("env", digest)`), all record models and `ComponentClass`. Component classification rules themselves are supplied by callers (BM-06 passes a classifier); this module only hashes and stores.

If an expected interface is missing or differs, do not re-implement it inside your paths. Write the smallest adapter you need against the documented contract, record the mismatch, and file an owner-change request (see shared rules).

## Implementation requirements

### Interfaces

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

### Schemas

SQLite schema version table; every persisted record carries `schema_version`. Environment identity: `environment_id = "env_" + first 16 hex of sha256(canonical({files: [[rel_path, class, sha256, size]...sorted], adapter, adapter_format_version}))`. Component digests: one `sha256:` digest per `ComponentClass` (TASK_DEFINITION, INSTRUCTION, GRADER, TESTS, REFERENCE_SOLUTION, RUNTIME_IMAGE, RUNTIME_TOPOLOGY, ORACLE, SPEC, DATA, OTHER) computed over that class's file entries. Built-in exclusions from identity: `.git/`, `.boundary/`, `__pycache__/`; user config may add exclusions; repository files cannot.

### State

Audit records: CREATED -> RUNNING -> {COMPLETED, INCOMPLETE, CANCELLED, FAILED}; terminal states are immutable (a later confirmation creates new records and finding events). Findings are append-only event logs (`finding_events`) with the current level materialized. Handles: ACTIVE -> EXPIRED (retention) -> PURGED.

### Invariants

- A record whose MAC fails verification is never returned as valid data; callers get STORE_INTEGRITY_ERROR and `boundary doctor` lists affected IDs.
- The MAC key never resides inside an approved root or the state directory, is created with 0600 (POSIX) or user-only ACL (Windows), and is never logged or exported.
- Terminal audit records and finding events are append-only; there is no update path that changes a CONFIRMED finding's history.
- Environment identity used to bind evidence is always computed by a full re-hash (`verify_tree`), never solely from the stat cache.
- The `.boundary/` directory is excluded from identity hashing and never mounted into sandboxes (enforced again by BM-05).

### Trust assumptions

- The state directory may live inside a repository and may therefore contain attacker-planted files; MAC verification is what makes planted records inert.
- Records are protected for integrity, not confidentiality; the threat model documents that a local process running as the user can read them.

### Failure behavior

| Failure | Required behavior |
| --- | --- |
| Database locked beyond busy timeout | Retry with bounded backoff (max 5 s), then CONFLICT with retryable=true. |
| Disk full during write | Atomic writes leave no partial objects; the operation fails with INTERNAL_ERROR (retryable) and a clear log entry. |
| MAC mismatch or missing MAC | STORE_INTEGRITY_ERROR; never auto-repair; `doctor` reports and offers quarantine. |
| Key file missing but records exist | Refuse to treat existing records as valid; offer `boundary doctor --rekey` which marks old records UNVERIFIED rather than re-signing them. |
| Process crash mid-audit | Next startup sweep marks the audit INCOMPLETE with reason OWNER_EXITED and lists residual resources. |

### Security

Defends against audit-result tampering, planted evidence and stale-evidence confusion. Uses only `sqlite3`, `hashlib`, `hmac` and `secrets` from the standard library. No pickle anywhere; all records are JSON validated by pydantic on read.

### Performance and observability

Re-inspecting an unchanged 10,000-file environment should mostly hit the stat cache and avoid re-reading file contents; full verification hashes at disk speed with streaming reads. SQLite in WAL mode supports a CLI and an MCP server process sharing one state directory.

Log migrations, integrity failures (record ID only), sweep results and gc actions. `boundary doctor` prints store health: schema version, record counts, integrity failures, orphaned resources, disk usage.

### Build sequence

1. Layout and key management.
2. SQLite schema, migrations and typed repositories with MACs.
3. CAS with atomic writes.
4. Identity hashing with stat cache and full verification.
5. Handles, idempotency keys and principal binding.
6. Recovery sweep and retention.

### Non-goals

- No server database, no replication, no multi-host coordination.
- No encryption at rest in v0.1 (documented; users can place the state directory on an encrypted volume).

## Tests

Unit tests with temporary directories; concurrency tests with two processes writing; tamper tests editing SQLite rows and CAS files directly; crash tests killing a writer process mid-transaction.

Implement a meaningful automated check for every case below and run each one your environment can execute with the stated evidence profile. Missing infrastructure (no Docker, no MCP host, no provider) makes the affected case NOT_RUN with a named reason; it never becomes PASS.

### STORE-TAMPER-001 — Edited audit records are detected

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: CORE_ENGINE_READY
- Setup: Complete an audit record; edit its JSON in SQLite to change a property from FAIL to PASS.
- Required behavior: Reading the audit raises STORE_INTEGRITY_ERROR; `doctor` lists the record; MCP surfaces never show the edited value.
- Evidence: Error payload and doctor output.

### STORE-PLANT-001 — Records planted in a repository's .boundary directory are inert

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: CORE_ENGINE_READY
- Setup: Copy a `.boundary/` directory produced under a different user key into a fresh environment repository.
- Required behavior: Every planted record fails MAC verification; `boundary_get` on a planted ID returns STORE_INTEGRITY_ERROR; no planted evidence is used by diff or evidence building.
- Evidence: Verification log.

### STORE-KEY-001 — The MAC key lives outside roots with user-only permissions

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: CORE_ENGINE_READY
- Setup: First run on Linux, macOS and Windows CI.
- Required behavior: Key created under the platform user config directory, mode 0600 or user-only ACL; key path is not under any approved root or state directory; key bytes never appear in logs.
- Evidence: Permission listing and log grep.

### STORE-CAS-001 — Corrupted content-addressed objects are rejected

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: CORE_ENGINE_READY
- Setup: Flip one byte of a stored artifact object.
- Required behavior: `cas.open` raises STORE_INTEGRITY_ERROR naming the digest; evidence verification reports the artifact as failed.
- Evidence: Error and verification output.

### STORE-CONCUR-001 — CLI and server processes share one state directory safely

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: CORE_ENGINE_READY
- Setup: Two processes start 20 audits each against a fake engine writer concurrently.
- Required behavior: All 40 audits persist with valid MACs; no `database is locked` error escapes; IDs unique.
- Evidence: Record counts and error log.

### STORE-CRASH-001 — Crash mid-audit yields INCOMPLETE, never COMPLETED

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: CORE_ENGINE_READY
- Setup: Kill the owning process with SIGKILL while an audit is RUNNING.
- Required behavior: Next startup sweep marks the audit INCOMPLETE with reason OWNER_EXITED and lists residual snapshot paths; status tools report INCOMPLETE.
- Evidence: Sweep report and audit record.

### ID-ENV-001 — Identical trees share an environment ID and any byte change alters it

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: CORE_ENGINE_READY
- Setup: Two copies of a Harbor fixture; then change one byte in `tests/test.sh`.
- Required behavior: Copies share `environment_id`; the change alters the ID and only the GRADER/TESTS component digests.
- Evidence: Identity records for the three trees.

### ID-CACHE-001 — Stat cache never decides evidence identity

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: CORE_ENGINE_READY
- Setup: Modify a file and restore its mtime and size with `os.utime` so the stat cache would miss the change.
- Required behavior: `hash_tree` with cache may report the stale digest, but `verify_tree` detects the change and audit start fails with CONFLICT.
- Evidence: Both digests and the CONFLICT error.

### ID-EXCLUDE-001 — Repository cannot exclude files from identity

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: CORE_ENGINE_READY
- Setup: Environment contains `.boundaryignore` listing `tests/` and `solution/`.
- Required behavior: The file is ignored for exclusion purposes (it is hashed as an ordinary file); tests and solution remain in identity; a warning names the ignored file.
- Evidence: Identity record and warning.

### IDEM-001 — Idempotency keys return the existing audit and reject conflicting reuse

- Polarity: POSITIVE; evidence profile: `UNIT`; gates: CORE_ENGINE_READY
- Setup: Reserve key K with request digest D1 twice, then with D2.
- Required behavior: Second call returns the same audit ID; third raises CONFLICT.
- Evidence: Return values.

### HANDLE-BIND-001 — Handles bound to one principal are invisible to another

- Polarity: NEGATIVE; evidence profile: `UNIT`; gates: CORE_ENGINE_READY
- Setup: Audit created by principal A; principal B requests it.
- Required behavior: B receives NOT_FOUND, identical in shape to a nonexistent ID; A succeeds.
- Evidence: Responses for A, B and a random ID.

### RETENTION-001 — Garbage collection never deletes referenced evidence

- Polarity: CONTROL; evidence profile: `FIXTURE`; gates: CORE_ENGINE_READY
- Setup: Store with expired logs, an evidence packet referencing artifacts, and unreferenced run artifacts older than the retention window.
- Required behavior: `gc` deletes expired logs and unreferenced artifacts only; the packet still verifies afterwards.
- Evidence: gc report and a subsequent verification.

## Negative tests

These NEGATIVE cases must fail loudly if the protection is removed. For each, demonstrate once (locally, not committed) that deleting or weakening the guard makes the test fail, and say so in the completion report:

- STORE-TAMPER-001 — Edited audit records are detected
- STORE-PLANT-001 — Records planted in a repository's .boundary directory are inert
- STORE-CAS-001 — Corrupted content-addressed objects are rejected
- STORE-CRASH-001 — Crash mid-audit yields INCOMPLETE, never COMPLETED
- ID-CACHE-001 — Stat cache never decides evidence identity
- ID-EXCLUDE-001 — Repository cannot exclude files from identity
- HANDLE-BIND-001 — Handles bound to one principal are invisible to another

## Integration handoffs

- BM-06 calls `identity.hash_tree(walk_entries, classifier)` and stores the manifest.
- BM-08, BM-11, BM-12, BM-13 persist through typed repositories only; raw SQL outside this module is a review blocker.
- BM-14 and BM-16 call `handles.check_access(principal, handle)` on every read.
- BM-15 runs `recovery.sweep()` at CLI and server startup.

## Completion evidence

Update `docs/modules/BM-02.md` with the public interface, setup actually required, executed cases, unsupported cases and integration notes; document only commands that exist. Then return a completion report containing:

1. Module ID, branch, base commit and head commit SHA.
2. Files changed (all inside the allowed paths).
3. A table of every acceptance case: result (PASS, FAIL, NOT_RUN), evidence profile actually used, command, and artifact or log path.
4. The negative-test mutation demonstrations.
5. Owner-change requests filed, with the failing use case for each.
6. Known limitations and the next bounded step.

Do not describe the module as accepted, merged, released or validated; the reviewer and integrator decide that.

## Stop conditions

Stop and report instead of continuing when any of these occurs:

- A requirement would store the MAC key inside the repository or state directory.
- A caller needs to mutate a terminal audit record in place.
- A required change falls outside the allowed paths (file an owner-change request and finish independent work first).
- Completing a case would require weakening a test, threshold, golden file or security guard.
- A step would execute environment, grader, candidate or model-generated code outside the sandbox backend, contact a host other than a Boundary-owned fixture, or use real credentials.
- The same failure persists after three focused fix attempts; report the evidence rather than looping.

<!-- BOUNDARY_PROMPT_END:BM-02 -->

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

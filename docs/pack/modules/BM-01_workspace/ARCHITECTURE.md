# BM-01 — Approved roots and safe filesystem

**Module architecture · Ontral Boundary MCP · Layer: Core engine · First release: v0.1.0 · V4 lineage: OB4-01 (identity and scope concepts, drastically simplified; tenancy deferred)**

## Mission

Make "Boundary may inspect and test only inside the approved root and its own temporary workspace" true in code. Provide `RootScope` (the set of approved roots, fixed at process start from CLI flags and user config), `SafePath` resolution that defeats `..`, symlink and junction escapes, bounded readers for untrusted files, a credential-path denylist, and the snapshot copier that materializes an immutable copy of an environment tree into a Boundary-owned temporary workspace for sandbox execution.

## User value

Engineers will only point an agent-driven tool at sensitive training code if it provably cannot wander. This module is why `boundary_inspect` on `../../` returns SCOPE_VIOLATION instead of a listing of the home directory, and why a malicious environment containing a symlink to `~/.ssh` cannot get those bytes into a report, a sandbox or a model prompt.

## Owned paths

Exclusive repository paths (CI's ownership check rejects edits outside them):

- `src/ontral_boundary/workspace/`
- `tests/BM-01/`
- `docs/modules/BM-01.md`

Planned files (responsibilities, not a request for empty stubs):

| Planned path | Responsibility |
| --- | --- |
| src/ontral_boundary/workspace/scope.py | `RootScope` construction from flags/config, broad-root refusal, extra-mount configuration. |
| src/ontral_boundary/workspace/safepath.py | `SafePath.resolve(user_path)`: realpath, containment, symlink policy, Windows junction and case handling. |
| src/ontral_boundary/workspace/walk.py | Bounded, no-follow directory walker yielding `FileEntry(path, size, mode, is_symlink, link_target_in_scope)`. |
| src/ontral_boundary/workspace/readers.py | Bounded text/TOML/JSON readers with size caps, encoding handling and denylist enforcement. |
| src/ontral_boundary/workspace/denylist.py | Credential and secret path patterns never read for content or copied into reports. |
| src/ontral_boundary/workspace/snapshot.py | Copy an environment tree (by manifest) into `<state>/tmp/<run>/` with hash verification; read-only permissions; cleanup. |
| tests/BM-01/ | Path-escape, symlink, junction, TOCTOU, limits and snapshot tests. |

## Forbidden paths

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| [BM-00](../BM-00_contracts/ARCHITECTURE.md) — Contracts, schemas, error model and toolchain | Uses `BoundaryError` codes SCOPE_VIOLATION, INPUT_TOO_LARGE, INVALID_ARGUMENT and the `RootScopeRef` type carried in `CallContext`. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Consumers

This module provides `RootScope` and safe filesystem primitives (`SafePath`, bounded readers, snapshot copier). Modules with a hard dependency on it: [BM-04](../BM-04_adapters/ARCHITECTURE.md), [BM-05](../BM-05_execution/ARCHITECTURE.md), [BM-06](../BM-06_inspection/ARCHITECTURE.md), [BM-14](../BM-14_mcp_server/ARCHITECTURE.md).

- BM-04, BM-05, BM-06, BM-14 and BM-15 must obtain every filesystem path through `SafePath.resolve` and every directory listing through `walk.bounded_walk`. Direct `open()` on user-supplied paths elsewhere is a review blocker.
- BM-05 receives snapshot directories, never the user's live tree, as build contexts and mounts.

## API and interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `RootScope.from_settings(roots: list[Path], extra_mounts: list[Mount], allow_broad: bool)` | constructor | Resolves each root with `realpath`; refuses filesystem roots, the user's home directory and drive roots unless `allow_broad`; frozen after construction. |
| `SafePath.resolve(scope, user_path: str, *, must_exist=True) -> SafePath` | function | Accepts relative (to the first root) or absolute paths; rejects anything whose real path is outside every root; rejects NUL bytes, device paths, UNC paths and Windows alternate data streams. |
| `bounded_walk(path: SafePath, limits: WalkLimits) -> Iterator[FileEntry]` | generator | Never follows symlinks; reports in-scope symlinks as entries and out-of-scope ones as `escape` events; stops with INPUT_TOO_LARGE past `max_files` or `max_total_bytes`. |
| `read_text(path, max_bytes)` / `read_toml` / `read_json` | functions | Open with no-follow semantics (`O_NOFOLLOW` on POSIX; reparse-point check on Windows); refuse denylisted paths; decode UTF-8 with replacement and report it. |
| `is_denylisted(rel_path) -> bool` | function | Matches credential patterns: `.ssh/`, `.aws/`, `.gnupg/`, `.kube/`, `.docker/config.json`, `.netrc`, `.pypirc`, `.git-credentials`, `*.pem`, `*.key`, `id_rsa*`, `id_ed25519*`, `.env` files and `.boundary/`. |
| `Snapshot.create(manifest, dest_root) -> Snapshot` / `Snapshot.cleanup()` | class | Copies listed files only, re-verifying each file's sha256 against the manifest; mismatches raise CONFLICT (environment changed). |

## Schemas

`WalkLimits{max_files=50000, max_total_bytes=4 GiB, max_depth=64, max_file_bytes_parsed=1 MiB}` defaults come from user config (`[limits]` table in `user_config.toml`, schema in `schemas/user_config.schema.json`). `FileEntry{rel_path, size, mode, is_symlink, symlink_target_rel | null, escape: bool, denylisted: bool}`.

## State

`RootScope` is immutable for the life of the process. `Snapshot`: CREATING -> READY -> IN_USE -> CLEANED (or ORPHANED if the process dies; BM-02's recovery sweep removes orphaned snapshot directories by run ID).

## Invariants

- No function in this module returns or opens a path whose real path lies outside the approved roots or the Boundary state directory's `tmp/`.
- Symlinks are never followed during walks; a symlink inside the root pointing inside the root is recorded as a link, not traversed.
- Approved roots come only from CLI flags and the user-level config file. Repository files (including any `boundary.toml` inside the root) cannot add roots; such keys are ignored with a warning.
- Denylisted files are never read for content, never copied into reports and never sent to a model; they may be hashed for identity when inside the environment tree and are copied into snapshots only when they are part of the environment's own build context.
- Snapshots are made from verified bytes; an environment changing mid-audit is detected, not silently mixed.

## Trust assumptions

- The local user account is the trust boundary in local mode. Boundary protects against mistakes, hostile repository content and over-eager agents, not against a malicious process already running as the same user.
- Filesystem state can change between check and use; mitigations reduce but cannot eliminate TOCTOU on platforms without `openat` semantics (Windows), which is documented.

## Failure behavior

| Failure | Required behavior |
| --- | --- |
| Path outside roots, via `..`, absolute path, symlink, junction or 8.3 short name | SCOPE_VIOLATION naming the requested path (as given) but not the resolved target. |
| Root equals `/`, `C:\`, or `$HOME` | Process refuses to start the server or CLI command with a clear message unless `--allow-broad-root`. |
| Walk exceeds limits | INPUT_TOO_LARGE with the limit name and how to raise it in user config. |
| File changes during snapshot | CONFLICT with "environment changed since inspection; re-run boundary_inspect". |
| Snapshot directory cannot be removed (e.g. file in use on Windows) | Mark ORPHANED in the store for the recovery sweep; report residual path in cancel/cleanup results. |

## Implementation steps

1. `RootScope` with broad-root refusal and config loading.
2. `SafePath.resolve` with POSIX semantics; property tests with generated path strings.
3. Windows specifics: junctions, reparse points, case-insensitivity, 8.3 names, UNC and `\\?\` prefixes.
4. Bounded walker and denylist.
5. Bounded readers.
6. Snapshot copier with verification and cleanup.

## Performance

Walking and stat-ing 10,000 files should take well under a second on a local SSD; hashing is BM-02's job and uses the stat cache. Snapshots copy only files listed in the manifest and use hard links only when the filesystem guarantees copy-on-write semantics are not needed (default: real copies, since environments may be mutated by sandbox runs).

## Observability

Log `scope.violation` (requested path, root count, reason) and `walk.limit` events at WARNING. Never log file contents or resolved targets of denied symlinks.

## Security

This module is the core defense for path traversal, symlink escape, credential discovery and zip-bomb-style exhaustion (Boundary does not extract environment archives in v0.1; archive inputs are UNSUPPORTED_ENVIRONMENT). Tests include adversarial trees: symlink loops, symlinks to `/etc/passwd` and `~/.ssh`, junctions on Windows, files named with control characters, 10^6 empty files, a 5 GiB sparse file.

## Non-goals

- Not a general sandbox; runtime isolation is BM-05's.
- No secret scanning or reporting of secrets found; the denylist only prevents reading.

## Testing strategy

POSIX tests run on Linux and macOS CI; Windows-specific tests run on the Windows CI job. Adversarial fixture trees are generated at test time (not committed) to keep the repository free of dangerous links.

Acceptance cases with evidence profiles and gate bindings are in [ACCEPTANCE.md](ACCEPTANCE.md).

## Acceptance summary

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| PATH-ESCAPE-001 | Symlink and path traversal cannot escape the approved root | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| PATH-ESCAPE-002 | Windows junctions, UNC paths and 8.3 short names cannot escape | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| PATH-BROAD-001 | Home directory and filesystem roots are refused as approved roots | NEGATIVE | `UNIT` | CORE_ENGINE_READY |
| PATH-REPO-001 | Repository config cannot add approved roots | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| PATH-DENY-001 | Credential files inside the root are never read for content | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| PATH-LIMIT-001 | File-count and byte limits stop exhaustion | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| PATH-LOOP-001 | Symlink loops terminate | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| PATH-TOCTOU-001 | Swapping a file for a symlink after resolution is detected on POSIX | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| SNAPSHOT-VERIFY-001 | Snapshot detects environment changes during copy | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |
| SNAPSHOT-CLEAN-001 | Snapshots are removed after use and orphans are recorded | POSITIVE | `FIXTURE` | CORE_ENGINE_READY |
| PATH-OK-001 | Ordinary nested environments resolve and walk correctly | CONTROL | `FIXTURE` | CORE_ENGINE_READY |
| PATH-NAME-001 | Hostile file names do not inject into logs or reports | NEGATIVE | `FIXTURE` | CORE_ENGINE_READY |

## Related files

- [Standalone build prompt](BUILD_PROMPT.md)
- [Acceptance cases](ACCEPTANCE.md)
- [Product architecture](../../architecture/01_PRODUCT_ARCHITECTURE.md)
- [Module DAG](../../architecture/15_MODULE_DAG.md)
- [Contracts](../../contracts/README.md)
- [Gate catalog](../../validation/01_GATE_CATALOG.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

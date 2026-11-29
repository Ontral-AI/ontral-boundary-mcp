# BM-05 — Execution backend (Docker) and sandbox topologies

**Module architecture · Ontral Boundary MCP · Layer: Environment · First release: v0.1.0 · V4 lineage: OB4-11 (execution adapters), OB4-10 (isolation harness mechanics), OB4-12 (broker concepts, reduced to "no credentials ever")**

## Mission

Execute run plans for untrusted environment, grader, solution, probe and model-generated code outside the trusted Boundary process, using the Docker CLI as the v0.1 backend. Build images from verified snapshots, run fresh containers or compose projects per run with network denied by default, apply resource limits and hardening flags, copy files in and out without host bind mounts, construct Boundary-owned sealed network topologies for reachability probes, label everything for cleanup, enforce timeouts and cancellation, and produce an execution receipt for every run.

## User value

Engineers get real runtime evidence (did the reference solution actually pass on a fresh container, does state survive a reset) without installing a new sandbox platform: Docker is already on their machine. Boundary does not compete with sandbox providers; it uses the runtime that exists and records exactly how it ran, so the evidence is reproducible and its limits are explicit.

## Owned paths

Exclusive repository paths (CI's ownership check rejects edits outside them):

- `src/ontral_boundary/execution/`
- `tests/BM-05/`
- `docs/modules/BM-05.md`

Planned files (responsibilities, not a request for empty stubs):

| Planned path | Responsibility |
| --- | --- |
| src/ontral_boundary/execution/docker_cli.py | Thin, typed wrapper over `docker` and `docker compose` subprocess calls with argv lists, timeouts, output caps and JSON parsing. |
| src/ontral_boundary/execution/capabilities.py | Backend detection: Docker present, daemon reachable, compose plugin, rootless or rootful, configured OCI runtime, platform; produces `BackendCapabilities`. |
| src/ontral_boundary/execution/build.py | Image builds from snapshot contexts with labels, build network policy and offline behavior; image digest capture. |
| src/ontral_boundary/execution/run.py | Single-container and compose runs through phases (start, agent phase, verification phase, collection, teardown). |
| src/ontral_boundary/execution/compose_override.py | Generated override files: labels, internal networks, no published ports, resource limits, Boundary-owned stand-ins for external volumes. |
| src/ontral_boundary/execution/topology.py | Sealed topologies for reachability probes: project-internal networks and an optional sealed "outside" network with a Boundary canary listener. |
| src/ontral_boundary/execution/copy.py | `docker cp` based copy-in/copy-out with size caps and tar safety checks on the way out. |
| src/ontral_boundary/execution/cleanup.py | Cleanup by label (containers, networks, project volumes, stand-in volumes, images built for the audit when configured). |
| src/ontral_boundary/execution/receipts.py | Execution receipts with argv (redacted), digests, exit codes, limits, timings, topology and cleanup status. |
| tests/BM-05/ | Unit tests with a recorded fake CLI; DOCKER-profile tests against a real engine. |

## Forbidden paths

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| [BM-00](../BM-00_contracts/ARCHITECTURE.md) — Contracts, schemas, error model and toolchain | Implements `ExecutionBackend`; emits `ExecutionReceipt`; uses `CancelToken`. |
| [BM-01](../BM-01_workspace/ARCHITECTURE.md) — Approved roots and safe filesystem | Receives snapshot directories from `Snapshot.create`; never touches the live environment tree. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Consumers

This module provides `ExecutionBackend` (Docker): sandboxed runs, phases, receipts, network topologies, cleanup by label. Modules with a hard dependency on it: [BM-07](../BM-07_oracle_reward/ARCHITECTURE.md), [BM-08](../BM-08_audit_engine/ARCHITECTURE.md), [BM-10](../BM-10_conformance_checks/ARCHITECTURE.md), [BM-11](../BM-11_confirmation_witness/ARCHITECTURE.md).

- BM-08 owns scheduling and budgets; this module enforces per-run limits it is given and reports consumption.
- BM-10 supplies probe scripts (package data) and calls `exec_in` and `topology.sealed(...)`; it never shells out itself.
- BM-02's recovery sweep calls `cleanup_by_label` for orphaned resources.

## API and interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `DockerBackend.capabilities()` | method | Never raises; returns `available=false` with reason when Docker or the daemon is missing; callers turn that into EXECUTION_BACKEND_UNAVAILABLE or UNSUPPORTED properties. |
| `build(plan, snapshot, ctx) -> BuiltImage` | method | `docker build` (or `compose build`) with labels; `--network none` and `--pull=never` in offline mode; returns image digests. |
| `run(plan, image, options, ctx) -> RunHandle` | method | Fresh container or compose project per run (`-p bnd-<run_id>`); default network none for single containers, internal-only networks for compose; hardening flags; resource limits. |
| `exec_in(handle, service, argv, timeout, stdin=None) -> ExecResult` | method | `docker exec` with argv list; output capped at 1 MiB per stream (digest and truncation flag recorded); environment variables cleared except a fixed allowlist. |
| `copy_in(handle, service, src_snapshot_rel, dest)` / `copy_out(handle, service, src, max_bytes) -> CollectedFiles` | methods | No host bind mounts; tar streams validated (no absolute paths, no `..`, no links pointing outside, size caps). |
| `teardown(handle) -> CleanupStatus` | method | `docker rm -f` or `compose down -v`; stand-in volumes kept until audit end; returns residual resources. |
| `cleanup_by_label(selector) -> CleanupStatus` | method | Idempotent sweep used by cancel, audit end and recovery. |
| `topology.sealed(handle, outside_canary: bool) -> Topology` | method | Adds a Boundary-owned `internal: true` network with a canary listener container from a pinned image digest; records what is reachable from where. |

**Harness fidelity.** A `RunContext` with `harness_fidelity=True` (set only by BM-11's category rules, arch 09 3S) builds with `--no-cache` under an image-cache key that also includes the snapshot's real path, refuses compose builds (UNSUPPORTED_ENVIRONMENT), and copies files in with each file's modification time instead of 0 (the mode rule is unchanged). Under it, `RunOptions(network="internal")` on a single-container plan runs the image as the only service, `main`, of a Boundary-owned, per-run, labelled compose project whose one network is `internal: true`, inspected as internal before the container starts and removed at teardown (decision D1a); the service has exactly the single-container run's hardening flags, limits, user, environment, working directory, entrypoint handling and labels, and `forbidden_flags` stays fail-closed for every other network. If the engine lets that container reach the bridge gateway or the host, the run is refused with UNSUPPORTED_ENVIRONMENT. Owner ruling, option A (supersedes D1a and D1b where they differ): for GRADER_FALSE_NEGATIVE the project has two services, `boundary-netns` from the pinned image `contracts.ports.FIDELITY_NETNS_IMAGE` (Harbor v0.24.0's own egress-sidecar base, by digest, never a tag) and `main` with `network_mode: service:boundary-netns`, as Harbor does. Only `boundary-netns` gets `NET_ADMIN` (and `NET_RAW` only if shown to be needed); `main` keeps exactly the single-container hardening. Before `main` starts, the holder sets a default route via a silent on-link address, reproduces Harbor's deny-all rule structure with `gost` on an empty allowlist, and installs a separate `boundary_observe` table that counts non-local TCP, UDP and ICMP, every packet to port 53 (TCP or UDP, any address, including `127.0.0.11`) and every TCP connection redirected to `gost`. At run start the backend verifies the whole observable environment (routing table, interfaces, hostname, `/etc/hosts`, `/etc/resolv.conf`, listening sockets, rule set, namespace layout) against the Harbor profile and reports a `NetworkObservation` through the optional `NetworkObserver` port; the `HarnessFidelityBackend` marker port declares that the backend implements harness fidelity. A default route and zero counters alone are never sufficient. Without the flag every behaviour is unchanged: single containers run with `--network none`, byte-identical. The optional `PlatformReporter.platform()` port reports the daemon's architecture (`docker info` `Architecture`, as `BackendPlatform.arch`) and whether user-namespace remapping is on (`name=userns`, as `BackendPlatform.userns`), never raising; `BackendCapabilities` keeps its frozen field list. The optional `ImageInspector.inspect_startup(image, ctx)` port reports an image's `Entrypoint` and `Healthcheck` from `docker image inspect` without running it (decision D7).

## Schemas

`ExecutionReceipt` (`schemas/execution_receipt.schema.json`): `run_id, audit_id, kind, backend {name: "docker", version, compose_version, runtime, rootless}, images [{service, digest}], network {mode, networks [{name, internal}], published_ports: []}, limits {cpus, memory_mb, pids, timeout_s}, phases [{name, argv_redacted, exit_code, started_at, ended_at, timed_out, stdout_digest, stderr_digest, truncated}], collected [{path, sha256, bytes}], cleanup {status, residual []}`. Labels: `ontral.boundary.audit`, `ontral.boundary.run`, `ontral.boundary.owner`.

## State

Run: PLANNED -> BUILDING -> STARTING -> AGENT_PHASE -> VERIFY_PHASE -> COLLECTING -> TEARING_DOWN -> {DONE, FAILED, TIMED_OUT, CANCELLED}. Any state may move to CANCELLED on the cancel token; teardown always runs.

## Invariants

- No environment, grader, solution, probe or model-generated code runs on the host or in the Boundary process; the only host processes started are `docker` CLI invocations with argv lists (`shell=False`).
- Containers are created fresh per run; no container, network or project volume is reused across runs except Boundary-owned stand-ins for declared-external volumes within one audit.
- Default run network: `none` (single container) or internal-only networks (compose). No published host ports. No host bind mounts. No `docker.sock`. No privileged mode. `--security-opt no-new-privileges`, `--cap-drop NET_RAW`, pids and memory limits always set.
- External volumes declared by the environment are never attached; a Boundary-owned stand-in volume is used instead, so the user's real volumes are never read or written. Stand-ins have two scopes: `per_run` (fresh for every run, used by integrity strategies so reward evidence is not confounded by cross-run state) and `per_audit` (shared across the audit's runs, used by conformance strategies to reproduce the declared sharing).
- No credentials, host environment variables or Docker config are passed into containers.
- Every run produces a receipt, including failed, timed-out and cancelled runs.

## Trust assumptions

- Docker containers are not a strong security boundary against kernel or runtime exploits. Boundary documents this, supports rootless Docker and a configured OCI runtime (for example gVisor's `runsc`) through user config, and never claims escape-proof isolation.
- Image builds run Dockerfile instructions from the environment; by default builds may use the network (as the environment's own build would), which is recorded in receipts and audit limits. `--offline` and `execution.build_network = "deny"` disable it.
- The canary image is pinned by digest and treated as Boundary-owned.

## Failure behavior

| Failure | Required behavior |
| --- | --- |
| Docker missing or daemon unreachable | `capabilities().available = false`; runtime checks become UNSUPPORTED or the call returns EXECUTION_BACKEND_UNAVAILABLE with next action `boundary doctor`. |
| Build needs network in offline mode | Build fails; run marked UNSUPPORTED with reason `offline build requires local images`; no retry with network. |
| Phase timeout | `docker kill`; phase TIMED_OUT; receipt records it; run continues to teardown. |
| Container exits early | Remaining phases skipped; outputs collected if possible; receipt explains. |
| Teardown fails | Residual resources listed; recovery sweep retries by label later. |
| Oversized output or copy-out | Truncated with digest of the retained prefix and `truncated = true`. |

## Implementation steps

1. CLI wrapper with argv lists, timeouts and output caps; fake-CLI recorder for unit tests.
2. Capability detection and `boundary doctor` data.
3. Single-container build and run with phases and receipts.
4. Copy-in/copy-out with tar safety checks.
5. Compose runs with generated overrides and stand-in volumes.
6. Sealed topologies and canary.
7. Cancellation and cleanup by label.

## Performance

Image builds are cached by Docker; Boundary reuses an image across runs of one audit when the snapshot digest is identical. Per-run overhead target: a few seconds for container start and teardown on a typical laptop, measured and reported in receipts, not promised. Concurrency is bounded by the audit budget (default 2 concurrent runs).

## Observability

Receipts are the primary record. Logs include `exec.build`, `exec.run.phase`, `exec.timeout`, `exec.cleanup.residual` with run IDs. Stdout/stderr are stored in the CAS (capped) and referenced by digest, never inlined into tool results.

## Security

Defends against command injection (argv only), host filesystem exposure (no bind mounts, copy validation), container-to-host network access (no published ports, internal networks), privilege escalation flags (refused upstream by BM-04 and re-checked here), resource exhaustion (limits, timeouts, output caps) and tampering with user volumes (stand-ins). Copy-out tar streams are parsed with the standard library and validated member by member before extraction into Boundary's temp area.

## Non-goals

- Not a sandbox product; no Firecracker, Kubernetes or cloud sandbox backend in v0.1 (remote sandbox providers are integration targets later).
- No local-process backend in v0.1; no environment code ever runs as a host process.

## Testing strategy

Unit tests replay recorded Docker CLI transcripts. DOCKER-profile tests run on Linux CI with a real engine: build, run, phases, timeouts, cancellation, compose with services, stand-in volumes, sealed topology, cleanup. macOS and Windows execution are best-effort and reported as UNVERIFIED unless a DOCKER job runs there.

Acceptance cases with evidence profiles and gate bindings are in [ACCEPTANCE.md](ACCEPTANCE.md).

## Acceptance summary

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| EXEC-ISOLATION-001 | Runs use fresh containers with network none and hardening flags | POSITIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| EXEC-NOHOSTCODE-001 | No untrusted code executes in the host process | NEGATIVE | `UNIT` | REFERENCE_ADAPTER_READY |
| EXEC-TIMEOUT-001 | Phase timeouts kill the container and still produce a receipt | NEGATIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| EXEC-CANCEL-001 | Cancellation stops child executions and removes labeled resources | NEGATIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| EXEC-EXTVOL-001 | External volumes are replaced by Boundary-owned stand-ins | NEGATIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| EXEC-COPY-001 | Copy-out rejects hostile tar members | NEGATIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| EXEC-OFFLINE-001 | Offline mode never uses the network for builds | NEGATIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| EXEC-ENV-001 | Host environment variables and credentials never enter containers | NEGATIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| EXEC-SEALED-001 | Sealed topology exposes only Boundary-owned destinations | POSITIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| EXEC-UNAVAILABLE-001 | Missing Docker yields UNSUPPORTED, not a crash | CONTROL | `UNIT` | REFERENCE_ADAPTER_READY |
| EXEC-RECEIPT-001 | Receipts bind image digests, backend version and limits | POSITIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| EXEC-NOPORTS-001 | Ports declared by the environment are never published on the host | NEGATIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| EXEC-ORPHAN-001 | Orphaned resources from a killed process are swept by label | POSITIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| EXEC-OUTPUTCAP-001 | Output floods are capped | NEGATIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| EXEC-FIDELITY-001 | Harness-fidelity builds, copies and topology are exact, and inert without the flag | NEGATIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| EXEC-FIDELITY-002 | A harness-fidelity image keeps checkout modes and copy-in times | POSITIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| EXEC-FIDELITY-003 | A harness-fidelity container reaches nothing outside its own network | NEGATIVE | `DOCKER` | REFERENCE_ADAPTER_READY |
| EXEC-FIDELITY-004 | The option A namespace holder observes every network operation Boundary cannot reproduce | NEGATIVE | `DOCKER` | REFERENCE_ADAPTER_READY |

## Related files

- [Standalone build prompt](BUILD_PROMPT.md)
- [Acceptance cases](ACCEPTANCE.md)
- [Product architecture](../../architecture/01_PRODUCT_ARCHITECTURE.md)
- [Module DAG](../../architecture/15_MODULE_DAG.md)
- [Contracts](../../contracts/README.md)
- [Gate catalog](../../validation/01_GATE_CATALOG.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

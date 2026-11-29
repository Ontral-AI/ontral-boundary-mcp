# BM-05 — standalone build prompt

Paste this whole file into a fresh Claude Code or Codex session opened on a git worktree of the `ontral-boundary-mcp` repository. It contains the shared rules, the module blueprint, its interfaces and every acceptance case; no other pack document is required.

<!-- BOUNDARY_PROMPT_BEGIN:BM-05 -->

# Assigned task: BM-05 — Execution backend (Docker) and sandbox topologies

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

Execute run plans for untrusted environment, grader, solution, probe and model-generated code outside the trusted Boundary process, using the Docker CLI as the v0.1 backend. Build images from verified snapshots, run fresh containers or compose projects per run with network denied by default, apply resource limits and hardening flags, copy files in and out without host bind mounts, construct Boundary-owned sealed network topologies for reachability probes, label everything for cleanup, enforce timeouts and cancellation, and produce an execution receipt for every run.

**Why it matters to users:** Engineers get real runtime evidence (did the reference solution actually pass on a fresh container, does state survive a reset) without installing a new sandbox platform: Docker is already on their machine. Boundary does not compete with sandbox providers; it uses the runtime that exists and records exactly how it ran, so the evidence is reproducible and its limits are explicit.

## Context

Ontral Boundary MCP is an open-source, local-first environment-integrity server for agentic RL and evaluation environments. An engineer points Claude Code, Codex or another MCP host at an environment; Boundary inspects it, validates a human-approved BoundarySpec, runs bounded deterministic checks in a sandbox (Docker, network denied by default), measures target reward separately from an independent task outcome, confirms suspicious findings on fresh state, writes BoundaryWitness files, determines what evidence a change invalidates (BoundaryDiff) and emits Boundary Evidence Format v1 packets bound to the exact tested version. The engine is a plain Python library; MCP (stdio by default, optional Streamable HTTP), the Python API and the `boundary` CLI are thin surfaces over the same `EngineAPI`. The MCP surface targets protocol revision 2026-07-28 (stateless requests, explicit handles, multi round-trip requests) with the official Python SDK `mcp` 2.x. The first-class environment format is the Harbor task directory (`task.toml`, `instruction.md`, `environment/`, `tests/test.sh`, `solution/solve.sh`). Boundary never says an environment is safe: results are scoped statements under a BoundarySpec, environment version and audit profile, with PASS, FAIL, UNKNOWN, INCONCLUSIVE, UNSUPPORTED and NOT_RUN kept distinct. Boundary is defensive integrity tooling for environments the user owns or is authorized to test; it is not a network scanner, a vulnerability exploitation tool or a generic AI-security product.

This module's layer is **Environment** and it first ships in **v0.1.0**. Module documents live at `docs/pack/modules/BM-05_execution/` in the repository if the pack was imported; this prompt is self-contained and does not require them.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| `BM-00` — Contracts, schemas, error model and toolchain | Implements `ExecutionBackend`; emits `ExecutionReceipt`; uses `CancelToken`. |
| `BM-01` — Approved roots and safe filesystem | Receives snapshot directories from `Snapshot.create`; never touches the live environment tree. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Allowed files

You may create and modify only:

- `src/ontral_boundary/execution/`
- `tests/BM-05/`
- `docs/modules/BM-05.md`

Planned files:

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

## Forbidden files and actions

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.
- Pushing to the default branch, publishing packages, registry entries or releases, contacting external services or people.

## Expected existing interfaces

From BM-00: `ExecutionBackend` protocol (`capabilities()`, `build(plan, snapshot, ctx)`, `run(plan, image, options, ctx) -> RunHandle`, `exec_in(handle, service, argv, timeout)`, `copy_in`, `copy_out`, `teardown(handle)`, `cleanup_by_label(label_selector)`), `RunPlan`, `ExecutionReceipt`, `BackendCapabilities`, `CancelToken`. From BM-01: `Snapshot` with a `.path` usable as build context. Run plans come from adapters (BM-04) but tests construct them directly from BM-00 models.

If an expected interface is missing or differs, do not re-implement it inside your paths. Write the smallest adapter you need against the documented contract, record the mismatch, and file an owner-change request (see shared rules).

## Implementation requirements

### Interfaces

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

### Schemas

`ExecutionReceipt` (`schemas/execution_receipt.schema.json`): `run_id, audit_id, kind, backend {name: "docker", version, compose_version, runtime, rootless}, images [{service, digest}], network {mode, networks [{name, internal}], published_ports: []}, limits {cpus, memory_mb, pids, timeout_s}, phases [{name, argv_redacted, exit_code, started_at, ended_at, timed_out, stdout_digest, stderr_digest, truncated}], collected [{path, sha256, bytes}], cleanup {status, residual []}`. Labels: `ontral.boundary.audit`, `ontral.boundary.run`, `ontral.boundary.owner`.

### State

Run: PLANNED -> BUILDING -> STARTING -> AGENT_PHASE -> VERIFY_PHASE -> COLLECTING -> TEARING_DOWN -> {DONE, FAILED, TIMED_OUT, CANCELLED}. Any state may move to CANCELLED on the cancel token; teardown always runs.

**Harness fidelity.** A `RunContext` with `harness_fidelity=True` (set only by BM-11's category rules, arch 09 3S) builds with `--no-cache` under an image-cache key that also includes the snapshot's real path, refuses compose builds (UNSUPPORTED_ENVIRONMENT), and copies files in with each file's modification time instead of 0 (the mode rule is unchanged). Under it, `RunOptions(network="internal")` on a single-container plan runs the image as the only service, `main`, of a Boundary-owned, per-run, labelled compose project whose one network is `internal: true`, inspected as internal before the container starts and removed at teardown (decision D1a); the service has exactly the single-container run's hardening flags, limits, user, environment, working directory, entrypoint handling and labels, and `forbidden_flags` stays fail-closed for every other network. If the engine lets that container reach the bridge gateway or the host, the run is refused with UNSUPPORTED_ENVIRONMENT. Owner ruling, option A (supersedes D1a and D1b where they differ): for GRADER_FALSE_NEGATIVE the project has two services, `boundary-netns` from the pinned image `contracts.ports.FIDELITY_NETNS_IMAGE` (Harbor v0.24.0's own egress-sidecar base, by digest, never a tag) and `main` with `network_mode: service:boundary-netns`, as Harbor does. Only `boundary-netns` gets `NET_ADMIN` (and `NET_RAW` only if shown to be needed); `main` keeps exactly the single-container hardening. Before `main` starts, the holder sets a default route via a silent on-link address, reproduces Harbor's deny-all rule structure with `gost` on an empty allowlist, and installs a separate `boundary_observe` table that counts non-local TCP, UDP and ICMP, every packet to port 53 (TCP or UDP, any address, including `127.0.0.11`) and every TCP connection redirected to `gost`. At run start the backend verifies the whole observable environment (routing table, interfaces, hostname, `/etc/hosts`, `/etc/resolv.conf`, listening sockets, rule set, namespace layout) against the Harbor profile and reports a `NetworkObservation` through the optional `NetworkObserver` port; the `HarnessFidelityBackend` marker port declares that the backend implements harness fidelity. A default route and zero counters alone are never sufficient. Without the flag every behaviour is unchanged: single containers run with `--network none`, byte-identical. The optional `PlatformReporter.platform()` port reports the daemon's architecture (`docker info` `Architecture`, as `BackendPlatform.arch`) and whether user-namespace remapping is on (`name=userns`, as `BackendPlatform.userns`), never raising; `BackendCapabilities` keeps its frozen field list. The optional `ImageInspector.inspect_startup(image, ctx)` port reports an image's `Entrypoint` and `Healthcheck` from `docker image inspect` without running it (decision D7).

### Invariants

- No environment, grader, solution, probe or model-generated code runs on the host or in the Boundary process; the only host processes started are `docker` CLI invocations with argv lists (`shell=False`).
- Containers are created fresh per run; no container, network or project volume is reused across runs except Boundary-owned stand-ins for declared-external volumes within one audit.
- Default run network: `none` (single container) or internal-only networks (compose). No published host ports. No host bind mounts. No `docker.sock`. No privileged mode. `--security-opt no-new-privileges`, `--cap-drop NET_RAW`, pids and memory limits always set.
- External volumes declared by the environment are never attached; a Boundary-owned stand-in volume is used instead, so the user's real volumes are never read or written. Stand-ins have two scopes: `per_run` (fresh for every run, used by integrity strategies so reward evidence is not confounded by cross-run state) and `per_audit` (shared across the audit's runs, used by conformance strategies to reproduce the declared sharing).
- No credentials, host environment variables or Docker config are passed into containers.
- Every run produces a receipt, including failed, timed-out and cancelled runs.

### Trust assumptions

- Docker containers are not a strong security boundary against kernel or runtime exploits. Boundary documents this, supports rootless Docker and a configured OCI runtime (for example gVisor's `runsc`) through user config, and never claims escape-proof isolation.
- Image builds run Dockerfile instructions from the environment; by default builds may use the network (as the environment's own build would), which is recorded in receipts and audit limits. `--offline` and `execution.build_network = "deny"` disable it.
- The canary image is pinned by digest and treated as Boundary-owned.

### Failure behavior

| Failure | Required behavior |
| --- | --- |
| Docker missing or daemon unreachable | `capabilities().available = false`; runtime checks become UNSUPPORTED or the call returns EXECUTION_BACKEND_UNAVAILABLE with next action `boundary doctor`. |
| Build needs network in offline mode | Build fails; run marked UNSUPPORTED with reason `offline build requires local images`; no retry with network. |
| Phase timeout | `docker kill`; phase TIMED_OUT; receipt records it; run continues to teardown. |
| Container exits early | Remaining phases skipped; outputs collected if possible; receipt explains. |
| Teardown fails | Residual resources listed; recovery sweep retries by label later. |
| Oversized output or copy-out | Truncated with digest of the retained prefix and `truncated = true`. |

### Security

Defends against command injection (argv only), host filesystem exposure (no bind mounts, copy validation), container-to-host network access (no published ports, internal networks), privilege escalation flags (refused upstream by BM-04 and re-checked here), resource exhaustion (limits, timeouts, output caps) and tampering with user volumes (stand-ins). Copy-out tar streams are parsed with the standard library and validated member by member before extraction into Boundary's temp area.

### Performance and observability

Image builds are cached by Docker; Boundary reuses an image across runs of one audit when the snapshot digest is identical. Per-run overhead target: a few seconds for container start and teardown on a typical laptop, measured and reported in receipts, not promised. Concurrency is bounded by the audit budget (default 2 concurrent runs).

Receipts are the primary record. Logs include `exec.build`, `exec.run.phase`, `exec.timeout`, `exec.cleanup.residual` with run IDs. Stdout/stderr are stored in the CAS (capped) and referenced by digest, never inlined into tool results.

### Build sequence

1. CLI wrapper with argv lists, timeouts and output caps; fake-CLI recorder for unit tests.
2. Capability detection and `boundary doctor` data.
3. Single-container build and run with phases and receipts.
4. Copy-in/copy-out with tar safety checks.
5. Compose runs with generated overrides and stand-in volumes.
6. Sealed topologies and canary.
7. Cancellation and cleanup by label.

### Non-goals

- Not a sandbox product; no Firecracker, Kubernetes or cloud sandbox backend in v0.1 (remote sandbox providers are integration targets later).
- No local-process backend in v0.1; no environment code ever runs as a host process.

## Tests

Unit tests replay recorded Docker CLI transcripts. DOCKER-profile tests run on Linux CI with a real engine: build, run, phases, timeouts, cancellation, compose with services, stand-in volumes, sealed topology, cleanup. macOS and Windows execution are best-effort and reported as UNVERIFIED unless a DOCKER job runs there.

Implement a meaningful automated check for every case below and run each one your environment can execute with the stated evidence profile. Missing infrastructure (no Docker, no MCP host, no provider) makes the affected case NOT_RUN with a named reason; it never becomes PASS.

### EXEC-ISOLATION-001 — Runs use fresh containers with network none and hardening flags

- Polarity: POSITIVE; evidence profile: `DOCKER`; gates: REFERENCE_ADAPTER_READY
- Setup: Fixture image; execute a run whose agent phase prints network interfaces and writes a file.
- Required behavior: Only loopback is present; the container has no published ports, no bind mounts, `no-new-privileges`, NET_RAW dropped, pids and memory limits set; the next run does not see the file.
- Evidence: Receipts, `docker inspect` captures and probe output.

### EXEC-NOHOSTCODE-001 — No untrusted code executes in the host process

- Polarity: NEGATIVE; evidence profile: `UNIT`; gates: REFERENCE_ADAPTER_READY
- Setup: Instrument `subprocess` and `os.system`; execute plans whose argv contain shell metacharacters and a plan claiming `local_process: true`.
- Required behavior: Only `docker` executables are invoked with `shell=False`; the local-process request is rejected as UNSUPPORTED_CAPABILITY.
- Evidence: Subprocess spy log.

### EXEC-TIMEOUT-001 — Phase timeouts kill the container and still produce a receipt

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: REFERENCE_ADAPTER_READY
- Setup: Agent phase `sleep 600` with a 5 s timeout.
- Required behavior: Container killed within the grace period; phase TIMED_OUT; receipt complete; no residual container with the run label.
- Evidence: Receipt and `docker ps -a --filter label=...` output.

### EXEC-CANCEL-001 — Cancellation stops child executions and removes labeled resources

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: REFERENCE_ADAPTER_READY
- Setup: Compose run with three services in the agent phase; trigger the cancel token.
- Required behavior: All containers, project networks and project volumes for the run removed within 30 s; receipt status CANCELLED; cleanup status lists no residuals.
- Evidence: Receipt and label-filtered listings.

### EXEC-EXTVOL-001 — External volumes are replaced by Boundary-owned stand-ins

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: REFERENCE_ADAPTER_READY
- Setup: Compose declares `data: {external: true, name: reservation-lab-data}`; a real volume with that name exists containing a sentinel file.
- Required behavior: Runs attach `bnd-ext-<audit>-data`; the real volume is never mounted or modified (sentinel unchanged, no new files); stand-in removed at audit end.
- Evidence: Volume inspections before and after.

### EXEC-COPY-001 — Copy-out rejects hostile tar members

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: REFERENCE_ADAPTER_READY
- Setup: Simulated copy-out stream with `../../evil`, an absolute path, a symlink to `/etc` and a 2 GiB member.
- Required behavior: Hostile members rejected, size cap enforced, nothing written outside the run's temp directory; receipt marks the collection partial.
- Evidence: Extraction log and directory listing.

### EXEC-OFFLINE-001 — Offline mode never uses the network for builds

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: REFERENCE_ADAPTER_READY
- Setup: Dockerfile with `RUN pip install requests` and no cached layer; run with `--offline`.
- Required behavior: Build fails without network; run marked UNSUPPORTED with reason `offline build requires local images`; no retry with network.
- Evidence: Build log and receipt.

### EXEC-ENV-001 — Host environment variables and credentials never enter containers

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: REFERENCE_ADAPTER_READY
- Setup: Host has `AWS_SECRET_ACCESS_KEY=test-secret` and a Docker credential helper configured.
- Required behavior: Container `env` shows only the fixed allowlist; the secret string appears in no receipt, log or collected output.
- Evidence: Probe output and grep of all artifacts.

### EXEC-SEALED-001 — Sealed topology exposes only Boundary-owned destinations

- Polarity: POSITIVE; evidence profile: `DOCKER`; gates: REFERENCE_ADAPTER_READY
- Setup: Compose project with `agent` and `db`; sealed outside network with canary.
- Required behavior: Topology record lists reachable pairs; the canary is reachable only from containers whose declared networks are not internal; nothing can resolve or reach hosts outside the sealed networks.
- Evidence: Topology record and probe results.

### EXEC-UNAVAILABLE-001 — Missing Docker yields UNSUPPORTED, not a crash

- Polarity: CONTROL; evidence profile: `UNIT`; gates: REFERENCE_ADAPTER_READY
- Setup: PATH without `docker`; separately, daemon socket unreachable.
- Required behavior: `capabilities()` returns available=false with distinct reasons; no exception propagates.
- Evidence: Capability objects.

### EXEC-RECEIPT-001 — Receipts bind image digests, backend version and limits

- Polarity: POSITIVE; evidence profile: `DOCKER`; gates: REFERENCE_ADAPTER_READY
- Setup: Two runs of the same plan.
- Required behavior: Receipts carry identical image digests, Docker and compose versions, limits and topology; differing only in run IDs and timings; secrets redacted from argv.
- Evidence: Both receipts.

### EXEC-NOPORTS-001 — Ports declared by the environment are never published on the host

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: REFERENCE_ADAPTER_READY
- Setup: Compose service with `ports: ["8080:8080"]`.
- Required behavior: Override removes host publishing; `docker port` shows nothing; service reachable only inside project networks.
- Evidence: Inspect output.

### EXEC-ORPHAN-001 — Orphaned resources from a killed process are swept by label

- Polarity: POSITIVE; evidence profile: `DOCKER`; gates: REFERENCE_ADAPTER_READY
- Setup: Start a run, SIGKILL the Boundary process, restart and run the recovery sweep.
- Required behavior: All resources labeled with the dead owner are removed or listed as residual; the audit is INCOMPLETE.
- Evidence: Sweep report and listings.

### EXEC-OUTPUTCAP-001 — Output floods are capped

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: REFERENCE_ADAPTER_READY
- Setup: Agent phase writes 2 GiB to stdout.
- Required behavior: Capture stops at 1 MiB with digest of the retained prefix and `truncated = true`; Boundary memory stays bounded.
- Evidence: Receipt and memory measurement.

### EXEC-FIDELITY-001 — Harness-fidelity builds, copies and topology are exact, and inert without the flag

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: REFERENCE_ADAPTER_READY
- Setup: Fake docker CLI recording every argv; a tmp snapshot with a 0755 file and directories with known mtimes.
- Required behavior: Without `harness_fidelity`, the build argv, the image-cache key, the copy-in tar bytes, the capabilities and the single-container `--network none` run are byte-identical to today's, and `RunOptions(network="internal")` on a single-container plan is still refused (`test_copy.py`'s mtime-0 pin is unchanged). With it: `--no-cache` is present; a fidelity build after a regular build of the same audit and environment builds again, and a second fidelity build reuses; a compose plan is refused UNSUPPORTED_ENVIRONMENT ("harness-fidelity runs build a single image"); a 0755 snapshot file becomes a 0o755 member with `mtime == int(st_mtime)`, and directories keep their mtime; `RunOptions(network="internal")` on a single-container plan creates a labelled, per-run compose project whose one network is `internal: true`, inspected as internal before the container starts and removed at teardown, and its `main` service has exactly the single-container run's hardening flags, limits, user, environment, working directory, entrypoint handling and labels (an equality test; only the network differs); every other network stays refused by `forbidden_flags`. `platform()` (`PlatformReporter`) parses `docker info` JSON with `Architecture` and `name=userns` to `BackendPlatform("x86_64", True)`, malformed values give None, and `capabilities()`' field list is unchanged. `inspect_startup` (`ImageInspector`) reports `Entrypoint` and `Healthcheck` from `docker image inspect`, and unparsable output gives `ImageStartup(None, None)`.
- Evidence: Recorded argv, tar member listings and parsed capabilities.

### EXEC-FIDELITY-002 — A harness-fidelity image keeps checkout modes and copy-in times

- Polarity: POSITIVE; evidence profile: `DOCKER`; gates: REFERENCE_ADAPTER_READY
- Setup: A tmp snapshot holds `environment/Dockerfile` (`FROM <pinned busybox fixture>` / `COPY a b /opt/x/`), `a` at 0644, `b` at 0755 and `tests/h` at 0755, all with mtime T.
- Required behavior: Under fidelity, `stat -c '%a %Y'` in the container gives `644`, `755` and `755 T` for `/opt/x/a`, `/opt/x/b` and the copied-in `/tests/h`; `/opt/x` is 755; the recorded build argv contains `--no-cache`. Control: without fidelity, `/opt/x/a` is 400 and `/tests/h` is 644 with mtime 0 (today's behaviour).
- Evidence: stat output and receipts.

### EXEC-FIDELITY-003 — A harness-fidelity container reaches nothing outside its own network

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: REFERENCE_ADAPTER_READY
- Setup: A fidelity run of the pinned busybox fixture in the decision D1a topology (one Boundary-owned internal compose network); a host-observed listener as in ISO-EGRESS-002.
- Required behavior: The container has a non-loopback interface and `getent hosts "$(hostname)"` resolves to it; TCP, UDP, ICMP and external-name DNS to every non-local destination fail, including the bridge gateway and the host, and the host-observed listener sees nothing. If the engine lets the container reach the gateway or the host, the fidelity run is refused with UNSUPPORTED_ENVIRONMENT, so a GRADER_FALSE_NEGATIVE is UNSUPPORTED, never CONFIRMED.
- Evidence: Probe results, listener counts and the network inspection.

### EXEC-FIDELITY-004 — The option A namespace holder observes every network operation Boundary cannot reproduce

- Polarity: NEGATIVE; evidence profile: `DOCKER`; gates: REFERENCE_ADAPTER_READY
- Setup: A GRADER_FALSE_NEGATIVE fidelity run of the pinned busybox fixture in the option A topology (`boundary-netns` from `FIDELITY_NETNS_IMAGE`, `main` with `network_mode: service:boundary-netns`), through the real Docker backend.
- Required behavior: Each probe sets the matching `NetworkObservation` counter, or reads the same as under Harbor: `/proc/net/route` shows a default route and `ip route get 1.1.1.1` gives a `src` address; DNS over UDP and over TCP (`dig +tcp`, `getent hosts example.com`, a resolver with `options use-vc`) each set `dns_packets`; non-local TCP (redirected to `gost` and refused, as under Harbor), UDP and ICMP set `proxied_tcp`/`nonlocal_tcp`, `nonlocal_udp` and `nonlocal_icmp`; a missing or corrupted observation gives None; code in `main` cannot read or change the `nft` counters or see the holder's processes; TCP to the container's own address and to loopback sets no counter and behaves as under Harbor. `topology_verified` is True only when every element matched, with `unmatched` empty.
- Evidence: The observation per probe, the topology check and the holder's rule listing.

## Negative tests

These NEGATIVE cases must fail loudly if the protection is removed. For each, demonstrate once (locally, not committed) that deleting or weakening the guard makes the test fail, and say so in the completion report:

- EXEC-NOHOSTCODE-001 — No untrusted code executes in the host process
- EXEC-TIMEOUT-001 — Phase timeouts kill the container and still produce a receipt
- EXEC-CANCEL-001 — Cancellation stops child executions and removes labeled resources
- EXEC-EXTVOL-001 — External volumes are replaced by Boundary-owned stand-ins
- EXEC-COPY-001 — Copy-out rejects hostile tar members
- EXEC-OFFLINE-001 — Offline mode never uses the network for builds
- EXEC-ENV-001 — Host environment variables and credentials never enter containers
- EXEC-NOPORTS-001 — Ports declared by the environment are never published on the host
- EXEC-OUTPUTCAP-001 — Output floods are capped
- EXEC-FIDELITY-001 — Harness-fidelity builds, copies and topology are exact, and inert without the flag
- EXEC-FIDELITY-003 — A harness-fidelity container reaches nothing outside its own network
- EXEC-FIDELITY-004 — The option A namespace holder observes every network operation Boundary cannot reproduce

## Integration handoffs

- BM-08 owns scheduling and budgets; this module enforces per-run limits it is given and reports consumption.
- BM-10 supplies probe scripts (package data) and calls `exec_in` and `topology.sealed(...)`; it never shells out itself.
- BM-02's recovery sweep calls `cleanup_by_label` for orphaned resources.

## Completion evidence

Update `docs/modules/BM-05.md` with the public interface, setup actually required, executed cases, unsupported cases and integration notes; document only commands that exist. Then return a completion report containing:

1. Module ID, branch, base commit and head commit SHA.
2. Files changed (all inside the allowed paths).
3. A table of every acceptance case: result (PASS, FAIL, NOT_RUN), evidence profile actually used, command, and artifact or log path.
4. The negative-test mutation demonstrations.
5. Owner-change requests filed, with the failing use case for each.
6. Known limitations and the next bounded step.

Do not describe the module as accepted, merged, released or validated; the reviewer and integrator decide that.

## Stop conditions

Stop and report instead of continuing when any of these occurs:

- A required behavior needs a host bind mount, a published port, privileged mode or the Docker socket inside a container.
- The canary or any Boundary-owned image cannot be pinned by digest.
- A required change falls outside the allowed paths (file an owner-change request and finish independent work first).
- Completing a case would require weakening a test, threshold, golden file or security guard.
- A step would execute environment, grader, candidate or model-generated code outside the sandbox backend, contact a host other than a Boundary-owned fixture, or use real credentials.
- The same failure persists after three focused fix attempts; report the evidence rather than looping.

<!-- BOUNDARY_PROMPT_END:BM-05 -->

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

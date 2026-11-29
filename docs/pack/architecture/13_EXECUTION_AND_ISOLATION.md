# 13 — Execution and isolation

Implementation: BM-05 (backend), BM-10 (conformance checks). Boundary does not build sandbox infrastructure; execution is an adapter, integrity logic is Boundary.

## Initial backend choice

| Option | Decision | Reason |
| --- | --- | --- |
| Docker CLI (Engine + Compose v2) | **v0.1 backend** | Already installed by the target users; Harbor tasks are Docker-native; argument-vector subprocess control keeps dependencies minimal. |
| Local process | Not offered | Running environment code as a host process would violate the core rule; no adapter in v0.1 is "explicitly safe" enough to justify it. |
| Hosted sandbox providers (Prime Sandboxes, CoreWeave Sandboxes, Daytona, Modal, E2B and similar) | Future integration targets through the `ExecutionBackend` protocol | Valuable for scale; not needed for local-first v0.1. |
| Hardened runtimes (gVisor `runsc`, rootless Docker) | Supported through user config | Stronger isolation without new code. |

## Run model

1. Snapshot: copy the manifest's files into `.boundary/tmp/<run>/` with hash verification.
2. Build: `docker build` (or `compose build`) from the snapshot with Boundary labels; builds may use the network unless `--offline` or `execution.build_network = "deny"`.
3. Start: fresh container or compose project per run (`-p bnd-<run_id>`), overrides applied: Boundary labels; internal-only networks; no published ports; no bind mounts; external volumes replaced by Boundary-owned stand-ins (`per_run` for integrity strategies, `per_audit` for conformance strategies); `--security-opt no-new-privileges`; NET_RAW dropped; pids, memory and CPU limits.
4. Agent phase: copy in the solution, probe, alternate or recipe files and execute with `docker exec` argument vectors; no host environment variables enter the container.
5. Verification phase: copy in `tests/` and, for oracles, `boundary/` oracle files; run the grader and oracles; collect the reward file and declared outputs through validated tar streams.
6. Teardown: remove containers, networks and project volumes; per-audit stand-ins removed at audit end; residuals reported.

Every run produces an [execution receipt](../schemas/execution_receipt.schema.json).

## Network policy

- Runs: `--network none` for single containers; compose services on internal networks only.
- "Outside" is represented by a Boundary-owned sealed network containing a canary listener from a pinned image; services whose effective network intent permits egress are attached to it, so reachability is observable without contacting any real host.
- Reachability probes run from a pinned probe container sharing the agent container's network namespace, so results do not depend on tools inside the environment image.
- Boundary never scans networks, sweeps ports beyond those declared in compose or the spec, or contacts third-party endpoints. External test endpoints are not supported in v0.1.

## What "isolation verified" means here

Conformance results describe the environment as executed by Boundary's backend with its declared configuration. They are evidence about declared sharing mechanisms (external volumes, declared shared state, service reachability, hidden material in images) and reset behavior. They are not claims about kernel-level isolation, covert channels, or how a production harness reuses containers or applies network policy, which are listed as untested scope in every result.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

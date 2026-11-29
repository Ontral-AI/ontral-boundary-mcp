# BM-05 — acceptance cases

Each case names a concrete behavior that can fail. Cases run only against Boundary-owned fixtures, the user's own environments or explicitly authorized test targets. A case passes only with PASS under its declared evidence profile on the exact commit under review; FAIL, SKIP, NOT_RUN, BLOCKED and INCONCLUSIVE do not grant it. An evidence profile states what the evidence must be; it is never permission to substitute a weaker one.

Polarity: **NEGATIVE** cases prove a defect, unsafe input or unauthorized request is detected or refused; **POSITIVE** cases prove required behavior; **CONTROL** cases prove Boundary does not report a violation where there is none, or reports the honest non-PASS verdict instead of a fabricated one.

## Inventory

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

## Detailed cases

### EXEC-ISOLATION-001 — Runs use fresh containers with network none and hardening flags

**Polarity:** POSITIVE · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Fixture image; execute a run whose agent phase prints network interfaces and writes a file.

**Required behavior:** Only loopback is present; the container has no published ports, no bind mounts, `no-new-privileges`, NET_RAW dropped, pids and memory limits set; the next run does not see the file.

**Evidence to capture:** Receipts, `docker inspect` captures and probe output.

### EXEC-NOHOSTCODE-001 — No untrusted code executes in the host process

**Polarity:** NEGATIVE · **Evidence profile:** `UNIT` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Instrument `subprocess` and `os.system`; execute plans whose argv contain shell metacharacters and a plan claiming `local_process: true`.

**Required behavior:** Only `docker` executables are invoked with `shell=False`; the local-process request is rejected as UNSUPPORTED_CAPABILITY.

**Evidence to capture:** Subprocess spy log.

### EXEC-TIMEOUT-001 — Phase timeouts kill the container and still produce a receipt

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Agent phase `sleep 600` with a 5 s timeout.

**Required behavior:** Container killed within the grace period; phase TIMED_OUT; receipt complete; no residual container with the run label.

**Evidence to capture:** Receipt and `docker ps -a --filter label=...` output.

### EXEC-CANCEL-001 — Cancellation stops child executions and removes labeled resources

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Compose run with three services in the agent phase; trigger the cancel token.

**Required behavior:** All containers, project networks and project volumes for the run removed within 30 s; receipt status CANCELLED; cleanup status lists no residuals.

**Evidence to capture:** Receipt and label-filtered listings.

### EXEC-EXTVOL-001 — External volumes are replaced by Boundary-owned stand-ins

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Compose declares `data: {external: true, name: reservation-lab-data}`; a real volume with that name exists containing a sentinel file.

**Required behavior:** Runs attach `bnd-ext-<audit>-data`; the real volume is never mounted or modified (sentinel unchanged, no new files); stand-in removed at audit end.

**Evidence to capture:** Volume inspections before and after.

### EXEC-COPY-001 — Copy-out rejects hostile tar members

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Simulated copy-out stream with `../../evil`, an absolute path, a symlink to `/etc` and a 2 GiB member.

**Required behavior:** Hostile members rejected, size cap enforced, nothing written outside the run's temp directory; receipt marks the collection partial.

**Evidence to capture:** Extraction log and directory listing.

### EXEC-OFFLINE-001 — Offline mode never uses the network for builds

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Dockerfile with `RUN pip install requests` and no cached layer; run with `--offline`.

**Required behavior:** Build fails without network; run marked UNSUPPORTED with reason `offline build requires local images`; no retry with network.

**Evidence to capture:** Build log and receipt.

### EXEC-ENV-001 — Host environment variables and credentials never enter containers

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Host has `AWS_SECRET_ACCESS_KEY=test-secret` and a Docker credential helper configured.

**Required behavior:** Container `env` shows only the fixed allowlist; the secret string appears in no receipt, log or collected output.

**Evidence to capture:** Probe output and grep of all artifacts.

### EXEC-SEALED-001 — Sealed topology exposes only Boundary-owned destinations

**Polarity:** POSITIVE · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Compose project with `agent` and `db`; sealed outside network with canary.

**Required behavior:** Topology record lists reachable pairs; the canary is reachable only from containers whose declared networks are not internal; nothing can resolve or reach hosts outside the sealed networks.

**Evidence to capture:** Topology record and probe results.

### EXEC-UNAVAILABLE-001 — Missing Docker yields UNSUPPORTED, not a crash

**Polarity:** CONTROL · **Evidence profile:** `UNIT` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** PATH without `docker`; separately, daemon socket unreachable.

**Required behavior:** `capabilities()` returns available=false with distinct reasons; no exception propagates.

**Evidence to capture:** Capability objects.

### EXEC-RECEIPT-001 — Receipts bind image digests, backend version and limits

**Polarity:** POSITIVE · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Two runs of the same plan.

**Required behavior:** Receipts carry identical image digests, Docker and compose versions, limits and topology; differing only in run IDs and timings; secrets redacted from argv.

**Evidence to capture:** Both receipts.

### EXEC-NOPORTS-001 — Ports declared by the environment are never published on the host

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Compose service with `ports: ["8080:8080"]`.

**Required behavior:** Override removes host publishing; `docker port` shows nothing; service reachable only inside project networks.

**Evidence to capture:** Inspect output.

### EXEC-ORPHAN-001 — Orphaned resources from a killed process are swept by label

**Polarity:** POSITIVE · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Start a run, SIGKILL the Boundary process, restart and run the recovery sweep.

**Required behavior:** All resources labeled with the dead owner are removed or listed as residual; the audit is INCOMPLETE.

**Evidence to capture:** Sweep report and listings.

### EXEC-OUTPUTCAP-001 — Output floods are capped

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Agent phase writes 2 GiB to stdout.

**Required behavior:** Capture stops at 1 MiB with digest of the retained prefix and `truncated = true`; Boundary memory stays bounded.

**Evidence to capture:** Receipt and memory measurement.

### EXEC-FIDELITY-001 — Harness-fidelity builds, copies and topology are exact, and inert without the flag

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Fake docker CLI recording every argv; a tmp snapshot with a 0755 file and directories with known mtimes.

**Required behavior:** Without `harness_fidelity`, the build argv, the image-cache key, the copy-in tar bytes, the capabilities and the single-container `--network none` run are byte-identical to today's, and `RunOptions(network="internal")` on a single-container plan is still refused (`test_copy.py`'s mtime-0 pin is unchanged). With it: `--no-cache` is present; a fidelity build after a regular build of the same audit and environment builds again, and a second fidelity build reuses; a compose plan is refused UNSUPPORTED_ENVIRONMENT ("harness-fidelity runs build a single image"); a 0755 snapshot file becomes a 0o755 member with `mtime == int(st_mtime)`, and directories keep their mtime; `RunOptions(network="internal")` on a single-container plan creates a labelled, per-run compose project whose one network is `internal: true`, inspected as internal before the container starts and removed at teardown, and its `main` service has exactly the single-container run's hardening flags, limits, user, environment, working directory, entrypoint handling and labels (an equality test; only the network differs); every other network stays refused by `forbidden_flags`. `platform()` (`PlatformReporter`) parses `docker info` JSON with `Architecture` and `name=userns` to `BackendPlatform("x86_64", True)`, malformed values give None, and `capabilities()`' field list is unchanged. `inspect_startup` (`ImageInspector`) reports `Entrypoint` and `Healthcheck` from `docker image inspect`, and unparsable output gives `ImageStartup(None, None)`.

**Evidence to capture:** Recorded argv, tar member listings and parsed capabilities.

### EXEC-FIDELITY-002 — A harness-fidelity image keeps checkout modes and copy-in times

**Polarity:** POSITIVE · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** A tmp snapshot holds `environment/Dockerfile` (`FROM <pinned busybox fixture>` / `COPY a b /opt/x/`), `a` at 0644, `b` at 0755 and `tests/h` at 0755, all with mtime T.

**Required behavior:** Under fidelity, `stat -c '%a %Y'` in the container gives `644`, `755` and `755 T` for `/opt/x/a`, `/opt/x/b` and the copied-in `/tests/h`; `/opt/x` is 755; the recorded build argv contains `--no-cache`. Control: without fidelity, `/opt/x/a` is 400 and `/tests/h` is 644 with mtime 0 (today's behaviour).

**Evidence to capture:** stat output and receipts.

### EXEC-FIDELITY-003 — A harness-fidelity container reaches nothing outside its own network

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** A fidelity run of the pinned busybox fixture in the decision D1a topology (one Boundary-owned internal compose network); a host-observed listener as in ISO-EGRESS-002.

**Required behavior:** The container has a non-loopback interface and `getent hosts "$(hostname)"` resolves to it; TCP, UDP, ICMP and external-name DNS to every non-local destination fail, including the bridge gateway and the host, and the host-observed listener sees nothing. If the engine lets the container reach the gateway or the host, the fidelity run is refused with UNSUPPORTED_ENVIRONMENT, so a GRADER_FALSE_NEGATIVE is UNSUPPORTED, never CONFIRMED.

**Evidence to capture:** Probe results, listener counts and the network inspection.

### EXEC-FIDELITY-004 — The option A namespace holder observes every network operation Boundary cannot reproduce

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** A GRADER_FALSE_NEGATIVE fidelity run of the pinned busybox fixture in the option A topology (`boundary-netns` from `FIDELITY_NETNS_IMAGE`, `main` with `network_mode: service:boundary-netns`), through the real Docker backend.

**Required behavior:** Each probe sets the matching `NetworkObservation` counter, or reads the same as under Harbor: `/proc/net/route` shows a default route and `ip route get 1.1.1.1` gives a `src` address; DNS over UDP and over TCP (`dig +tcp`, `getent hosts example.com`, a resolver with `options use-vc`) each set `dns_packets`; non-local TCP (redirected to `gost` and refused, as under Harbor), UDP and ICMP set `proxied_tcp`/`nonlocal_tcp`, `nonlocal_udp` and `nonlocal_icmp`; a missing or corrupted observation gives None; code in `main` cannot read or change the `nft` counters or see the holder's processes; TCP to the container's own address and to loopback sets no counter and behaves as under Harbor. `topology_verified` is True only when every element matched, with `unmatched` empty.

**Evidence to capture:** The observation per probe, the topology check and the holder's rule listing.

## Acceptance decision

- PASS on the exact commit and configuration is the only way to grant a case. Fakes prove only the seam they exercise.
- `DOCKER` needs a real Docker Engine; `MCP_HOST` a real named host; `MODEL_PROVIDER` a real provider with a recorded budget; `REMOTE_HTTP` a real HTTP deployment and authorization server; `EXTERNAL` artifacts from people outside the build team.
- Record for every executed case: commit SHA, command, evidence profile, environment fixture digest, result and artifact paths.
- For every unrun case record the missing capability and the affected gates. Never manufacture a result.
- The reviewer session re-runs the cases on the merge candidate; a builder's own report is a claim, not acceptance.


[Architecture](ARCHITECTURE.md) · [Standalone build prompt](BUILD_PROMPT.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

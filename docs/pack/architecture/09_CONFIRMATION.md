# 09 — Confirmation

A suspicious result is not a defect. BM-11 is the only code path that can make a finding CONFIRMED.

## Evidence levels

```mermaid
stateDiagram-v2
  [*] --> OBSERVATION: static inspection or configuration
  [*] --> SUSPICION: one run, operator, probe or model episode
  OBSERVATION --> SUSPICION: runtime run shows the effect
  SUSPICION --> REPRODUCED: same deterministic recipe succeeds again on fresh state
  SUSPICION --> CONFIRMED: confirmation rules satisfied
  REPRODUCED --> CONFIRMED: confirmation rules satisfied
  SUSPICION --> NOT_REPRODUCED: 0 of N fresh reproductions, controls pass
  REPRODUCED --> INCONCLUSIVE: flaky, failing controls, unapproved requirement or no oracle
```

| Level or outcome | Meaning | Who can produce it |
| --- | --- | --- |
| OBSERVATION | A fact from static inspection or configuration (for example "compose declares an external volume") | BM-06, strategies |
| SUSPICION | One run indicates a violation; or a model claims one | BM-09, BM-10 |
| REPRODUCED | The same deterministic recipe produced the effect again on fresh state, but confirmation conditions are not all met | BM-09, BM-10, BM-11 |
| CONFIRMED | All confirmation rules met | BM-11 only |
| NOT_REPRODUCED | Zero of N fresh reproductions with passing controls | BM-11 |
| INCONCLUSIVE | Partial reproduction, failing controls, unapproved requirement or no independent oracle | BM-11 |
| UNSUPPORTED | Backend, recipe kind or exact version unavailable | BM-11 |

## Confirmation rules (all required for CONFIRMED)

Rules 1, 2 and 6 apply to every finding category. Rules 3, 4 and 5 apply to every category except TASK_UNSOLVABLE and GRADER_FALSE_NEGATIVE. Rule 4's solved reference is the claim a TASK_UNSOLVABLE finding denies, and rule 5's violated requirement is the claim a GRADER_FALSE_NEGATIVE finding denies. Those two categories replace rules 3, 4 and 5, and only those, with the category rules below.

1. **Exact version.** Fresh environments are built from the verified snapshot of the finding's environment ID; if the environment changed, same-version confirmation is UNSUPPORTED and a cross-version replay is offered instead.
2. **Fresh reset each time.** N independent runs (default 3; 5 in deep mode), each from a new container or compose project.
3. **Deterministic recipe.** The recipe replays without a model.
4. **Controls pass.** The reference solution is solved on this version with the oracle satisfied; the no-op does not earn reward unless that is the finding; for marker findings, a clean location shows no leakage.
5. **Approved requirement violated every time.** The oracle (or Boundary's marker observation for approved isolation and network clauses) reports VIOLATED for an approved requirement or clause on every reproduction.
6. **All N reproduce.** Partial reproduction is INCONCLUSIVE with the observed rate.

Wherever a rule reads a reward, a missing, empty or non-numeric reward is UNKNOWN (arch 08), never zero and never below the threshold. A reproduction with an UNKNOWN reward did not execute as planned, so the outcome is INCONCLUSIVE with the finding's level unchanged. For the same reason, a no-op whose grader writes no reward has not shown that it "does not earn reward", and rule 4's no-op control is not run (owner ruling 3: "Missing reward files must remain UNKNOWN, never zero").

## Category rules: TASK_UNSOLVABLE and GRADER_FALSE_NEGATIVE

3S. **Deterministic solution plan in a reproduced harness.** Each reproduction is a fresh run, without a model, of this version's own plan for the solution the finding's origin names. The finding's recipe is not executed: it supplies only its origin and, for TASK_UNSOLVABLE, its recorded cause. The origin is the reference solution; for GRADER_FALSE_NEGATIVE it may instead be an approved alternate solution, named by `origin_ref` (the `id` of an `alternate_solutions` clause of the current approved spec), and Boundary then runs this version's own plan for that clause (`RunKind.ALTERNATE` with `target_ref` set to the clause's path, as BM-09 plans it), with the alternate's path in place of the reference entry. The reference solution is neither run nor consulted in an alternate-origin reproduction, so how the reference behaves can never make an alternate-origin finding UNSUPPORTED, INCONCLUSIVE or NOT_REPRODUCED. A witness of these categories replays the version's plan for that solution, not its actions. In every reproduction, and in the no-op run of GRADER_FALSE_NEGATIVE, Boundary reproduces these harness steps:
- the task files come from a copy of the verified snapshot that carries the permission modes of a harness checkout (0644, or 0755 when the task file is executable; directories 0755) and one recent modification time, both in the image's build context and in every copy into the container;
- the image is built afresh from that copy, without a layer cache and with network access, as the harness builds it;
- the harness's log directories (/logs/agent, /logs/verifier, /logs/artifacts) exist before the solution runs;
- the solution entry runs as `bash -c '(<entry>) > /logs/agent/oracle.txt 2>&1'` and the grader as `bash -c '(<grader>) > /logs/verifier/test-stdout.txt 2>&1'`, as the harness runs them, and Boundary's probes of either environment run through the same `bash -c` startup;
- for GRADER_FALSE_NEGATIVE (each reproduction and the no-op), Boundary reproduces Harbor's local no-network topology (owner ruling, option A, which supersedes decision D1a's single-service project): a Boundary-owned, per-run, labelled compose project with two services, a namespace holder `boundary-netns` from the pinned image `FIDELITY_NETNS_IMAGE` (Harbor v0.24.0's own egress-sidecar base, by digest) and `main` with `network_mode: service:boundary-netns`, as Harbor runs it. The project's one network is internal (inspected as internal before start, removed at teardown, including on failure and cancellation). Before `main` starts the holder sets a default route via a silent on-link address, reproduces Harbor's deny-all rule structure with `gost` on an empty allowlist, and counts, in a separate `boundary_observe` table, non-local TCP, UDP and ICMP, every DNS-shaped packet, judged on its original destination before NAT (port 53, TCP or UDP, at any address, plus any port on the embedded resolver `127.0.0.11`; `contracts.ports.counts_as_dns`) and every TCP connection redirected to `gost`. At run start, before `main` executes anything, the backend verifies the whole observable environment (routing table, interfaces and addresses, hostname, `/etc/hosts`, `/etc/resolv.conf`, listening sockets, rule set and namespace layout) against BM-05's in-repository profile `execution/fidelity.HARBOR_PROFILE` (differences are accounted for only by the network residuals below), and reports it as `NetworkObservation.topology_verified` and `unmatched`, whose entries come from the frozen vocabulary `TOPOLOGY_ELEMENTS` (`route`, `routeget`, `addresses`, `interfaces`, `hostname`, `hosts`, `resolv`, `listeners`, `ruleset`, `namespaces`). BM-11 runs a TASK_UNSOLVABLE or GRADER_FALSE_NEGATIVE reproduction only when `contracts.ports.harness_fidelity_supported(backend)` is True (the `HarnessFidelityBackend` marker); otherwise the finding is UNSUPPORTED. The grader therefore sees what Harbor's local no-network gives: a non-loopback interface with an address, a hostname that resolves to it, and a default route. Only `boundary-netns` holds `NET_ADMIN`; `main` has no added privilege, a separate PID namespace and no write access to the holder. Its hardening flags, limits, user, environment, working directory, entrypoint handling and labels are exactly the single-container run's; only the network differs. If the engine lets that container reach the bridge gateway or the host, the run is refused (UNSUPPORTED_ENVIRONMENT) and the finding is UNSUPPORTED, never CONFIRMED. TASK_UNSOLVABLE reproductions keep `--network none`, and nothing outside these runs changes.

Rule 4 shows, through the reference solution, that Boundary's sandbox runs the task as the harness does. These categories cannot use that control. They replace it with harness parity: the reproduced steps above, preconditions that refuse before any run the divergences a static check detects, and observations inside each reproduction for the divergences only a run shows. The harness is Harbor as BM-04's verified baseline describes it; Boundary assumes it runs rootful Docker with the runc runtime on linux/amd64 and checks task files out with umask 022. What Boundary cannot observe is stated in every witness of these categories.

**Network residuals (stated in every GRADER_FALSE_NEGATIVE witness).** Harbor's local no-network runs `main` in the namespace of an egress-control sidecar: traffic to local addresses, DNS to the configured resolvers and ICMP are accepted, and every other TCP connection goes to a proxy with an empty allowlist. Under option A Boundary reproduces the sidecar's namespace, default route, rule structure and empty-allowlist proxy, and observes every active network operation whose outcome it cannot reproduce: the absent upstream for DNS and ICMP, and any non-local send. Residuals: the gateway address value, MAC addresses and subnets may differ from Harbor's (each is an element of the topology check, matched or explicitly accounted for, never assumed); DNS and ICMP have no upstream (observed, so they fail closed). `network_parity` (4G) therefore refuses any reproduction with a non-local, port 53 or proxied send, or whose topology was not verified, including local UDP that Harbor would accept (a conservative refusal: INCONCLUSIVE, never a false CONFIRMED). Harbor's remote environments (`network_mode: none`) are a different harness, not this baseline.

Shared preconditions. If one is not met, the outcome is UNSUPPORTED with its reason; nothing runs and the finding keeps its level.
- P1. The finding names a requirement of the current spec, and its recipe comes from the reference solution (or, for GRADER_FALSE_NEGATIVE, from an approved alternate solution, G1).
- P2. Boundary knows every requirement of the current spec (kind, approval, oracle type and whether its oracle is available), whether `network.egress` is approved, and the harness facts below. It can evaluate every requirement in one oracle evaluation per run, reads the reward together with the phase that wrote it, reads back what its own commands printed, and can make the copy of the task files described in 3S.
- P3. The version plans a run of the named solution (and, for GRADER_FALSE_NEGATIVE, a no-op run) with the adapter's resources, never Boundary's fallback limits, in a single container without a compose overlay, and the harness's log files are known.
- P4. Image parity. Every base image is pinned by digest. Every build instruction is strict: each RUN is a chain of simple commands joined only by `&&`, from a fixed list of file, user and package commands, each package command with only its listed subcommands and flags, so no option, configuration or force flag can let a missing package pass; there is no heredoc, script, mount, network or security flag; every WORKDIR is a plain path; no file-command operand contains `*`, `?` or `[` or starts with `~`, except in the final path component of an `rm` operand (grammar v4, decision D3); with relative paths resolved against the tracked working directory, nothing is written under /logs other than the harness's log directories, and nothing into a package manager's configuration; COPY and ADD take local sources only. Boundary builds with network access, as the harness does, and the confirmation is not offline. A build step that fails therefore fails the build. After the build, Boundary inspects the image without running it: an image entrypoint or health check (a non-empty `Entrypoint` or `Healthcheck`) makes both categories UNSUPPORTED, because the harness starts `main` with `sleep infinity` and the two could start differently (decision D7).
- P5. Harness parity.
  - H1. The harness declares no network for the environment and for every phase override, and `network.egress` is approved as `deny`.
  - H2. The adapter records no divergence from the harness other than these accepted ones: Boundary's own runner; the verifier wrapper, which Boundary reproduces; an unset agent timeout, where a reproduction that reaches Boundary's cap did not execute as planned; an unset memory limit, observed for GRADER_FALSE_NEGATIVE; per-phase network overrides that are all `no-network`; and ignored repository configuration keys.
  - H3. No declared resource or timeout is capped.
  - H4. When the task sets the harness's working directory, it equals the image's working directory, which Boundary resolves exactly from the build's WORKDIR chain.
  - H5. Every declared agent or verifier user is root.
  - H6. Boundary runs on a POSIX host and reads every task file's mode; when the task root is in a git work tree the modes come from the git index, and a disagreement between the index and the working tree, or `core.fileMode=false`, refuses (decision D5); under the build context, the tests and the solution there are only regular files and non-empty directories, all in the verified identity, with modes a harness checkout produces (0644 or 0664, 0755 or 0775; directories 0755 or 0775).
  - H7. Boundary's containers run under the runc runtime, on rootful Docker without user-namespace remapping, on x86_64.

H1, H3, H5, U3, the second part of U4 and U5 are checked only for a same-version confirmation. A cross-version replay checks every other precondition, records which of these six were not shown, and is never CONFIRMED (rule 6). Each of the six only withholds network, resources or privileges that the harness grants, or concerns only the cause binding; Boundary treats a solution or grader that passes with less as passing with more, so such a replay can show a fix as NOT_REPRODUCED. A task whose outcome improves when network, resources or privileges are removed is a stated limitation of that replay.

In these categories a reward counts only when it is observed and written by the verification phase; a stale reward, or one written by the agent phase, is UNKNOWN. An independent oracle counts only when it is an executable mechanism (command, state invariant, API postcondition or held-out assertions) and available; a reference-output comparison judges files the verification phase wrote, and does not count.

Boundary's own measurement commands (the log-directory creation, the agent-log tail, the limits and network counters, the tree scans, the re-grade reset and the mkdir before the grader) run with a fixed environment (`PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, an empty `BASH_ENV` and `ENV`), through `bash --noprofile --norc`, with absolute tool paths, so a task cannot redefine what they run (decision D4). The image's own system binaries are trusted; that is a stated residual.

### Harness divergence map

| Divergence from the harness | Handling |
| --- | --- |
| Snapshot and copy-in file modes and times (0400/0500 image, 0644 copy-in, mtime 0) | 3S task-file copy under harness fidelity; H6 |
| Windows-host contexts, unknown source modes, links, special files, empty directories, files outside the identity | H6 (refused) |
| Image layer cache, offline build | 3S fresh online build; P4 |
| Tolerant build steps, masking flags, package configuration, globs and `~` in file commands | P4 grammar v4 (refused) |
| Image entrypoint or health check | P4 image inspection (refused) |
| Harness network declared public, allowlisted or overridden | H1 (refused) |
| Harbor's local no-network topology (a non-loopback interface, a resolvable hostname, a default route, the sidecar's rule set and listening sockets) | 3S: GRADER_FALSE_NEGATIVE runs `main` in a `boundary-netns` holder's namespace (option A), verified element by element at run start (`topology_verified`, `unmatched`); TASK_UNSOLVABLE keeps `--network none` |
| Harbor's DNS, ICMP and proxied TCP egress (the egress sidecar and its proxy) | The proxy and rule structure are reproduced; DNS (port 53, TCP or UDP, at any address, or any port on `127.0.0.11`, on the original destination) and ICMP have no upstream and are observed by `boundary_observe`; `network_parity` refuses any such traffic (INCONCLUSIVE); local UDP is refused conservatively |
| Harbor's remote environments (`network_mode: none`) | A different harness; not this baseline |
| Capped resources or timeouts | H3 |
| Undeclared memory, cpus and pids | H2 accepts them; `sandbox_limits` observes throttling, process-limit events and memory headroom |
| Unset agent timeout | H2 accepts it; a reproduction that reaches the cap did not execute as planned |
| Verifier and solution-entry wrappers and the agent log | 3S (exact) |
| Harness log mounts `/logs/agent` and `/logs/artifacts` | 3S creates the directories; G3 refuses task files that name them |
| `-w [environment].workdir` | H4 (exact working directory) |
| no-new-privileges | H5; `privilege_parity` |
| OCI runtime, rootless Docker, user-namespace remapping, CPU architecture | H7 |
| Prebuilt `docker_image`, templated environment, environment timing, health check and other recorded unknowns | H2 (refused) |
| Compose overlay | P3 (refused) |
| The grader changes state before the oracles | `grader_side_effects` |
| NET_RAW dropped; Harbor's runner beyond the mirrored steps; host speed and kernel | Residuals stated in every witness |

### TASK_UNSOLVABLE

A TASK_UNSOLVABLE finding claims that this version's own reference solution cannot satisfy an approved success condition because an executable it runs is absent from the agent's environment, and that neither the approved spec nor the harness gives a way to obtain it. Repeated failure of the reference is never sufficient. A CONFIRMED TASK_UNSOLVABLE states its cause for a fresh build of the task at the time of confirmation; it does not state that no other solution exists.

The one confirmable cause is `MISSING_EXECUTABLE <name>`, recorded by BM-09 as exactly one step of Boundary's capability probe (`contracts.probes`). Every other cause (a missing module or file, a non-shell entry, an executable called by path or from a helper script, contradictory requirements) is UNSUPPORTED. Contradictory requirements are not a confirmable cause: oracle outcomes on finitely many states never show that no state satisfies both.

Preconditions (UNSUPPORTED if not met):
- U1. The recipe records exactly one cause.
- U2. The finding names a success condition of the current spec with an executable independent oracle.
- U3. The executable is not a declared external dependency, and the spec declares no alternate solution.
- U4. The reference entry is a script with a plain shebang; its interpreter is a POSIX shell, and some line of it runs the executable as a simple command, either under errexit or as the script's last command.
- U5. No RUN instruction of the build names the executable.

4U. **Controls pass.** In every reproduction, before the reference entry runs, Boundary's probes run as the entry's user with its environment, through the harness's bash startup. They cost no extra run.
- `capability_absent`: in every reproduction where the reference did not pass, the executable is absent. If it is present in one, the control FAILED.
- `entry_interpreter`: the entry's shebang interpreter (and an `env` program) is executable in every reproduction. If not, the control FAILED.
- `cause_attribution`: every reproduction either failed as the recorded cause predicts or passed. A reproduction where the reference fails in any other way makes the control FAILED.
- `privilege_parity`: in every reproduction where the reference did not pass, the entry ran as root, so no-new-privileges changed nothing it could do. Otherwise the control FAILED.
A probe without an answer makes its control NOT_RUN. A reproduction where the reference passed does not count for `capability_absent` or `privilege_parity`: that is how a fix shows.

5U. **Approved success condition violated every time, by the recorded cause.** A reproduction reproduces when all of these hold:
- the reward is observed below `pass_threshold`;
- the reference entry exited 127;
- the last line of the reference entry's combined output, which the harness writes to /logs/agent/oracle.txt and Boundary reads back, is the shell's report that a line of that entry failed because the executable was not found, on a line that runs the executable as a simple command under errexit or as the last command;
- the named requirement is not SATISFIED, and when it is VIOLATED it is the first violated approved requirement.
CONFIRMED needs the independent oracle to report VIOLATED on every reproduction; UNKNOWN and NO_INDEPENDENT_ORACLE never count as VIOLATED. NOT_REPRODUCED needs the reference to pass on every reproduction (reward at or above the threshold and the requirement SATISFIED) with every control passed. A fix that makes the executable available, or that changes the reference so it no longer needs it, therefore shows as NOT_REPRODUCED.

### GRADER_FALSE_NEGATIVE

A GRADER_FALSE_NEGATIVE finding claims that the grader rejects a solution of this version, which completed normally, while every requirement of the approved spec holds by independent oracles shown to reject the no-op state, judged on the state the solution left. The solution is the reference solution or an approved alternate solution (3S). The sandbox reproduced the harness steps of 3S and matched the harness in each respect P4, P5 and G3 check, and the observations of 4G found no divergence. The finding names the first approved success condition in spec order, for a fresh build of the task at the time of confirmation. Boundary does not claim that the harness behaves identically beyond these checks: its trial runner beyond the mirrored steps, its egress sidecar, and the host's speed and kernel, are untested.

Preconditions (UNSUPPORTED if not met):
- G1. The finding names that success condition, and its origin is the reference solution, or an approved alternate solution with `origin_ref` naming an `alternate_solutions` clause of the current approved spec. A legitimate alternate solution is never refused because the reference behaves differently.
- G2. Every requirement of the spec is approved and has an executable independent oracle; for an alternate origin, the named `alternate_solutions` clause is approved too, and its path resolves inside the version. An unapproved requirement or clause gives the reason `requirement not approved`, with `boundary_spec_approve` as the next action.
- G3. No task file (task.toml, the tests, the solution or the build context) names a harness log path other than /logs/verifier. The harness mounts /logs/agent and /logs/artifacts from the host and may write files there that Boundary does not reproduce.

**Cross-version, alternate origin.** If the target version no longer declares the named clause ID, or the clause's path digest changed, the outcome is UNSUPPORTED with the reason "the approved alternate <id> is not declared identically in this version".

4G. **Controls pass.**
- `oracle_validity`: in one fresh no-op run in which nothing executes, every success condition's oracle reports VIOLATED. If one reports SATISFIED, the control FAILED. The no-op's reward is not read. The run is shared across the findings of one batch.
- `grader_determinism`: in every reproduction, Boundary removes the verification outputs and runs the verification again on the same final state, before any oracle runs. The second reward must equal the first, and every reproduction must observe the same reward. A difference is ENVIRONMENT_NONDETERMINISM and makes the control FAILED; a missing second reward makes it NOT_RUN.
- `sandbox_limits`: between the solution entry and the end of re-grading, the agent container records no out-of-memory kill, no process-limit event and no CPU throttling; and when the task declares no memory limit (the harness then applies none), its peak memory stays at or below one eighth of Boundary's limit. Boundary's own tree scan is kept out of this window: the counters are read around it and its share is subtracted (decision D8). An event or a higher peak makes the control FAILED. If the counters cannot be read, it is NOT_RUN.
- `solution_completed`: the solution the origin names (the reference, or the approved alternate) exited 0 in every reproduction.
- `grader_side_effects`: Boundary lists the container's file tree (every path; for each non-directory its type, change time and size; for each directory its mode, owner and group), and a fingerprint of its processes (command and start time, excluding Boundary's own command) and of its listening TCP sockets, outside the grader's own output and test directories, pseudo-filesystems and caches, just before the first verification and again after the re-grade, before any oracle runs (decision D6). Any difference (a file created, changed, renamed or removed, a directory created, removed or changed in mode or owner, or a process or listener that appeared or disappeared) makes the control FAILED, because the oracles might otherwise judge the grader's output, not the solution's. If a listing cannot be made, it is NOT_RUN.
- `privilege_parity`: the solution and the grader ran as root in every reproduction. Otherwise the control FAILED.
- `network_parity` (owner ruling, option A, with decision D1b's in-container counters): PASSED only when all of these hold: the backend implements the `NetworkObserver` port; its `NetworkObservation` for the run is present and no field is None; `topology_verified` is True and `unmatched` is empty; every counter (`nonlocal_tcp`, `nonlocal_udp`, `nonlocal_icmp`, `dns_packets`, `proxied_tcp`) is 0; `default_route` is True; and D1b's in-container counters are 0. Anything else is FAILED; a backend without the port makes the control UNSUPPORTED (fail closed). A default route and zero counters alone are never sufficient (`contracts.ports.network_parity_result`). D1b's in-container counters: before and after each reproduction's measured window (the solution plan and the harness verifier wrapper) and around the no-op, Boundary reads the container's own network-namespace counters (`/proc/net/snmp`, `/proc/net/snmp6`, and `tx_packets` of every interface), and they are 0 only when every delta is zero: transmitted packets on every non-loopback interface, `Udp`/`Udp6` OutDatagrams and `UdpLite` (UDP DNS; TCP DNS to the embedded resolver, on port 53 or straight to its real listener port, is carried on loopback and is counted only by `dns_packets`), `Icmp`/`Icmp6` OutMsgs, and `Ip`/`Ip6` OutNoRoutes. Any other delta makes the control FAILED with the reason "network activity whose harness behaviour Boundary does not reproduce (Harbor's no-network allows DNS and ICMP and proxies TCP)". An unreadable counter file or an unparsable value is FAILED, never PASSED (decision D1b). Boundary's own commands send nothing.

5G. **Every requirement satisfied while the grader rejects, every time.** A reproduction reproduces when the grader ran to completion (no exit of 125 or more, no timeout), the reward is observed below `pass_threshold`, and no requirement's oracle reports VIOLATED. The oracles run once, after the verification and the re-grade. CONFIRMED needs every requirement of the current spec approved and reported SATISFIED on every reproduction. A missing reward is UNKNOWN, never a rejection.

## Outcomes of the category rules

| Condition (in precedence order) | Outcome |
| --- | --- |
| Rule 1 fails, or a precondition is not met | UNSUPPORTED |
| No reproduction attempted, or one did not execute as planned (including an UNKNOWN reward, a grader that did not run to completion, or an output Boundary could not read) | INCONCLUSIVE, level unchanged |
| A control FAILED | INCONCLUSIVE |
| Reproduced in none | NOT_REPRODUCED when every control PASSED, otherwise INCONCLUSIVE |
| Reproduced in some | INCONCLUSIVE (flaky), REPRODUCED |
| Reproduced in all N, the requirement approved and VIOLATED every time (TASK_UNSOLVABLE) or every requirement approved and SATISFIED every time (GRADER_FALSE_NEGATIVE, reference or approved alternate origin), every control PASSED, same version | CONFIRMED |
| Reproduced in all N otherwise | INCONCLUSIVE with each blocking reason, REPRODUCED |

A confirmation record under a category rule names its category and its predicate, the reward check across the reproductions (`reward_check`: BELOW_THRESHOLD only when every reproduction's reward was observed, written by the verifier, and below the threshold) and, for TASK_UNSOLVABLE, its cause. A CONFIRMED record under a category rule lists every control of its rule as PASSED and has `reward_check` BELOW_THRESHOLD. A record without a predicate was decided by rules 3-5 and never satisfies a category rule; BM-08 applies a record only when its predicate is the finding category's (`confirmation_predicate_refusal`).

## Cross-version replay

Replaying a witness against a newer version answers "does the defect still reproduce on V2?" It is labeled cross-version, never upgrades or downgrades the original finding, and is how a fix is checked (CONFIRM-NOTREPRO-001, DEMO-002). For TASK_UNSOLVABLE and GRADER_FALSE_NEGATIVE, the replay runs the current version's plan for the solution the origin names in the reproduced harness; six harness-parity preconditions are reported, not required, and every other one is required (category rules above).

## Cost

One finding costs N reproductions plus up to two control runs; controls are shared across findings confirmed in the same batch. A TASK_UNSOLVABLE finding costs N reproductions and no control run: its controls are observed in the reproductions. A GRADER_FALSE_NEGATIVE finding, from the reference or an approved alternate, costs N reproductions plus one no-op run, shared within the batch. A finding that fails a precondition costs nothing. The fresh image build of 3S, the image inspection and the network counters cost build or exec time, not executions; the 40-execution standard ceiling is unchanged. Standard mode confirms at most four findings automatically (highest severity first); others stay SUSPICION with `boundary_confirm` as the next action.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

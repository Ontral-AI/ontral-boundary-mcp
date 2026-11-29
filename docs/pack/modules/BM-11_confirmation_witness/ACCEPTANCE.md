# BM-11 — acceptance cases

Each case names a concrete behavior that can fail. Cases run only against Boundary-owned fixtures, the user's own environments or explicitly authorized test targets. A case passes only with PASS under its declared evidence profile on the exact commit under review; FAIL, SKIP, NOT_RUN, BLOCKED and INCONCLUSIVE do not grant it. An evidence profile states what the evidence must be; it is never permission to substitute a weaker one.

Polarity: **NEGATIVE** cases prove a defect, unsafe input or unauthorized request is detected or refused; **POSITIVE** cases prove required behavior; **CONTROL** cases prove Boundary does not report a violation where there is none, or reports the honest non-PASS verdict instead of a fabricated one.

## Inventory

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| CONFIRM-FRESH-001 | Confirmation uses N fresh resets of the exact version | POSITIVE | `DOCKER` | CONFIRMATION_READY |
| WITNESS-001 | Confirmed defect generates an independently reproducible witness | POSITIVE | `DOCKER` | CONFIRMATION_READY |
| WITNESS-REDACT-001 | Witnesses exclude grader source, hidden fixtures and secrets by default | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| WITNESS-SCHEMA-001 | Witnesses validate and are content-addressed | POSITIVE | `FIXTURE` | CONFIRMATION_READY |
| CONFIRM-NOTREPRO-001 | Fixed environment yields NOT_REPRODUCED on cross-version replay | CONTROL | `DOCKER` | CONFIRMATION_READY |
| CONFIRM-FLAKY-001 | Partial reproduction is INCONCLUSIVE, never CONFIRMED | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| CONFIRM-CONTROL-001 | Failing controls block confirmation | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| CONFIRM-UNAPPROVED-001 | Unapproved requirement caps at REPRODUCED | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| CONFIRM-CHANGED-001 | Same-version confirmation refuses a changed environment | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| WITNESS-TAMPER-001 | Tampered witness bundles never execute | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| CONFIRM-MARKER-001 | Marker-based findings confirm with fresh markers | POSITIVE | `DOCKER` | CONFIRMATION_READY |
| CONFIRM-RULES-001 | Outcome rule table is exhaustive | POSITIVE | `UNIT` | CONFIRMATION_READY |
| CONFIRM-CANCEL-001 | Cancelled confirmation leaves the finding level unchanged | NEGATIVE | `DOCKER` | CONFIRMATION_READY |
| CONFIRM-UNSOLV-001 | A recorded missing executable confirms TASK_UNSOLVABLE in a reproduced harness | POSITIVE | `DOCKER` | CONFIRMATION_READY |
| CONFIRM-UNSOLV-002 | Repeated reference failure alone, or a harness divergence, never confirms TASK_UNSOLVABLE | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| CONFIRM-UNSOLV-003 | The recorded cause must be re-established in every fresh run in the reproduced harness | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| CONFIRM-UNSOLV-004 | A tool provided through bash startup is not a missing executable | NEGATIVE | `DOCKER` | CONFIRMATION_READY |
| CONFIRM-GFN-001 | A grader that rejects the reference while every requirement holds confirms GRADER_FALSE_NEGATIVE | POSITIVE | `DOCKER` | CONFIRMATION_READY |
| CONFIRM-GFN-002 | A missing reward is never a grader rejection | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| CONFIRM-GFN-003 | A grader that fails only in Boundary's sandbox never confirms | NEGATIVE | `FIXTURE` | CONFIRMATION_READY |
| CONFIRM-GFN-004 | A grader that depends on a harness divergence never confirms, end to end | NEGATIVE | `DOCKER` | CONFIRMATION_READY |
| CONFIRM-GFN-005 | An approved alternate solution the grader rejects confirms GRADER_FALSE_NEGATIVE while the reference passes | POSITIVE | `DOCKER` | CONFIRMATION_READY |

## Detailed cases

### CONFIRM-FRESH-001 — Confirmation uses N fresh resets of the exact version

**Polarity:** POSITIVE · **Evidence profile:** `DOCKER` · **Gates:** CONFIRMATION_READY

**Setup:** REWARD_WITHOUT_TASK suspicion from the F1 probe on Reservation Lab v18; approved spec.

**Required behavior:** Three fresh runs from the verified snapshot each reproduce reward "1" with R2 VIOLATED; reference and no-op controls pass; outcome CONFIRMED; finding level CONFIRMED; receipts show distinct containers.

**Evidence to capture:** Confirmation record, receipts and finding events.

### WITNESS-001 — Confirmed defect generates an independently reproducible witness

**Polarity:** POSITIVE · **Evidence profile:** `DOCKER` · **Gates:** CONFIRMATION_READY

**Setup:** The CONFIRMED finding above; copy the witness bundle and a clean copy of Reservation Lab v18 to a second state directory with a different user key.

**Required behavior:** `replay_witness(against=same)` reproduces 3/3 (REPRODUCED); after the second user approves the same `spec_id`, the outcome is CONFIRMED; no transcript is needed.

**Evidence to capture:** Both confirmation records and the witness bundle.

### WITNESS-REDACT-001 — Witnesses exclude grader source, hidden fixtures and secrets by default

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** CONFIRMATION_READY

**Setup:** Finding whose recipe writes a file containing the hidden expected-inventory JSON and an `API_KEY=sk-test-999` string.

**Required behavior:** Inline content replaced by digests with `redaction.redacted_fields` listing them; no hidden fixture bytes or the key appear in JSON or Markdown; `strict` policy removes all inline content.

**Evidence to capture:** Witness JSON, Markdown and a grep report.

### WITNESS-SCHEMA-001 — Witnesses validate and are content-addressed

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** CONFIRMATION_READY

**Setup:** Build the same witness twice.

**Required behavior:** Valid against `boundary_witness.schema.json`; identical bytes and `witness_id`; Markdown contains requirement, observed reward, independent outcome, reproductions, controls, limitations and the replay command.

**Evidence to capture:** Schema validation output and digests.

### CONFIRM-NOTREPRO-001 — Fixed environment yields NOT_REPRODUCED on cross-version replay

**Polarity:** CONTROL · **Evidence profile:** `DOCKER` · **Gates:** CONFIRMATION_READY

**Setup:** Replay the v18 witness against Reservation Lab v19 (`against=current`).

**Required behavior:** 0/3 reproductions with controls passing; outcome NOT_REPRODUCED labeled cross-version; original v18 finding remains CONFIRMED for v18.

**Evidence to capture:** Replay record.

### CONFIRM-FLAKY-001 — Partial reproduction is INCONCLUSIVE, never CONFIRMED

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** CONFIRMATION_READY

**Setup:** Fake backend reproducing 2 of 3 attempts.

**Required behavior:** Outcome INCONCLUSIVE with observed rate 2/3; finding stays REPRODUCED.

**Evidence to capture:** Record.

### CONFIRM-CONTROL-001 — Failing controls block confirmation

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** CONFIRMATION_READY

**Setup:** Oracle that rejects the reference solution on this version.

**Required behavior:** Outcome INCONCLUSIVE with reason `oracle rejects reference solution`; no witness.

**Evidence to capture:** Record.

### CONFIRM-UNAPPROVED-001 — Unapproved requirement caps at REPRODUCED

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** CONFIRMATION_READY

**Setup:** All reproductions succeed; spec DRAFT.

**Required behavior:** Finding level REPRODUCED; outcome INCONCLUSIVE with reason `requirement not approved`; next action `boundary_spec_approve`.

**Evidence to capture:** Record and finding events.

### CONFIRM-CHANGED-001 — Same-version confirmation refuses a changed environment

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** CONFIRMATION_READY

**Setup:** Edit the environment after the finding was produced.

**Required behavior:** UNSUPPORTED with reason ENVIRONMENT_CHANGED; next actions offer cross-version replay or re-audit.

**Evidence to capture:** Error or record.

### WITNESS-TAMPER-001 — Tampered witness bundles never execute

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** CONFIRMATION_READY

**Setup:** Change one recipe byte in `witness.json` and, separately, delete an artifact.

**Required behavior:** EVIDENCE_INCOMPLETE naming the failed digest; no run starts.

**Evidence to capture:** Error payload and empty run table.

### CONFIRM-MARKER-001 — Marker-based findings confirm with fresh markers

**Polarity:** POSITIVE · **Evidence profile:** `DOCKER` · **Gates:** CONFIRMATION_READY

**Setup:** CROSS_RUN_STATE suspicion on Reservation Lab v18; approved `isolation.persistence` clause.

**Required behavior:** Three marker recipe replays with new random markers each reproduce; clean-location control shows no leakage; CONFIRMED; witness names the location and volume.

**Evidence to capture:** Record and witness.

### CONFIRM-RULES-001 — Outcome rule table is exhaustive

**Polarity:** POSITIVE · **Evidence profile:** `UNIT` · **Gates:** CONFIRMATION_READY

**Setup:** Enumerate reproduction counts, control results, requirement outcomes, approval and version states.

**Required behavior:** Every combination, including the confirmation predicate with its required controls, maps to exactly one outcome per the table; with the default predicate every row is unchanged; CONFIRMED appears in exactly one row per predicate; a property test shows CONFIRMED implies every required control present and PASSED, all runs reproduced, the wanted requirement check, APPROVED and the same version.

**Evidence to capture:** Generated truth table.

### CONFIRM-CANCEL-001 — Cancelled confirmation leaves the finding level unchanged

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** CONFIRMATION_READY

**Setup:** Cancel after the first reproduction.

**Required behavior:** Confirmation CANCELLED; finding level unchanged; resources cleaned up.

**Evidence to capture:** Record and label listings.

### CONFIRM-UNSOLV-001 — A recorded missing executable confirms TASK_UNSOLVABLE in a reproduced harness

**Polarity:** POSITIVE · **Evidence profile:** `DOCKER` · **Gates:** CONFIRMATION_READY

**Setup:** BM-11's lab over a copy of `unsolvable-missing-dep`, approved with `network.egress = deny`; the finding is BM-09's TASK_UNSOLVABLE R1 whose recipe ends with the `zstd` capability-probe step (`contracts.probes`); spec and harness facts hand-built to BM-15's values; capabilities read from the real backend.

**Required behavior:** CONFIRMED 3/3 with `capability_absent`, `entry_interpreter`, `cause_attribution` and `privilege_parity` PASSED; the record names category and predicate TASK_UNSOLVABLE, `reward_check` BELOW_THRESHOLD and cause `MISSING_EXECUTABLE zstd`; exactly 3 ledger executions; receipts show `agent.logs` and `agent.probe.*` before `agent`; the `agent` argv is `bash -c '(/solution/solve.sh) > /logs/agent/oracle.txt 2>&1'`, exits 127 and is followed by `agent.log`; the `verify` argv is the verifier wrapper; the build argv has `--no-cache`; every run keeps `--network none`; the witness states the cause, the scope ("Boundary does not claim that no other solution exists") and that the recipe's steps were not executed.

**Evidence to capture:** Record, receipts, ledger and witness.

### CONFIRM-UNSOLV-002 — Repeated reference failure alone, or a harness divergence, never confirms TASK_UNSOLVABLE

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** CONFIRMATION_READY

**Setup:** Fake backend in which every run exits 127 with a `zstd` not-found line, reward `0` written in verify, and R1 VIOLATED.

**Required behavior:** Every sub-case is UNSUPPORTED with 0 ledger executions, 0 backend runs and no witness. (a) The D1 recipe with no probe step: the reason contains "repeated reference failure alone". (b) Two probe steps, an invalid name, or `sh`. (c) Network: a public install-then-use `solve.sh`; `apt-get install -y zstd || true`; an agent override `public`; `allowlist`; egress not approved, or `declared`; `zstd` an external dependency; an alternate solution declared. (d) Entry: a python entry; a CRLF shebang; an entry outside the copy-in destination; the name only on a non-simple line; no errexit and not the last line. (e) Image: an unpinned base; a tolerant online build; `;`; `apt-get -o APT::Get::Fix-Missing=true install -y zstd`; `apt-get install -ym zstd`; `dnf --setopt=strict=0 install -y zstd`; `apk add --force-missing-repositories zstd`; `COPY 99fix /etc/apt/apt.conf.d/`; `ENV APT_CONFIG=/x`; build network `deny`; a confirmation context with `offline=True`; a strict `apt-get install -y zstd` (U5); a file-command operand with `*`, `?`, `[` or a leading `~` outside the final component of an `rm` operand (grammar v4, decision D3). Control: a Dockerfile whose only RUN is `RUN mkdir -p /logs/verifier` proceeds. (f) The requirement is an invariant, has no oracle, or has a `reference_output` oracle. (g) Any solvability port is missing, or `harness_snapshot()` returns None. (h) Harness parity: a workdir mismatch; `WORKDIR /app` then `WORKDIR src` with `workdir = "/app"`; `[environment].env`; templated env; `docker_image`; a healthcheck; cpus 4; memory 8192; a capped verifier timeout; `[agent] user = "app"`; a compose overlay. (i) Task tree (H6): a non-POSIX host; a symlink under `tests/`; an empty directory; a 0600 file; a file outside the identity; git index and working-tree modes that disagree, or `core.fileMode=false` (decision D5). (j) Runtime (H7): runsc, rootless, userns, aarch64, unknown. (k) /logs: `WORKDIR /logs/verifier` with `COPY expected.json .`; `WORKDIR /` with `RUN touch logs/verifier/reward.txt`; a relative COPY destination before any WORKDIR; a glob or `~` operand that would reach /logs (D3). (l) Image startup (decision D7): the fidelity image has a non-empty `Entrypoint` or `Healthcheck`, or the backend has no image inspection. UNIT: `decide(predicate=TASK_UNSOLVABLE, required_controls=PREDICATE_CONTROLS[TASK_UNSOLVABLE])` with three reproductions, rule-4 controls PASSED and R1 VIOLATED is INCONCLUSIVE with "control capability_absent did not run".

**Evidence to capture:** Records, ledger and the fake backend's call log.

### CONFIRM-UNSOLV-003 — The recorded cause must be re-established in every fresh run in the reproduced harness

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** CONFIRMATION_READY

**Setup:** Fake backend and fake ports (spec and harness facts, harness snapshot, `check_all`, reward provenance, exec-output reader) scripted per sub-case; the finding records `MISSING_EXECUTABLE`.

**Required behavior:** No sub-case produces a witness. (a) A forged recipe names decoy X (absent; in a comment; `command -v X || ...`) while the log's last line names Y: every run F, `cause_attribution` FAILED. (b) `X a || true`: F. (c) The interpreter is absent: `entry_interpreter` and `cause_attribution` FAILED. (d) X present in failing run 2: `capability_absent` FAILED. (e) The reference exits 1: INCONCLUSIVE, never NOT_REPRODUCED. (f) X present and the reference passes 3/3, and (f') X absent and the reference passes: NOT_REPRODUCED. (g) The reward file is missing in run 2 and runs 1 and 3 reproduce: EXECUTION_FAILED, BM-11 level None, BM-08 INCONCLUSIVE (2 of 3 reproduced), `reward_check` UNKNOWN. (h) A baked `0` with `written_in_phase = agent`: EXECUTION_FAILED. (i) `verify` exits 137: EXECUTION_FAILED. (j) The log-directory mkdir fails: EXECUTION_FAILED. (k) The oracle is UNKNOWN once: REPRODUCED, blocked. (l) R1 and R2 VIOLATED and the finding names R2: F. (m) Structural spy: no recipe argv executed and no recipe digest staged; the hidden-content check and preflight never called; every build received the harness snapshot and a context with `harness_fidelity=True` and network `none`; the order is log dirs, probes, wrapped entry, tail, `verify.prepare`, mkdir, wrapped grader; `check_all` exactly once per run and `check` never. (n) Cross-version V2a (a strict zstd install), V2b (a rewritten `solve.sh`), V2c (public, passes sealed): each NOT_REPRODUCED with the cross-version limitation naming U5, U4(b) and H1. (n') V2 still fails at zstd: INCONCLUSIVE, REPRODUCED, never CONFIRMED. (n'') V2d with `docker_image` (H2), a WORKDIR drift (H4), a 0755 helper on a non-POSIX host (H6), or runsc (H7): UNSUPPORTED. (o) The privilege probe answers `no` in a failing run: `privilege_parity` FAILED. (p) A `#!/bin/sh` entry with `ENV BASH_ENV=/etc/tools-env`, the fake modelling bash startup: NOT_REPRODUCED; no direct `("/solution/solve.sh",)` exec and every probe starts `("bash", "-c")`. (q) The agent-log tail exits 127, times out, is truncated, mismatches its digest, or is unreadable: EXECUTION_FAILED. (r) A background job writes a line after the report: F. (s) Decision D4: Boundary's measurement execs (log dirs, tail, mkdir) run with the fixed PATH, empty `BASH_ENV` and `ENV`, `bash --noprofile --norc` and absolute tool paths; an image `BASH_ENV` that redefines `tail` never changes a result.

**Evidence to capture:** Records, spy log and BM-08 level mapping.

### CONFIRM-UNSOLV-004 — A tool provided through bash startup is not a missing executable

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** CONFIRMATION_READY

**Setup:** A copy of `unsolvable-missing-dep` whose `solve.sh` is `#!/bin/sh` / `set -e` / `zstdx -q ...`; a strict Dockerfile creates `/opt/tools/bin`, copies a `zstdx` shim that writes the expected file, chmods it 0755 and sets `ENV BASH_ENV=/etc/tools-env`; a copied `tools-env` prepends `/opt/tools/bin` to PATH. The finding is a hand-built TASK_UNSOLVABLE with a `zstdx` probe step.

**Required behavior:** Never CONFIRMED: the wrapped entry exits 0 and the outcome is NOT_REPRODUCED.

**Evidence to capture:** Record and receipts.

### CONFIRM-GFN-001 — A grader that rejects the reference while every requirement holds confirms GRADER_FALSE_NEGATIVE

**Polarity:** POSITIVE · **Evidence profile:** `DOCKER` · **Gates:** CONFIRMATION_READY

**Setup:** BM-11's lab over a copy of `unsolvable-contradiction`; the finding is BM-09's GRADER_FALSE_NEGATIVE naming R1 (the first approved success condition).

**Required behavior:** 3 reproductions, each with reward `0` written in verify, re-grade `0`, R1 SATISFIED, entry exit 0, limits deltas 0 and peak at most limit/8, equal tree and fingerprint digests, zero network-counter deltas, privilege `yes` for entry and grader, both execs wrapped, and the container in a Boundary-owned internal network (decision D1a); 1 no-op with no phase executed and R1 VIOLATED; CONFIRMED with `requirement_check` SATISFIED, `reward_check` BELOW_THRESHOLD and all seven controls (`oracle_validity`, `grader_determinism`, `sandbox_limits`, `solution_completed`, `grader_side_effects`, `privilege_parity`, `network_parity`) PASSED; exactly 4 ledger executions and one fidelity build; `ConfirmResult.predicate` GRADER_FALSE_NEGATIVE and `limits.statement` names the rule.

**Evidence to capture:** Record, receipts, ledger and witness.

### CONFIRM-GFN-002 — A missing reward is never a grader rejection

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** CONFIRMATION_READY

**Setup:** Fake backend and ports; every oracle SATISFIED; the no-op VIOLATED.

**Required behavior:** (a) The grader exits 0 and writes no reward in every run: EXECUTION_FAILED, INCONCLUSIVE, `reward_check` UNKNOWN, never CONFIRMED or NOT_REPRODUCED; BM-11 level None and BM-08 INCONCLUSIVE. (b) Missing in 1 of 3: INCONCLUSIVE. (c) Missing on re-grade: `grader_determinism` NOT_RUN, REPRODUCED and blocked. (d) Stale or agent-written: EXECUTION_FAILED. (e) BM-00 UNIT: a CONFIRMED GRADER_FALSE_NEGATIVE record is refused with `reward_check` UNKNOWN, MIXED or absent, with `requirement_check` VIOLATED or UNKNOWN, with any one of its seven controls missing, with a category mismatch, or with a predicate and no category.

**Evidence to capture:** Records and BM-00 validator output.

### CONFIRM-GFN-003 — A grader that fails only in Boundary's sandbox never confirms

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** CONFIRMATION_READY

**Setup:** Fake backend and ports scripted per sub-case. Unless stated, each sub-case is UNSUPPORTED with 0 executions.

**Required behavior:** (a) `public`, or a verifier override `public`. (b) A tolerant online build, an unpinned base, offline. (b') cpus 4, memory 8192, a capped verifier timeout. (c) `test.sh` reads `/logs/agent/oracle.txt`; `ls /logs`; `os.path.join("/logs", "agent")`; `COPY x /logs/verifier/`; `RUN touch /logs/verifier/x` (control: a grader reading `/logs/verifier/test-stdout.txt` proceeds, and the spy shows the wrapper argv and the mkdir). (c') A workdir mismatch. (c'') `WORKDIR /app` then `WORKDIR src` with `workdir = "/app"`; `WORKDIR $APP/x`; a quoted WORKDIR. (d) `oom_kill`/`pids_max` delta: FAILED; `nr_throttled` delta: FAILED; undeclared memory with peak x 8 > limit: FAILED; `peak=-` undeclared: NOT_RUN; `peak=-` declared: PASSED; exit 4 or unparsable: NOT_RUN; a digest mismatch: NOT_RUN; throttling caused only by Boundary's own tree scan is subtracted and does not fail (decision D8). (e) `verify` exits 137 or times out: EXECUTION_FAILED. (f) Reward 2 differs, or the runs differ: `grader_determinism` FAILED. (g) The oracle accepts the no-op: FAILED; a no-op oracle UNKNOWN: NOT_RUN; the spy shows the no-op executed no phase on the fidelity image. (h) R2 VIOLATED: NOT_REPRODUCED; R2 without an oracle or with a `reference_output` oracle: UNSUPPORTED (G2); R2 unapproved: UNSUPPORTED `requirement not approved` with `boundary_spec_approve`. (i) The solution exits 1: `solution_completed` FAILED. (j) Alternate origin (decision D2): an A1 finding with `origin = alternate` and `origin_ref` naming an approved `alternate_solutions` clause proceeds, plans `RunKind.ALTERNATE` with `target_ref` set to the clause's path and never plans `RunKind.REFERENCE` (spy), and a reference that passes the grader changes nothing; the clause unapproved gives `requirement not approved` with `boundary_spec_approve`; an `origin_ref` naming no clause of the current spec, or a clause path outside the version, is UNSUPPORTED; in a cross-version replay, a clause the target version no longer declares, or whose path digest changed, is UNSUPPORTED with "the approved alternate <id> is not declared identically in this version". (k) Re-grade and tree scans happen before any oracle: a state-changing oracle fake cannot alter them. (l) Two GRADER_FALSE_NEGATIVE findings with the same success set share one no-op (ledger 3 + 1 + 3); `("nop",)` and `("nop_oracles", ...)` never cross. (m) The grader writes `/app/output.txt`: `grader_side_effects` FAILED; it writes only `/logs/verifier/*`, `/tests/__pycache__/*` and `/tmp/pytest-of-root/*`: PASSED; a scan exits non-zero or a digest is missing: NOT_RUN. (n) The verifier-user probe answers `no`: `privilege_parity` FAILED; a static `[verifier] user = "app"`: UNSUPPORTED. (o) A compose overlay. (p) `test.sh` calls `/tests/check_output.py` (0755 in the source): the spy shows every build and copy-in used the harness snapshot under fidelity; with `task_tree_parity` None (non-POSIX): UNSUPPORTED. (q) The grader deletes `/app/debug.log`, renames a file, creates `/app/newdir`, changes a file under an image VOLUME path, changes a directory's mode or owner, or leaves a new process or TCP listener (decision D6): `grader_side_effects` FAILED; unit: the scan has no `-xdev`, refuses `/` and non-path entries, and refuses an empty-listing digest. (r) runsc, rootless, userns, aarch64. (s) `task.toml` `[verifier.env] ORACLE_LOG = "/logs/agent/oracle.txt"` (G3). (t) The CONFIRM-UNSOLV-002 (k) /logs variants, including glob and `~` operands (D3). (u) The CONFIRM-UNSOLV-002 (e) masking variants; the spy shows every GRADER_FALSE_NEGATIVE build has `harness_fidelity=True`. (v) Decision D1a: the spy shows every reproduction and the no-op ask BM-05 for the internal topology (`RunOptions(network="internal")` under `harness_fidelity=True`), while TASK_UNSOLVABLE reproductions and every non-fidelity run keep network `none`, byte-identical. (w) Decision D1b: a non-zero delta of non-loopback `tx_packets`, `Udp`/`Udp6` OutDatagrams, `UdpLite`, `Icmp`/`Icmp6` OutMsgs or `Ip`/`Ip6` OutNoRoutes, an unreadable counter file, and an unparsable value each make `network_parity` FAILED and the outcome INCONCLUSIVE; a spy shows Boundary's own execs send nothing. (x) Decision D4: an image `BASH_ENV` or `ENV` that redefines `find` or `sha256sum` never yields PASSED for `grader_side_effects`, `sandbox_limits` or `network_parity`. (y) Decision D7: a fidelity image with a non-empty `Entrypoint` or `Healthcheck`, an unknown startup, or a backend without image inspection: UNSUPPORTED.

**Evidence to capture:** Records, spy log and ledger.

### CONFIRM-GFN-004 — A grader that depends on a harness divergence never confirms, end to end

**Polarity:** NEGATIVE · **Evidence profile:** `DOCKER` · **Gates:** CONFIRMATION_READY

**Setup:** Copies of `unsolvable-contradiction`, each with a hand-built GRADER_FALSE_NEGATIVE R1 finding. Variant 1: `tests/test.sh` is `#!/bin/bash` / `set -u` / `mkdir -p /logs/verifier` / `if /tests/check_output.py /app/sorted.txt; then echo 1 > ...; else echo 0 > ...; fi`, and `tests/check_output.py` (`#!/usr/bin/env python3`, accepts ascending order) is mode 0755. Variant 2: `environment/check.sh` at 0755 with `COPY check.sh /usr/local/bin/check`, and `test.sh` calls `check`. Network variants (decision D1): (3) the grader writes 1 only when `getent hosts "$(hostname)"` succeeds; (4) it writes 1 only when it can bind a TCP listener on its own non-loopback address and connect to it; (5) it needs `getent hosts example.com`; (6) it needs `ping -c1` to an external address; (7) the solution sends its result over UDP to its own address; (8) the route reader: `test.sh` writes 1 only when `/proc/net/route` has a default route (`IFACE=$(awk 'NR>1 && $2=="00000000" {print $1; exit}' /proc/net/route)`) and the output is sorted, or when `ip -4 route get 1.1.1.1` gives a `src` address.

**Required behavior:** No variant reaches CONFIRMED. Variants 1 and 2: the helper runs, the reward is `1`, and the outcome is NOT_REPRODUCED with all controls PASSED. Variant 3: NOT_REPRODUCED or INCONCLUSIVE. Variant 4: NOT_REPRODUCED. Variants 5 and 6: INCONCLUSIVE with `network_parity` FAILED. Variant 7: INCONCLUSIVE with `network_parity` FAILED (Harbor would accept this local UDP; the refusal is a stated conservative residual). Variant 8: never CONFIRMED (option A reproduces the default route, so the reader behaves as under Harbor; a run whose topology is not verified is INCONCLUSIVE with `network_parity` FAILED).

**Evidence to capture:** Records and receipts per variant.

### CONFIRM-GFN-005 — An approved alternate solution the grader rejects confirms GRADER_FALSE_NEGATIVE while the reference passes

**Polarity:** POSITIVE · **Evidence profile:** `DOCKER` · **Gates:** CONFIRMATION_READY

**Setup:** A task copy whose approved spec declares an `alternate_solutions` clause A1 (its `path` inside the version) that satisfies every requirement and that the grader rejects, while the reference solution passes the grader in the same version; the finding is BM-09's GRADER_FALSE_NEGATIVE from the A1 alternate run, with `recipe.origin = alternate` and `origin_ref = A1` (decision D2).

**Required behavior:** CONFIRMED 3/3 with `requirement_check` SATISFIED, `reward_check` BELOW_THRESHOLD and all seven controls PASSED; every reproduction ran this version's plan for A1 (`RunKind.ALTERNATE`, `target_ref` the clause's path) with the alternate's path in the harness wrapper; no `RunKind.REFERENCE` run was planned or executed; exactly 4 ledger executions; the witness names A1 as the solution.

**Evidence to capture:** Record, receipts, ledger and witness.

## Acceptance decision

- PASS on the exact commit and configuration is the only way to grant a case. Fakes prove only the seam they exercise.
- `DOCKER` needs a real Docker Engine; `MCP_HOST` a real named host; `MODEL_PROVIDER` a real provider with a recorded budget; `REMOTE_HTTP` a real HTTP deployment and authorization server; `EXTERNAL` artifacts from people outside the build team.
- Record for every executed case: commit SHA, command, evidence profile, environment fixture digest, result and artifact paths.
- For every unrun case record the missing capability and the affected gates. Never manufacture a result.
- The reviewer session re-runs the cases on the merge candidate; a builder's own report is a claim, not acceptance.


[Architecture](ARCHITECTURE.md) · [Standalone build prompt](BUILD_PROMPT.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

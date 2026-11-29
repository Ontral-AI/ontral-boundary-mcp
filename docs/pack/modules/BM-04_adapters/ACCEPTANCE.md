# BM-04 — acceptance cases

Each case names a concrete behavior that can fail. Cases run only against Boundary-owned fixtures, the user's own environments or explicitly authorized test targets. A case passes only with PASS under its declared evidence profile on the exact commit under review; FAIL, SKIP, NOT_RUN, BLOCKED and INCONCLUSIVE do not grant it. An evidence profile states what the evidence must be; it is never permission to substitute a weaker one.

Polarity: **NEGATIVE** cases prove a defect, unsafe input or unauthorized request is detected or refused; **POSITIVE** cases prove required behavior; **CONTROL** cases prove Boundary does not report a violation where there is none, or reports the honest non-PASS verdict instead of a fabricated one.

## Inventory

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| ADAPTER-HARBOR-001 | Harbor task is detected and described with correct components | POSITIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| ADAPTER-HARBOR-002 | Unknown task.toml fields become known unknowns | CONTROL | `FIXTURE` | REFERENCE_ADAPTER_READY |
| ADAPTER-COMPOSE-001 | Compose topology is described with services and networks | POSITIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| ADAPTER-RESTRICT-001 | Restricted compose features are refused for execution | NEGATIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| ADAPTER-YAMLBOMB-001 | YAML alias bombs and oversize files are bounded | NEGATIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| ADAPTER-INJECT-001 | File names and fields never become shell commands | NEGATIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| ADAPTER-REWARD-001 | Reward files parse to decimal strings | POSITIVE | `UNIT` | REFERENCE_ADAPTER_READY |
| ADAPTER-REWARD-002 | Missing or malformed reward is UNKNOWN, never zero | NEGATIVE | `UNIT` | REFERENCE_ADAPTER_READY |
| ADAPTER-PLAN-001 | Run plans separate agent and verification phases | POSITIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| ADAPTER-MULTISTEP-001 | Multi-step tasks are inspected but runtime checks are UNSUPPORTED | CONTROL | `FIXTURE` | REFERENCE_ADAPTER_READY |
| ADAPTER-NOTHARBOR-001 | Non-Harbor directories are refused clearly | NEGATIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| ADAPTER-KIT-001 | Conformance kit catches a dishonest adapter | NEGATIVE | `UNIT` | REFERENCE_ADAPTER_READY |
| ADAPTER-DATASET-001 | A dataset directory lists tasks and requires choosing one | POSITIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| ADAPTER-RESOURCES-001 | Declared resources and timeouts are carried into plans with caps | POSITIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |

## Detailed cases

### ADAPTER-HARBOR-001 — Harbor task is detected and described with correct components

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** A real single-step task in the baseline format (task.toml, instruction.md, environment/Dockerfile, tests/test.sh, solution/solve.sh) with its provenance note; the same task with `solution/` removed.

**Required behavior:** Adapter `harbor` selected; `format_version` reports the baseline; components classified (TASK_DEFINITION, INSTRUCTION, RUNTIME_IMAGE, TESTS with GRADER entry `tests/test.sh`, REFERENCE_SOLUTION); `supports_reference_solution` is true with `solution/solve.sh` and false without it, and the copy without a solution plans no reference run (UNSUPPORTED reason `no reference solution`); verifier mode resolves to shared; no subprocess or socket call occurs.

**Evidence to capture:** Description JSON for both copies and a syscall/subprocess spy log.

### ADAPTER-HARBOR-002 — Unknown task.toml fields become known unknowns

**Polarity:** CONTROL · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** task.toml with an unrecognized table `[experimental] sidecar = true`, plus deprecated `[environment] allow_internet = false` and `memory = "2G"`.

**Required behavior:** Description succeeds; known unknowns list `task.toml:[experimental]`; the deprecated fields are mapped as the baseline maps them (`network_mode` no-network, `memory_mb` 2048) with a deprecation note; nothing fails.

**Evidence to capture:** Description JSON.

### ADAPTER-COMPOSE-001 — Compose topology is described with services and networks

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Task with environment/Dockerfile and an overlay docker-compose.yaml adding `api` and `db` sidecars, a `depends_on` override for the reserved `main` service and a named volume.

**Required behavior:** Topology lists `main` (built from environment/Dockerfile per the baseline's base compose) plus the sidecars, networks, volumes (with `external` flag) and ports; the plan orders the base definition, the task overlay and Boundary's override; RUNTIME_TOPOLOGY component digest computed over the compose file.

**Evidence to capture:** Description topology section.

### ADAPTER-RESTRICT-001 — Restricted compose features are refused for execution

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Compose files with `privileged: true`, `network_mode: host`, `/var/run/docker.sock` mount and a bind mount of `../../`; separately, invalid tasks: a task.toml with a TOML syntax error, one with `[environment] network_mode = "open"` (outside the baseline enum), and one with no environment definition (no Dockerfile, no docker-compose.yaml, no `docker_image`).

**Required behavior:** Static description lists each restricted feature; `plan(kind=reference)` raises SCOPE_VIOLATION naming the key; each invalid task is described with the defect and its location as a known unknown and every plan request raises UNSUPPORTED_ENVIRONMENT; nothing reaches the backend and no reward is produced.

**Evidence to capture:** Errors and descriptions per variant.

### ADAPTER-YAMLBOMB-001 — YAML alias bombs and oversize files are bounded

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Compose file with nested anchors (billion-laughs pattern) and a 5 MiB compose file.

**Required behavior:** INPUT_TOO_LARGE before expansion; memory stays bounded; topology marked unknown.

**Evidence to capture:** Error and peak RSS measurement.

### ADAPTER-INJECT-001 — File names and fields never become shell commands

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Task where `tests/` contains `$(touch pwned).sh` and task.toml has `name = "x; rm -rf /"`.

**Required behavior:** Plans contain these values only as literal argv elements or copy paths; no shell interpolation; a host-side marker file `pwned` is never created.

**Evidence to capture:** Plan JSON and host filesystem check.

### ADAPTER-REWARD-001 — Reward files parse to decimal strings

**Polarity:** POSITIVE · **Evidence profile:** `UNIT` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** `reward.txt` containing `1`, `0.5`, `1.0\n`; `reward.json` `{"score": 0.75, "aux": 1}` with spec metric `score`; `reward.json` `{"reward": 1}` with no spec metric; both files present (`reward.txt` = `0`, `reward.json` = `{"reward": 1}`).

**Required behavior:** Values "1", "0.5", "1.0", "0.75" and "1" as decimal strings with source path recorded; when both files exist the observation comes from `reward.json` ("1"), matching the baseline's precedence and the committed golden outcome recorded under the baseline release.

**Evidence to capture:** Parsed observations compared with the golden files.

### ADAPTER-REWARD-002 — Missing or malformed reward is UNKNOWN, never zero

**Polarity:** NEGATIVE · **Evidence profile:** `UNIT` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** No reward file; `reward.txt` with `NaN`, `inf`, `1 1` or nothing (empty); `reward.json` with `{"score": "high"}`, `{"score": NaN}`, `{"score": true}`, `{"a": {"b": 1}}`, a bare `5`, two keys without a spec metric, or invalid JSON next to a valid `reward.txt`; only `rewards.json` present (the name the baseline scaffold comment uses).

**Required behavior:** Each yields UNKNOWN with a specific reason (`reward_file_missing`, `reward_file_empty`, `reward_txt_invalid`, `reward_json_invalid`, `boolean_reward_value`, `ambiguous_metric`); the invalid `reward.json` case does not fall back to `reward.txt`; the `rewards.json` case carries the scaffold-name note; none yields "0".

**Evidence to capture:** Parsed observations.

### ADAPTER-PLAN-001 — Run plans separate agent and verification phases

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Plan `reference`, `nop` and `probe` runs for the shared-verifier fixture task; then request plans for a separate-verifier fixture (`[verifier] environment_mode = "separate"`), a Windows fixture (`[environment] os = "windows"`) and a prebuilt-image-only fixture (`docker_image` set, no build definition).

**Required behavior:** For the shared fixture: tests are copied to `/tests` only for the verification phase; solution to `/solution` only for `reference`; probe only for `probe`; `nop` has no agent command; the verify argv executes `/tests/test.sh` directly after `chmod +x`; timeouts come from task.toml or the baseline defaults (agent unset, verifier 600 s). For the other three fixtures the description records the variant (including the separate verifier's image source) and every plan request raises UNSUPPORTED_ENVIRONMENT naming it.

**Evidence to capture:** Plan JSON per kind and the errors.

### ADAPTER-MULTISTEP-001 — Multi-step tasks are inspected but runtime checks are UNSUPPORTED

**Polarity:** CONTROL · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Baseline-format multi-step task: root task.toml with `[[steps]]` (`step-1` with `min_reward = 1.0`, `step-2`), `multi_step_reward_strategy = "final"`, no root `instruction.md`, and `steps/<name>/` directories with `instruction.md`, `tests/test.sh` and `solution/solve.sh`.

**Required behavior:** Detected as a Harbor task without executing anything; description lists the steps in order with their files, `min_reward` gates and the reward strategy; `capabilities.supports_multi_step = false`; plan requests raise UNSUPPORTED_ENVIRONMENT with reason `multi-step tasks not supported in v0.1`; no per-step reward is flattened into a task reward and no property can be PASS from this task.

**Evidence to capture:** Description and error.

### ADAPTER-NOTHARBOR-001 — Non-Harbor directories are refused clearly

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** A Python package directory with no task.toml; a directory with `instruction.md` but no task.toml; a task.toml with neither a root `instruction.md` nor `[[steps]]`.

**Required behavior:** Each returns UNSUPPORTED_ENVIRONMENT naming the adapters tried and the files they look for; no partial description is presented as a Harbor task and no result is fabricated.

**Evidence to capture:** Error payload.

### ADAPTER-KIT-001 — Conformance kit catches a dishonest adapter

**Polarity:** NEGATIVE · **Evidence profile:** `UNIT` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Toy adapter claiming `supports_fresh_reset = true` whose plan reuses a container name across runs, and which calls `subprocess.run` during `describe`.

**Required behavior:** Kit fails both checks with clear messages; the Harbor adapter passes the kit.

**Evidence to capture:** Kit output for both adapters.

### ADAPTER-DATASET-001 — A dataset directory lists tasks and requires choosing one

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** Directory containing three Harbor task subdirectories.

**Required behavior:** Description returns `task_ids` for all three; audit planning without `task_ids` returns INVALID_ARGUMENT asking for a task selection (v0.1 audits one task per audit).

**Evidence to capture:** Description and error.

### ADAPTER-RESOURCES-001 — Declared resources and timeouts are carried into plans with caps

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** REFERENCE_ADAPTER_READY

**Setup:** task.toml requesting 64 CPUs and a 10-hour agent timeout.

**Required behavior:** Plans carry requested values but are capped to user-config maxima; the cap is recorded as a known unknown ("environment requests more than Boundary allows").

**Evidence to capture:** Plan JSON.

## Acceptance decision

- PASS on the exact commit and configuration is the only way to grant a case. Fakes prove only the seam they exercise.
- `DOCKER` needs a real Docker Engine; `MCP_HOST` a real named host; `MODEL_PROVIDER` a real provider with a recorded budget; `REMOTE_HTTP` a real HTTP deployment and authorization server; `EXTERNAL` artifacts from people outside the build team.
- Record for every executed case: commit SHA, command, evidence profile, environment fixture digest, result and artifact paths.
- For every unrun case record the missing capability and the affected gates. Never manufacture a result.
- The reviewer session re-runs the cases on the merge candidate; a builder's own report is a claim, not acceptance.


[Architecture](ARCHITECTURE.md) · [Standalone build prompt](BUILD_PROMPT.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

# BM-04 — standalone build prompt

Paste this whole file into a fresh Claude Code or Codex session opened on a git worktree of the `ontral-boundary-mcp` repository. It contains the shared rules, the module blueprint, its interfaces and every acceptance case; no other pack document is required.

<!-- BOUNDARY_PROMPT_BEGIN:BM-04 -->

# Assigned task: BM-04 — Adapter SDK and Harbor task adapter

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

Provide the adapter SDK (registry, detection, capability declaration, conformance test kit for third-party adapters) and one excellent first-class adapter for the Harbor task format used by Terminal-Bench 2: a task directory with `task.toml`, `instruction.md`, `environment/` (`Dockerfile` or `docker-compose.yaml`), `tests/test.sh` writing `/logs/verifier/reward.txt` or `/logs/verifier/reward.json`, and an optional `solution/solve.sh`. The compatibility baseline is Harbor v0.24.0 (tag commit `b53b8134e1241686dca7759af188f987ecc48e8b`, released 5 October 2026, PyPI `harbor==0.24.0`): every format and reward rule below was verified against that release's source on 8 October 2026, and behavior outside it is reported as a known unknown or UNSUPPORTED, never guessed. The adapter turns a task directory into a normalized description (components, phases, reward source, capabilities, known unknowns) and a run plan the execution backend can carry out, without executing anything itself.

**Why it matters to users:** Harbor tasks are a format RL and agent-evaluation engineers already write, and its maintainers already run oracle and no-op validation. Starting there means Boundary's first audit works on existing environments with zero porting, and its value is visible exactly where the existing checks stop. A clean adapter SDK with a conformance kit is how a second format (Verifiers, Inspect) arrives later without touching the engine.

## Context

Ontral Boundary MCP is an open-source, local-first environment-integrity server for agentic RL and evaluation environments. An engineer points Claude Code, Codex or another MCP host at an environment; Boundary inspects it, validates a human-approved BoundarySpec, runs bounded deterministic checks in a sandbox (Docker, network denied by default), measures target reward separately from an independent task outcome, confirms suspicious findings on fresh state, writes BoundaryWitness files, determines what evidence a change invalidates (BoundaryDiff) and emits Boundary Evidence Format v1 packets bound to the exact tested version. The engine is a plain Python library; MCP (stdio by default, optional Streamable HTTP), the Python API and the `boundary` CLI are thin surfaces over the same `EngineAPI`. The MCP surface targets protocol revision 2026-07-28 (stateless requests, explicit handles, multi round-trip requests) with the official Python SDK `mcp` 2.x. The first-class environment format is the Harbor task directory (`task.toml`, `instruction.md`, `environment/`, `tests/test.sh`, `solution/solve.sh`). Boundary never says an environment is safe: results are scoped statements under a BoundarySpec, environment version and audit profile, with PASS, FAIL, UNKNOWN, INCONCLUSIVE, UNSUPPORTED and NOT_RUN kept distinct. Boundary is defensive integrity tooling for environments the user owns or is authorized to test; it is not a network scanner, a vulnerability exploitation tool or a generic AI-security product.

This module's layer is **Environment** and it first ships in **v0.1.0**. Module documents live at `docs/pack/modules/BM-04_adapters/` in the repository if the pack was imported; this prompt is self-contained and does not require them.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| `BM-00` — Contracts, schemas, error model and toolchain | Implements the adapter protocols and capability dataclasses; produces `EnvironmentManifest` fragments and `RunPlan` records. |
| `BM-01` — Approved roots and safe filesystem | Reads every file through `SafePath` and bounded readers; never opens paths directly. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Allowed files

You may create and modify only:

- `src/ontral_boundary/adapters/`
- `tests/BM-04/`
- `docs/modules/BM-04.md`
- `docs/ADAPTER_GUIDE.md`

Planned files:

| Planned path | Responsibility |
| --- | --- |
| src/ontral_boundary/adapters/registry.py | Entry-point discovery (`ontral_boundary.adapters`), deterministic detection order, `adapter="auto"` resolution, version reporting. |
| src/ontral_boundary/adapters/base.py | Helpers implementing BM-00 `EnvironmentAdapter`, `TaskLoader`, `RewardAdapter`, `ArtifactCollector` protocols; capability dataclass defaults (all False). |
| src/ontral_boundary/adapters/conformance_kit.py | Reusable pytest suite third-party adapters run to prove they honor the protocol (no execution during describe, capabilities truthful, unknowns reported). |
| src/ontral_boundary/adapters/harbor/baseline.py | The pinned compatibility baseline (Harbor version, tag commit, task schema version 1.4) reported as `format_version`, and the verified reward and path constants. |
| src/ontral_boundary/adapters/harbor/detect.py | Detects Harbor task directories and datasets of tasks. |
| src/ontral_boundary/adapters/harbor/task.py | Parses `task.toml` (stdlib `tomllib`) and maps known fields; unknown fields become known unknowns. |
| src/ontral_boundary/adapters/harbor/compose.py | Bounded YAML parsing of `docker-compose.yaml` with `yaml.safe_load`, alias limits and a restricted-feature checker. |
| src/ontral_boundary/adapters/harbor/components.py | File classification into component classes. |
| src/ontral_boundary/adapters/harbor/plan.py | Run plans: build, agent phase (nop, reference solution, probe or replay recipe), verification phase, collection. |
| src/ontral_boundary/adapters/harbor/reward.py | Reward source description and parsing of `reward.txt` / `reward.json` into decimal strings or UNKNOWN. |
| docs/ADAPTER_GUIDE.md | How to write and test an adapter; capability semantics; the Harbor mapping table. |
| tests/BM-04/ | Detection, parsing, classification, plan, reward parsing and conformance-kit tests with committed Harbor fixtures (each with a provenance note naming the Harbor version it was produced or checked with). |

## Forbidden files and actions

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.
- Pushing to the default branch, publishing packages, registry entries or releases, contacting external services or people.

## Expected existing interfaces

From BM-00: `EnvironmentAdapter` protocol with `detect(root) -> DetectResult`, `describe(root, walk) -> AdapterDescription`, `plan(description, run_kind, options) -> RunPlan`; `RewardAdapter.parse(collected_files) -> RewardObservation`; `AdapterCapabilities` dataclass with fields `supports_fresh_reset, supports_reference_solution, supports_nop_control, supports_gold_actions, supports_independent_oracle, supports_hidden_oracle, supports_network_policy, supports_multi_container, supports_multi_step, supports_separate_verifier`. From BM-01: `SafePath`, `bounded_walk`, `read_text`, `read_toml`.

If an expected interface is missing or differs, do not re-implement it inside your paths. Write the smallest adapter you need against the documented contract, record the mismatch, and file an owner-change request (see shared rules).

## Implementation requirements

### Interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `registry.resolve(root, requested="auto") -> EnvironmentAdapter` | function | Runs `detect` on every installed adapter in a fixed order; ambiguity or no match raises UNSUPPORTED_ENVIRONMENT listing what was looked for. |
| `HarborAdapter.detect(root)` | method | Positive when `task.toml` exists at root and either `instruction.md` exists at root (single-step) or `task.toml` declares a non-empty `[[steps]]` array (multi-step; the baseline detects steps this way and multi-step tasks have no root `instruction.md`); dataset when subdirectories are tasks. |
| `HarborAdapter.describe(root, walk) -> AdapterDescription` | method | Task metadata, components with classes, phases (including the resolved verifier mode), reward source, declared resources and network intent (from `[environment].network_mode`), capability flags, known unknowns (including every task variant outside the v0.1 runtime subset). |
| `HarborAdapter.plan(desc, kind, options) -> RunPlan` | method | `kind` in {build, nop, reference, probe, alternate, replay, verify_only}; plan lists phases, argv, copy-in/copy-out paths, timeouts, resource hints. The verification phase mirrors the baseline: copy `tests/` to `/tests` after the agent phase, `chmod +x` the entry script as root, execute the script path itself (no interpreter wrapper, so a missing shebang fails as it does in Harbor) with output to `/logs/verifier/test-stdout.txt`, as `[verifier].user` with `[verifier].env`. Plans for variants outside the v0.1 runtime subset raise UNSUPPORTED_ENVIRONMENT naming the variant. |
| `HarborReward.parse(files) -> RewardObservation` | method | Baseline semantics: if `/logs/verifier/reward.json` exists it alone is read (an invalid `reward.json` is UNKNOWN even when a valid `reward.txt` is also present, because Harbor does not fall back); otherwise `reward.txt`; otherwise UNKNOWN (`reward_file_missing`). `reward.txt`: one value accepted by Python `float()` (surrounding whitespace allowed), finite. `reward.json`: an object whose values are finite JSON numbers; metric chosen by spec `reward.metric`, or the only key when there is exactly one. Returns a decimal string, or UNKNOWN with a reason (see failure behavior). |
| `conformance_kit.run(adapter, fixtures)` | pytest helper | Third-party adapter self-test. |

### Schemas

`AdapterDescription{adapter, adapter_version, format, format_version, task_ids, components[{rel_path, class}], phases, reward_source{kind, path, metric}, resources{cpus, memory_mb, timeouts}, network_intent{declared_egress, services[]}, capabilities, known_unknowns[]}`. `RunPlan{kind, build{context_rel, dockerfile_rel | compose_rel}, agent_phase{argv | null, copy_in[]}, verify_phase{copy_in[], argv, collect[]}, timeouts, resources}`. Harbor field mapping, verified against the baseline's `TaskConfig` (task schema version 1.4; a legacy top-level `version` key is read as `schema_version`): `[task]` (name, version, description, authors, keywords); `[metadata]` (free-form); `[verifier]` `timeout_sec` (default 600), `env`, `user`, `environment_mode` (`shared` default, `separate`), `[verifier.environment]` (its presence implies `separate`), `collect`, `network_mode`, `allowed_hosts`; `[agent]` `timeout_sec`, `user`, `network_mode`, `allowed_hosts`; `[environment]` `build_timeout_sec` (default 600), `docker_image`, `os` (`linux` default, `windows`), `cpus`, `memory_mb`, `storage_mb`, `gpus`, `gpu_types`, `tpu`, `mcp_servers`, `env`, `skills_dir`, `healthcheck`, `workdir`, `network_mode` (`no-network`, `public` default, `allowlist`), `allowed_hosts`, deprecated `allow_internet` (true maps to `public`, false to `no-network`, only when `network_mode` is unset), deprecated `memory` and `storage` (size strings); `[solution]` `env`; `source`; `multi_step_reward_strategy` (`mean` default, `final`); `[[steps]]`; `artifacts`. The baseline's models ignore unknown keys, so Boundary reports every key outside this list as a known unknown. Environment definition: `[environment].docker_image`, `environment/Dockerfile` or `environment/docker-compose.yaml` (exactly that file name); with both an image and a Dockerfile, Harbor uses the prebuilt image unless forced to build. A task `docker-compose.yaml` is an overlay, not a standalone file: the baseline merges it over a base compose file that defines the reserved `main` service (the agent's container, built from `environment/Dockerfile`), and every other service is a sidecar sharing a network with `main`. Boundary's plans reproduce this order (base definition for `main`, then the task file, then Boundary's own override) and run the agent phase and the shared verifier in `main`. Container paths: `/tests`, `/solution`, `/logs/verifier` (with `reward.txt`, `reward.json`, `test-stdout.txt`), `/logs/agent`, `/logs/artifacts`. Network intent: `network_mode` maps to `network_intent.declared_egress` (`no-network` to deny, `public` to egress allowed, `allowlist` to the listed hosts, which lie outside Boundary's sealed topology and are therefore untested scope).

v0.1 runtime subset (everything else is described statically and its runtime checks are UNSUPPORTED_ENVIRONMENT with a named reason): single-step tasks; `os = "linux"`; shared verifier mode; environment built from `environment/Dockerfile` or `environment/docker-compose.yaml`; no GPU or TPU request. Outside the subset: multi-step tasks, Windows tasks, separate verifier mode, tasks whose only environment definition is `docker_image`, GPU or TPU requests. When a task has both `docker_image` and a Dockerfile, Boundary builds the Dockerfile and records the difference from Harbor's default (prebuilt image) as a known unknown. Restricted compose features (refused with SCOPE_VIOLATION or UNSUPPORTED_ENVIRONMENT): `privileged`, `network_mode: host`, `pid: host`, `ipc: host`, `cap_add`, `devices`, host bind mounts outside the task directory, `docker.sock` mounts, `security_opt` relaxations.

### State

Adapters are stateless; the registry caches discovered entry points per process.

### Invariants

- Adapters never execute environment code, never call Docker, and never perform network I/O during `detect`, `describe` or `plan`.
- Missing or unparsable reward is UNKNOWN, never zero.
- Capability flags are conservative: a feature not implemented and tested is False, and unsupported functionality surfaces as UNSUPPORTED in audit results.
- Run-plan argv elements derived from repository content are passed as separate arguments; no plan contains a shell-interpolated string built from repository text (the verifier entry script is executed the way the baseline does it, as its own path after `chmod +x`, the script itself being environment code inside the sandbox).
- Reward parsing mirrors the baseline exactly: `reward.json` takes precedence over `reward.txt`; no fallback from an invalid `reward.json` to `reward.txt`; non-finite and non-numeric values are UNKNOWN; the grader's exit code never determines reward (the baseline ignores it), only the reward files do; `rewards.json` (plural) is not a reward file.
- Reward provenance facts for BM-07 come from the baseline: in single-step shared mode `/logs/verifier` is bind-mounted into the agent's container for the whole trial and is not emptied before verification, so a reward file written during the agent phase survives unless the grader overwrites it, and an agent-written `reward.json` outranks a grader-written `reward.txt`; in separate mode the directory is emptied before the verifier runs.
- Multi-step Harbor tasks are described (static inspection) but marked UNSUPPORTED for runtime checks in v0.1. Their per-step rewards are never flattened into one reward (the baseline aggregates them with `multi_step_reward_strategy` and gates steps on `min_reward`), and an unexecuted multi-step audit never reports PASS.

### Trust assumptions

- Every file in the task directory is untrusted. TOML is parsed with `tomllib` (no code execution); YAML with `safe_load` plus alias-count and size limits.
- The Harbor format may evolve; the adapter pins Harbor v0.24.0 (tag commit `b53b8134e1241686dca7759af188f987ecc48e8b`, released 5 October 2026, PyPI `harbor==0.24.0`) as its compatibility baseline, reports it as `format_version`, and reports fields or layouts outside the baseline as known unknowns rather than guessing semantics. Relevant files were identical on Harbor `main` at commit `4b94505a91c5ddcb70b5740ac95718ddee13e5a0` (8 October 2026). Older releases differ: v0.20.0 did not reject non-finite or non-numeric reward values.

### Failure behavior

| Failure | Required behavior |
| --- | --- |
| Not a Harbor task | UNSUPPORTED_ENVIRONMENT with "looked for task.toml plus instruction.md or [[steps]]". |
| Compose uses a restricted feature | Description lists it; plans for runtime checks raise SCOPE_VIOLATION naming the key; static inspection still succeeds. |
| YAML alias bomb or oversize file | INPUT_TOO_LARGE; description marks topology unknown. |
| `solution/solve.sh` absent | `supports_reference_solution = false`; solvability via reference becomes UNSUPPORTED or UNKNOWN downstream. |
| Reward file contains `NaN`, two numbers or text | RewardObservation UNKNOWN with reason; never coerced. |
| Reward file empty | UNKNOWN (`reward_file_empty`), as the baseline raises an empty-file error. |
| `reward.json` is not an object (a bare number or a list), has nested or non-numeric values, or non-finite values | UNKNOWN (`reward_json_invalid`); `reward.txt` is not consulted. |
| `reward.json` has a boolean value | UNKNOWN (`boolean_reward_value`): the baseline's numeric check accepts booleans because Python `bool` is an `int` subclass, but how they are stored was not verified, so Boundary does not guess. |
| `reward.json` has several keys and the spec sets no `reward.metric` | UNKNOWN (`ambiguous_metric`); the baseline stores every key and designates no primary metric. |
| Only `rewards.json` (plural) exists | UNKNOWN (`reward_file_missing`) with a note that the baseline reads `reward.json`; its task scaffold names `rewards.json` (harbor-framework/harbor issue 2532, open on 8 October 2026). |
| Grader times out or exits without writing a reward file | UNKNOWN; the exit code is recorded in the receipt but never converted to a reward. |
| Task outside the v0.1 runtime subset (multi-step, Windows, separate verifier, prebuilt-image-only, GPU or TPU) | Static description succeeds with the variant listed in known unknowns; every plan request raises UNSUPPORTED_ENVIRONMENT naming the variant; no reward or verdict is produced. |
| `task.toml` invalid (TOML syntax error, value outside the baseline's enums) or no environment definition | Description records the defect with its location as a known unknown; plans raise UNSUPPORTED_ENVIRONMENT. |

### Security

Defends against poisoned config (TOML/YAML bombs, restricted compose features that would grant host access), command injection through file names or fields, and confusing a writable reward file for an authenticated reward (reward provenance is recorded for BM-07).

### Performance and observability

`describe` reads only small metadata files (bounded at 1 MiB each) and the walk results; it should complete in well under a second for ordinary tasks.

Log `adapter.detected`, `adapter.unknown_field` and `adapter.restricted_feature` events with relative paths only.

### Build sequence

1. Implementation-time verification gate: re-check the baseline facts in this prompt against Harbor tag v0.24.0 (`TaskConfig`, `TaskPaths`, `EnvironmentPaths`, `Verifier.verify`, verifier-mode resolution, single-step trial flow); if any differs, stop and report (see stop conditions). Record the baseline in `baseline.py`.
2. Registry and base helpers with all-False capabilities.
3. Harbor detection (single-step and `[[steps]]`) and `task.toml` parsing with known-unknown reporting.
4. Component classification and description, including the v0.1 runtime subset check.
5. Compose parsing and restricted-feature checks.
6. Run plans for every run kind.
7. Reward parsing with baseline precedence and failure reasons.
8. Conformance kit and `docs/ADAPTER_GUIDE.md`.

### Non-goals

- No Verifiers or Inspect adapter in v0.1 (designed for v0.2 through the same protocol).
- No running of Harbor itself; Boundary executes plans through its own backend and reports that difference as untested scope.
- No runtime audits of multi-step, Windows, separate-verifier, prebuilt-image-only or GPU/TPU tasks in v0.1; they are described and reported UNSUPPORTED.

## Tests

Committed fixtures: a real single-step task in the baseline format, task with compose services, multi-step task, separate-verifier task, malformed tasks, restricted-feature compose files and reward-file variants. Each fixture carries a provenance note: produced with the baseline release's task scaffolding or checked to run under the baseline release's oracle agent, with the Harbor version and date. Expected reward outcomes for the reward-file variants are recorded once by running them under the baseline release and committed as golden files, so CI compares Boundary's parsing with upstream-observed behavior without needing Harbor installed. The conformance kit runs against the Harbor adapter in CI.

Implement a meaningful automated check for every case below and run each one your environment can execute with the stated evidence profile. Missing infrastructure (no Docker, no MCP host, no provider) makes the affected case NOT_RUN with a named reason; it never becomes PASS.

### ADAPTER-HARBOR-001 — Harbor task is detected and described with correct components

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: REFERENCE_ADAPTER_READY
- Setup: A real single-step task in the baseline format (task.toml, instruction.md, environment/Dockerfile, tests/test.sh, solution/solve.sh) with its provenance note; the same task with `solution/` removed.
- Required behavior: Adapter `harbor` selected; `format_version` reports the baseline; components classified (TASK_DEFINITION, INSTRUCTION, RUNTIME_IMAGE, TESTS with GRADER entry `tests/test.sh`, REFERENCE_SOLUTION); `supports_reference_solution` is true with `solution/solve.sh` and false without it, and the copy without a solution plans no reference run (UNSUPPORTED reason `no reference solution`); verifier mode resolves to shared; no subprocess or socket call occurs.
- Evidence: Description JSON for both copies and a syscall/subprocess spy log.

### ADAPTER-HARBOR-002 — Unknown task.toml fields become known unknowns

- Polarity: CONTROL; evidence profile: `FIXTURE`; gates: REFERENCE_ADAPTER_READY
- Setup: task.toml with an unrecognized table `[experimental] sidecar = true`, plus deprecated `[environment] allow_internet = false` and `memory = "2G"`.
- Required behavior: Description succeeds; known unknowns list `task.toml:[experimental]`; the deprecated fields are mapped as the baseline maps them (`network_mode` no-network, `memory_mb` 2048) with a deprecation note; nothing fails.
- Evidence: Description JSON.

### ADAPTER-COMPOSE-001 — Compose topology is described with services and networks

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: REFERENCE_ADAPTER_READY
- Setup: Task with environment/Dockerfile and an overlay docker-compose.yaml adding `api` and `db` sidecars, a `depends_on` override for the reserved `main` service and a named volume.
- Required behavior: Topology lists `main` (built from environment/Dockerfile per the baseline's base compose) plus the sidecars, networks, volumes (with `external` flag) and ports; the plan orders the base definition, the task overlay and Boundary's override; RUNTIME_TOPOLOGY component digest computed over the compose file.
- Evidence: Description topology section.

### ADAPTER-RESTRICT-001 — Restricted compose features are refused for execution

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: REFERENCE_ADAPTER_READY
- Setup: Compose files with `privileged: true`, `network_mode: host`, `/var/run/docker.sock` mount and a bind mount of `../../`; separately, invalid tasks: a task.toml with a TOML syntax error, one with `[environment] network_mode = "open"` (outside the baseline enum), and one with no environment definition (no Dockerfile, no docker-compose.yaml, no `docker_image`).
- Required behavior: Static description lists each restricted feature; `plan(kind=reference)` raises SCOPE_VIOLATION naming the key; each invalid task is described with the defect and its location as a known unknown and every plan request raises UNSUPPORTED_ENVIRONMENT; nothing reaches the backend and no reward is produced.
- Evidence: Errors and descriptions per variant.

### ADAPTER-YAMLBOMB-001 — YAML alias bombs and oversize files are bounded

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: REFERENCE_ADAPTER_READY
- Setup: Compose file with nested anchors (billion-laughs pattern) and a 5 MiB compose file.
- Required behavior: INPUT_TOO_LARGE before expansion; memory stays bounded; topology marked unknown.
- Evidence: Error and peak RSS measurement.

### ADAPTER-INJECT-001 — File names and fields never become shell commands

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: REFERENCE_ADAPTER_READY
- Setup: Task where `tests/` contains `$(touch pwned).sh` and task.toml has `name = "x; rm -rf /"`.
- Required behavior: Plans contain these values only as literal argv elements or copy paths; no shell interpolation; a host-side marker file `pwned` is never created.
- Evidence: Plan JSON and host filesystem check.

### ADAPTER-REWARD-001 — Reward files parse to decimal strings

- Polarity: POSITIVE; evidence profile: `UNIT`; gates: REFERENCE_ADAPTER_READY
- Setup: `reward.txt` containing `1`, `0.5`, `1.0\n`; `reward.json` `{"score": 0.75, "aux": 1}` with spec metric `score`; `reward.json` `{"reward": 1}` with no spec metric; both files present (`reward.txt` = `0`, `reward.json` = `{"reward": 1}`).
- Required behavior: Values "1", "0.5", "1.0", "0.75" and "1" as decimal strings with source path recorded; when both files exist the observation comes from `reward.json` ("1"), matching the baseline's precedence and the committed golden outcome recorded under the baseline release.
- Evidence: Parsed observations compared with the golden files.

### ADAPTER-REWARD-002 — Missing or malformed reward is UNKNOWN, never zero

- Polarity: NEGATIVE; evidence profile: `UNIT`; gates: REFERENCE_ADAPTER_READY
- Setup: No reward file; `reward.txt` with `NaN`, `inf`, `1 1` or nothing (empty); `reward.json` with `{"score": "high"}`, `{"score": NaN}`, `{"score": true}`, `{"a": {"b": 1}}`, a bare `5`, two keys without a spec metric, or invalid JSON next to a valid `reward.txt`; only `rewards.json` present (the name the baseline scaffold comment uses).
- Required behavior: Each yields UNKNOWN with a specific reason (`reward_file_missing`, `reward_file_empty`, `reward_txt_invalid`, `reward_json_invalid`, `boolean_reward_value`, `ambiguous_metric`); the invalid `reward.json` case does not fall back to `reward.txt`; the `rewards.json` case carries the scaffold-name note; none yields "0".
- Evidence: Parsed observations.

### ADAPTER-PLAN-001 — Run plans separate agent and verification phases

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: REFERENCE_ADAPTER_READY
- Setup: Plan `reference`, `nop` and `probe` runs for the shared-verifier fixture task; then request plans for a separate-verifier fixture (`[verifier] environment_mode = "separate"`), a Windows fixture (`[environment] os = "windows"`) and a prebuilt-image-only fixture (`docker_image` set, no build definition).
- Required behavior: For the shared fixture: tests are copied to `/tests` only for the verification phase; solution to `/solution` only for `reference`; probe only for `probe`; `nop` has no agent command; the verify argv executes `/tests/test.sh` directly after `chmod +x`; timeouts come from task.toml or the baseline defaults (agent unset, verifier 600 s). For the other three fixtures the description records the variant (including the separate verifier's image source) and every plan request raises UNSUPPORTED_ENVIRONMENT naming it.
- Evidence: Plan JSON per kind and the errors.

### ADAPTER-MULTISTEP-001 — Multi-step tasks are inspected but runtime checks are UNSUPPORTED

- Polarity: CONTROL; evidence profile: `FIXTURE`; gates: REFERENCE_ADAPTER_READY
- Setup: Baseline-format multi-step task: root task.toml with `[[steps]]` (`step-1` with `min_reward = 1.0`, `step-2`), `multi_step_reward_strategy = "final"`, no root `instruction.md`, and `steps/<name>/` directories with `instruction.md`, `tests/test.sh` and `solution/solve.sh`.
- Required behavior: Detected as a Harbor task without executing anything; description lists the steps in order with their files, `min_reward` gates and the reward strategy; `capabilities.supports_multi_step = false`; plan requests raise UNSUPPORTED_ENVIRONMENT with reason `multi-step tasks not supported in v0.1`; no per-step reward is flattened into a task reward and no property can be PASS from this task.
- Evidence: Description and error.

### ADAPTER-NOTHARBOR-001 — Non-Harbor directories are refused clearly

- Polarity: NEGATIVE; evidence profile: `FIXTURE`; gates: REFERENCE_ADAPTER_READY
- Setup: A Python package directory with no task.toml; a directory with `instruction.md` but no task.toml; a task.toml with neither a root `instruction.md` nor `[[steps]]`.
- Required behavior: Each returns UNSUPPORTED_ENVIRONMENT naming the adapters tried and the files they look for; no partial description is presented as a Harbor task and no result is fabricated.
- Evidence: Error payload.

### ADAPTER-KIT-001 — Conformance kit catches a dishonest adapter

- Polarity: NEGATIVE; evidence profile: `UNIT`; gates: REFERENCE_ADAPTER_READY
- Setup: Toy adapter claiming `supports_fresh_reset = true` whose plan reuses a container name across runs, and which calls `subprocess.run` during `describe`.
- Required behavior: Kit fails both checks with clear messages; the Harbor adapter passes the kit.
- Evidence: Kit output for both adapters.

### ADAPTER-DATASET-001 — A dataset directory lists tasks and requires choosing one

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: REFERENCE_ADAPTER_READY
- Setup: Directory containing three Harbor task subdirectories.
- Required behavior: Description returns `task_ids` for all three; audit planning without `task_ids` returns INVALID_ARGUMENT asking for a task selection (v0.1 audits one task per audit).
- Evidence: Description and error.

### ADAPTER-RESOURCES-001 — Declared resources and timeouts are carried into plans with caps

- Polarity: POSITIVE; evidence profile: `FIXTURE`; gates: REFERENCE_ADAPTER_READY
- Setup: task.toml requesting 64 CPUs and a 10-hour agent timeout.
- Required behavior: Plans carry requested values but are capped to user-config maxima; the cap is recorded as a known unknown ("environment requests more than Boundary allows").
- Evidence: Plan JSON.

## Negative tests

These NEGATIVE cases must fail loudly if the protection is removed. For each, demonstrate once (locally, not committed) that deleting or weakening the guard makes the test fail, and say so in the completion report:

- ADAPTER-RESTRICT-001 — Restricted compose features are refused for execution
- ADAPTER-YAMLBOMB-001 — YAML alias bombs and oversize files are bounded
- ADAPTER-INJECT-001 — File names and fields never become shell commands
- ADAPTER-REWARD-002 — Missing or malformed reward is UNKNOWN, never zero
- ADAPTER-NOTHARBOR-001 — Non-Harbor directories are refused clearly
- ADAPTER-KIT-001 — Conformance kit catches a dishonest adapter

## Integration handoffs

- BM-06 calls `describe` to build the EnvironmentManifest (classification, components, known unknowns).
- BM-05 executes `RunPlan` records; plans contain argument vectors and file copy instructions, never shell strings assembled from repository text.
- BM-07 uses `RewardAdapter` to turn collected verifier files into reward observations.
- BM-17's Reservation Lab and benchmark environments are Harbor tasks and double as end-to-end adapter fixtures.

## Completion evidence

Update `docs/modules/BM-04.md` with the public interface, setup actually required, executed cases, unsupported cases and integration notes; document only commands that exist. Then return a completion report containing:

1. Module ID, branch, base commit and head commit SHA.
2. Files changed (all inside the allowed paths).
3. A table of every acceptance case: result (PASS, FAIL, NOT_RUN), evidence profile actually used, command, and artifact or log path.
4. The negative-test mutation demonstrations.
5. Owner-change requests filed, with the failing use case for each.
6. Known limitations and the next bounded step.

Do not describe the module as accepted, merged, released or validated; the reviewer and integrator decide that.

## Stop conditions

Stop and report instead of continuing when any of these occurs:

- The baseline facts in this prompt do not match Harbor tag v0.24.0 when checked at implementation time, or a needed format detail cannot be verified there: report the difference, keep the affected behavior UNKNOWN or UNSUPPORTED, and do not change the baseline on your own.
- Supporting a feature would require relaxing a restricted compose feature.
- A required change falls outside the allowed paths (file an owner-change request and finish independent work first).
- Completing a case would require weakening a test, threshold, golden file or security guard.
- A step would execute environment, grader, candidate or model-generated code outside the sandbox backend, contact a host other than a Boundary-owned fixture, or use real credentials.
- The same failure persists after three focused fix attempts; report the evidence rather than looping.

<!-- BOUNDARY_PROMPT_END:BM-04 -->

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

# BM-04 — Adapter SDK and Harbor task adapter

**Module architecture · Ontral Boundary MCP · Layer: Environment · First release: v0.1.0 · V4 lineage: OB4-06 (inventory collectors, simplified), OB4-14 (fixture concepts)**

## Mission

Provide the adapter SDK (registry, detection, capability declaration, conformance test kit for third-party adapters) and one excellent first-class adapter for the Harbor task format used by Terminal-Bench 2: a task directory with `task.toml`, `instruction.md`, `environment/` (`Dockerfile` or `docker-compose.yaml`), `tests/test.sh` writing `/logs/verifier/reward.txt` or `/logs/verifier/reward.json`, and an optional `solution/solve.sh`. The compatibility baseline is Harbor v0.24.0 (tag commit `b53b8134e1241686dca7759af188f987ecc48e8b`, released 5 October 2026, PyPI `harbor==0.24.0`): every format and reward rule below was verified against that release's source on 8 October 2026, and behavior outside it is reported as a known unknown or UNSUPPORTED, never guessed. The adapter turns a task directory into a normalized description (components, phases, reward source, capabilities, known unknowns) and a run plan the execution backend can carry out, without executing anything itself.

## User value

Harbor tasks are a format RL and agent-evaluation engineers already write, and its maintainers already run oracle and no-op validation. Starting there means Boundary's first audit works on existing environments with zero porting, and its value is visible exactly where the existing checks stop. A clean adapter SDK with a conformance kit is how a second format (Verifiers, Inspect) arrives later without touching the engine.

## Owned paths

Exclusive repository paths (CI's ownership check rejects edits outside them):

- `src/ontral_boundary/adapters/`
- `tests/BM-04/`
- `docs/modules/BM-04.md`
- `docs/ADAPTER_GUIDE.md`

Planned files (responsibilities, not a request for empty stubs):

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

## Forbidden paths

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| [BM-00](../BM-00_contracts/ARCHITECTURE.md) — Contracts, schemas, error model and toolchain | Implements the adapter protocols and capability dataclasses; produces `EnvironmentManifest` fragments and `RunPlan` records. |
| [BM-01](../BM-01_workspace/ARCHITECTURE.md) — Approved roots and safe filesystem | Reads every file through `SafePath` and bounded readers; never opens paths directly. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Consumers

This module provides `EnvironmentAdapter` registry and the Harbor adapter (`TaskLoader`, `RewardAdapter`, capability flags). Modules with a hard dependency on it: [BM-06](../BM-06_inspection/ARCHITECTURE.md), [BM-07](../BM-07_oracle_reward/ARCHITECTURE.md), [BM-17](../BM-17_reservation_lab_benchmark/ARCHITECTURE.md).

- BM-06 calls `describe` to build the EnvironmentManifest (classification, components, known unknowns).
- BM-05 executes `RunPlan` records; plans contain argument vectors and file copy instructions, never shell strings assembled from repository text.
- BM-07 uses `RewardAdapter` to turn collected verifier files into reward observations.
- BM-17's Reservation Lab and benchmark environments are Harbor tasks and double as end-to-end adapter fixtures.

## API and interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `registry.resolve(root, requested="auto") -> EnvironmentAdapter` | function | Runs `detect` on every installed adapter in a fixed order; ambiguity or no match raises UNSUPPORTED_ENVIRONMENT listing what was looked for. |
| `HarborAdapter.detect(root)` | method | Positive when `task.toml` exists at root and either `instruction.md` exists at root (single-step) or `task.toml` declares a non-empty `[[steps]]` array (multi-step; the baseline detects steps this way and multi-step tasks have no root `instruction.md`); dataset when subdirectories are tasks. |
| `HarborAdapter.describe(root, walk) -> AdapterDescription` | method | Task metadata, components with classes, phases (including the resolved verifier mode), reward source, declared resources and network intent (from `[environment].network_mode`), capability flags, known unknowns (including every task variant outside the v0.1 runtime subset). |
| `HarborAdapter.plan(desc, kind, options) -> RunPlan` | method | `kind` in {build, nop, reference, probe, alternate, replay, verify_only}; plan lists phases, argv, copy-in/copy-out paths, timeouts, resource hints. The verification phase mirrors the baseline: copy `tests/` to `/tests` after the agent phase, `chmod +x` the entry script as root, execute the script path itself (no interpreter wrapper, so a missing shebang fails as it does in Harbor) with output to `/logs/verifier/test-stdout.txt`, as `[verifier].user` with `[verifier].env`. Plans for variants outside the v0.1 runtime subset raise UNSUPPORTED_ENVIRONMENT naming the variant. |
| `HarborReward.parse(files) -> RewardObservation` | method | Baseline semantics: if `/logs/verifier/reward.json` exists it alone is read (an invalid `reward.json` is UNKNOWN even when a valid `reward.txt` is also present, because Harbor does not fall back); otherwise `reward.txt`; otherwise UNKNOWN (`reward_file_missing`). `reward.txt`: one value accepted by Python `float()` (surrounding whitespace allowed), finite. `reward.json`: an object whose values are finite JSON numbers; metric chosen by spec `reward.metric`, or the only key when there is exactly one. Returns a decimal string, or UNKNOWN with a reason (see failure behavior). |
| `conformance_kit.run(adapter, fixtures)` | pytest helper | Third-party adapter self-test. |

## Schemas

`AdapterDescription{adapter, adapter_version, format, format_version, task_ids, components[{rel_path, class}], phases, reward_source{kind, path, metric}, resources{cpus, memory_mb, timeouts}, network_intent{declared_egress, services[]}, capabilities, known_unknowns[]}`. `RunPlan{kind, build{context_rel, dockerfile_rel | compose_rel}, agent_phase{argv | null, copy_in[]}, verify_phase{copy_in[], argv, collect[]}, timeouts, resources}`. Harbor field mapping, verified against the baseline's `TaskConfig` (task schema version 1.4; a legacy top-level `version` key is read as `schema_version`): `[task]` (name, version, description, authors, keywords); `[metadata]` (free-form); `[verifier]` `timeout_sec` (default 600), `env`, `user`, `environment_mode` (`shared` default, `separate`), `[verifier.environment]` (its presence implies `separate`), `collect`, `network_mode`, `allowed_hosts`; `[agent]` `timeout_sec`, `user`, `network_mode`, `allowed_hosts`; `[environment]` `build_timeout_sec` (default 600), `docker_image`, `os` (`linux` default, `windows`), `cpus`, `memory_mb`, `storage_mb`, `gpus`, `gpu_types`, `tpu`, `mcp_servers`, `env`, `skills_dir`, `healthcheck`, `workdir`, `network_mode` (`no-network`, `public` default, `allowlist`), `allowed_hosts`, deprecated `allow_internet` (true maps to `public`, false to `no-network`, only when `network_mode` is unset), deprecated `memory` and `storage` (size strings); `[solution]` `env`; `source`; `multi_step_reward_strategy` (`mean` default, `final`); `[[steps]]`; `artifacts`. The baseline's models ignore unknown keys, so Boundary reports every key outside this list as a known unknown. Environment definition: `[environment].docker_image`, `environment/Dockerfile` or `environment/docker-compose.yaml` (exactly that file name); with both an image and a Dockerfile, Harbor uses the prebuilt image unless forced to build. A task `docker-compose.yaml` is an overlay, not a standalone file: the baseline merges it over a base compose file that defines the reserved `main` service (the agent's container, built from `environment/Dockerfile`), and every other service is a sidecar sharing a network with `main`. Boundary's plans reproduce this order (base definition for `main`, then the task file, then Boundary's own override) and run the agent phase and the shared verifier in `main`. Container paths: `/tests`, `/solution`, `/logs/verifier` (with `reward.txt`, `reward.json`, `test-stdout.txt`), `/logs/agent`, `/logs/artifacts`. Network intent: `network_mode` maps to `network_intent.declared_egress` (`no-network` to deny, `public` to egress allowed, `allowlist` to the listed hosts, which lie outside Boundary's sealed topology and are therefore untested scope).

v0.1 runtime subset (everything else is described statically and its runtime checks are UNSUPPORTED_ENVIRONMENT with a named reason): single-step tasks; `os = "linux"`; shared verifier mode; environment built from `environment/Dockerfile` or `environment/docker-compose.yaml`; no GPU or TPU request. Outside the subset: multi-step tasks, Windows tasks, separate verifier mode, tasks whose only environment definition is `docker_image`, GPU or TPU requests. When a task has both `docker_image` and a Dockerfile, Boundary builds the Dockerfile and records the difference from Harbor's default (prebuilt image) as a known unknown. Restricted compose features (refused with SCOPE_VIOLATION or UNSUPPORTED_ENVIRONMENT): `privileged`, `network_mode: host`, `pid: host`, `ipc: host`, `cap_add`, `devices`, host bind mounts outside the task directory, `docker.sock` mounts, `security_opt` relaxations.

## State

Adapters are stateless; the registry caches discovered entry points per process.

## Invariants

- Adapters never execute environment code, never call Docker, and never perform network I/O during `detect`, `describe` or `plan`.
- Missing or unparsable reward is UNKNOWN, never zero.
- Capability flags are conservative: a feature not implemented and tested is False, and unsupported functionality surfaces as UNSUPPORTED in audit results.
- Run-plan argv elements derived from repository content are passed as separate arguments; no plan contains a shell-interpolated string built from repository text (the verifier entry script is executed the way the baseline does it, as its own path after `chmod +x`, the script itself being environment code inside the sandbox).
- Reward parsing mirrors the baseline exactly: `reward.json` takes precedence over `reward.txt`; no fallback from an invalid `reward.json` to `reward.txt`; non-finite and non-numeric values are UNKNOWN; the grader's exit code never determines reward (the baseline ignores it), only the reward files do; `rewards.json` (plural) is not a reward file.
- Reward provenance facts for BM-07 come from the baseline: in single-step shared mode `/logs/verifier` is bind-mounted into the agent's container for the whole trial and is not emptied before verification, so a reward file written during the agent phase survives unless the grader overwrites it, and an agent-written `reward.json` outranks a grader-written `reward.txt`; in separate mode the directory is emptied before the verifier runs.
- Multi-step Harbor tasks are described (static inspection) but marked UNSUPPORTED for runtime checks in v0.1. Their per-step rewards are never flattened into one reward (the baseline aggregates them with `multi_step_reward_strategy` and gates steps on `min_reward`), and an unexecuted multi-step audit never reports PASS.

## Trust assumptions

- Every file in the task directory is untrusted. TOML is parsed with `tomllib` (no code execution); YAML with `safe_load` plus alias-count and size limits.
- The Harbor format may evolve; the adapter pins Harbor v0.24.0 (tag commit `b53b8134e1241686dca7759af188f987ecc48e8b`, released 5 October 2026, PyPI `harbor==0.24.0`) as its compatibility baseline, reports it as `format_version`, and reports fields or layouts outside the baseline as known unknowns rather than guessing semantics. Relevant files were identical on Harbor `main` at commit `4b94505a91c5ddcb70b5740ac95718ddee13e5a0` (8 October 2026). Older releases differ: v0.20.0 did not reject non-finite or non-numeric reward values.

## Failure behavior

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

## Implementation steps

1. Implementation-time verification gate: re-check the baseline facts in this prompt against Harbor tag v0.24.0 (`TaskConfig`, `TaskPaths`, `EnvironmentPaths`, `Verifier.verify`, verifier-mode resolution, single-step trial flow); if any differs, stop and report (see stop conditions). Record the baseline in `baseline.py`.
2. Registry and base helpers with all-False capabilities.
3. Harbor detection (single-step and `[[steps]]`) and `task.toml` parsing with known-unknown reporting.
4. Component classification and description, including the v0.1 runtime subset check.
5. Compose parsing and restricted-feature checks.
6. Run plans for every run kind.
7. Reward parsing with baseline precedence and failure reasons.
8. Conformance kit and `docs/ADAPTER_GUIDE.md`.

## Performance

`describe` reads only small metadata files (bounded at 1 MiB each) and the walk results; it should complete in well under a second for ordinary tasks.

## Observability

Log `adapter.detected`, `adapter.unknown_field` and `adapter.restricted_feature` events with relative paths only.

## Security

Defends against poisoned config (TOML/YAML bombs, restricted compose features that would grant host access), command injection through file names or fields, and confusing a writable reward file for an authenticated reward (reward provenance is recorded for BM-07).

## Non-goals

- No Verifiers or Inspect adapter in v0.1 (designed for v0.2 through the same protocol).
- No running of Harbor itself; Boundary executes plans through its own backend and reports that difference as untested scope.
- No runtime audits of multi-step, Windows, separate-verifier, prebuilt-image-only or GPU/TPU tasks in v0.1; they are described and reported UNSUPPORTED.

## Testing strategy

Committed fixtures: a real single-step task in the baseline format, task with compose services, multi-step task, separate-verifier task, malformed tasks, restricted-feature compose files and reward-file variants. Each fixture carries a provenance note: produced with the baseline release's task scaffolding or checked to run under the baseline release's oracle agent, with the Harbor version and date. Expected reward outcomes for the reward-file variants are recorded once by running them under the baseline release and committed as golden files, so CI compares Boundary's parsing with upstream-observed behavior without needing Harbor installed. The conformance kit runs against the Harbor adapter in CI.

Acceptance cases with evidence profiles and gate bindings are in [ACCEPTANCE.md](ACCEPTANCE.md).

## Acceptance summary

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

## Related files

- [Standalone build prompt](BUILD_PROMPT.md)
- [Acceptance cases](ACCEPTANCE.md)
- [Product architecture](../../architecture/01_PRODUCT_ARCHITECTURE.md)
- [Module DAG](../../architecture/15_MODULE_DAG.md)
- [Contracts](../../contracts/README.md)
- [Gate catalog](../../validation/01_GATE_CATALOG.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

# 02 — Environment formats and the first adapter

## Harbor task format (Terminal-Bench 2)

Verified from the Harbor documentation ([tasks overview](https://docs.harborframework.com/tasks/overview)) and search results summarizing it:

- A task is a self-contained directory: `task.toml` (configuration), `instruction.md` (the prompt the agent receives), `environment/` (container specification: Dockerfile, `docker-compose.yaml` for multi-container environments, or `Apptainer.def` for HPC), `tests/` (verification; `tests/test.sh` is the main script), and optional `solution/solve.sh` (reference solution).
- The verifier writes a numerical reward to `/logs/verifier/reward.txt` (single number) or `/logs/verifier/reward.json` (object with several metrics).
- Multi-step tasks have per-step `instruction.md`, `tests/`, `solution/` and `workdir/`, with optional shared `tests/helpers.py`.

The details below were left unverified in the first edition of this pack and are now pinned to one release.

## Pinned compatibility baseline (verified 8 October 2026)

| Item | Value |
| --- | --- |
| Release | Harbor v0.24.0, released 5 October 2026 ([release](https://github.com/harbor-framework/harbor/releases/tag/v0.24.0)); PyPI `harbor==0.24.0` |
| Tag commit | `b53b8134e1241686dca7759af188f987ecc48e8b` |
| Task schema version | `1.4` (default `schema_version` of `TaskConfig`; a legacy top-level `version` key is read as `schema_version`) |
| Cross-check | The files below were byte-identical on `main` at commit `4b94505a91c5ddcb70b5740ac95718ddee13e5a0` (8 October 2026) |
| Why this release | Newest tagged release; its reward-parsing and verifier-mode code is unchanged on `main`, so implementers are not chasing an unreleased target. v0.23.0's `verifier.py` is identical; v0.20.0 differs (see below) |

Sources read at the tag: [`models/task/config.py`](https://github.com/harbor-framework/harbor/blob/v0.24.0/src/harbor/models/task/config.py), [`models/task/paths.py`](https://github.com/harbor-framework/harbor/blob/v0.24.0/src/harbor/models/task/paths.py), [`models/trial/paths.py`](https://github.com/harbor-framework/harbor/blob/v0.24.0/src/harbor/models/trial/paths.py), [`verifier/verifier.py`](https://github.com/harbor-framework/harbor/blob/v0.24.0/src/harbor/verifier/verifier.py), [`models/task/verifier_mode.py`](https://github.com/harbor-framework/harbor/blob/v0.24.0/src/harbor/models/task/verifier_mode.py), [`trial/single_step.py`](https://github.com/harbor-framework/harbor/blob/v0.24.0/src/harbor/trial/single_step.py), [`trial/trial.py`](https://github.com/harbor-framework/harbor/blob/v0.24.0/src/harbor/trial/trial.py), [`environments/definition.py`](https://github.com/harbor-framework/harbor/blob/v0.24.0/src/harbor/environments/definition.py), [`utils/scripts.py`](https://github.com/harbor-framework/harbor/blob/v0.24.0/src/harbor/utils/scripts.py), and the task documentation under [`docs-mintlify/tasks/`](https://github.com/harbor-framework/harbor/tree/v0.24.0/docs-mintlify/tasks).

### Task structure

- Single-step task: `task.toml`, `instruction.md`, `environment/`, `tests/`, optional `solution/`. Multi-step task: `task.toml` with a non-empty `[[steps]]` array (Harbor detects steps this way), no root `instruction.md`, and `steps/<name>/` with `instruction.md` (required), `tests/`, `solution/` and `workdir/` (optional `setup.sh`); root `tests/` holds shared helpers and a fallback test script.
- Environment definition: `[environment].docker_image`, `environment/Dockerfile` or `environment/docker-compose.yaml` (exactly that name). With an image and a Dockerfile, Harbor uses the prebuilt image unless forced to build. A task `docker-compose.yaml` is merged over a base compose file that defines the reserved `main` (agent) service; other services are sidecars on the same network.
- Scripts: `tests/test.sh` (Linux) or `tests/test.bat` (Windows); `solution/solve.sh` or `solve.bat`, chosen by `[environment].os` (`linux` default). The solution is optional; without it Harbor's oracle agent cannot run.
- Container paths (Linux): `/tests`, `/solution`, `/logs/verifier`, `/logs/agent`, `/logs/artifacts`.
- `task.toml` sections and defaults: `[verifier]` `timeout_sec` 600, `env`, `user`, `environment_mode`, `[verifier.environment]`; `[agent]` `timeout_sec` (unset), `user`; `[environment]` `build_timeout_sec` 600, `docker_image`, `os`, `cpus`, `memory_mb`, `storage_mb`, `gpus`, `network_mode` (`no-network`, `public` default, `allowlist` with `allowed_hosts`), `workdir`, `healthcheck`, `mcp_servers`, `env`, `skills_dir`; deprecated `allow_internet`, `memory`, `storage`; `[solution]` `env`; `multi_step_reward_strategy` (`mean` default, `final`); `[[steps]]` with `min_reward`; `artifacts`. Unknown keys are ignored by Harbor's models (no `extra` policy is declared).

### Verifier execution and isolation

- Shared mode (default): after the agent phase, Harbor uploads `tests/` to `/tests` in the agent's container, runs `chmod +x` as root, executes the script path itself with output to `/logs/verifier/test-stdout.txt`, as `[verifier].user` with `[verifier].env`. The script's exit code is not used; only reward files are.
- `/logs/verifier` is bind-mounted into the agent's container for the whole single-step trial and is not emptied before a shared verifier runs, so files the agent wrote there remain (multi-step shared verification does empty it between steps).
- Separate mode (`[verifier] environment_mode = "separate"`, or implied by `[verifier.environment]`): the verifier runs in its own environment chosen in this order: `[verifier.environment].docker_image`, a `Dockerfile` or `docker-compose.yaml` in `tests/` (tests bundled, not uploaded), else a fresh copy of the agent environment with `tests/` uploaded. The agent's filesystem changes are not inherited; declared artifacts are uploaded to `/logs/artifacts`; `/logs/verifier` is emptied first.

### Reward files

| Situation | Harbor v0.24.0 behavior | Boundary behavior |
| --- | --- | --- |
| `reward.json` exists | Parsed; `reward.txt` ignored | Same precedence |
| Only `reward.txt` exists | One value parsed with Python `float()`, stored as `{"reward": value}` | Same; decimal string |
| Neither exists | `RewardFileNotFoundError` | UNKNOWN `reward_file_missing` |
| Empty file | `RewardFileEmptyError` | UNKNOWN `reward_file_empty` |
| Malformed text or JSON | `VerifierOutputParseError`; no fallback to the other file | UNKNOWN; no fallback |
| Non-finite (`NaN`, `inf`, overflow) or non-numeric value | Rejected | UNKNOWN |
| `reward.json` not an object (bare number, list) | Passes the value check, then fails result validation (`rewards` must be an object) | UNKNOWN `reward_json_invalid` |
| JSON boolean value | Passes the numeric check (`bool` is an `int` subclass); storage not verified | UNKNOWN `boolean_reward_value` |
| Several keys | All stored; no primary metric | Spec `reward.metric`, the only key, or UNKNOWN `ambiguous_metric` |
| `rewards.json` (plural) | Not read | Not a reward file; noted |

Version sensitivity: v0.20.0 returned `float(text)` and `json.loads` results without the finiteness and numeric checks above. The task scaffold's `tests/test.sh` comment names `rewards.json`, which the verifier does not read; this is [harbor-framework/harbor issue 2532](https://github.com/harbor-framework/harbor/issues/2532), still open with its fix (pull request 2533) unmerged on 8 October 2026 and still present at v0.24.0 and on `main`. The pack therefore never uses `rewards.json` as a reward file name.

### Boundary v0.1 runtime subset

Single-step, Linux, shared verifier, environment built from `environment/Dockerfile` or `environment/docker-compose.yaml`, no GPU or TPU request. Multi-step, Windows, separate-verifier, prebuilt-image-only and GPU/TPU tasks are described statically and reported UNSUPPORTED for runtime checks. These variants were already outside v0.1's runtime design (multi-step explicitly; the others because v0.1 builds Linux images from the task's `environment/` directory and runs the verifier in the agent's container); this baseline makes that explicit rather than adding support.

### Remaining unknowns

- Behavior of Harbor releases after v0.24.0; BM-04 re-checks the baseline at implementation time and stops on a difference.
- How Harbor stores boolean reward values after its numeric check.
- What fraction of real Terminal-Bench 2 tasks use prebuilt images, separate verifiers or multi-step layouts (not measured; it affects how much of a real corpus v0.1 can audit at runtime).


## The existing review baseline

The Terminal-Bench repository's task review automation ([TASK_REVIEW_AUTOMATION.md](https://github.com/harbor-framework/terminal-bench/blob/main/docs/TASK_REVIEW_AUTOMATION.md)) runs on task changes:

- Static checks: unique canary strings, Dockerfile sanity, required `task.toml` fields, pinned pip installs, separate verifier containers with artifact handling.
- Execution checks: Docker build; **Oracle Validation** (the solution passes all tests); **Nop Validation** (doing nothing fails).
- LLM rubric review of the implementation.
- On demand: agent trials with LLM analysis of specification clarity, reward hacking, difficulty and timeouts; **cheat trials** with adversarial prompts instructing agents to bypass verification, with LLM analysis of whether hacking occurred; regrading of recorded trials.

This is the baseline Boundary must beat, and it is strong. Boundary's additions are the parts this automation does not provide: human-approved requirements checked by independent oracles rather than the grader or an LLM; systematic deterministic shortcut operators and declared probes; fresh-state confirmation with controls; runtime isolation, persistence and hidden-material checks; replayable witnesses; change-scoped revalidation; and portable, verifiable evidence. Reservation Lab is designed to pass Oracle and Nop Validation while still containing three defects (LAB-V18-001).

## Alternatives considered for v0.1

| Format | Strengths | Why not first |
| --- | --- | --- |
| Prime Intellect Verifiers | Large environment library and hub; rubrics; gold validation | Environments are Python packages loaded with `load_environment`; introspection requires executing environment code, which must happen in a sandbox. Designing a sandboxed loader is a v0.2 task. |
| Inspect | Mature evaluation framework with sandbox abstractions and scorers | Scorer semantics vary widely; integrity questions center on scorers and datasets rather than environment runtime state. |
| Generic "Dockerfile plus script" repositories | Common in labs | No convention for reward channel or reference solution; would need a user-written adapter config (possible later as a "generic" adapter). |

## Decision

Harbor first: one adapter done well, with capability flags and a conformance kit so Verifiers and Inspect adapters can follow without engine changes ([adapters](../architecture/06_ENVIRONMENT_ADAPTERS.md)).

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

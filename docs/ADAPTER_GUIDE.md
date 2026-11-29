# Writing and testing a Boundary adapter

An adapter turns one environment format into what the audit engine needs: a static **description** (components, phases, reward source, capabilities, known unknowns) and **run plans** (argument vectors and copy specs that the execution backend runs in a sandbox). The Harbor adapter (`ontral_boundary.adapters.harbor`) is the reference implementation.

## The rules every adapter follows

1. **Never execute anything during `detect`, `describe` or `plan`.** That means no subprocess, no Docker and no socket. Environment code runs only through the execution backend, inside the sandbox.
2. **Read through BM-01 only.** Accept a `SafePath` (`adapters.base.require_safe_path`); open files with `SafePath.join` and the bounded readers (`workspace.readers`); list trees with `bounded_walk`. Treat every file as untrusted data. Parse TOML with `tomllib` and YAML with `SafeLoader`, after bounding the input (see `adapters.harbor.compose.scan_yaml`).
3. **Plans are argument vectors.** Repository-derived values appear only as literal argv elements or copy paths. Never build a shell string from repository text, and never call a container CLI in a plan; only the backend does that.
4. **Report, never guess.** A field the format's baseline does not define becomes a known unknown. A value whose meaning you cannot reproduce becomes a defect, and plans refuse the task.
5. **Missing or malformed rewards are UNKNOWN, never zero.** Rewards are decimal strings, never floats, and reward is never task truth.
6. **Capabilities are conservative.** Start from `adapters.base.NO_CAPABILITIES` and turn a flag on only for what your description and plans implement and your tests cover.

## Registering an adapter

Expose a class (constructed without arguments) or an instance under the `ontral_boundary.adapters` entry-point group:

```toml
[project.entry-points."ontral_boundary.adapters"]
myformat = "my_package.adapter:MyAdapter"
```

`adapters.registry.resolve(root)` runs `detect` on every installed adapter in ascending name order. It returns the single match and raises UNSUPPORTED_ENVIRONMENT when no adapter, or more than one, recognizes the directory. When `detect` returns `detected=False`, put what you looked for in `reasons`; the registry quotes it.

## Capability semantics

| Flag | True means | Harbor adapter (v0.1) |
| --- | --- | --- |
| `supports_fresh_reset` | Plans pin no container or project name and carry no cross-run state, so every run can start from a fresh container or project (runtime freshness is the backend's) | True in the runtime subset unless a compose service sets `container_name` or uses an external network |
| `supports_reference_solution` | A `reference` plan with an agent phase exists | True when `solution/solve.sh` exists and has a shebang |
| `supports_nop_control` | A `nop` plan exists and has no agent command | True in the runtime subset when `tests/test.sh` has a shebang |
| `supports_gold_actions` | The format has gold action lists | False (Harbor has scripts) |
| `supports_independent_oracle` | The adapter supplies an independent oracle | False (only the BoundarySpec declares oracles) |
| `supports_hidden_oracle` | Verification files enter only the verification phase | True in the runtime subset, unless a compose route exposes `tests/`, `solution/` or Boundary files: a bind mount, build context, additional context, env file, secret or config at the task root or under those directories |
| `supports_network_policy` | Plans express the environment's network intent, so the sealed backend can compare against it | True in the runtime subset |
| `supports_multi_container` | Multi-service topologies are planned | True for compose overlays without restricted features |
| `supports_multi_step` | Multi-step tasks are planned | False (described statically; runtime checks UNSUPPORTED) |
| `supports_separate_verifier` | A verifier in its own environment is planned | False in v0.1 |

Outside the runtime subset (a defect, a variant or a restricted feature) every flag is False. A strategy whose required capability is missing reports UNSUPPORTED (`contracts.ports.missing_capabilities`).

## The conformance kit

Run `adapters.conformance_kit` in your own test suite:

```python
from ontral_boundary.adapters import conformance_kit as kit


def test_conforms(my_roots):
    kit.assert_conformant(
        MyAdapter(),
        [
            kit.KitFixture("task", my_roots.task, expected_unknowns=("some.unknown.key",)),
            kit.KitFixture("other", my_roots.not_mine, expect="not_detected"),
        ],
    )
```

It checks:

| Check | Requirement |
| --- | --- |
| `*.no_execution` | `detect`, `describe`, `capabilities` and `plan` run inside `ExecutionSpy`, which records and blocks process creation, socket connect/bind/send and DNS. Swallowing the exception does not hide the attempt. |
| `detect.result` | Detection matches the fixture: `task`, `dataset` or `not_detected`. |
| `describe.refuses` | An undetected tree makes `describe` raise UNSUPPORTED_ENVIRONMENT (no partial description). |
| `describe.deterministic` | Two `describe` calls give the same description. |
| `unknowns.reported` | The expected known-unknown fragments appear. |
| `capabilities.reference_solution`, `.nop_control` | The flag is True exactly when that plan succeeds with (reference) or without (nop) an agent phase. |
| `capabilities.fresh_reset` | When claimed, plans for two runs share no `container_name`/`project` value and call no container CLI. |
| `capabilities.hidden_oracle` | When claimed, verification copies never enter the agent phase. |
| `plan.<kind>.shape` | Argv elements are strings without NUL; no shell runs with a command string; no container CLI is called; copy sources stay inside the task; destinations are absolute; phase names start with `agent` or `verify`. |
| `reward.never_zero` | With `parse` and `collect_paths`: no files, empty files and garbage files are all UNKNOWN with no value. |

## The Harbor mapping (baseline Harbor v0.24.0)

| Harbor element | Component class | Use in plans |
| --- | --- | --- |
| `task.toml` | TASK_DEFINITION | Metadata, timeouts, resources, network intent, verifier mode and users |
| `instruction.md`, `trajectory.json` (also per step) | INSTRUCTION | Agent-facing text (untrusted) |
| `environment/Dockerfile` and the rest of `environment/` | RUNTIME_IMAGE | Build context of `main` |
| `environment/docker-compose.yaml` (exactly this name) | RUNTIME_TOPOLOGY | Overlay merged over the base `main`; restricted features refused |
| `tests/test.sh` (`test.bat` on Windows), per step too | GRADER | `chmod +x` as root, then executed directly in the verification phase |
| rest of `tests/` | TESTS | Copied to `/tests` only for the verification phase |
| `solution/` | REFERENCE_SOLUTION | Copied to `/solution` only for `reference`; `solve.sh` run as `[agent].user` |
| `steps/<name>/workdir/` and other step files | DATA | Not planned (multi-step is UNSUPPORTED) |
| `boundary.spec.toml` / `boundary/` | SPEC / ORACLE | Boundary's own files (BM-03) |
| anything else | OTHER | Hashed for identity only |

`task.toml` fields:

| Section | Fields and defaults |
| --- | --- |
| `[task]` | `name` (`org/name`), `version`, `description`, `authors`, `keywords`; a legacy top-level `version` is read as `schema_version` |
| `[verifier]` | `timeout_sec` (600), `env`, `user`, `environment_mode` (`shared` default, `separate`), `[verifier.environment]` (implies `separate`), `collect`, `network_mode`, `allowed_hosts` |
| `[agent]` | `timeout_sec` (unset), `user`, `network_mode`, `allowed_hosts` |
| `[environment]` | `build_timeout_sec` (600), `docker_image`, `os` (`linux`, `windows`), `cpus`, `memory_mb`, `storage_mb`, `gpus`, `gpu_types`, `tpu`, `mcp_servers`, `env`, `skills_dir`, `healthcheck`, `workdir`, `network_mode` (`no-network`, `public` default, `allowlist`), `allowed_hosts`; deprecated `allow_internet`, `memory` and `storage` migrate as the baseline does |
| `[solution]`, root keys | `[solution].env`, `source`, `multi_step_reward_strategy` (`mean` default, `final`), `[[steps]]` (`name`, `agent`, `verifier`, `min_reward`, `healthcheck`, `artifacts`), `artifacts` |

Every other key is reported as `task.toml:[table].key` in `known_unknowns`.

Network intent: `no-network` maps to `deny`, `public` to `allow`, and `allowlist` to `allowlist` with the listed hosts. Every phase runs sealed in Boundary; allowlisted hosts are untested scope.

Reward files (`/logs/verifier`): `reward.json` alone if present (no fallback when it is invalid), else `reward.txt` (one `float()`-accepted finite value), else UNKNOWN. `rewards.json` is never read. The verifier's exit code is never used.

v0.1 runtime subset: single-step, `os = "linux"`, shared verifier, built from `environment/Dockerfile` or `environment/docker-compose.yaml`, no GPU or TPU request. Every other variant is described, listed in `known_unknowns`, and refused by every plan with UNSUPPORTED_ENVIRONMENT naming it.

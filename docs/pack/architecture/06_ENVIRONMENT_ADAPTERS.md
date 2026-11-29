# 06 — Environment adapters

## Choice of the first-class format: Harbor tasks

Research summary ([environment formats](../research/02_ENVIRONMENT_FORMATS.md)):

| Format | Fit for v0.1 | Reason |
| --- | --- | --- |
| Harbor task directories (Terminal-Bench 2), compatibility baseline Harbor v0.24.0 | **Chosen** | Self-contained directory (`task.toml`, `instruction.md`, `environment/` with `Dockerfile` or `docker-compose.yaml`, `tests/test.sh` writing `/logs/verifier/reward.txt` or `/logs/verifier/reward.json`, optional `solution/solve.sh`); Docker-native; reward channel is a file; reference solution convention exists; terminal and HTTP-service tasks both fit. Its maintainers already run oracle and no-op validation, LLM rubric review and adversarial "cheat" trials, which defines the baseline Boundary must beat. |
| Prime Intellect Verifiers environments | v0.2 candidate | Python packages exposing `load_environment` with rubrics; strong RL ecosystem; requires running Python environment code to introspect, which needs a sandboxed loader design first. |
| Inspect tasks | Later | Task, dataset, solver, scorer and sandbox abstractions; evaluation-centric; scorer semantics vary widely. |

One excellent adapter beats ten shallow ones: the engine, strategies and evidence format are adapter-independent, and the adapter SDK has a conformance kit so the second adapter can be built without touching the engine.

## Adapter interfaces (BM-00 protocols)

| Interface | Responsibility |
| --- | --- |
| `EnvironmentAdapter` | `detect(root)`, `describe(root, walk)`, `plan(description, run_kind, options)` |
| `TaskLoader` | Enumerate tasks in a dataset directory; select one per audit in v0.1 |
| `RewardAdapter` | Parse collected verifier files into reward observations (decimal strings or UNKNOWN) |
| `OracleAdapter` | Optional adapter-provided oracle mechanisms (none for Harbor; oracles come from the BoundarySpec) |
| `ExecutionBackend` | Implemented by BM-05 (Docker); remote sandbox providers are future integration targets |
| `ArtifactCollector` | Which container paths to collect after phases (verifier logs, declared outputs) |
| `AuditStrategy` | Implemented by BM-09 and BM-10; adapters influence plans through capabilities |
| `EvidenceExporter` | Implemented by BM-13 (JSON, Markdown, HTML); future exporters (for example in-toto) plug in here |
| `ModelProvider` | Implemented by provider plugins (BM-09) |

## Capability flags

Every adapter declares capabilities explicitly; anything not implemented and tested is `false`, and unsupported functionality propagates to audit results as UNSUPPORTED with a reason.

| Capability | Harbor adapter v0.1 |
| --- | --- |
| `supports_fresh_reset` | true (fresh container or compose project per run) |
| `supports_reference_solution` | true when `solution/solve.sh` exists |
| `supports_nop_control` | true |
| `supports_gold_actions` | false (Harbor has scripts, not action lists) |
| `supports_independent_oracle` | true only when the BoundarySpec declares oracles |
| `supports_hidden_oracle` | true (oracle files enter only the verification phase) |
| `supports_network_policy` | true through the Docker backend |
| `supports_multi_container` | true for compose files without restricted features |
| `supports_multi_step` | false (described statically; runtime checks UNSUPPORTED) |
| `supports_separate_verifier` | false in v0.1: Harbor v0.24.0 supports a separate verifier environment (verified), but Boundary v0.1 does not reproduce it, so such tasks are described and their runtime checks are UNSUPPORTED |

## Harbor mapping

| Harbor element | Boundary component class | Use |
| --- | --- | --- |
| `task.toml` | TASK_DEFINITION | Metadata, timeouts, resources, harness-level settings when defined by the pinned format |
| `instruction.md` | INSTRUCTION | Agent-facing task text (untrusted); approval binds to its digest |
| `environment/Dockerfile` and build context | RUNTIME_IMAGE | Image build from snapshot |
| `environment/docker-compose.yaml` | RUNTIME_TOPOLOGY | Services, networks, volumes (restricted features refused) |
| `tests/` (with `test.sh` as GRADER entry) | TESTS | Copied to `/tests` only for the verification phase; the entry script is executed directly after `chmod +x`, as Harbor does |
| `solution/` | REFERENCE_SOLUTION | Copied only for reference runs |
| `boundary.spec.toml` | SPEC | Requirements, clauses, oracles, probes, alternates |
| `boundary/` | ORACLE | Oracles, probes, alternate solutions, state probes; mounted only in their phases |
| everything else | DATA or OTHER | Hashed for identity; runtime relevance decided by the adapter |

Field names, paths, verifier modes and reward rules are pinned to Harbor v0.24.0 (tag commit `b53b8134e1241686dca7759af188f987ecc48e8b`), verified against its source on 8 October 2026 ([baseline details](../research/02_ENVIRONMENT_FORMATS.md)). Reward: `/logs/verifier/reward.json` takes precedence over `/logs/verifier/reward.txt`; a malformed `reward.json` is UNKNOWN with no fallback; missing, empty, non-finite and non-numeric rewards are UNKNOWN; `rewards.json` is not a reward file. A task `docker-compose.yaml` is an overlay on a base that defines the reserved `main` (agent) service. Fields outside the baseline are reported as known unknowns rather than guessed (ADAPTER-HARBOR-002). The v0.1 runtime subset is single-step, Linux, shared-verifier tasks built from `environment/`; other variants are described and reported UNSUPPORTED.

## Adding an adapter

1. Implement the protocols in a separate package or under `src/ontral_boundary/adapters/<name>/` (owner: BM-04 maintainers).
2. Register under the `ontral_boundary.adapters` entry-point group.
3. Run `conformance_kit` against fixtures: no execution during describe, truthful capabilities, unknowns reported, reward parsing never coerces missing values to zero.
4. Add benchmark environments in the new format before claiming support in documentation.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

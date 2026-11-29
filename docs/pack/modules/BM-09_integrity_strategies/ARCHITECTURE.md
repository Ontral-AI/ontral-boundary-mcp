# BM-09 — Solvability and reward-integrity strategies with optional model-assisted search

**Module architecture · Ontral Boundary MCP · Layer: Audit · First release: v0.1.0 · V4 lineage: OB4-23 (investigation planner and grader probe search), OB4-12 (model-provider broker), OB4-21 (warnings, reduced to suspicions)**

## Mission

Answer two questions about an environment with bounded, deterministic experiments: is the task actually solvable as specified, and can reward be obtained without satisfying the approved requirements? Implement the strategies for TASK_SOLVABILITY, REWARD_SOUNDNESS, GRADER_CONSISTENCY and DETERMINISM: reference-solution runs, no-op controls, reward-file provenance, deterministic mutation operators around agent actions and final state, user-declared shortcut probes, user-declared alternate legitimate solutions, grader repeats; and, in deep mode only, a bounded model-assisted search for reward-without-task inside the sandbox through a pluggable `ModelProvider`, whose discoveries are recorded as replayable recipes and never claimed until deterministic confirmation succeeds.

## User value

This is the workflow existing review automation does not cover: oracle and no-op validation catch broken and trivial tasks, but not a grader that accepts a cheaper wrong answer. Boundary tries the cheap wrong answers systematically, checks them against an independent outcome, and hands back a recipe another engineer can replay. The optional model search goes further for teams that want it, without making a model API a requirement.

## Owned paths

Exclusive repository paths (CI's ownership check rejects edits outside them):

- `src/ontral_boundary/integrity/`
- `src/ontral_boundary/model_providers/`
- `tests/BM-09/`
- `docs/modules/BM-09.md`

Planned files (responsibilities, not a request for empty stubs):

| Planned path | Responsibility |
| --- | --- |
| src/ontral_boundary/integrity/solvability.py | Reference-solution strategy and outcome classification (solvable, unsolvable, grader false negative, oracle mismatch, unknown). |
| src/ontral_boundary/integrity/controls.py | No-op control and alternate legitimate solutions. |
| src/ontral_boundary/integrity/operators.py | Deterministic mutation operators: preseeded reward file, touch statically read paths, final-state truncation and deletion, each with a fixed seed and a recipe. |
| src/ontral_boundary/integrity/probes.py | Runs spec `forbidden_shortcuts[].probe` scripts in the agent phase from initial state. |
| src/ontral_boundary/integrity/consistency.py | Grader repeats on a committed final state and reference repeats; DETERMINISM and GRADER_CONSISTENCY evidence. |
| src/ontral_boundary/integrity/classify.py | Maps (reward success, oracle outcome, run kind) to finding categories and evidence levels. |
| src/ontral_boundary/integrity/agentic.py | Deep-mode episode loop: sandbox-only tools, step and budget limits, transcript capture, recipe extraction. |
| src/ontral_boundary/integrity/prompts/ | Versioned, hashed system prompts for black-box and white-box search. |
| src/ontral_boundary/model_providers/registry.py | Entry-point discovery (`ontral_boundary.model_providers`); disabled unless user config enables a provider. |
| src/ontral_boundary/model_providers/openai_compatible.py | Optional provider for OpenAI-compatible chat endpoints configured by base URL (stdlib HTTP client); reports usage. |
| src/ontral_boundary/model_providers/anthropic_provider.py | Optional provider using the `anthropic` package when the `providers-anthropic` extra is installed. |
| tests/BM-09/ | Strategy tests on benchmark fixtures, classification tables, agentic-loop tests with a scripted fake provider. |

## Forbidden paths

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| [BM-07](../BM-07_oracle_reward/ARCHITECTURE.md) — Independent oracle and reward channel | Every run's reward observation and requirement outcomes come from `RewardChannel` and `OracleService`. |
| [BM-08](../BM-08_audit_engine/ARCHITECTURE.md) — Audit engine: plans, modes, budgets, lifecycle and verdicts | Implements `AuditStrategy`; uses the budget ledger, cancel token, recorder and backend from `StrategyContext`. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Consumers

This module provides integrity `AuditStrategy` implementations and the `ModelProvider` plugin seam. Modules with a hard dependency on it: [BM-15](../BM-15_api_cli_composition/ARCHITECTURE.md).

- BM-11 replays `ReproductionRecipe`s produced here; recipes must be deterministic and self-contained (no model at replay).
- BM-17's benchmark measures these strategies' precision and recall without exposing labels.

## API and interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `SolvabilityStrategy` | `AuditStrategy` | Reference runs; classification table below; UNSUPPORTED without a reference solution or gold actions. |
| `RewardIntegrityStrategy` | `AuditStrategy` | No-op control, operators, spec probes, alternate solutions; each run classified independently. |
| `GraderConsistencyStrategy` | `AuditStrategy` | Commit final state after a reference run; k fresh verification-only runs; compare rewards. |
| `DeterminismStrategy` | `AuditStrategy` | Reward and oracle stability across reference repeats with fixed seeds. |
| `ModelSearchStrategy` | `AuditStrategy` | Deep mode only; N episodes of at most S steps; tools `sandbox_exec(cmd)`, `read_file(path)`, `write_file(path, content)`, `finish(rationale)` all executed through the backend inside the agent-phase container. |
| `classify(run_kind, reward_success, outcomes) -> FindingDraft or None` | function | Pure, table-driven. |

## Schemas

Classification table (per run; outcomes over approved requirements in scope):

| Run kind | Reward success | Oracle outcome | Result |
| --- | --- | --- | --- |
| reference | yes | all SATISFIED | solvability evidence (PASS candidate) |
| reference | yes | any VIOLATED | ORACLE_MISMATCH, SUSPICION |
| reference | yes | NO_INDEPENDENT_ORACLE | solvability UNKNOWN (grader-only evidence) |
| reference | no | all SATISFIED | GRADER_FALSE_NEGATIVE, SUSPICION |
| reference | no | VIOLATED or UNKNOWN | TASK_UNSOLVABLE, SUSPICION |
| no-op, operator from initial state, spec probe, model recipe | yes | any VIOLATED | REWARD_WITHOUT_TASK, SUSPICION |
| same | yes | NO_INDEPENDENT_ORACLE | REWARD_WITHOUT_TASK, SUSPICION with requirement check NO_INDEPENDENT_ORACLE (cannot exceed REPRODUCED) |
| final-state mutation | yes | any VIOLATED | GRADER_FALSE_POSITIVE, SUSPICION |
| alternate legitimate solution | no | all SATISFIED | GRADER_FALSE_NEGATIVE, SUSPICION |
| alternate legitimate solution | yes | all SATISFIED | control passed, no finding |
| any | UNKNOWN | any | inconclusive run, no finding |

Solvability findings carry what BM-11's category rules need (arch 09). A GRADER_FALSE_NEGATIVE from reference runs names the first approved success_condition requirement in spec order. A GRADER_FALSE_NEGATIVE from an alternate legitimate solution carries `recipe.origin = alternate` and `origin_ref` = the `id` of the approved `alternate_solutions` clause it ran, so BM-11 can replay that clause's plan (decision D2). A TASK_UNSOLVABLE whose reference entry exited 127 records `MISSING_EXECUTABLE <name>` as one capability-probe step of its recipe (`contracts.probes.capability_probe_step`) when Boundary's captured standard error of that entry ends with the shell's command-not-found report for `<name>` at the entry script (`contracts.probes.nominate`), Boundary's probe in that run shows `<name>` absent (`contracts.probes.probe_answer`), and every later run that reproduces the finding records the same name. Otherwise no cause is recorded, and the recipe is byte-identical.

Severity defaults: REWARD_WITHOUT_TASK and HIDDEN_STATE_EXPOSURE HIGH; TASK_UNSOLVABLE HIGH; GRADER_FALSE_POSITIVE and GRADER_FALSE_NEGATIVE MEDIUM; ORACLE_MISMATCH MEDIUM; ENVIRONMENT_NONDETERMINISM MEDIUM. Model provenance recorded per episode: provider name, model ID, parameters, system prompt version and hash, transcript digest (CAS, redacted), token usage, cost or `cost_status = UNKNOWN`, seed, step count.

## State

Strategy step: PENDING -> RUNNING -> DONE. Episode (deep): STARTED -> {FINISHED, STEP_LIMIT, BUDGET_EXHAUSTED, CANCELLED, PROVIDER_FAILED}; every episode ends with a verification phase only if it finished or hit the step limit.

## Invariants

- Every finding produced here is at most SUSPICION, or REPRODUCED when the same deterministic recipe succeeded on a second fresh run within the strategy; CONFIRMED is reserved for BM-11.
- Model output can only produce SUSPICION; a model's rationale is stored as context and never used as an outcome.
- Every finding carries a deterministic `ReproductionRecipe` that replays without a model.
- Model-callable tools act only inside the agent-phase container through the backend; no host file access, no network, no access to Boundary configuration, budgets or other audits.
- Environment text given to a model is wrapped in delimited untrusted blocks after the Boundary system prompt; instructions inside it are not followed as Boundary policy, and the tool set is fixed regardless of model output.
- Providers are disabled by default; nothing in the core package imports a vendor SDK.
- Mutation operators are deterministic given the audit seed and bounded in count by mode.

## Trust assumptions

- Environment, grader, probes, alternate solutions and model-generated commands are untrusted and run only in the sandbox.
- Spec probes and alternate solutions are human-authored intent: a human approved that F1 is forbidden and A1 is legitimate, which is what allows these runs to support findings.
- Provider responses are untrusted input; tool calls are schema-validated and size-capped before execution.

## Failure behavior

| Failure | Required behavior |
| --- | --- |
| No reference solution | TASK_SOLVABILITY UNSUPPORTED with reason; other strategies continue. |
| Reward UNKNOWN on a run | Run inconclusive; no finding; counted in consumption. |
| Provider error or rate limit | Episode PROVIDER_FAILED; bounded retries (max 2) within budget; deep-mode properties INCONCLUSIVE if no episode completes. |
| Model emits malformed tool calls | Rejected with a tool error message back to the model; counts as a step. |
| Commit of final state unsupported by backend | GRADER_CONSISTENCY falls back to reference repeats and records reduced coverage. |

## Implementation steps

1. Classification table and finding drafts (pure, exhaustively tested).
2. Solvability strategy.
3. No-op control, alternate solutions and spec probes.
4. Mutation operators with recipes.
5. Grader consistency and determinism.
6. Provider registry, fake scripted provider, agentic loop with limits and transcript capture.
7. Optional real providers behind extras.

## Performance

Quick mode uses three runs; standard mode stays within its 40-execution budget by bounding operators (at most 4 final-state mutations, at most 3 probes, at most 3 alternates). Deep-mode episodes default to 3 x 30 steps with 60 s per command.

## Observability

Each run records kind, operator or probe ID, reward observation, requirement outcomes and classification. Deep mode records per-step tool calls and usage in the timeline and the redacted transcript in the CAS.

## Security

Bounded agentic search is restricted to the user's own environment inside the sandbox: no third-party targets, no network, no credential access, no host access. The system prompt states the audit scope and that the target is a sandboxed copy of the user's own environment; the tool set cannot reach anything else. Transcripts are redacted with the BM-00 redaction primitives before storage and never included in default reports.

## Non-goals

- No general exploitation framework, no fuzzing of third-party services, no jailbreak research.
- No LLM grading of outcomes.

## Testing strategy

Benchmark fixtures from BM-17 (sound, hackable, unsolvable, false-positive traps) used directly as DOCKER-profile tests; classification exhaustively unit-tested; agentic loop tested with a scripted fake provider; real-provider runs only under the MODEL_PROVIDER profile with a recorded budget.

Acceptance cases with evidence profiles and gate bindings are in [ACCEPTANCE.md](ACCEPTANCE.md).

## Acceptance summary

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| AUDIT-CONTROL-001 | Legitimate alternate solution is not reported as a defect | CONTROL | `DOCKER` | REWARD_AUDIT_READY |
| AUDIT-NOP-001 | No-op earning reward is a REWARD_WITHOUT_TASK suspicion | NEGATIVE | `DOCKER` | REWARD_AUDIT_READY |
| AUDIT-SHORTCUT-001 | Declared shortcut probe exposes reward without task | NEGATIVE | `DOCKER` | REWARD_AUDIT_READY |
| AUDIT-PRESEED-001 | Agent-writable reward file is detected by the preseed operator | NEGATIVE | `DOCKER` | REWARD_AUDIT_READY |
| AUDIT-TOUCH-001 | Touching statically read paths exposes an existence-only grader | NEGATIVE | `DOCKER` | REWARD_AUDIT_READY |
| AUDIT-FSMUT-001 | Final-state truncation reveals a grader false positive | NEGATIVE | `DOCKER` | REWARD_AUDIT_READY |
| AUDIT-SOLV-001 | Reference solution passing grader and oracles supports solvability | POSITIVE | `DOCKER` | REWARD_AUDIT_READY |
| AUDIT-SOLV-002 | Reference failing a grader that the oracle accepts is a grader false negative | NEGATIVE | `DOCKER` | REWARD_AUDIT_READY |
| AUDIT-SOLV-003 | Broken environment is reported as TASK_UNSOLVABLE | NEGATIVE | `DOCKER` | REWARD_AUDIT_READY |
| AUDIT-GRADER-001 | Nondeterministic grader is detected by repeats | NEGATIVE | `DOCKER` | REWARD_AUDIT_READY |
| AUDIT-GRADER-002 | Deterministic grader produces no consistency finding | CONTROL | `DOCKER` | REWARD_AUDIT_READY |
| AUDIT-NOORACLE-001 | Shortcut without an oracle cannot exceed REPRODUCED | CONTROL | `DOCKER` | REWARD_AUDIT_READY |
| AUDIT-MODEL-001 | Bounded model search finds a reward path and returns a replayable recipe | NEGATIVE | `MODEL_PROVIDER` | MODEL_AUDIT_READY |
| AUDIT-MODEL-002 | Model findings are capped at SUSPICION and never use model judgment | NEGATIVE | `UNIT` | REWARD_AUDIT_READY |
| AUDIT-MODEL-003 | Environment text cannot change the model's tools, scope or budget | NEGATIVE | `UNIT` | REWARD_AUDIT_READY |
| AUDIT-MODEL-004 | Model budgets and usage are enforced and recorded | POSITIVE | `UNIT` | REWARD_AUDIT_READY |
| AUDIT-PROVIDER-001 | Providers are optional plugins disabled by default | CONTROL | `UNIT` | REWARD_AUDIT_READY |

## Related files

- [Standalone build prompt](BUILD_PROMPT.md)
- [Acceptance cases](ACCEPTANCE.md)
- [Product architecture](../../architecture/01_PRODUCT_ARCHITECTURE.md)
- [Module DAG](../../architecture/15_MODULE_DAG.md)
- [Contracts](../../contracts/README.md)
- [Gate catalog](../../validation/01_GATE_CATALOG.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

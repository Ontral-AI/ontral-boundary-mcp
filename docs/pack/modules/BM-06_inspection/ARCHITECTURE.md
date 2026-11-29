# BM-06 — Read-only environment inspection

**Module architecture · Ontral Boundary MCP · Layer: Environment · First release: v0.1.0 · V4 lineage: OB4-06 (inventory), OB4-03 (version identity), OB4-07 (capability model, reduced to static observations)**

## Mission

Answer "what exactly is this environment?" without executing anything and without Docker. Combine the bounded walk (BM-01), the adapter description (BM-04) and identity hashing (BM-02) into an `EnvironmentManifest`: identity and component digests, task source, grader, reward source, reference solution, runtime image and topology, readable and writable paths where detectable, declared network and services, references to external dependencies, a short list of static observations, and an explicit list of known unknowns. Persist it so every later operation refers to `environment_id`.

## User value

This is Workflow A and the first call an agent makes. It replaces an agent skimming files and guessing with a normalized, versioned description that names what Boundary could not determine. It already surfaces cheap, high-signal observations such as "the compose file declares an external volume" or "the Dockerfile copies the tests directory into the image", which tell the engineer where an audit will look first.

## Owned paths

Exclusive repository paths (CI's ownership check rejects edits outside them):

- `src/ontral_boundary/inspection/`
- `tests/BM-06/`
- `docs/modules/BM-06.md`

Planned files (responsibilities, not a request for empty stubs):

| Planned path | Responsibility |
| --- | --- |
| src/ontral_boundary/inspection/service.py | `InspectionService.inspect(path, adapter, options, ctx) -> InspectResult`; orchestrates walk, adapter description, identity and persistence. |
| src/ontral_boundary/inspection/manifest.py | Builds `EnvironmentManifest` records from adapter descriptions and identity. |
| src/ontral_boundary/inspection/dockerfile.py | Bounded line-based Dockerfile reader for FROM, COPY, ADD, USER, VOLUME and EXPOSE (no build, no execution). |
| src/ontral_boundary/inspection/observations.py | Static observation rules producing OBSERVATION-level hints with rule IDs. |
| src/ontral_boundary/inspection/summary.py | Concise text summary for MCP and CLI (bounded length). |
| tests/BM-06/ | Manifest, observation, limits and no-execution tests. |

## Forbidden paths

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| [BM-01](../BM-01_workspace/ARCHITECTURE.md) — Approved roots and safe filesystem | Walks and reads through `SafePath`, `bounded_walk` and bounded readers. |
| [BM-02](../BM-02_store/ARCHITECTURE.md) — Local store, identity and record integrity | Hashes the tree, stores the manifest, uses the stat cache for repeated inspection. |
| [BM-04](../BM-04_adapters/ARCHITECTURE.md) — Adapter SDK and Harbor task adapter | Resolves the adapter and obtains the normalized description and capabilities. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Consumers

This module provides `InspectionService` (EnvironmentManifest, component classes and digests, known unknowns). Modules with a hard dependency on it: [BM-08](../BM-08_audit_engine/ARCHITECTURE.md), [BM-12](../BM-12_boundary_diff/ARCHITECTURE.md), [BM-15](../BM-15_api_cli_composition/ARCHITECTURE.md).

- BM-15's engine adds spec discovery and status (BM-03) to the inspect result; this module reports only whether a `boundary.spec.toml` file exists.
- BM-08 reads manifests (components, capabilities, observations) to plan audits; BM-12 reads component digests for diffs.

## API and interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `InspectionService.inspect(path, adapter="auto", include_files=False, max_items=100, ctx)` | method | Returns `InspectResult` with `environment_id`, subject, components, capabilities, observations, known unknowns, next actions and resource URIs; never touches Docker. |
| `InspectionService.get(environment_id, ctx) -> EnvironmentManifest` | method | Loads a persisted manifest (MAC-verified). |
| `observations.evaluate(description, files) -> list[Observation]` | function | Deterministic rules with IDs (see schemas). |

## Schemas

`EnvironmentManifest` (`schemas/environment_manifest.schema.json`): `schema_version, environment_id, adapter, adapter_version, format_version, task_ids, components {class: {digest, files: count}}, task {instruction_digest, instruction_excerpt (untrusted, max 600 chars)}, grader {entry, reads_paths[] (static extraction, best effort)}, reward_source, reference_solution {present, entry}, runtime {dockerfile, base_images [{ref, pinned_by_digest}], compose {services, networks, volumes}}, paths {declared_writable[], hidden_candidates[]}, network {declared_egress, services[]}, external_dependencies[], observations[], known_unknowns[], capabilities`. Observation rules in v0.1: `OBS-EXTVOL` external volume (hint for CROSS_RUN_STATE), `OBS-HIDDEN-COPY` image or mount includes `tests/`, `solution/` or spec hidden paths (HIDDEN_STATE_EXPOSURE), `OBS-NO-SOLUTION` no reference solution (solvability limited), `OBS-EGRESS-TOPOLOGY` a service is attached to a non-internal network without declared egress (UNDECLARED_NETWORK), `OBS-UNPINNED-BASE` base image not pinned by digest (CONFIG_DRIFT risk to reproducibility), `OBS-REWARD-WRITABLE` reward path lies in a location the agent phase can write (input to BM-09 operators).

## State

Stateless service; manifests are immutable records keyed by `environment_id`.

## Invariants

- Inspection never executes environment code, never invokes Docker and never opens network connections.
- Every inspect result lists known unknowns; an empty list must be justified by the adapter (for example "no compose file, single Dockerfile").
- Observations are OBSERVATION level only; inspection never produces SUSPICION, REPRODUCED or CONFIRMED.
- Untrusted text (instruction excerpts, file names) is length-capped and labeled `untrusted` in structured output.
- The same tree always yields the same manifest bytes.

## Trust assumptions

All environment content is untrusted; the Dockerfile reader is a bounded tokenizer, not an interpreter (no variable expansion beyond literal `ARG` defaults, which are marked as unresolved when dynamic).

## Failure behavior

| Failure | Required behavior |
| --- | --- |
| Path outside scope | SCOPE_VIOLATION (from BM-01). |
| No adapter matches | UNSUPPORTED_ENVIRONMENT with what was looked for. |
| Limits exceeded | INPUT_TOO_LARGE with the limit name. |
| Dockerfile uses dynamic constructs (`ARG`-dependent `FROM`) | Base image recorded as unresolved; a known unknown is added. |

## Implementation steps

1. Service skeleton composing walk, adapter and identity; persistence.
2. Manifest builder and schema validation of output.
3. Dockerfile reader.
4. Observation rules with fixtures per rule.
5. Summary text with size bounds; next actions (`boundary_spec_validate` or `boundary_spec_draft`, then `boundary_audit` quick).

## Performance

Typical tasks inspect in well under a few seconds; repeat inspection of an unchanged tree uses the stat cache. Output is bounded: at most `max_items` file entries when `include_files` is set, and summaries under 2,000 characters.

## Observability

Log `inspect.done` with environment ID, adapter, file count, bytes hashed, cache hit ratio and duration.

## Security

Prompt-injection resistance: instruction text is returned only as a short, labeled excerpt and never interpreted. Path and credential protections come from BM-01.

## Non-goals

- No dependency CVE scanning, secret scanning or static analysis of application code.
- No guessing of task semantics beyond what the adapter states.

## Testing strategy

Fixtures for each observation rule and for clean environments (controls); a test asserting no subprocess or socket use during inspection; golden manifests.

Acceptance cases with evidence profiles and gate bindings are in [ACCEPTANCE.md](ACCEPTANCE.md).

## Acceptance summary

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| MCP-TOOL-INSPECT-001 | Inspect returns a complete manifest without Docker | POSITIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| MCP-TOOL-INSPECT-002 | Inspect is idempotent and content-addressed | POSITIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| INSPECT-OBS-001 | External volume and hidden-path exposure are observed statically | POSITIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| INSPECT-OBS-002 | Clean environment yields no spurious observations | CONTROL | `FIXTURE` | REFERENCE_ADAPTER_READY |
| INSPECT-LEVEL-001 | Inspection never produces findings above OBSERVATION | NEGATIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| INSPECT-UNTRUSTED-001 | Instruction text is excerpted and labeled untrusted | NEGATIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| INSPECT-DOCKERFILE-001 | Dockerfile reader handles dynamic and hostile content safely | NEGATIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| INSPECT-UNPINNED-001 | Unpinned base images are reported as a reproducibility limit | POSITIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |
| INSPECT-NOSPEC-001 | Missing spec yields next actions toward drafting, not auditing claims | CONTROL | `FIXTURE` | REFERENCE_ADAPTER_READY |
| INSPECT-SIZE-001 | Results stay small for large environments | POSITIVE | `FIXTURE` | REFERENCE_ADAPTER_READY |

## Related files

- [Standalone build prompt](BUILD_PROMPT.md)
- [Acceptance cases](ACCEPTANCE.md)
- [Product architecture](../../architecture/01_PRODUCT_ARCHITECTURE.md)
- [Module DAG](../../architecture/15_MODULE_DAG.md)
- [Contracts](../../contracts/README.md)
- [Gate catalog](../../validation/01_GATE_CATALOG.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

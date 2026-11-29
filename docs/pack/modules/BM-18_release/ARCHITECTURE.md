# BM-18 — Release, documentation, client compatibility and registry metadata

**Module architecture · Ontral Boundary MCP · Layer: Release · First release: v0.1.0 · V4 lineage: OB4-39 (release readiness and claim register), OB4-38 (operations, reduced to packaging and CI)**

## Mission

Make v0.1.0 a release an RL engineer would install and recommend: a PyPI package runnable with `uvx ontral-boundary-mcp`, a README that shows value in five minutes with a measured demo transcript, docs whose every command exists, a security policy and threat model, contributor guidance, release automation with semantic versioning and a changelog, compatibility results from real MCP hosts recorded honestly, tool-selection evaluations, and MCP Registry metadata (`server.json` and the PyPI ownership marker) ready for a human to publish. Also define and run the post-release reality test and external-producer validation as external evidence, never inferred from tests.

## User value

First impressions decide adoption of developer tools. This module turns working code into something installable in one command, configurable in one line in Claude Code, understandable from one demo, and trustworthy because its documentation does not claim integrations nobody tested.

## Owned paths

Exclusive repository paths (CI's ownership check rejects edits outside them):

- `README.md`
- `SECURITY.md`
- `CONTRIBUTING.md`
- `CHANGELOG.md`
- `CODE_OF_CONDUCT.md`
- `LICENSE`
- `NOTICE`
- `server.json`
- `.github/workflows/release.yml`
- `.github/ISSUE_TEMPLATE/`
- `docs/QUICKSTART.md`
- `docs/MCP_SETUP.md`
- `docs/ARCHITECTURE.md`
- `docs/THREAT_MODEL.md`
- `docs/CLIENT_COMPATIBILITY.md`
- `tests/compat/`
- `tests/BM-18/`
- `docs/modules/BM-18.md`

Planned files (responsibilities, not a request for empty stubs):

| Planned path | Responsibility |
| --- | --- |
| README.md | Value in five minutes: what it does, the demo transcript, install, one-line host config, CLI-only use, honest limits, `<!-- mcp-name: io.github.ontral/boundary-mcp -->`. |
| docs/QUICKSTART.md | Install, `boundary doctor`, first inspect and audit, approving a spec, reading evidence. |
| docs/MCP_SETUP.md | Claude Code (`claude mcp add`), generic stdio hosts (JSON config), Streamable HTTP (after REMOTE_MODE_READY only), CLI-only workflows. |
| docs/ARCHITECTURE.md | Contributor-level architecture with the module map and engine/interface split. |
| docs/THREAT_MODEL.md | Threats, mitigations and residual risks for local and remote modes. |
| docs/CLIENT_COMPATIBILITY.md | Tested host results only, with versions, dates and evidence links. |
| SECURITY.md | Vulnerability reporting, supported versions, scope (what is and is not a Boundary vulnerability). |
| CONTRIBUTING.md | Dev setup with uv, tests by evidence profile, ownership map, adapter contributions, DCO or CLA decision. |
| CHANGELOG.md | Keep-a-Changelog format; tool-surface changes called out. |
| LICENSE | Apache-2.0 text (recommended in the pack; final choice is the maintainers'). |
| NOTICE | Attribution notices required by Apache-2.0. |
| server.json | MCP Registry metadata (schema 2025-12-11): name, title, description, version, repository, PyPI package with stdio transport and `uvx` runtime hint. |
| .github/workflows/release.yml | Tag-triggered build, test, provenance attestation of the wheel, PyPI trusted publishing (manual approval gate), GitHub release notes; a pre-publish step that records the `mcp` version resolved in `uv.lock` and blocks publication while any published SDK advisory's affected range contains it without a recorded assessment. |
| .github/ISSUE_TEMPLATE/ | Bug, adapter request, false-positive report (with witness attachment guidance). |
| tests/compat/ | Host compatibility scripts and recorded results; tool-selection scenarios. |
| tests/BM-18/ | Docs-command tests, packaging tests, registry metadata tests, tool-surface freeze test. |

## Forbidden paths

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| [BM-14](../BM-14_mcp_server/ARCHITECTURE.md) — MCP server: tools, resources, prompts, approval and fallback lifecycle | Server behavior documented and exercised by compatibility tests. |
| [BM-15](../BM-15_api_cli_composition/ARCHITECTURE.md) — Engine composition root, Python API and CLI | CLI commands and entry points documented exactly; README demo produced from a real run. |
| [BM-17](../BM-17_reservation_lab_benchmark/ARCHITECTURE.md) — Reservation Lab demo and environment-integrity benchmark | Demo and benchmark referenced in README and CI. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Consumers

This module provides release packaging, user documentation, client-compatibility tests and registry metadata. No module declares a hard dependency on it; it is consumed by users, hosts or the release process.

- Publishing to PyPI and the MCP Registry are human release actions after OSS_BETA_READY and REGISTRY_READY; this module prepares and validates, it does not publish.

## API and interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `uvx ontral-boundary-mcp` | install path | Starts the stdio server from PyPI with no other setup; `inspect` works without Docker. |
| `claude mcp add boundary -- uvx ontral-boundary-mcp` | host config | Documented only after COMPAT-CLAUDE-001 passes. |
| `server.json` | registry metadata | `name = "io.github.ontral/boundary-mcp"` (namespace must match the GitHub organization that publishes it), `packages[0] = {registryType: "pypi", identifier: "ontral-boundary-mcp", version, transport: {type: "stdio"}, runtimeHint: "uvx"}`. |
| `tests/BM-18/test_docs_commands.py` | test | Extracts every `boundary ...` invocation from docs and runs `--help` for its subcommand. |

## Schemas

Versioning: semantic versioning; 0.x minors may add tools but never rename or remove one; tool input fields are added only as optional; output fields are added only. The tool surface is frozen in `tests/BM-18/tool_surface.json` per release and compared in CI. Dependency pinning: library lower bounds and major caps in `pyproject.toml` (`mcp>=2.3,<3`), committed `uv.lock` for CI, a weekly job testing the latest compatible resolution. Three things are kept distinct: the declared constraint (`mcp>=2.3,<3`, what downstream installs may resolve), the resolved lock (the exact `mcp` version in `uv.lock` that CI and the release test), and the security baseline (that resolved version assessed against every published advisory of the MCP Python SDK before each release, recorded in the release notes). An advisory blocks a release only when the resolved version is inside its affected range for a feature the release enables; v0.1 enables the stdio server only, so advisories limited to HTTP servers, HTTP or OAuth clients are recorded as not applicable rather than skipped. Coverage thresholds: core packages (contracts, workspace, store, spec, audit, oracle, confirmation, diff, evidence, mcp_server) 85% line coverage in UNIT+FIXTURE jobs; execution and conformance 70% in the DOCKER job; thresholds never lowered without a changelog entry. Client compatibility table columns: host, host version, transport, protocol revision negotiated, tools, structured results, resources, prompts, elicitation approval, Tasks, tested on (date), evidence.

## State

Release: CANDIDATE -> OSS_BETA_READY (gates green) -> PUBLISHED (human action) -> REGISTRY_LISTED (human action). External validation: PLANNED -> RUNNING -> REPORTED (with evidence) for the reality test and the producer validation.

## Invariants

- No document states that a host, integration or transport works unless a compatibility test with recorded evidence exists for that version; untested rows say NOT TESTED.
- Every command in README and docs exists and its help text matches the CLI reference.
- The README demo transcript is captured from a real run on a stated date and version; numbers in it are measured.
- `server.json` name, version and package identifier match `pyproject.toml`; the README contains the `mcp-name` marker for PyPI ownership verification.
- External gates (REALITY_TEST_VALIDATED, EXTERNAL_PRODUCER_VALIDATED) are never marked satisfied by implementation tests or by the maintainers' own runs.
- Documentation never describes Boundary as making environments safe.
- Every release records the resolved `mcp` version and its advisory assessment; remote mode is never documented or enabled in a release unless REMOTE_MODE_READY holds for that resolved version, and v0.1 (stdio only) does not depend on any remote-mode requirement.

## Trust assumptions

- Host behavior changes without notice; compatibility results carry versions and dates and are re-run before each release.
- Registry publication trusts GitHub namespace authentication; the namespace must be controlled by the maintainers.

## Failure behavior

| Failure | Required behavior |
| --- | --- |
| A host test fails or cannot run | Row stays NOT TESTED or FAILED with notes; release proceeds only if MCP_CLIENT_COMPAT_READY's direct cases pass for at least the hosts it names. |
| Docs reference a missing command | CI fails. |
| server.json invalid against the pinned registry schema | REGISTRY_READY not granted; package release may still proceed. |

## Implementation steps

1. Packaging and `uvx` smoke test from a built wheel in a clean environment.
2. README, QUICKSTART and MCP_SETUP with the docs-command test.
3. SECURITY, THREAT_MODEL, CONTRIBUTING, CHANGELOG, license files.
4. Release workflow with manual approval and provenance.
5. Host compatibility runs and the tool-selection evaluation; CLIENT_COMPATIBILITY.md from recorded results.
6. server.json and registry checks.
7. Reality-test and producer-validation protocols executed after release by people outside the build team.

## Performance

The release job measures and records install time from PyPI, server startup time and the demo's wall time; README quotes only these measured values with their date.

## Observability

Release notes list gates satisfied with links to CI runs and evidence files.

## Security

Release workflow uses trusted publishing without long-lived tokens, a manual approval step, pinned actions by commit SHA, and build provenance attestation. SECURITY.md defines scope: vulnerabilities in Boundary (sandbox misuse, scope escape, evidence forgery) versus defects Boundary finds in environments (which are not Boundary vulnerabilities).

## Non-goals

- No marketing site, no hosted service, no telemetry.
- No publication during development; no registry entry before REGISTRY_READY.

## Testing strategy

Docs-command tests, packaging smoke tests, registry metadata tests and tool-surface freeze tests in CI; MCP_HOST tests run manually or on self-hosted runners with recorded transcripts; EXTERNAL cases are run and adjudicated by people outside the build team.

Acceptance cases with evidence profiles and gate bindings are in [ACCEPTANCE.md](ACCEPTANCE.md).

## Acceptance summary

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| REL-PKG-001 | uvx ontral-boundary-mcp starts the server from a built wheel | POSITIVE | `FIXTURE` | OSS_BETA_READY |
| REL-MINIMAL-001 | Minimal install has no heavyweight requirements | NEGATIVE | `FIXTURE` | OSS_BETA_READY |
| REL-DOCS-001 | Every documented command exists | NEGATIVE | `FIXTURE` | OSS_BETA_READY |
| REL-DOCS-002 | Documentation claims only tested integrations | NEGATIVE | `FIXTURE` | OSS_BETA_READY |
| REL-REGISTRY-001 | Registry metadata is valid and consistent | POSITIVE | `FIXTURE` | REGISTRY_READY |
| REL-SURFACE-001 | Tool surface changes are additive only within 0.x | NEGATIVE | `FIXTURE` | OSS_BETA_READY |
| REL-CI-001 | CI enforces the quality bar | POSITIVE | `FIXTURE` | OSS_BETA_READY |
| REL-SECURITY-001 | Security policy and threat model are complete and tested | POSITIVE | `FIXTURE` | OSS_BETA_READY |
| REL-DEMO-001 | README demo transcript is reproduced on a clean machine | POSITIVE | `DOCKER` | OSS_BETA_READY |
| COMPAT-CLAUDE-001 | Claude Code drives the full workflow over stdio | POSITIVE | `MCP_HOST` | MCP_CLIENT_COMPAT_READY |
| COMPAT-HOST2-001 | A second MCP host completes the workflow over stdio | POSITIVE | `MCP_HOST` | MCP_CLIENT_COMPAT_READY |
| COMPAT-INSPECTOR-001 | Reference client exercises tools, resources and prompts | POSITIVE | `MCP_HOST` | MCP_CLIENT_COMPAT_READY |
| TOOLSEL-001 | Hosts choose the right tool for common requests | POSITIVE | `MCP_HOST` | MCP_CLIENT_COMPAT_READY |
| REALITY-001 | Thirty-day reality test on unseen public environments against a frozen baseline | POSITIVE | `EXTERNAL` | REALITY_TEST_VALIDATED |
| PRODUCER-001 | An external environment producer runs Boundary MCP on unseen tasks | POSITIVE | `EXTERNAL` | EXTERNAL_PRODUCER_VALIDATED |

## Related files

- [Standalone build prompt](BUILD_PROMPT.md)
- [Acceptance cases](ACCEPTANCE.md)
- [Product architecture](../../architecture/01_PRODUCT_ARCHITECTURE.md)
- [Module DAG](../../architecture/15_MODULE_DAG.md)
- [Contracts](../../contracts/README.md)
- [Gate catalog](../../validation/01_GATE_CATALOG.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

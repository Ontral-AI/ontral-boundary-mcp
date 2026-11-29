# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

**Versioning rule for 1.x.** The public surface frozen in `tests/BM-18/tool_surface.json` (12 tools with their inputs and outputs, the `boundary://` resource templates and resources, and the 4 prompts) changes only additively within 1.x. A minor release may add tools, optional inputs, output fields, resources and prompts. Renaming or removing a tool, a resource template, a prompt, an input or an output field, or making an optional input required, needs 2.0. REL-SURFACE-001 enforces this in CI. Schema IDs (`boundary.evidence.v1`, `boundary.deep_consent.v1`, `boundary.suite.v0`) are versioned separately from the product version. Experimental features (deep mode) are outside this promise. Every tool-surface change is listed under its own heading below.

## [Unreleased]

These are repository, CI and documentation changes after 1.0.0. The published 1.0.0 package is unchanged, and the tool surface is unchanged.

### Changed

- **`release.yml` (`measure` job):** the post-publication install from PyPI now exempts only `ontral-boundary-mcp` from the project's `exclude-newer` cooldown. That cooldown had hidden the just-published release, and the 1.0.0 run's `measure` job failed this way. Every dependency keeps the cooldown.
- **`tests/BM-18/registry/`:** the official 2025-12-11 `server.json` schema is pinned, with its SHA-256 in `PINNED.txt`, so REL-REGISTRY-001 validates against it in CI instead of reporting NOT_RUN. Attribution is in `NOTICE`.
- **README and docs:**
  - **README:** rewritten for the published release, with a wordmark and an architecture diagram as light and dark SVGs in `docs/assets/`; a quickstart for Claude Code and the CLI; the Reservation Lab demonstration with its hosted acceptance evidence; the evidence model; the release qualification; and compatibility and scope.
  - **QUICKSTART:** how package users get the example environments.
  - **MCP_SETUP and CLIENT_COMPATIBILITY:** hosted remote server acceptance is kept apart from client compatibility, which is NOT TESTED.
  - **`DISTRIBUTION_PROVENANCE.md`:** separates the published 1.0.0 artifacts from later repository maintenance.

## [1.0.0] - 2026-11-29

**Release record (added after publication).**

**Published 2026-11-29:**
- on [PyPI](https://pypi.org/project/ontral-boundary-mcp/1.0.0/);
- as the [GitHub release v1.0.0](https://github.com/Ontral-AI/ontral-boundary-mcp/releases/tag/v1.0.0), with build-provenance attestations (wheel SHA-256 `e4415fb61ab06090e4870be4626380e78735b7dd87d77e34b7534c86226b763c`, sdist `f10114ab537a5f60203b2560333206e5e0bf6110d9db322d64afbf486fa6ca2d`);
- in the MCP Registry as `io.github.Ontral-AI/boundary-mcp`.

**Recorded on the release commit `321dff9` after the entry below was written:**
- **REL-CI-001 and REL-DEMO-001:** public CI [run 46217773014](https://github.com/Ontral-AI/ontral-boundary-mcp/actions/runs/46217773014) is green. All 14 required checks pass, and the release judge is ELIGIBLE with 68 of 68 required Docker cases.
- **REMOTE_MODE_READY:** the hosted `remote-http` job is green on the release commit. This covers the server side only; no client result is recorded (see `docs/MCP_SETUP.md`).
- **REGISTRY_READY:** the registry entry is active. REL-REGISTRY-001 passes 7 of 7 against the pinned schema, in hosted CI from `80dcd3f` ([run 46238568734](https://github.com/Ontral-AI/ontral-boundary-mcp/actions/runs/46238568734)).
- **Known release-automation defect:**
  - the release run's post-publication `measure` job failed because of the cooldown;
  - a clean install from PyPI and MCP initialization succeeded separately;
  - the job is fixed for later releases (see Unreleased).

The rest of this entry is the release-candidate text as written, and its gate table is the candidate's state.

First stable release line. This entry is the release notes: the gates and evidence it lists are the state of the candidate branch, not a publication. Publishing to PyPI and the MCP Registry is a human release action (see `.github/workflows/release.yml`).

### Added

- `ontral-boundary-mcp`: a stdio MCP server (protocol revision 2026-07-28, MCP Python SDK `mcp>=2.3,<3`).
- `boundary` CLI with `inspect`, `spec draft|validate|approve`, `audit`, `status`, `cancel`, `confirm`, `diff`, `evidence build|show|verify`, `witness show|replay`, `doctor`, `mcp serve`, `benchmark run` and `gc`; a Python API over the same engine.
- Harbor task-directory adapter; static inspection without Docker; BoundarySpec drafting, validation and human-only approval (terminal or host form elicitation).
- Audits in quick, standard and (experimental) deep modes: reward-versus-outcome checks against independent oracles, no-op, reward-file, mutation and declared-shortcut probes, runtime conformance checks with Boundary-owned markers, fresh-state confirmation with controls, BoundaryWitness files, BoundaryDiff, and Boundary Evidence Format v1 packets (JSON, Markdown, HTML, optional signatures).
- Optional remote mode (Streamable HTTP with OAuth 2.1 resource-server enforcement). Its flag is hidden from `--help`, and the documentation marks it NOT TESTED until REMOTE_MODE_READY holds on the release commit.
- Reservation Lab example (deliberately defective v18 and repaired v19) and the integrity benchmark.

### Tool surface (frozen at 1.0.0)

- Tools: `boundary_inspect`, `boundary_spec_draft`, `boundary_spec_validate`, `boundary_spec_approve`, `boundary_audit`, `boundary_status`, `boundary_cancel`, `boundary_confirm`, `boundary_diff`, `boundary_evidence`, `boundary_verify`, `boundary_get`.
- Resource templates: `boundary://environment/{environment_id}`, `boundary://spec/{spec_id}`, `boundary://audit/{audit_id}`, `boundary://audit/{audit_id}/findings{?cursor}`, `boundary://audit/{audit_id}/timeline{?cursor}`, `boundary://finding/{finding_id}`, `boundary://witness/{witness_id}`, `boundary://witness/{witness_id}/markdown`, `boundary://evidence/{packet_id}`, `boundary://evidence/{packet_id}/report`, `boundary://diff/{diff_id}`, `boundary://guide/{topic}`; guide resources `audit-modes`, `evidence-levels`, `finding-taxonomy`, `safe-claims`, `spec-format`.
- Prompts: `audit_environment`, `review_boundary_findings`, `prepare_environment_fix`, `review_change_before_reaudit`.

### Experimental

- Deep mode (model-assisted reward-path search) is disabled by default. It needs a configured provider, an explicit request and a recorded consent. MODEL_AUDIT_READY is not satisfied (AUDIT-MODEL-001 has not run with a real provider).

### Release gates and evidence

Gates follow `docs/pack/validation/gate_catalog.json`; a gate holds only when every direct case passes under its declared profile on the release commit. The release judge is `python tools/check_docker_evidence.py --release` with the checklist in `docs/modules/BM-00.md`; release.yml runs it before publishing.

| Gate | State on the candidate | Evidence |
| --- | --- | --- |
| OSS_BETA_READY | Not yet satisfied: REL-CI-001 needs a green hosted CI run on the release commit and REL-DEMO-001 the hosted docker job | `docs/modules/BM-18.md` |
| MCP_CLIENT_COMPAT_READY | Direct cases recorded: COMPAT-CLAUDE-001, COMPAT-INSPECTOR-001 and TOOLSEL-001 (28/30, isolated Claude Code) PASS; COMPAT-HOST2-001 (Codex CLI) met on its degraded-behaviour clause (degraded, not full workflow compatibility) | `tests/compat/results/` |
| REMOTE_MODE_READY | Not satisfied until REMOTE-E2E-001 passes in the hosted `remote-http` job on the release commit | `.github/workflows/ci.yml` job `remote-http` |
| REGISTRY_READY | Prepared: `server.json` is consistent with the package; validation against the pinned registry schema is NOT_RUN until the schema copy is committed | `tests/BM-18/test_registry.py` |
| MODEL_AUDIT_READY, REALITY_TEST_VALIDATED, EXTERNAL_PRODUCER_VALIDATED | Not satisfied; external or optional | `docs/modules/BM-18.md` |

Measured on 2026-11-28 (Windows 11, Docker Desktop 29.6.1, Python 3.12, built wheel in a clean virtual environment): clean install of the wheel with its locked dependencies 2.8 s (network install from the package index), stdio server startup and tool discovery 2.0 s, `boundary inspect` on Reservation Lab 1.4 s, standard audit of Reservation Lab 110 s.

### Security baseline for 1.0.0

Declared constraint `mcp>=2.3,<3`; resolved lock: mcp 2.3.0 (`uv.lock`). Remote mode ships, so the HTTP-server, bearer-token, session/principal and DNS-rebinding advisories are assessed, never marked N/A. The assessment covers all 11 advisories in the GitHub advisory database for the PyPI package `mcp` (export of 2026-11-28), plus GHSA-fmmv-w9g8-j3gc, which the build pack names. Every first patched version is at or below 2.2.0, so the locked 2.3.0 is outside every affected range. The machine-readable assessment is `tests/BM-18/sdk_advisories.json`; the release workflow re-checks it against the live advisory list before publishing.

| Advisory | Severity | Affected (patched) | Feature | In Boundary 1.0.0 | mcp 2.3.0 in range | Assessment |
| --- | --- | --- | --- | --- | --- | --- |
| GHSA-qx49-fqc8-xw99 | high | >= 2.0.0a1, < 2.2.0 (patched 2.2.0); >= 1.9.1, < 1.30.0 (patched 1.30.0) | oauth client | no | no | Boundary never acts as an OAuth client: remote mode is an OAuth 2.1 resource server that only validates bearer tokens it receives, and it never sends credentials to an authorization server. Cases: -. |
| GHSA-w4fh-qvv9-3v23 | medium | >= 2.0.0, < 2.2.0 (patched 2.2.0); >= 1.10.0, < 1.30.0 (patched 1.30.0) | server bearer auth | yes | no | Remote mode validates bearer tokens. The fix is opt-in in 2.x (AuthSettings.validate_token_resource); BM-16 sets it to True and refuses to start otherwise (src/ontral_boundary/remote/plugin.py), and its verifier checks the audience unconditionally. Cases: REMOTE-AUD-001. |
| GHSA-5h93-6whr-6q8j | medium | >= 2.0.0, < 2.2.0 (patched 2.2.0); >= 1.8.0, < 1.30.0 (patched 1.30.0) | http client transport | no | no | Boundary is not an HTTP MCP client; the SDK client is used only in tests and compatibility drivers against Boundary's own server. Cases: -. |
| GHSA-rwrf-2pqf-9j8j | medium | >= 2.0.0, < 2.2.0 (patched 2.2.0); >= 1.10.0, < 1.30.0 (patched 1.30.0) | client output schema ref resolution | no | no | Boundary is not an MCP client in production; test clients validate only Boundary's own frozen schemas, which carry no remote $ref. Cases: -. |
| GHSA-84m7-p3x7-pcfv | medium | >= 1.8.0, < 1.30.0 (patched 1.30.0); >= 2.0.0, < 2.2.0 (patched 2.2.0) | streamable http server | yes | no | Remote mode serves Streamable HTTP statelessly (explicit handles, no server-side MCP sessions) and enforces per-principal quotas. Cases: MCP-STATELESS-HTTP-001, REMOTE-QUOTA-001. |
| GHSA-vj7q-gjh5-988w | high | < 1.28.1 (patched 1.28.1) | websocket server | no | no | Boundary has no WebSocket transport; remote mode is Streamable HTTP only. The advisory also affects only 1.x. Cases: -. |
| GHSA-jpw9-pfvf-9f58 | high | <= 1.27.1 (patched 1.27.2) | http session principal | yes | no | Every remote request is authenticated with an audience-bound token, and every handle is bound to the principal that created it, so one principal cannot use another's objects. The advisory affects only 1.x. Cases: REMOTE-HANDLE-001, REMOTE-AUD-001. |
| GHSA-hvrp-rf83-w775 | high | >= 1.23.0, <= 1.27.1 (patched 1.27.2) | tasks handlers | no | no | Boundary does not offer the Tasks extension (experimental task handlers); long operations are audits polled by ID, and cancel is per principal. The advisory affects only 1.x. Cases: REMOTE-CANCEL-001, REMOTE-HANDLE-001. |
| GHSA-9h52-p55h-vw2f | high | < 1.23.0 (patched 1.23.0) | streamable http server | yes | no | Affects only versions before 1.23.0. Independently, every remote request needs an audience-bound bearer token, so a page reaching the port through DNS rebinding gets no access without a token; non-loopback binds require TLS. Cases: REMOTE-AUD-001, REMOTE-TLS-001. |
| GHSA-3qhf-m339-9g5v | high | < 1.9.4 (patched 1.9.4) | fastmcp server | no | no | Affects only versions before 1.9.4 (1.x FastMCP). Tool inputs are validated against Boundary's frozen schemas with additionalProperties false, and tool errors are returned as structured results. Cases: MCP-ERROR-001. |
| GHSA-j975-95f5-7wqh | high | < 1.10.0 (patched 1.10.0) | streamable http server | yes | no | Affects only versions before 1.10.0. Remote mode's request handling is covered by the stateless HTTP case. Cases: MCP-STATELESS-HTTP-001. |
| GHSA-fmmv-w9g8-j3gc | high | before 1.29.1; 2.0.0-2.0.1 (patched 1.29.1, 2.1.0) | streamable http server | yes | no | Remote mode also enforces its own per-principal request quotas. Cases: REMOTE-QUOTA-001. |

### Coverage thresholds

85% line coverage for core packages in the UNIT and FIXTURE jobs (`fail_under` in `pyproject.toml`), unchanged.

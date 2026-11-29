# 02 — Language and SDK decision

## Decision

**Python 3.11+, one package (`ontral-boundary-mcp`, import `ontral_boundary`), built on the official MCP Python SDK 2.x pinned as `mcp>=2.3,<3`, targeting MCP revision 2026-07-28 while serving earlier-revision clients through the SDK's compatibility path.** No TypeScript component in v0.1.

The prior in the task prompt was Python. It was tested against the alternatives below rather than accepted.

## Criteria and evidence

| Criterion | Python | TypeScript | Hybrid (TS server, Python engine) |
| --- | --- | --- | --- |
| MCP SDK maturity for 2026-07-28 | `mcp` 2.3.0 on PyPI speaks 2026-07-28 and serves 2025-era clients from one `MCPServer`; Tasks extension not yet implemented | `@modelcontextprotocol/server` 2.3.1 is the stable v2 line; Tasks available via `@modelcontextprotocol/ext-tasks` | Best protocol coverage, two runtimes |
| RL and evaluation ecosystem | Harbor, Verifiers, Inspect, training stacks and most environment authors use Python | Rare in RL environment tooling | Engine stays in Python |
| Sandbox control | Subprocess control of the Docker CLI is straightforward; same in both | Same | Same |
| Packaging for the target user | `uvx ontral-boundary-mcp` runs from PyPI with one command; the MCP Registry supports PyPI packages with a `uvx` runtime hint | `npx` equally simple, but users must have Node and the engine would be in TS | Two install surfaces, worst for adoption |
| Async and long-running work | `anyio` (used by the SDK) plus worker threads for blocking Docker calls; adequate for bounded concurrency | Native async; also adequate | Inter-process protocol between halves |
| Schema ergonomics | Pydantic v2 models generate JSON Schema 2020-12 and validate inputs; the SDK already depends on pydantic | Zod v4 or Standard Schema; also good | Two schema systems to keep in sync |
| Contributor adoption | Target contributors write Python daily | Smaller overlap with RL engineers | Highest barrier |

The one place TypeScript is ahead is Tasks support. That does not decide the language because no host we could find documents Tasks support yet ([baseline §5](../research/01_MCP_2026_TECHNICAL_BASELINE.md)) and Boundary's fallback lifecycle does not need it. If Tasks becomes important before the Python SDK implements it, the v0.2 plan is to wait for or contribute to the Python implementation, not to split the codebase.

## Pinned versions

| Component | Pin | Verified on |
| --- | --- | --- |
| MCP protocol revision | 2026-07-28 (plus earlier revisions served by the SDK) | Specification changelog, October 2026 |
| Python MCP SDK | `mcp>=2.3,<3` (2.3.0 latest on PyPI when checked; `mcp-types==2.3.0` comes with it) | PyPI metadata |
| Python | `requires-python = ">=3.11"` (stdlib `tomllib`, `ExceptionGroup`, typing features); CI on 3.11, 3.12, 3.13 | — |
| TypeScript SDK (reference only, not used) | `@modelcontextprotocol/server` 2.3.1, Node >= 20 | npm registry metadata |
| Docker | Docker Engine with Compose v2 plugin; minimum versions recorded by `boundary doctor` and in receipts, not assumed | Checked at runtime |

The SDK pin allows minor and patch updates inside major version 2. `uv.lock` pins the exact resolution for CI; a weekly CI job tests the latest compatible resolution so drift is visible before users hit it ([release quality bar](../release/GITHUB_QUALITY_BAR.md)).

## SDK security baseline (verified 8 October 2026)

| Term | Meaning for Boundary | Current value |
| --- | --- | --- |
| Declared constraint | What downstream installs may resolve (`pyproject.toml`) | `mcp>=2.3,<3`, unchanged |
| Resolved lock | The exact version CI and releases test (`uv.lock`) | Chosen at BM-00 implementation; `mcp` 2.3.0 (uploaded to PyPI 2 October 2026) was the newest release when checked |
| Security baseline | The resolved version assessed against every published SDK advisory before each release | 2.3.0 assessed below |

All twelve advisories published for the Python SDK ([advisory list](https://github.com/modelcontextprotocol/python-sdk/security/advisories)) have affected ranges that end below 2.2.0 or apply only to 1.x, so the declared range `>=2.3,<3` contains no affected version and the constraint stays as it is. The ones closest to Boundary:

| Advisory | Published | Severity | Affected | Patched | Feature | Active in v0.1 |
| --- | --- | --- | --- | --- | --- | --- |
| [GHSA-w4fh-qvv9-3v23](https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-w4fh-qvv9-3v23) | 2026-10-05 | Moderate (6.8) | 1.10.0-1.29.1, 2.0.0-2.1.1 | 1.30.0, 2.2.0 | Server bearer-token auth accepting tokens for another resource | No (stdio only); BM-16 requirements below |
| [GHSA-84m7-p3x7-pcfv](https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-84m7-p3x7-pcfv) | 2026-09-30 | High (7.5) | 1.8.0-1.29.1, 2.0.0-2.1.1 | 1.30.0, 2.2.0 | Streamable HTTP server session retention | No |
| [GHSA-fmmv-w9g8-j3gc](https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-fmmv-w9g8-j3gc) | 2026-09-30 | High (7.5) | before 1.29.1, 2.0.0-2.0.1 | 1.29.1, 2.1.0 | HTTP server request-body size | No |
| [GHSA-5h93-6whr-6q8j](https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-5h93-6whr-6q8j) | 2026-10-02 | Moderate (5.9) | 1.8.0-1.29.1, 2.0.0-2.1.1 | 1.30.0, 2.2.0 | HTTP client transports following cross-origin redirects | No (Boundary is not an HTTP client) |
| [GHSA-rwrf-2pqf-9j8j](https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-rwrf-2pqf-9j8j) | 2026-09-28 | Moderate (6.5) | 1.10.0-1.29.1, 2.0.0-2.1.1 | 1.30.0, 2.2.0 | Client resolving remote `$ref` in tool output schemas | No (SDK client used only in tests against Boundary's own schemas) |

Publication dates are not first-vulnerable dates, and an advisory's existence does not make the current constraint vulnerable; each is assessed against its exact affected ranges. Two consequences remain for the future HTTP mode: the GHSA-w4fh fix is opt-in (`AuthSettings.validate_token_resource`, unset by default in 2.x), so BM-16 requires an unconditional audience check in its token verifier and sets the flag explicitly; and before `REMOTE_MODE_READY` the effective HTTP session and request-body limits of the resolved version are confirmed. Before every release the assessment is repeated for the exact version in `uv.lock` (BM-18, REL-SECURITY-001). Local stdio in v0.1 is unaffected by these remote-mode requirements.

## Runtime dependencies (base install)

| Package | Why | Notes |
| --- | --- | --- |
| `mcp>=2.3,<3` | Protocol, stdio and Streamable HTTP transports | Brings pydantic, anyio, starlette, uvicorn, jsonschema, pyjwt[crypto], opentelemetry-api |
| `tomli-w` | Writing BoundarySpec drafts (reading uses stdlib `tomllib`) | Small, pure Python |
| `platformdirs` | User config and key locations on Linux, macOS and Windows | Small, pure Python |
| `PyYAML` | Parsing environment `docker-compose.yaml` with `safe_load` plus alias and size limits | Needed because inspect must work without Docker |
| `cryptography` | Ed25519 evidence signatures | Already present through the SDK's dependency set; declared explicitly |

Optional extras: `providers-anthropic` (vendor SDK for model-assisted audits), `providers-openai` (if a vendor SDK is preferred over the built-in OpenAI-compatible HTTP provider), `dev` (pytest, hypothesis, mypy, ruff, coverage). Versions of optional vendor SDKs are pinned when the provider modules are implemented and recorded in `pyproject.toml`; they are not guessed here.

Not dependencies: the Docker SDK for Python (the CLI is used through argument vectors), any database server, any message queue, Kubernetes clients, GPU libraries, cloud SDKs, a CLI framework (stdlib `argparse` is used) or a terminal UI library.

## Implementation notes for BM-14

- Use `MCPServer` from the SDK. Register tools with the frozen JSON Schemas from `schemas/tools/`; if the high-level API derives schemas only from type hints, use the SDK's low-level server API so that the advertised schemas are exactly the published ones. Verify at bootstrap; this is marked UNVERIFIED in the baseline.
- Run blocking engine calls with `anyio.to_thread.run_sync`.
- Disable features Boundary does not use (for example `MCPServer(subscriptions=False)` if still present in the pinned version).
- Stdout is reserved for protocol messages in stdio mode.

## Revisit triggers

- The Python SDK falls more than one minor protocol feature behind something Boundary needs (for example Tasks, once a target host supports it).
- A second first-class adapter requires a non-Python runtime that cannot run inside the sandbox.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)

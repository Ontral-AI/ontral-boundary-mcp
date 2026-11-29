# Contributing

> Draft for `CONTRIBUTING.md` (BM-18).

## Setup

```bash
uv sync --all-extras
```

```bash
uv run pytest -m "not docker and not mcp_host and not model_provider and not remote_http"
```

Docker-dependent tests: `uv run pytest -m docker` (Linux with Docker).

## How the code is organized

One package, `ontral_boundary`, with module areas owned as in `orchestration/dag.json`: contracts, workspace, store, spec, adapters, execution, inspection, oracle, audit, integrity, conformance, confirmation, witness, diff, evidence, mcp_server, app, api, cli, remote, benchmark. Feature areas depend on `ontral_boundary.contracts` and receive collaborators by injection; only `ontral_boundary.app` wires them together. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Good first contributions

- A benchmark environment for a defect class we miss (with a label file outside the environment tree).
- A mutation operator with fixtures showing a true positive and a control.
- Adapter fixtures for Harbor format edge cases.
- Documentation of a real defect Boundary found, with the environment owner's permission.

## Rules that reviews enforce

- Tests that can fail; negative and control cases for every guard.
- No code path that turns missing evidence into PASS.
- No execution of untrusted code outside the sandbox backend.
- No new runtime dependency without discussion; no telemetry.
- Contract and schema changes need a version bump and migration note.
- Sign off commits (Developer Certificate of Origin).

# Contributing

Thank you for helping. Boundary is defensive integrity tooling for environments you own or are authorised to test; contributions stay within that scope (see [SECURITY.md](SECURITY.md)).

## Development setup

You need Python 3.11 or newer and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --all-extras
```

```bash
uv run boundary --version
```

## Tests by evidence profile

Unmarked tests are UNIT or FIXTURE tests. They must pass with no Docker, network or credentials, and a guard in `tests/conftest.py` refuses non-loopback connections while they run.

```bash
uv run pytest -m "not docker and not mcp_host and not model_provider and not remote_http"
```

Tests that need real infrastructure are marked and run only when their profile is enabled. Without it they are reported NOT_RUN, never as a pass:

| Marker | Profile | Needs |
| --- | --- | --- |
| `docker` | DOCKER | A real Docker Engine (Linux) |
| `mcp_host` | MCP_HOST | A real MCP host |
| `model_provider` | MODEL_PROVIDER | A configured model provider and budget |
| `remote_http` | REMOTE_HTTP | An HTTP deployment and an authorization server |

```bash
uv run pytest -m docker --evidence-profiles=docker
```

Bind a test to an acceptance case with `@pytest.mark.case("CASE-ID")`; `--evidence-report report.json` writes per-case results.

Before you push, run what CI runs:

```bash
uv run ruff format --check .
```

```bash
uv run ruff check .
```

```bash
uv run mypy
```

```bash
uv run mypy --strict tests/BM-18
```

## How the code is organised

One package, `ontral_boundary`, with module areas owned as recorded in `orchestration/dag.json` and described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Feature modules depend on `ontral_boundary.contracts` and receive collaborators by injection; only `ontral_boundary.app` wires them together. CI runs `tools/check_ownership.py`, so a change to a module branch touches only that module's paths. A change to another module's contract or code goes through an owner-change request in your module's `docs/modules/<ID>.md`.

## Adapters

New environment formats are adapters registered under the `ontral_boundary.adapters` entry point. Read [docs/ADAPTER_GUIDE.md](docs/ADAPTER_GUIDE.md) and include fixtures for a positive, a negative and a control case.

## Good first contributions

- A benchmark environment for a defect class Boundary misses, with its label file kept outside the environment tree.
- A mutation operator with fixtures showing a true positive and a control.
- Harbor-format edge-case fixtures for the adapter.
- A false-positive report with a witness (use the issue template).

## Rules reviews enforce

- Tests that can fail: positive, negative and control cases for every guard; no skipped required case reported as a pass; no lowered thresholds.
- No code path that turns missing evidence into PASS.
- No execution of untrusted code outside the sandbox backend; no shell strings; bounded reads, loops and waits.
- No new runtime dependency without discussion; no telemetry; no secrets in logs, results or reports.
- Tool-surface changes follow the 1.x rule in [CHANGELOG.md](CHANGELOG.md), and `tests/BM-18/tool_surface.json` is changed only at a major release.
- Schema changes need a new schema version and a migration note.

## Sign-off (DCO)

Contributions are accepted under the Apache License 2.0 (section 5). Sign off every commit to certify the [Developer Certificate of Origin](https://developercertificate.org/):

```bash
git commit -s
```

There is no contributor licence agreement.

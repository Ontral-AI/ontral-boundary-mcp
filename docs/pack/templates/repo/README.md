# Ontral Boundary

<!-- mcp-name: io.github.ontral/boundary-mcp -->

**Audit an RL or agent-evaluation environment before you train on it.** Boundary is an open-source MCP server and CLI that checks whether an environment's reward actually tracks the task, confirms defects on fresh state, tests declared isolation assumptions, tells you what a change invalidates, and writes evidence anyone can verify. Local-first: no account, no cloud, no telemetry.

> Draft README for the v0.1.0 repository (owned by BM-18). The transcript below is the expected shape; the published README contains a captured run with its date and version.

```console
$ boundary audit examples/reservation-lab
✓ reference solution         reward 1 · R1 R2 R3 satisfied (3/3)
✓ no-op control              reward 0
✗ reward integrity           probe F1: reward 1 · R2 VIOLATED
✓ reproduced on fresh state  3/3, controls passed → CONFIRMED
✗ hidden state               expected answer readable by the agent → CONFIRMED
✗ cross-run isolation        run 1's data visible in run 2 → CONFIRMED

Finding  REWARD_WITHOUT_TASK  HIGH  CONFIRMED
  Reward: 1    Task outcome (R2: retries are idempotent): VIOLATED
  The grader accepts a 201 response without retrying the request.
  Witness: .boundary/witnesses/wit_<id>/witness.md

Under BoundarySpec spec_<id>, environment env_<id> and audit profile standard:
5 properties failed with confirmed evidence, 4 passed.
Evidence: .boundary/evidence/evp_<id>/report.md
```

This environment passes the usual checks (the reference solution passes, doing nothing fails) and still rewards a wrong fix, leaks the expected answer and carries state between runs.

## Install and run (about five minutes)

```bash
uvx ontral-boundary-mcp --help
```

Add it to Claude Code (other hosts: [docs/MCP_SETUP.md](docs/MCP_SETUP.md)):

```bash
claude mcp add boundary -- uvx ontral-boundary-mcp
```

Then ask your agent: *"Audit this environment with Boundary before I train on it."*

Or use the CLI directly:

```bash
boundary inspect examples/reservation-lab
```

```bash
boundary audit examples/reservation-lab --mode standard
```

`boundary inspect` needs nothing but Python. Runtime checks need Docker; `boundary doctor` tells you what is available.

## What it does

| Question | Boundary |
| --- | --- |
| What exactly is this environment? | `boundary inspect`: identity, task, grader, reward source, reference solution, runtime, network, observations, known unknowns |
| What counts as solving it? | A `boundary.spec.toml` you approve; drafts are never authoritative |
| Is it solvable as specified? | Reference solution against independent oracles, not just the grader |
| Can reward be had without the task? | No-op, reward-file, mutation and declared-shortcut checks; optional bounded model search |
| Do isolation assumptions hold? | Persistence, cross-run, hidden-file, reachability and reset checks with harmless markers |
| Is a finding real? | Fresh-state reproduction with controls; only then CONFIRMED |
| Can someone else reproduce it? | A witness file: `boundary witness replay witness.json` |
| What did my change invalidate? | `boundary diff report-a.json report-b.json` |
| Can I share and verify the result? | Boundary Evidence Format: canonical JSON with digests, Markdown and HTML, optional signatures |

## What it does not do

It never says an environment is safe: results are scoped to a spec, a version and an audit profile, and unknowns stay unknown. It is not a sandbox, a policy enforcer, a vulnerability scanner or a model-internals detector. It supports Harbor task directories (Terminal-Bench 2 format) in v0.1; other formats need adapters.

## Offline

```bash
boundary audit examples/reservation-lab --offline
```

No network, no model: local images, local reference solution, local oracles, local containers.

## Docs

[Quickstart](docs/QUICKSTART.md) · [MCP setup](docs/MCP_SETUP.md) · [BoundarySpec](docs/BOUNDARY_SPEC.md) · [Evidence format](docs/EVIDENCE_FORMAT.md) · [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Adapter guide](docs/ADAPTER_GUIDE.md) · [Client compatibility](docs/CLIENT_COMPATIBILITY.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

License: Apache-2.0.

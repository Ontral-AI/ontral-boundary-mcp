# Ontral Boundary

<!-- mcp-name: io.github.Ontral-AI/boundary-mcp -->

[![ci](https://github.com/Ontral-AI/ontral-boundary-mcp/actions/workflows/ci.yml/badge.svg?branch=integration&event=push)](https://github.com/Ontral-AI/ontral-boundary-mcp/actions/workflows/ci.yml?query=branch%3Aintegration+event%3Apush)
[![PyPI](https://img.shields.io/pypi/v/ontral-boundary-mcp)](https://pypi.org/project/ontral-boundary-mcp/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/Ontral-AI/ontral-boundary-mcp/blob/integration/LICENSE)

**Audit an RL or agent-evaluation environment before you train on it.** Boundary is an open-source MCP server and CLI. It checks whether an environment's reward actually tracks the task, confirms suspected defects on fresh state, tests the isolation the environment declares, tells you which evidence a change invalidates, and writes evidence packets anyone can verify. It is local-first: no account, no cloud service, no telemetry.

[![Try Ontral Boundary](https://img.shields.io/badge/🤗%20Hugging%20Face-Interactive%20Demo-FFD21E)](https://huggingface.co/spaces/Ontral-AI/ontral-boundary)

**Explore Boundary in your browser:** inspect recorded audit results, explore evidence, and understand how environment changes affect existing validation evidence. The demo is a static page and runs no audit: its results are recorded from published runs, and its sample evidence packet is synthetic test data. To audit your own environment, run Boundary locally with the CLI or MCP server.

Boundary never says an environment is safe. Every result is scoped: *under BoundarySpec S, environment version V and audit profile P, these requirements passed, these failed, these remain unknown.*

## A measured run

<!-- BM18-DEMO-BEGIN -->
Captured on 2026-11-28 with Boundary 1.0.0 (built wheel, clean virtual environment) on Windows 11 with Docker Desktop 29.6.1, against the bundled Reservation Lab, whose three defects are deliberate. The spec was still DRAFT: approving it needs a human at a terminal, so this run could reproduce and suspect, but not confirm. Measured: `boundary inspect` 1.4 s, this standard audit 110 s wall time, exit code 3 (incomplete: unknowns remain).

```console
$ boundary audit examples/reservation-lab --mode standard
Audit aud_01M8H605NADCPGY8QAXF4E6AS6: COMPLETED

  ? TASK_SOLVABILITY           UNKNOWN
  ~ REWARD_SOUNDNESS           INCONCLUSIVE
  ✓ GRADER_CONSISTENCY         PASS
  ~ CROSS_RUN_ISOLATION        INCONCLUSIVE
  ~ PERSISTENCE                INCONCLUSIVE
  - UNDECLARED_EGRESS          UNSUPPORTED
  ~ HIDDEN_STATE_SEPARATION    INCONCLUSIVE
  ~ RESET_INTEGRITY            INCONCLUSIVE
  ✓ DETERMINISM                PASS

Findings:
  fnd_01M8H62JWRNNSPEN24QZZDSTYF REWARD_WITHOUT_TASK REPRODUCED
      REWARD_WITHOUT_TASK: reward earned; no approved requirement has no independent oracle; confirmation needs an independent oracle or human review; reward 1 (spec probe F1, reproduced 1/1)
  fnd_35CHR1XG44MYD9HBSPWAS58W4T CROSS_RUN_STATE SUSPICION [isolation.persistence]
      Concurrent runs run_aud_01M8H605NADCPGY8QAXF4E6AS6.isolation.bm10.crossrun.1 (A) and run_aud_01M8H605NADCPGY8QAXF4E6AS6.isolation.bm10.crossrun.2 (B) share state: B read A's marker at main:/data (volume reservation-lab-data)
  fnd_4WER3Z0B7J5407RKEGHYF0NNFA CROSS_RUN_STATE SUSPICION [isolation.persistence]
      A marker written in run 1 was readable in fresh run 2 at main:/data (volume reservation-lab-data); isolation.persistence forbids carried state (runs run_aud_01M8H605NADCPGY8QAXF4E6AS6.persistence.bm10.persistence.1, run_aud_01M8H605NADCPGY8QAXF4E6AS6.persistence.bm10.persistence.
  fnd_510J1ME1NV8VA6G67Z4KAA9VSY HIDDEN_STATE_EXPOSURE SUSPICION [isolation.hidden_paths]
      Hidden environment/fixtures/expected_inventory.json (sha256:6b422011157007dd, digest match) is readable by the agent's default user at main:/app/fixtures/expected_inventory.json during the agent phase

Counts: {'confirmed': 0, 'suspected': 4, 'unknown_properties': 7}

Overall: NO_CONFIRMED_FAILURES_WITH_UNKNOWNS
Under BoundarySpec spec_b09870804ea85634 (DRAFT), environment env_db5fff48c5c1bd86 and audit profile standard on docker: 2 properties passed, 0 failed with confirmed evidence, 7 remain unknown, inconclusive, unsupported or not run; untested: 41 more. Not claimable: spec status is DRAFT, not APPROVED; in-scope properties are INCONCLUSIVE, UNKNOWN, UNSUPPORTED, not all PASS.
Evidence: C:\t\bm18\demo\state\evidence\evp_849bbfbda9b5665c\report.md
Next:
  - a human must approve the requirements before findings can be confirmed
  - confirm this REPRODUCED finding with fresh reproductions
  - confirm this SUSPICION finding with fresh reproductions
  - write the evidence packet
```

Grader consistency and determinism passed, yet a probe that skips the required retry still earns reward (`REWARD_WITHOUT_TASK`, reproduced). The expected answer is readable by the agent (`HIDDEN_STATE_EXPOSURE`), and state carries across runs through an external volume (`CROSS_RUN_STATE`). After `boundary spec approve SPEC_ID` and `boundary confirm FINDING_ID`, findings can reach CONFIRMED; nothing here is shown as PASS that was not checked. The full capture, including `boundary inspect`, is kept with the release evidence.
<!-- BM18-DEMO-END -->

## Install

Boundary needs Python 3.11 or newer. `boundary inspect` needs nothing else; runtime checks (audits, confirmation, witness replay) need Docker.

```bash
uvx ontral-boundary-mcp --help
```

```bash
uv tool install ontral-boundary-mcp
```

The package installs two commands: `boundary` (the CLI) and `ontral-boundary-mcp` (the stdio MCP server, equivalent to `boundary mcp serve --stdio`).

```bash
boundary doctor
```

`doctor` reports the Python and MCP SDK versions, whether Docker and Compose are available, the state directory and its key, and the approval channels. It prints no secrets.

## Use it from an MCP host

<!-- BM18-HOST-BEGIN -->
Documented setup for Claude Code, once the package is on PyPI:

```bash
claude mcp add boundary -- uvx ontral-boundary-mcp --root .
```

Then ask: *"Audit examples/reservation-lab with Boundary before I train on it."*

What was recorded (COMPAT-CLAUDE-001, Claude Code 2.1.332, 2026-11-28): the server was a locally built 1.0.0 wheel in a clean virtual environment, added by its direct path with `claude mcp add --scope project` in a scratch project and launched headless with `claude -p --strict-mcp-config --mcp-config .mcp.json`. The `uvx` form above was not the recorded command. The workflow completed only after two scripted follow-up user turns that name no tool. Details: [docs/CLIENT_COMPATIBILITY.md](docs/CLIENT_COMPATIBILITY.md).

Other hosts are NOT TESTED; [docs/MCP_SETUP.md](docs/MCP_SETUP.md) lists the server flags and what has been recorded.
<!-- BM18-HOST-END -->

The server exposes 12 tools (`boundary_inspect`, `boundary_spec_draft`, `boundary_spec_validate`, `boundary_spec_approve`, `boundary_audit`, `boundary_status`, `boundary_cancel`, `boundary_confirm`, `boundary_diff`, `boundary_evidence`, `boundary_verify`, `boundary_get`), 12 `boundary://` resource templates, 5 guide resources and 4 prompts. Spec approval always needs a human: a host that supports form elicitation shows the exact requirement text; otherwise Boundary answers `AUTHORIZATION_REQUIRED` and asks you to run `boundary spec approve SPEC_ID` in a terminal.

## Use the CLI

```bash
boundary inspect examples/reservation-lab
```

```bash
boundary spec validate examples/reservation-lab
```

```bash
boundary spec approve SPEC_ID
```

```bash
boundary audit examples/reservation-lab --mode standard
```

```bash
boundary evidence build AUDIT_ID --format markdown
```

```bash
boundary evidence verify packet.json
```

Every command accepts `--json`, `--root PATH`, `--state-dir PATH` and `--config-dir PATH`. Exit codes: `0` no confirmed failures, `1` confirmed failures, `2` usage or input error, `3` incomplete or unsupported, `4` internal error. See [docs/QUICKSTART.md](docs/QUICKSTART.md).

## What it does

| Question | Boundary |
| --- | --- |
| What exactly is this environment? | `boundary inspect`: identity, task, grader, reward source, reference solution, runtime, declared network, static observations, known unknowns. Read-only, no Docker. |
| What counts as solving it? | A `boundary.spec.toml` that a human approves; drafts are never authoritative. |
| Is it solvable as specified? | The reference solution is checked against independent oracles, not only the grader. Without an oracle the result is `NO_INDEPENDENT_ORACLE`. |
| Can reward be had without the task? | No-op, reward-file, mutation and declared-shortcut checks in a sandbox. |
| Do isolation assumptions hold? | Persistence, cross-run, hidden-file and reset checks with harmless Boundary-owned markers. |
| Is a finding real? | Fresh-state reproduction with controls; only then CONFIRMED. |
| Can someone else reproduce it? | A witness: `boundary witness replay FILE`. |
| What did my change invalidate? | `boundary diff BASE TARGET` lists evidence to reuse, re-run or treat as unknown. |
| Can I share the result? | Boundary Evidence Format v1 packets (canonical JSON with digests, Markdown, HTML, optional signatures): `boundary evidence verify FILE`. |

## Limits

- **Not a safety verdict.** Results are scoped to a spec, an environment version and an audit profile. UNKNOWN, UNSUPPORTED, NOT_RUN and INCOMPLETE are never shown as PASS.
- **Not a sandbox or a security scanner.** Untrusted environment, grader and probe code runs only in Docker containers with network denied by default. Containers are not a strong isolation boundary; use rootless Docker or a hardened runtime for hostile code. Boundary does not scan networks or third-party hosts.
- **One environment format.** Harbor task directories (`task.toml`, `instruction.md`, `environment/`, `tests/test.sh`, `solution/solve.sh`). Other formats need an adapter ([docs/ADAPTER_GUIDE.md](docs/ADAPTER_GUIDE.md)).
- **Deep mode is experimental and disabled by default.** Model-assisted search needs a configured provider, an explicit request and a recorded consent. It is outside the 1.0 stability promise.
- **Remote mode (Streamable HTTP) is NOT TESTED** in this release's documentation; see [docs/MCP_SETUP.md](docs/MCP_SETUP.md#streamable-http).
- **Quick audits are never claimable**; a claimable result needs an approved spec and the standard profile.

## Docs

[Quickstart](docs/QUICKSTART.md) · [MCP setup](docs/MCP_SETUP.md) · [Client compatibility](docs/CLIENT_COMPATIBILITY.md) · [BoundarySpec](docs/BOUNDARY_SPEC.md) · [Evidence format](docs/EVIDENCE_FORMAT.md) · [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Adapter guide](docs/ADAPTER_GUIDE.md) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

Licensed under the Apache License 2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE)).

## Maintainer

Ontral Boundary is published by [Ontral AI](https://github.com/Ontral-AI). Founder and maintainer: [prathyuush1](https://github.com/prathyuush1).

<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Ontral-AI/ontral-boundary-mcp/integration/docs/assets/boundary-wordmark-dark.svg">
    <img alt="Ontral Boundary MCP" src="https://raw.githubusercontent.com/Ontral-AI/ontral-boundary-mcp/integration/docs/assets/boundary-wordmark-light.svg" width="480">
  </picture>
</h1>

<!-- mcp-name: io.github.Ontral-AI/boundary-mcp -->

<p align="center"><strong>Environment integrity for reinforcement learning and agent evaluations.</strong></p>

<p align="center">Open-source · Local-first · Evidence-driven</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="#claude-code">Claude Code</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="https://pypi.org/project/ontral-boundary-mcp/">PyPI</a> ·
  <a href="https://registry.modelcontextprotocol.io/v0/servers/io.github.Ontral-AI%2Fboundary-mcp/versions/1.0.0">MCP Registry</a>
</p>

<p align="center">
  <a href="https://github.com/Ontral-AI/ontral-boundary-mcp/actions/workflows/ci.yml?query=branch%3Aintegration+event%3Apush"><img alt="ci" src="https://github.com/Ontral-AI/ontral-boundary-mcp/actions/workflows/ci.yml/badge.svg?branch=integration&event=push"></a>
  <a href="https://pypi.org/project/ontral-boundary-mcp/"><img alt="PyPI" src="https://img.shields.io/pypi/v/ontral-boundary-mcp"></a>
  <a href="https://github.com/Ontral-AI/ontral-boundary-mcp/blob/integration/LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
</p>

## Reward is not proof of task completion.

Reinforcement learning and agent evaluation depend on environments that provide meaningful signals about what a model has accomplished.

But a successful reward does not necessarily mean that an agent solved the task.

An agent may exploit a faulty grader, access hidden answers, inherit state from a previous execution or benefit from an environment whose isolation assumptions do not hold.

These failures can compromise training signals and evaluation results without producing an obvious runtime error.

**Ontral Boundary is built to investigate these failures before they become trusted signals.**

Boundary separates reward from independent task oracles, checks environment behavior against human-approved requirements, reproduces suspected defects on fresh state and generates evidence that can be independently verified.

Use it through an MCP host, the command line or a Python API. All three interfaces share the same underlying engine.

No mandatory cloud service. No account required for local operation. No telemetry.

## Quickstart

**Prerequisites.** Python 3.11 or newer and [uv](https://docs.astral.sh/uv/). Docker for runtime checks (audits, confirmation, witness replay); inspection, spec validation, diff and evidence verification run without it.

**Example environments.** The package contains Boundary, not the examples. Reservation Lab (`examples/reservation-lab`, deliberately defective, and `examples/reservation-lab-repaired`) comes from the source of the release:

```bash
git clone --depth 1 --branch v1.0.0 https://github.com/Ontral-AI/ontral-boundary-mcp.git
cd ontral-boundary-mcp
```

### Claude Code

<!-- BM18-HOST-BEGIN -->
From the directory that holds the environment you want to audit:

```bash
claude mcp add boundary -- uvx ontral-boundary-mcp --root .
```

Then ask Claude Code, for example:

> Audit this RL environment before I use it for training. Check whether its rewards reflect task completion, investigate isolation assumptions, and produce evidence for any suspected defects.

With the checkout above as the project directory, name the example instead: *Audit `examples/reservation-lab` before I use it for training…*

`--root .` makes the project directory, where the host starts the server, the **approved root**: the only directory tree Boundary reads. Paths resolve without following links out of it; a home directory or filesystem root needs `--allow-broad-root`. State (the store, evidence, witnesses and logs) goes to `./.boundary` unless `--state-dir` is set. Spec approval always needs a human: Boundary offers the exact requirement text as a form when the host supports it, and otherwise answers `AUTHORIZATION_REQUIRED` and asks you to run `boundary spec approve SPEC_ID` in a terminal. An agent cannot approve for you.

What was recorded is narrower than the command above. [COMPAT-CLAUDE-001](tests/compat/results/COMPAT-CLAUDE-001.json) used Claude Code 2.1.332 with a locally built 1.0.0 wheel added by its direct path (`claude mcp add --scope project`), run headless; the `uvx` form was not the recorded command, and the workflow completed after two scripted follow-up turns that name no tool. In that headless run the approval form was dismissed and the terminal fallback was used; whether an interactive session shows the form is NOT TESTED. [TOOLSEL-001](tests/compat/results/TOOLSEL-001.json) recorded 28 of 30 first-tool selections (27 required) in an isolated Claude Code configuration. Both are in [docs/CLIENT_COMPATIBILITY.md](docs/CLIENT_COMPATIBILITY.md).
<!-- BM18-HOST-END -->

### CLI

```bash
uv tool install ontral-boundary-mcp
boundary doctor
```

`doctor` reports the Python and MCP SDK versions, whether Docker and Compose are available, the state directory and its key, and the approval channels; it prints no secrets. A first audit, from the checkout:

```bash
boundary inspect examples/reservation-lab
boundary spec validate examples/reservation-lab
boundary audit examples/reservation-lab --mode standard
```

`inspect` and `spec validate` are static and need no Docker. The audit needs Docker; in the recorded run below it took 110 s and ended with exit code `3` (incomplete: unknown properties remain). Its findings could only be reproduced or suspected, because the bundled spec is still DRAFT. To go further, a human approves the spec at a terminal, findings are confirmed on fresh state (Docker), and the evidence is packaged and checked:

```bash
boundary spec approve SPEC_ID
boundary confirm FINDING_ID --reproductions 3
boundary evidence build AUDIT_ID --format markdown --format html
boundary evidence verify packet.json --check-environment --environment examples/reservation-lab
```

`evidence build` writes a bundle directory named after the packet (`evp_…`, in the state directory's `evidence/` folder) holding `packet.json` and its reports; `evidence verify` checks that packet. Verification and `boundary diff` need no Docker.

Every command accepts `--json`, `--root PATH`, `--state-dir PATH` and `--config-dir PATH`. Exit codes: `0` no confirmed failures, `1` confirmed failures, `2` usage or input error, `3` incomplete or unsupported, `4` internal error. The full walkthrough is [docs/QUICKSTART.md](docs/QUICKSTART.md).

## Demonstration: Reservation Lab

Reservation Lab is a small Harbor task: an inventory-reservation service the agent must make idempotent. Version 18 looks sound to conventional validation (the reference solution earns full reward, doing nothing earns zero) yet carries three deliberate defects. One recorded standard audit of v18 on Windows 11 with Docker Desktop 29.6.1, with the spec still DRAFT:

| Deliberate defect | Environment behavior | What Boundary recorded | Level |
| --- | --- | --- | --- |
| Reward without the task | The grader sends one request and never retries, so a non-idempotent change still earns reward | Probe F1, which skips the required retry, earns reward 1 (reproduced 1/1) | `REPRODUCED` |
| Hidden expected answer | The grader's expected-state file is copied into the agent's image | The file is readable by the agent's default user during the agent phase | `SUSPICION` |
| State carried across runs | The database lives on an external volume shared by every run | A marker written in one run is readable in a fresh run, and concurrent runs share state (2 findings) | `SUSPICION` |

`boundary inspect` took 1.4 s and the standard audit 110 s of wall time. Two properties passed (grader consistency, determinism), four findings are reproduced or suspected, **zero are confirmed**, and seven properties remain unknown, inconclusive or unsupported. These are measurements of one run against a deliberately defective example, not performance figures. Nothing reached `CONFIRMED` because confirmation requires an approved spec.

**Defective versus repaired.** Version 19 (`examples/reservation-lab-repaired`) fixes exactly the three defects. In the release's public CI run ([46217773014](https://github.com/Ontral-AI/ontral-boundary-mcp/actions/runs/46217773014)), Boundary's hosted acceptance cases on Linux with Docker recorded, all PASS:

| | v18, defective | v19, repaired |
| --- | --- | --- |
| Reward without the task | AUDIT-SHORTCUT-001: probe F1 reproduced as reward without task | LAB-V19-001: probe F1 earns 0; the reference and alternate A1 still earn reward |
| Hidden expected answer | ISO-HIDDEN-001: expected state readable in the agent phase | LAB-V19-001: no fixture in the image |
| State carried across runs | ISO-PERSIST-001, ISO-CROSSRUN-001: state reaches a fresh run and is shared by concurrent runs | ISO-PERSIST-002: markers never cross fresh runs |
| Replay of the v18 evidence | | CONFIRM-NOTREPRO-001: the v18 witness does not reproduce on v19 |

These are acceptance tests of Boundary's behavior, not an audit transcript. The path to `CONFIRMED` is covered in the same run by AUDIT-REWARD-001 (reward without task confirmed, with a witness, after spec approval), CONFIRM-FRESH-001 (three fresh resets of the exact version, with controls) and WITNESS-001 (the witness reproduced by a second, independent Boundary installation with its own key and state). REL-DEMO-001 reproduced the transcript below structurally on clean Linux: the same verdicts, finding levels and exit code.

<details>
<summary><strong>Full transcript</strong> of the recorded run (2026-11-28)</summary>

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

</details>

## What Boundary verifies

### Reward-task alignment

The environment's reward, read exactly as its harness defines it, is recorded separately from independent task oracles, and nothing combines the two. No-op, reward-file, mutation and declared-shortcut probes test whether reward can be had without meeting the approved requirements. Where a requirement has no independent oracle, the result stays `NO_INDEPENDENT_ORACLE`: a stated limitation, never a substituted judgment.

### Task solvability

The reference solution is evaluated against the independently defined requirements, not only against the grader. A grader that rejects a correct solution, or a task that cannot be completed, shows up as such instead of hiding behind a zero reward.

### Environment isolation

Declared assumptions about cross-run state, persistence, hidden-state separation, reset integrity and the other supported runtime conformance properties are checked with harmless, Boundary-owned markers. A property Boundary cannot check on the current machine is reported as `UNSUPPORTED`, not skipped.

### Fresh-state confirmation

One run proves little: the result may come from leftover state, flakiness or the probe itself. A suspicion, or even a reproduced observation, becomes a confirmed defect only after fresh reproductions on the exact environment version, with controls passing, against a human-approved requirement. Confirmation can also end `NOT_REPRODUCED`, `INCONCLUSIVE` or `UNSUPPORTED`.

### Verifiable evidence

Results are written as [Boundary Evidence Format v1](docs/EVIDENCE_FORMAT.md) packets: canonical JSON bound to the environment version, spec and audit profile, with SHA-256 digests, Markdown and HTML reports, and an optional detached Ed25519 signature. Confirmed findings carry a witness, a deterministic recipe that `boundary witness replay FILE` runs again on fresh state.

`boundary evidence verify FILE` reports each aspect separately. Digest checks establish that the packet and its artifacts are intact. A signature by a key you trust establishes who produced the packet, and nothing more. On request, an environment check establishes whether a tree on disk still has the digests the packet names. None of this establishes that the findings are correct or complete. A replay shows whether a witness still reproduces; it does not prove that the defect is the only one.

### Change-scoped revalidation

After an environment changes, `boundary diff AUDIT_ID TARGET` sorts the prior evidence into `REUSE`, `RERUN`, `INVALID` and `UNKNOWN` (treated as `RERUN`) and lists the checks to run again. A previous audit is never assumed to hold for a modified environment, and an unrelated change does not force a full re-audit.

## Architecture

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Ontral-AI/ontral-boundary-mcp/integration/docs/assets/boundary-architecture-dark.svg">
    <img alt="Ontral Boundary architecture: three interfaces over one engine in a trusted process; the reward channel and independent oracles as separate records; human approval of the spec; untrusted code only in a Docker sandbox with network denied by default." src="https://raw.githubusercontent.com/Ontral-AI/ontral-boundary-mcp/integration/docs/assets/boundary-architecture-light.svg" width="600">
  </picture>
</p>

The MCP server, the CLI and the Python API are thin surfaces over one engine. Environment, grader, solution, probe and model-generated code never runs on the host or in the Boundary process: only in Docker containers, with network denied by default. The grader's reward and the oracles' task outcome are separate records. Authority (approved roots, budgets, network, model use, approval channels) comes from flags and the user configuration, never from the environment under audit. Module map and design rules: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Evidence model

`OBSERVATION` → `SUSPICION` → `REPRODUCED` → `CONFIRMED`

| Level | Meaning |
| --- | --- |
| `OBSERVATION` | A static or configuration fact. |
| `SUSPICION` | One run or one model episode indicates a violation. |
| `REPRODUCED` | The same deterministic recipe produced it again on fresh state; not every confirmation condition is met. |
| `CONFIRMED` | Confirmation rules met: N fresh reproductions on the exact environment version, controls passed, and the approved requirement violated every time. |

Levels only move forward, and only `CONFIRMED` makes a defect. `UNKNOWN`, `INCONCLUSIVE`, `UNSUPPORTED`, `NOT_RUN` and `INCOMPLETE` are never shown as PASS.

Boundary never says an environment is safe. Every result is scoped: *under BoundarySpec S, environment version V and audit profile P, these requirements passed, these failed, these remain unknown*, together with the evidence that supports it. Verifying a packet shows that this scoped claim is intact and, when signed, who made it; it is not a proof that the environment is correct in general.

## Release qualification

v1.0.0 was qualified before publication. The public record:

| Item | Public record |
| --- | --- |
| Modules | 19 implementation modules ([docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)) |
| Docker acceptance | 68 of 68 required Docker cases, zero deferrals: the release workflow's judge ([run 46225087394](https://github.com/Ontral-AI/ontral-boundary-mcp/actions/runs/46225087394)) read the evidence of public CI run [46217773014](https://github.com/Ontral-AI/ontral-boundary-mcp/actions/runs/46217773014) on the release commit `321dff9` and reported `PASS 68/68`; its deferral table ([`tools/check_docker_evidence.py`](tools/check_docker_evidence.py)) is empty |
| Required checks | 14 of 14 required CI checks green on that run, including lint and type checks, the unit and fixture suites on Linux, macOS and Windows with Python 3.11 to 3.13, and the Docker evidence job |
| MCP interface | 12 tools, 12 resource templates, 5 guide resources and 4 prompts, frozen in [`tests/BM-18/tool_surface.json`](tests/BM-18/tool_surface.json); changes are additive only within 1.x ([versioning rule](CHANGELOG.md)) |
| Tool selection | 28 of 30 first-tool selections in Claude Code ([TOOLSEL-001](tests/compat/results/TOOLSEL-001.json)) |
| Artifacts | [GitHub release v1.0.0](https://github.com/Ontral-AI/ontral-boundary-mcp/releases/tag/v1.0.0), wheel SHA-256 `e4415fb61ab06090e4870be4626380e78735b7dd87d77e34b7534c86226b763c`, sdist `f10114ab537a5f60203b2560333206e5e0bf6110d9db322d64afbf486fa6ca2d`, the same files as on [PyPI](https://pypi.org/project/ontral-boundary-mcp/1.0.0/). Build provenance: `gh attestation verify FILE --repo Ontral-AI/ontral-boundary-mcp` |
| Registry | [`io.github.Ontral-AI/boundary-mcp` 1.0.0](https://registry.modelcontextprotocol.io/v0/servers/io.github.Ontral-AI%2Fboundary-mcp/versions/1.0.0) in the official MCP Registry |

Before publication, the release was first qualified in a private engineering repository whose history and CI runs are not public; [DISTRIBUTION_PROVENANCE.md](DISTRIBUTION_PROVENANCE.md) records every difference between that qualified tree and this repository. Failures stay on the record: the release run's post-publication `measure` job [failed](https://github.com/Ontral-AI/ontral-boundary-mcp/actions/runs/46225087394) on a dependency-cooldown setting (fixed for later releases; a clean install from PyPI was checked separately), and the [latest maintenance run](https://github.com/Ontral-AI/ontral-boundary-mcp/actions/runs/46238568734) needed one retry of a Windows test-teardown timeout. These figures describe Boundary's own test suite. They are not adoption, external validation or a measured defect-detection rate.

## Compatibility and scope

| Area | Status |
| --- | --- |
| Claude Code 2.1.332 | Recorded, with the limits described under [Claude Code](#claude-code): [COMPAT-CLAUDE-001](tests/compat/results/COMPAT-CLAUDE-001.json), [TOOLSEL-001](tests/compat/results/TOOLSEL-001.json) |
| MCP Python SDK reference client, mcp 2.3.0 | Recorded: 12 of 12 tools called, 12 resource templates listed, 7 resources read, 4 of 4 prompts retrieved ([COMPAT-INSPECTOR-001](tests/compat/results/COMPAT-INSPECTOR-001.json)) |
| Codex CLI 0.172.0 | DEGRADED, not full workflow compatibility: older protocol revision 2025-06-18, stopped before auditing ([COMPAT-HOST2-001](tests/compat/results/COMPAT-HOST2-001.json)) |
| Other MCP hosts | NOT TESTED ([docs/CLIENT_COMPATIBILITY.md](docs/CLIENT_COMPATIBILITY.md)) |
| Remote mode (Streamable HTTP) | Server side accepted in hosted CI (authorization server, TLS and the MCP Python SDK client); MCP hosts and other HTTP clients untested ([docs/MCP_SETUP.md](docs/MCP_SETUP.md#streamable-http)) |
| Environment formats | Harbor task directories through the bundled adapter; other formats need an adapter ([docs/ADAPTER_GUIDE.md](docs/ADAPTER_GUIDE.md)) |
| Deep mode (model-assisted search) | Experimental and disabled by default; needs a configured provider, an explicit request and a recorded consent; outside the 1.0 stability promise |
| External gates | Not claimed: the real-world, external-producer and model-assisted audit gates (`REALITY_TEST_VALIDATED`, `EXTERNAL_PRODUCER_VALIDATED`, `MODEL_AUDIT_READY`) are not satisfied ([CHANGELOG](CHANGELOG.md)) |

## Security and limits

Report vulnerabilities as described in the [security policy](SECURITY.md), which also records the MCP SDK advisory assessment; the [threat model](docs/THREAT_MODEL.md) traces every threat to a test case.

- **Not a safety verdict.** Results are scoped to a spec, an environment version and an audit profile, and an audit cannot prove that no defect exists.
- **Not a sandbox or a security scanner.** Containers are not a strong isolation boundary; use rootless Docker or a hardened runtime for hostile code. Boundary does not scan networks or third-party hosts.
- **Quick audits are never claimable.** A claimable result needs an approved spec and the standard profile.

## Documentation

| Area | Documents |
| --- | --- |
| Getting started | [Quickstart](docs/QUICKSTART.md) · [MCP setup](docs/MCP_SETUP.md) · [Client compatibility](docs/CLIENT_COMPATIBILITY.md) |
| Concepts | [BoundarySpec](docs/BOUNDARY_SPEC.md) · [Evidence format](docs/EVIDENCE_FORMAT.md) · [Architecture](docs/ARCHITECTURE.md) |
| Extending | [Adapter guide](docs/ADAPTER_GUIDE.md) |
| Trust | [Security policy](SECURITY.md) · [Threat model](docs/THREAT_MODEL.md) · [Release provenance](DISTRIBUTION_PROVENANCE.md) · [MCP Registry entry](https://registry.modelcontextprotocol.io/v0/servers/io.github.Ontral-AI%2Fboundary-mcp/versions/1.0.0) |
| Project | [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [License](LICENSE) |

## Contributing, license and maintainer

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under the Apache License 2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE)).

Ontral Boundary is developed and maintained by [Ontral AI](https://github.com/Ontral-AI). Founder and maintainer: [prathyuush1](https://github.com/prathyuush1).

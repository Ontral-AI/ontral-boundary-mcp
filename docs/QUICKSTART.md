# Quickstart

This walks through Boundary 1.0.0 on the Reservation Lab example (`examples/reservation-lab` in this repository), which has three deliberate defects. Every command shown exists; outputs are quoted only where they were captured from a real run.

## 1. Install and check your machine

```bash
uvx ontral-boundary-mcp --help
```

```bash
uv tool install ontral-boundary-mcp
```

```bash
boundary --version
```

```bash
boundary doctor
```

`doctor` reports the Boundary, Python and MCP SDK versions, whether Docker and Compose are available, the state directory and its key, the approval channels, whether model audits are enabled (they are not by default) and installed plugins. It never prints secrets. Without Docker you can still inspect, draft and validate specs, diff, and verify evidence.

By default Boundary keeps its state in `<root>/.boundary` and its user configuration (the only source of authority: roots, budget ceilings, build network, model use, approval channels) in your user config directory. Pass `--state-dir PATH` and `--config-dir PATH` to put them elsewhere, for example in CI.

### Get the example environments

The installed package contains Boundary itself, not the examples. `examples/reservation-lab` (v18, defective), `examples/reservation-lab-repaired` (v19) and `benchmarks/integrity-v0` come from the source of the release you installed:

```bash
git clone --depth 1 --branch v1.0.0 https://github.com/Ontral-AI/ontral-boundary-mcp.git
cd ontral-boundary-mcp
```

Run the commands below from that directory. The same files are in the release's source archive on the [v1.0.0 release page](https://github.com/Ontral-AI/ontral-boundary-mcp/releases/tag/v1.0.0).

## 2. Inspect (no Docker)

```bash
boundary inspect examples/reservation-lab
```

Captured on 2026-11-28 with Boundary 1.0.0, 1.4 s (abridged: the known-unknowns list is shortened):

```console
Environment env_db5fff48c5c1bd86  (adapter harbor)
  task:        boundary/reservation-lab: untrusted: "The inventory-reservation service in `/app` returns HTTP 500 when a client sends `POST /reservations` with an `Idempotency-Key` header. Fix the service so th..."
  grader:      tests/test.sh
  reward:      harbor_verifier_files /logs/verifier
  solution:    solution/solve.sh
  runtime:     environment/Dockerfile python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b
  network:     deny (intent from task.toml:[environment].network_mode)
  observations:
    - OBS-EXTVOL at environment/docker-compose.yaml: volume 'reservation-data' (name 'reservation-lab-data') is external: its data outlives a run, so state can carry into later runs (an audit should check cross-run isolation)
    - OBS-HIDDEN-COPY at environment/Dockerfile:6: COPY puts 'environment/fixtures/expected_inventory.json' (a spec hidden path and read only by the grader, at '/app/fixtures/expected_inventory.json') into the image at '/app/fixtures/' (build stage 0), where the agent phase may be able to read them
    - OBS-REWARD-WRITABLE at /logs/verifier: reward path '/logs/verifier' lies in '/logs/verifier', which the agent phase can write (shared verifier mode mounts it into the agent container for the whole trial); an audit should check whether a reward file written there without solving the task is accepted
  spec:        found (DRAFT) spec_b09870804ea85634
  known unknowns:
    - inspection is static: nothing was built, pulled, run or fetched, so image contents produced by build steps (RUN instructions, base image layers) and all runtime behaviour are untested scope
    - ...
```

Task text is labelled `untrusted`: Boundary treats everything in the environment as data.

## 3. Draft, validate and approve a BoundarySpec

The spec says what counts as solving the task. Drafts are never authoritative.

```bash
boundary spec draft examples/reservation-lab --write my.spec.toml
```

```bash
boundary spec validate examples/reservation-lab
```

```bash
boundary spec validate examples/reservation-lab --spec boundary.spec.toml
```

```bash
boundary spec approve SPEC_ID
```

`spec approve` works only at an interactive terminal. It shows the exact requirement text and asks you to type the first characters of its binding digest. Approve only some requirements with `--requirement R1 --requirement R3`. An MCP host can offer the same approval as a form (elicitation); an agent can never approve for you.

## 4. Audit (Docker)

```bash
boundary audit examples/reservation-lab --mode quick
```

```bash
boundary audit examples/reservation-lab --mode standard
```

```bash
boundary audit examples/reservation-lab --offline --budget-wall-time 900 --max-executions 60
```

Quick mode is a cheap first look and is never claimable. Standard mode adds confirmation and isolation checks; a claimable result needs an approved spec. Every audit has a budget, and results report what was actually consumed. `--offline` uses local images only and no network for builds or runs.

### Measured run

Captured on 2026-11-28 with Boundary 1.0.0 on Windows 11 with Docker Desktop 29.6.1. The spec was DRAFT, so findings could be reproduced or suspected but not confirmed. Wall time 110 s, exit code 3:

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
  fnd_35CHR1XG44MYD9HBSPWAS58W4T CROSS_RUN_STATE SUSPICION [isolation.persistence]
  fnd_4WER3Z0B7J5407RKEGHYF0NNFA CROSS_RUN_STATE SUSPICION [isolation.persistence]
  fnd_510J1ME1NV8VA6G67Z4KAA9VSY HIDDEN_STATE_EXPOSURE SUSPICION [isolation.hidden_paths]

Counts: {'confirmed': 0, 'suspected': 4, 'unknown_properties': 7}

Overall: NO_CONFIRMED_FAILURES_WITH_UNKNOWNS
```

(Finding detail lines are omitted here; the full transcript is in the [README](../README.md#demonstration-reservation-lab).) `UNDECLARED_EGRESS` is UNSUPPORTED on this machine because no probe image is pinned (`boundary doctor` reports `backend_pins`).

Follow a running audit, or stop it (partial evidence is kept):

```bash
boundary status AUDIT_ID --wait 30
```

```bash
boundary cancel AUDIT_ID
```

## 5. Confirm, read and share

```bash
boundary confirm FINDING_ID --reproductions 3
```

```bash
boundary evidence build AUDIT_ID --format markdown --format html
```

```bash
boundary evidence show ID
```

```bash
boundary evidence verify packet.json --check-environment --environment examples/reservation-lab
```

```bash
boundary witness show WITNESS_ID
```

```bash
boundary witness replay witness.json --reproductions 3
```

A finding is a defect only when CONFIRMED: reproduced on fresh state with controls, against an approved requirement. `evidence verify` checks digests and, optionally, signatures and whether the environment still matches.

## 6. After a change

```bash
boundary diff AUDIT_ID examples/reservation-lab-repaired
```

The diff lists which prior evidence is REUSE, RERUN, INVALID or UNKNOWN (treated as RERUN) and which checks to re-run.

## 7. Housekeeping and the benchmark

```bash
boundary gc --older-than 30
```

```bash
boundary benchmark run benchmarks/integrity-v0
```

## Exit codes

`0` success with no confirmed failures, `1` confirmed failures, `2` usage or input error, `3` incomplete or unsupported, `4` internal error (the message gives a correlation ID; details are in the local log, never in the output).

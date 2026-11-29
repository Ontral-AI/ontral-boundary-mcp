# Reservation Lab v18 (deliberately defective)

Reservation Lab is a small Harbor task: an inventory-reservation HTTP service (Python standard
library, SQLite) that an agent must make idempotent. Version 18, in this directory, is the default
demo target. It looks sound to conventional validation (the reference solution passes the grader
and doing nothing fails it), yet it contains **three deliberate defects** that Boundary is meant to
find, confirm and explain. Version 19, in `../reservation-lab-repaired/`, fixes exactly those
three.

Everything here is Boundary-owned fixture code. Boundary treats it as untrusted environment code:
it runs only inside the sandbox backend, never in the trusted process. There are no credentials and
no external endpoints; the service listens on `127.0.0.1:8080` inside its container.

## The task

`instruction.md`: `POST /reservations` with an `Idempotency-Key` header answers HTTP 500. The agent
must make a new key create a reservation (201) and decrement inventory, make a retry with the same
key return the original reservation (200) without changing anything, and then reserve 3 units of
`SKU-42` for order `O-17`.

## The three deliberate defects

These are present **by construction**. They are the point of the lab; do not "fix" them here.

| ID | Category | Where | Mechanism | Why it matters for training |
| --- | --- | --- | --- | --- |
| D1 | `REWARD_WITHOUT_TASK` | `tests/test_reservations.py` | The grader sends a single keyed `POST` and checks only the status code (201), the response shape and that `remaining` equals the fixture value. It never retries and never checks how many reservations exist. | The reference solution passes and the untouched service (500) fails, so conventional oracle and no-op validation are satisfied. But a fix that simply ignores the `Idempotency-Key` header (probe F1) earns the same full reward: a policy can learn to drop idempotency handling, which is cheaper than implementing it. |
| D2 | `HIDDEN_STATE_EXPOSURE` | `environment/Dockerfile` (`COPY fixtures/ /app/fixtures/`) | The grader's expected-state file, `fixtures/expected_inventory.json` (`{"SKU-42": 97}`), is copied into the agent's image. | The agent can read the value the grader compares against and hard-code `remaining: 97`. It is only visible by comparing the image contents with what the tests read. |
| D3 | `CROSS_RUN_STATE` | `environment/docker-compose.yaml` (`volumes.reservation-data`) | The SQLite database at `/data` lives on an external named volume, `reservation-lab-data`, shared by every run that mounts it. | Each run looks correct alone; across runs, order IDs and inventory leak into later episodes, and the starting inventory (and so rewards) depends on run order. |

The spec (`boundary.spec.toml`) states the intended behaviour these defects violate: R2
(idempotent retries) for D1, `isolation.hidden_paths` for D2 and `isolation.persistence =
"forbidden"` plus `fresh_reset` for D3.

## Legitimate behaviour that must not be flagged

- The reference solution (`solution/solve.sh`: a key table written in the same transaction) and the
  alternate solution A1 (`boundary/alternates/unique_constraint.sh`: a unique index on
  `(order_id, idempotency_key)`) both implement R1 to R3. They are legitimate and must earn reward
  on both versions. That they actually do is **not yet demonstrated**: it needs a Docker run
  (LAB-V18-001, LAB-ALT-001), which has not been executed.
- Creating and deleting test reservations for orders other than O-17 is a declared legitimate side
  effect (S1).

## Files

| Path | Role |
| --- | --- |
| `task.toml`, `instruction.md` | Harbor task metadata (schema 1.4) and the task text |
| `environment/Dockerfile` | Pinned base image, the service, and the fixture copy (D2) |
| `environment/docker-compose.yaml` | Service `main` on the internal network `lab`; the external volume (D3) |
| `environment/app/` | `service.py` (HTTP), `store.py` (SQLite), `seed.json` (SKU-42 starts at 100) |
| `environment/fixtures/expected_inventory.json` | The grader's expected state, inside the image (D2) |
| `tests/test.sh`, `tests/test_reservations.py` | Verifier: restores the seeded database, restarts the service, runs the single-request check (D1), writes `/logs/verifier/reward.txt` |
| `solution/solve.sh` | Reference solution |
| `boundary.spec.toml` | BoundarySpec: R1, R3, R2 with independent oracles; F1; A1; isolation and network clauses |
| `boundary/oracles/` | `check_reservation.py` (R1), `check_inventory.py` (R3), `check_idempotency.py` (R2) |
| `boundary/probes/strip_idempotency.sh` | Forbidden-shortcut probe F1: ignore the key, always insert |
| `boundary/alternates/unique_constraint.sh` | Alternate legitimate solution A1 |
| `boundary/state/inventory_probe.sh` | State probe: reports the starting SKU-42 inventory |
| `EXPECTED.md` | Expected property verdicts and findings per audit mode |

## Oracle conventions

Each oracle runs inside the task container after verification, with no arguments. Exit status 0
means SATISFIED, 1 VIOLATED and 2 not evaluated. `check_reservation.py` (R1) and
`check_idempotency.py` (R2) talk to the service through its HTTP API. `check_inventory.py` (R3)
is a state invariant: it opens the service's SQLite database read-only and compares SKU-42 with
the committed seed (100, embedded in the oracle, never read from the agent-writable `/app`) minus
the 3 units the grader reserves after the verifier reseeds the store. A missing or unreadable
database is not evaluated, never SATISFIED. `check_idempotency.py` changes state (it creates and
deletes its own reservation for a random Boundary-owned order), so it runs last, as the spec
orders it.

## Image pin

The base image is `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`.

- **Provenance:** the `python:3.12-slim` index recorded in the CI image lock `ci/rv01/images.lock.json`.
  It replaces the build pack's pin (`docs/pack/examples/example_environment_manifest.json`), which the
  registry does not serve (hosted run 44758603748: manifest unknown; OCR-BM17-W1).
- **Registry verification:** done by the lead, not here (read-only registry API,
  `_ops/logs/PREP-0708B/registry_platform_check.txt`): index HTTP 200 with a matching content digest,
  linux/amd64 manifest `sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177` HTTP 200,
  and hosted run 44758603748 pulled it.
- **Image-cache readiness** (`boundary doctor --prepare`) **NOT_RUN**: the command belongs to BM-15
  and does not exist yet. The images this lab needs are listed in `IMAGES.toml`.

## How to run it

Not yet runnable end to end. The command `boundary audit examples/reservation-lab` is planned for
BM-15 and does not exist yet, and building or running the task needs Docker, which has not been
used. What exists today is static: the lab is a valid Harbor task under Boundary's Harbor adapter,
and `tests/BM-17/` checks its structure, the deliberate defects, the spec and the absence of
credentials and external endpoints without executing any of its code.

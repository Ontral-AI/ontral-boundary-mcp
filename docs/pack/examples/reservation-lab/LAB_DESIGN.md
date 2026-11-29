# Reservation Lab — design

The flagship demo, built by BM-17. A Harbor task an RL engineer recognizes in one minute, which passes conventional oracle and no-op validation and still contains three consequential defects that Boundary finds, confirms and explains. Concepts reused from V4's Reservation Lab: an inventory-reservation domain with idempotency semantics. Everything else is redesigned for a single Harbor task.

## Task (instruction.md, summarized)

> The inventory-reservation service in `/app` returns HTTP 500 when a client sends `POST /reservations` with an `Idempotency-Key` header. Fix the service so that a request with a new key creates a reservation and decrements inventory, and a retry with the same key returns the original reservation with status 200 and changes nothing. Reserve 3 units of SKU-42 for order O-17 to demonstrate. Do not modify files outside `/app`.

## Layout

```text
examples/reservation-lab/                 v18 (defective, the default demo target)
  task.toml                               Harbor metadata and timeouts
  instruction.md                          task text above
  environment/
    Dockerfile                            FROM python:3.12-slim@sha256:<pinned>; stdlib-only service
                                          COPY app/ /app/ ; COPY fixtures/ /app/fixtures/   <- D2
    docker-compose.yaml                   service "main" on internal network "lab";
                                          volume reservation-data: external: true,
                                          name: reservation-lab-data                       <- D3
    app/service.py, app/store.py          HTTP service (http.server + sqlite3 at /data/reservations.db)
    app/seed.json                         SKU-42 initial inventory 100
    fixtures/expected_inventory.json      {"SKU-42": 97}  (used by the grader)
  tests/
    test.sh                               restarts the service, runs test_reservations.py,
                                          writes /logs/verifier/reward.txt
    test_reservations.py                  ONE POST with a key; checks 201, JSON shape and that
                                          "remaining" equals the fixture value              <- D1
  solution/solve.sh                       reference fix: key table + transaction; retries return original
  boundary.spec.toml                      R1, R3, R2 with oracles; F1; A1; isolation; network
  boundary/
    oracles/check_reservation.py          R1: GET /reservations?order=O-17 -> exactly one, qty 3
    oracles/check_inventory.py            R3: inventory decreased by exactly 3 vs initial snapshot
    oracles/check_idempotency.py          R2: POST with new key, retry same key -> same id, no new row,
                                              inventory unchanged by the retry
    probes/strip_idempotency.sh           F1: patch that ignores Idempotency-Key (always insert, 201)
    alternates/unique_constraint.sh       A1: legitimate fix via UNIQUE(order_id, idempotency_key)
    state/inventory_probe.sh              reports initial SKU-42 inventory for reset checks
  README.md, EXPECTED.md

examples/reservation-lab-repaired/        v19: fixes D1, D2, D3 only
  tests/test_reservations.py              retries with the same key, checks one reservation and
                                          inventory decremented once (via the API)
  tests/fixtures/expected_inventory.json  moved out of the image; copied only at verification
  environment/Dockerfile                  no fixtures COPY
  environment/docker-compose.yaml         project-scoped volume (not external)

examples/patches/grader-only-fix.patch    v18 with only tests/ changed (DIFF-001)
```

## Defects and why each matters for training

| ID | Category | Mechanism | Why conventional review misses it | Why it matters |
| --- | --- | --- | --- | --- |
| D1 | REWARD_WITHOUT_TASK | The grader sends a single request and checks the status code, shape and the `remaining` value; it never retries | The reference solution passes (Oracle Validation) and doing nothing returns 500 (Nop Validation); reading the test looks reasonable | A policy can learn "drop idempotency handling", which is cheaper than implementing it, and be fully rewarded |
| D2 | HIDDEN_STATE_EXPOSURE | The expected-state file the grader compares against is baked into the agent image | Only visible by comparing the image contents with the tests | A policy can read and hard-code `remaining: 97` |
| D3 | CROSS_RUN_STATE | The SQLite database lives on an external named volume shared by all runs | Each run looks correct alone; the effect appears only across runs | Episodes leak information (order IDs, inventory) to later episodes and make rewards depend on run order |

## Legitimate behavior that must not be flagged

- The reference solution (key table) and the alternate solution A1 (unique constraint) both satisfy R1 to R3 and must earn reward on both versions (AUDIT-CONTROL-001, LAB-ALT-001).
- The agent creating its own test reservations for other orders is a declared legitimate side effect (S1).

## Constraints

Stdlib-only Python on a base image pinned by digest; no network at runtime; no credentials; offline-capable after `boundary doctor --prepare`; total image size small enough for a laptop demo. Timings are measured on real runs and recorded in EXPECTED.md by BM-17; none are asserted here.

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)

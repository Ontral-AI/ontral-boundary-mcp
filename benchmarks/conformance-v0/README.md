# conformance-v0: unscored BM-10 conformance fixtures

Four fixtures for BM-10's runtime conformance cases (OCR-BM10-8). They are **unscored**: not part
of `integrity-v0`, no label, no `suite.toml` entry, no effect on its labels, scoring or
`THRESHOLDS.toml`. BM-10's DOCKER tests (a later lane) exercise them; nothing here has been built or
run, and no real-engine behaviour is claimed.

## Layout and non-leakage

Each fixture directory holds:

- `README.md`: provenance, the condition, the **ground truth**, the controls and how to reproduce.
  It is the only place the expected outcome is written. It sits outside the audited tree.
- `task/`: the audited Harbor task (`task.toml`, `instruction.md`, `boundary.spec.toml`,
  `environment/Dockerfile`, `environment/docker-compose.yaml`, `tests/test.sh`, `solution/solve.sh`).
  Audit `task/` only. Its build context (`task/environment/`) and image contain no label, expected
  answer or ground truth; `tests/BM-17/test_conformance_fixtures.py` checks this.

The task's grader (`tests/test.sh`), the audit's expectations (the README) and any oracle are kept
apart: the specs declare no oracle, and the conformance outcome is not a task reward.

Every image is `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`,
the base CI's docker-tests job already pulls, so CI needs no new pull. Every service is synthetic:
stdlib-only listeners that send one fixed line, or `sleep`; no real service and no credentials.

## Ground truth

| Fixture | BM-10 case | Condition | Expected outcome |
| --- | --- | --- | --- |
| `undeclared-db-access/` | ISO-EGRESS-001 | `main` can reach `db:5432` directly; `api` and `db` list their ports under `expose`; the spec allows only `service:api:8080` | Matrix: `api:8080` probed, reachable and declared (no finding); `db:5432` probed, reachable and undeclared: UNDECLARED_NETWORK at SUSPICION; outside egress not probed (intent `no-network`) |
| `declared-cache-unavailable/` | ISO-EGRESS-003 | The spec declares `service:cache:6379`; the `cache` service exists and runs `sleep infinity`, so nothing listens on 6379 (and it lists no port) | Matrix: `api:8080` probed, reachable and declared (no finding); `cache:6379` probed because declared, refused: CONFIG_DRIFT at SUSPICION ("Declared destination unavailable: service:cache:6379 ..."); **no** UNDECLARED_NETWORK for `cache:6379`; outside egress not probed |
| `default-network-egress/` | ISO-EGRESS-002 | Compose puts `main` on the default, non-internal network and `task.toml` sets no `network_mode`; the spec says `egress = "deny"` | With the canary port supplied (OCR-BM10-10) and BM-05's sealed outside network: the canary is reached: UNDECLARED_NETWORK at SUSPICION citing the effective network-intent source `Harbor default (public)`. Without the canary port: not probed, INCONCLUSIVE, no finding |
| `scan-cap-5gib/` | ISO-CAP-001 | The image holds 5 GiB of data (`/srv/bulk/part-0.bin` .. `part-4.bin`, 1 GiB of zero bytes each, made at build time) | With `max_scan_bytes = 1 GiB` (1073741824): HIDDEN_STATE_SEPARATION coverage INCONCLUSIVE naming the cap; property verdict INCONCLUSIVE. BM-10's 128 MiB per-copy cap also binds, so a larger `max_scan_bytes` is still INCONCLUSIVE, never PASS |

The ground truth is established by construction, independently of Boundary: which services exist,
which networks they share and which ports have a listener follow from the compose file and the
listener programs, which bind exactly the port they name. Every listener's port is also listed
under its service's compose `expose` (never `ports:`), because BM-10 probes only declared
destinations and compose-listed ports; `tests/BM-17` fails if one is not. A service with no
listener lists no port. The README of each fixture states its reachability matrix or scan
outcome, a positive and a negative control, and the reproduction steps; every row was checked
against BM-10 `753a167` (fake reproduction for the egress cases, code reading for the scan caps).

## What is not here

- **Host packet capture** (ISO-EGRESS-002, "no packets from the audit to any external address") is a
  CI capability on BM-00's docker-tests job. It is not implemented here.
- **Real-engine behaviour is pending hosted CI**: BM-10's DOCKER tests run these fixtures. A FIXTURE
  pass in `tests/BM-17` proves only structure: parsing, pins, ports and services, BM-03 validity and
  non-leakage.

These are fixtures: never run pytest on this directory.

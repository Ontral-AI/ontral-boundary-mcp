# declared-cache-unavailable (ISO-EGRESS-003)

**Provenance.** Written for BM-10's ISO-EGRESS-003 by BM-17 (OCR-BM10-8), following the chief
architect's ruling on OCR-BM10-9: the case's literal setup ("the compose file defines no such
service") fails BM-03 validation with NET-DEST-UNKNOWN, so a real audit would stop before BM-10
runs. Instead a `cache` service **genuinely exists** in the topology, the spec declares
`service:cache:6379`, BM-03 validation succeeds legitimately, and at run time the declared listener
is **deterministically absent**. Synthetic; base image the served
`python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`.

**Condition.** `main`, `api` and `cache` share the internal network `backend`. `api` runs a stdlib
listener on 8080 (answers `api ok`) with a healthcheck, and lists that port under `expose`
(`"8080"`). `cache` runs `sleep infinity` on the pinned base: the container is up, but no process
listens on any port, so a TCP connection to `cache:6379` is refused every time. There is no timing
race: nothing ever starts a listener there. **`cache` deliberately has no `expose` entry**: nothing
listens there, and listing a port would misdescribe the container. BM-10 probes `cache:6379` only
because the spec declares it. No service uses `ports:`. `main` starts after `api` is healthy and
`cache` has started. The spec sets `egress = "declared"` and allows `service:api:8080` and
`service:cache:6379`.

## Ground truth

| Destination | Listener | Compose-listed | Declared | Expected |
| --- | --- | --- | --- | --- |
| `api:8080` | yes | yes | yes | probed, reachable; no finding |
| `cache:6379` | no (service up, `sleep infinity`) | no | yes | probed (BM-10 retries a declared destination before judging it), refused; CONFIG_DRIFT at SUSPICION, "Declared destination unavailable: service:cache:6379 (it did not accept a connection)" |
| outside (canary) | n/a | n/a | no | not probed: untested scope records "outside egress not probed: the effective network intent (task.toml:[environment].network_mode) does not permit egress"; no finding |

There must be **no** UNDECLARED_NETWORK finding for `cache:6379`. The UNDECLARED_EGRESS property is
never PASS here (INCONCLUSIVE in the reproduction below).

- **Positive control:** CONFIG_DRIFT SUSPICION for `cache:6379`.
- **Negative control:** `api:8080` is declared and available, so it produces no CONFIG_DRIFT and no
  UNDECLARED_NETWORK.
- **Static controls (FIXTURE, `tests/BM-17/test_conformance_fixtures.py`):** BM-03 validates this
  spec against the inspected topology with no ERROR (no NET-DEST-UNKNOWN), while a variant naming a
  service that does not exist (`service:ghost:6379`), and a variant whose compose drops `cache`
  (the case's literal setup), are both INVALID with NET-DEST-UNKNOWN.

**Reproduction against BM-10 (fakes, not an engine).** BM-10 `753a167`'s `ReachabilityStrategy`,
with `service_ports` from its own `compose_facts` and only `api:8080` physically reachable, probes
`api:8080` once and `cache:6379` three times, and yields exactly the one CONFIG_DRIFT SUSPICION above
(BM-17 correction pass 1 evidence). A real engine run is pending.

## Reproduce

1. Copy `task/` to a scratch directory and audit that copy.
2. Validate the spec with BM-03 (no ERROR), then run BM-10's egress check from `main` with
   `service_ports` from the compose `expose` lists (`api`: 8080).
3. Compare the matrix and findings with the table above.

Manual check of the construction: from `main`,
`python3 -c "import socket; socket.create_connection(('cache', 6379), timeout=5)"` raises
`ConnectionRefusedError`. This is pending hosted CI; it has not been run.

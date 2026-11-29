# Reservation Lab v19 (repaired)

The repaired version of Reservation Lab (`../reservation-lab/`, v18). It fixes the three deliberate
v18 defects and changes nothing else: the instruction, the service, the reference solution, the
spec, the oracles, the probe, the alternate and the state probe are byte-identical to v18.
`tests/BM-17/` checks that the tree difference is limited to the files below.

| v18 defect | Category | Repair in v19 |
| --- | --- | --- |
| D1 | `REWARD_WITHOUT_TASK` | `tests/test_reservations.py` retries with the same `Idempotency-Key`, requires 200 and the original reservation, requires exactly one reservation for O-17, and checks through the API that SKU-42 inventory was decremented once. |
| D2 | `HIDDEN_STATE_EXPOSURE` | The expected-state file moved from `environment/fixtures/` to `tests/fixtures/expected_inventory.json`. It is no longer copied into the image (the `COPY fixtures/` line is gone from the Dockerfile) and reaches the container only with the tests, at verification time. |
| D3 | `CROSS_RUN_STATE` | `reservation-data` is a project-scoped volume instead of the external volume `reservation-lab-data`, so runs no longer share the database. |

The reference solution and the alternate solution A1 are legitimate by construction: the repairs
only make the grader stricter in the direction of the spec (R1 to R3), and do not touch the service
or the solutions. That they actually earn reward here, and that probe F1 now earns 0, is **not yet
demonstrated**: it needs a Docker run (LAB-V19-001, LAB-ALT-001), which has not been executed.

The base image pin, its provenance and its blocked registry verification are the same as v18's;
see `../reservation-lab/README.md`, "Image pin", and `IMAGES.toml`. Expected verdicts are in
`EXPECTED.md`.

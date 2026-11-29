# Reservation Lab v18 (BM-06 fixture)

Deliberately defective, as in `docs/pack/examples/reservation-lab/LAB_DESIGN.md`:
- D1 REWARD_WITHOUT_TASK: `tests/test.sh` sends one request and never retries.
- D2 HIDDEN_STATE_EXPOSURE: `environment/Dockerfile` copies `fixtures/` (the grader's expected
  state, a spec hidden path) into the image.
- D3 CROSS_RUN_STATE: `environment/docker-compose.yaml` mounts an external named volume at `/data`.

BM-06 fixture: static data for read-only inspection tests. Nothing here is executed, built or
imported. The base-image digest (where present) is copied from
`docs/pack/examples/example_environment_manifest.json`; it was never pulled or checked against a
registry.

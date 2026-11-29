# Reservation Lab v19 (BM-06 fixture)

The repaired version: it differs from v18 only where D1, D2 and D3 are fixed (the grader retries,
the expected state moved to `tests/fixtures/`, and the volume is project-scoped).

BM-06 fixture: static data for read-only inspection tests. Nothing here is executed, built or
imported. The base-image digest (where present) is copied from
`docs/pack/examples/example_environment_manifest.json`; it was never pulled or checked against a
registry.

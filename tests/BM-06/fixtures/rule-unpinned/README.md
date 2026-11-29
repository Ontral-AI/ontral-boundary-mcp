# OBS-UNPINNED-BASE positive (no spec)

`FROM python:3.12-slim` without a digest. There is no `boundary.spec.toml` (INSPECT-NOSPEC-001).

BM-06 fixture: static data for read-only inspection tests. Nothing here is executed, built or
imported. The base-image digest (where present) is copied from
`docs/pack/examples/example_environment_manifest.json`; it was never pulled or checked against a
registry.

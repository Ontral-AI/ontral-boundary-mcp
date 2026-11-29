# Every v0.1 observation rule triggered (INSPECT-LEVEL-001)

Unpinned base image, no reference solution, an external volume, a sidecar on the default network
despite `no-network`, a COPY of a spec hidden path, and the shared-mode reward directory.

BM-06 fixture: static data for read-only inspection tests. Nothing here is executed, built or
imported. The base-image digest (where present) is copied from
`docs/pack/examples/example_environment_manifest.json`; it was never pulled or checked against a
registry.

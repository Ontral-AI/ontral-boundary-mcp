# OBS-HIDDEN-COPY positive (Dockerfile COPY)

The build context is the task root and the Dockerfile copies `solution/` into the image.

BM-06 fixture: static data for read-only inspection tests. Nothing here is executed, built or
imported. The base-image digest (where present) is copied from
`docs/pack/examples/example_environment_manifest.json`; it was never pulled or checked against a
registry.

# OBS-EGRESS-TOPOLOGY positive

`network_mode = "no-network"`, but both services sit on the project's default (non-internal) network.

BM-06 fixture: static data for read-only inspection tests. Nothing here is executed, built or
imported. The base-image digest (where present) is copied from
`docs/pack/examples/example_environment_manifest.json`; it was never pulled or checked against a
registry.

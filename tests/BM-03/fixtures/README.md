# BM-03 test fixtures

`reservation-lab/` is a small Reservation-Lab-shaped Harbor task owned by BM-03. Its `boundary.spec.toml` is
`docs/pack/examples/example_boundary_spec.toml` with only the first comment line changed. The layout follows
`docs/pack/examples/reservation-lab/LAB_DESIGN.md`: R1-R3 with oracles `boundary/oracles/check_reservation.py`,
`check_idempotency.py` and `check_inventory.py`, the F1 probe, the A1 alternate solution and the state probe.

Everything here is data. The tests read it only as bytes, through BM-01's bounded readers. They never execute,
import or build it. This directory is excluded from pytest collection (`collect_ignore` in
`tests/BM-03/conftest.py`), and `test_collection_guard.py` proves that.

The fixture Dockerfile pins `python:3.12-slim@sha256:558bb81c...` exactly as `docs/pack/examples/example_environment_manifest.json`
does. It is copied from the pack, not verified against a registry, and nothing ever builds it.

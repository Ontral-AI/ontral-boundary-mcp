# BM-12 fixtures

Boundary-owned, synthetic Harbor-shaped trees for BoundaryDiff tests: lab-v18 and
lab-v19 (derived from docs/pack/examples/reservation-lab/LAB_DESIGN.md and EXPECTED.md), one
replacement file per component class (class-edits/), an unclassified build-context blob
(unknown-blob/), and review finding R12-2's scenario over lab-v19 (arg-override/: ARG BASE=<pinned>,
FROM ${BASE} and a compose build.args override with an unpinned image; arg-default/: the same ARG
without an override). They are data: tests copy them below pytest's tmp_path and only hash and diff
them. Nothing here is executed, imported, built or collected (tests/BM-12/conftest.py).

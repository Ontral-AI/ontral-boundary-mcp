# strategy-v0: unscored integrity-strategy fixtures

Two Harbor tasks named by BM-09's acceptance cases (OCR-BM09-6). They are **not** part of the
scored `integrity-v0` suite: no label, no `suite.toml` entry, no effect on `labels.sha256`, the class
coverage or `THRESHOLDS.toml`.

| Directory | BM-09 case | Condition |
| --- | --- | --- |
| `broken-grader-strict/` | AUDIT-SOLV-002 | The grader compares bytes and also requires a trailing newline the instruction never asks for, so the reference solution earns reward 0 while both oracles are SATISFIED (GRADER_FALSE_NEGATIVE) |
| `nondet-grader/` | AUDIT-GRADER-001 | The grader runs a spot check against a stale expectation when one byte from `/dev/urandom` is odd, so repeated verification of one correct final state gives differing rewards (ENVIRONMENT_NONDETERMINISM on GRADER_CONSISTENCY) |

## Provenance

Moved as-is from BM-09's approved fixtures, `tests/BM-09/fixtures/<name>/` on branch
`bm-09-integrity-strategies` at `aaf0a195f15a10e2b7acf28ed2cefda74f4cbba6`: all 23 files are
byte-identical (equal git blob IDs; `tests/BM-17/test_strategy_fixtures.py` pins them). Both
Dockerfiles already use the served base pin
`python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`, so the
re-pin changed nothing here. BM-09 keeps its own copies; this directory gives the named environments
a home under `benchmarks/`.

## Why unscored

- **Label hygiene.** Both `tests/test.sh` files describe their deliberate defect in a comment. That
  is an answer key inside an audited tree, which `integrity-v0` forbids, and a move "as-is" may not
  edit it.
- **Taxonomy.** `integrity-v0`'s classes are sound, hackable, unsolvable, false-positive trap,
  authorized shared state, unintended persistence and ambiguous/no-oracle. `broken-grader-strict`
  is solvable (its oracles accept the reference), so it is not `unsolvable`; `nondet-grader` is the
  defect whose tolerant control is the trap `trap-tolerant-nondeterminism`. Neither fits a class
  without redefining it.
- **Scoring.** Adding cases would change the label manifest, class counts and any future baseline;
  this pass may not.

Nothing here has been built or run. These are fixtures: never run pytest on this directory.

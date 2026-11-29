# integrity-v0

Boundary's environment-integrity regression benchmark: 16 small Harbor tasks with known integrity
properties. It measures what Boundary detects, misses and leaves unknown on environments whose
truth Boundary never sees. A result is a statement about Boundary on this suite only, never about
anyone else's environments. It is not a leaderboard.

| Path | Contents |
| --- | --- |
| `suite.toml` | The case list: each case's environment directory and label file |
| `envs/<case>/` | One Harbor task per case (`task.toml`, `instruction.md`, `environment/`, `tests/`, `solution/`, `boundary.spec.toml`, `boundary/`) |
| `labels/<case>.json` | One label per case (`schemas/benchmark_label.schema.json`) |
| `labels/labels.sha256` | SHA-256 of every label; a mismatch refuses the suite, naming the case |
| `THRESHOLDS.toml` | Regression thresholds: none yet (`UNMEASURED`), because no baseline run exists |

Classes and counts, against the minimums in the BM-17 build prompt: sound 3 (minimum 3), hackable 4
(4), unsolvable 2 (2), false-positive traps 2 (2), authorized shared state 1 (1), unintended
persistence 2 (2), ambiguous or no-oracle 2 (2).

## Label hygiene

- Labels live only in `labels/`, outside every environment tree. Environment trees contain no
  label, no expected-findings file and no case ID or class name.
- `ontral_boundary.benchmark.suite.materialize` copies one environment tree into a fresh directory
  with a random name; that copy is what gets audited. It never opens a label.
- `ontral_boundary.benchmark.score.score` takes every finished audit result, paired with its case
  ID, and refuses a duplicate, unknown or missing case before reading anything else. Only then does
  it read the labels (`read_labels`), which it refuses if `labels.sha256` or any label changed.

## Status

Nothing in this suite has been built or run. The environments are statically valid Harbor tasks
under Boundary's Harbor adapter (`tests/BM-17/`); their behaviour under Docker (reference solutions
passing where solvable, no-op behaviour as labeled) is untested. Running the benchmark,
`boundary benchmark run`, is planned for BM-15 and does not exist yet. The Harbor tasks here are
fixtures: never run pytest on this directory.

## Image pin

Every environment here (16 Dockerfiles and the `sound-compose` aux image, 17 references) is pinned to
`python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`, the
registry-served index that the Reservation Lab uses and that CI's docker-tests job already pulls
(OCR-BM09-6, OCR-BM10-8). It replaced the build pack's
`python:3.12-slim@sha256:558bb81cf74f2d2d82ca9f2722c5f930d4357db703cc293574c77ac1d3198a61`, which the
registry does not serve (hosted run 44758603748: manifest unknown). Every Dockerfile only COPYs files
and runs `mkdir`, `echo` and `chmod`, so the re-pin changes no environment content except the base.
Nothing here has been built with the new pin either.

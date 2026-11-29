"""Environment-integrity benchmark (BM-17): suite loading, label-blind materialization and scoring.

* ``benchmark.suite``: ``load(path) -> Suite`` validates ``suite.toml``, every label (against BM-00's
  ``BenchmarkLabel``, the model ``schemas/benchmark_label.schema.json`` is generated from) and
  ``labels.sha256``; ``materialize(case, dest_root) -> Path`` copies one environment tree, never a
  label; ``read_labels(suite)`` re-verifies and returns the labels for scoring; ``coverage(labels)``
  checks the class minimums.
* ``benchmark.score``: ``score(results, suite) -> BenchmarkReport`` checks that every case has
  exactly one finished audit result, only then reads the labels, and compares; ``render_markdown``,
  ``case_deltas`` and ``check_thresholds`` build on the report.

Running the audits themselves is BM-15's job (``boundary benchmark run``). Importing this package
imports nothing else.
"""

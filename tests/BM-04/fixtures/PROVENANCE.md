# BM-04 fixture provenance

Every fixture here is untrusted data. It is never executed or collected by pytest (`tests/BM-04/conftest.py` sets `collect_ignore`), and only Boundary's static inspection reads it.

**Never point pytest, or an IDE test runner, at this directory or at a file inside it.** pytest's `collect_ignore` does not apply to explicit arguments, so `pytest tests/BM-04/fixtures/...` would import fixture files. Run `pytest tests` or `pytest tests/BM-04` instead (R4-5). `provenance.json` holds one entry per fixture directory with:

- how it was produced;
- the edits made after scaffolding;
- the cases it backs;
- the Harbor version and tag commit;
- the date;
- what it was checked with.

How the fixtures were made (2026-11-12, Harbor 0.24.0, tag commit `b53b8134e1241686dca7759af188f987ecc48e8b`):

1. Task scaffolds were produced by the baseline's own scaffolding, `harbor.cli.init._init_task`, in an isolated venv. Scaffolding copies template files and writes `task.toml`; it builds nothing and runs no Docker.
2. A generator applied the edits listed in `provenance.json` and normalised line endings to LF. Windows `.bat` files are CRLF, as `.gitattributes` checks them out.
3. The task configurations were checked with the baseline's `TaskConfig`, `Task.is_valid_dir` and verifier-mode functions, giving `../golden/task_config_baseline.json`.
4. The reward-file variants were parsed by the baseline's reward parsers, giving `../golden/reward_baseline.json`.
   Both golden files were produced by calling the baseline reward parsers and config models directly, not by a
   trial.

No fixture was run under Harbor's oracle agent, because that needs a Docker trial, which this phase does not authorise. The generator scripts and the upstream verification log are kept in B2's BM-04 log directory, outside the repository.

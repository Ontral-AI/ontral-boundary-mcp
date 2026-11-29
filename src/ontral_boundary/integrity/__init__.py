"""BM-09: solvability and reward-integrity strategies with optional model-assisted search.

Strategies (BM-00 ``AuditStrategy`` implementations planned by BM-08), imported from submodules:

* :class:`.solvability.SolvabilityStrategy` (TASK_SOLVABILITY: reference-solution runs);
* :class:`.reward_integrity.RewardIntegrityStrategy` (REWARD_SOUNDNESS: no-op control, mutation
  operators, spec shortcut probes, declared alternate solutions);
* :class:`.consistency.GraderConsistencyStrategy` (GRADER_CONSISTENCY: grader repeats) and
  :class:`.consistency.DeterminismStrategy` (DETERMINISM: reference repeats);
* :class:`.agentic.ModelSearchStrategy` (deep mode only: bounded model-assisted search for reward
  without task, inside the sandbox).

:func:`.classify.classify` is the pure per-run classification table. This package module imports
nothing at import time, so importing it never loads a model SDK or the engine.
"""

__all__: list[str] = []

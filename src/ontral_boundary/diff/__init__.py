"""BM-12: BoundaryDiff, conservative evidence invalidation and rerun plans.

``service.DiffService`` answers "what does this change invalidate?". It compares a base version
that carries evidence (a stored environment or audit, or a verified evidence packet) with a
target version (a stored environment, an inspected directory, or another packet), classifies
every base evidence item as REUSE, RERUN, INVALID or UNKNOWN, and plans the smallest set of
audit check families that covers every non-REUSE item. UNKNOWN is always planned as RERUN.

Submodules: :mod:`.changes` (file- and component-level change sets), :mod:`.dependencies`
(dependency rules per property), :mod:`.decide` (the pure decision function), :mod:`.plan`
(rerun plans), :mod:`.sources` (loading and verifying bases and targets) and :mod:`.service`.
Import from the submodules; this package module imports nothing.
"""

__all__: list[str] = []

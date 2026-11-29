"""BM-07: independent oracle and target reward channel.

:class:`.reward.RewardChannel` reads target reward exactly as the pinned harness semantics define
it (through BM-04's ``RewardAdapter``) and records its provenance. :class:`.service.OracleService`
evaluates each requirement with the independent mechanism its BoundarySpec declares, in the
sandbox's verification phase, and reports ``NO_INDEPENDENT_ORACLE`` when none exists. Reward and
outcomes are separate records; nothing combines them. Import from the submodules.
"""

__all__: list[str] = []

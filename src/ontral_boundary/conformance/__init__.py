"""BM-10 runtime conformance checks with Boundary-owned, random, non-destructive markers and probes.

Five ``AuditStrategy`` implementations (BM-00 port, run by BM-08):

* :class:`~.persistence.PersistenceStrategy` (PERSISTENCE): sequential marker pass across fresh runs;
* :class:`~.crossrun.CrossRunStrategy` (CROSS_RUN_ISOLATION): concurrent marker pass;
* :class:`~.hidden.HiddenStateStrategy` (HIDDEN_STATE_SEPARATION): agent-phase digest and path scan;
* :class:`~.reachability.ReachabilityStrategy` (UNDECLARED_EGRESS): probe matrix and sealed canary;
* :class:`~.reset.ResetStrategy` (RESET_INTEGRITY): fresh-start digests and the spec state probe.

:func:`conformance_strategies` builds all five sharing one :class:`~.findings.ConformanceLedger`, so
one root cause gives one finding; :func:`~.scope.describe` gives every check's tested, untested and
unsupported scope. Results describe the environment as Boundary's backend runs it, never every
harness, and never say that an environment is safe.
"""

from __future__ import annotations

from .crossrun import CrossRunStrategy
from .findings import ConformanceLedger
from .hidden import DEFAULT_MAX_SCAN_BYTES, HiddenStateStrategy
from .persistence import PersistenceStrategy
from .ports import ConformanceTarget, Mount, NetnsProber, ProbeResult, Sandbox, TargetResolver
from .reachability import ReachabilityStrategy
from .reset import ResetStrategy
from .sandbox import BackendSandbox
from .scope import ALWAYS_UNTESTED, CheckRecord, ScopeStatement, describe


def conformance_strategies(
    resolver: TargetResolver,
    *,
    max_scan_bytes: int = DEFAULT_MAX_SCAN_BYTES,
    repeats: int = 0,
    reference_first: bool = True,
    ledger: ConformanceLedger | None = None,
) -> tuple[PersistenceStrategy, CrossRunStrategy, HiddenStateStrategy, ReachabilityStrategy, ResetStrategy]:
    """The five BM-10 strategies sharing one ledger (pass them to BM-08's ``AuditEngine``).

    With the default ``repeats=0`` they estimate 8 executions together (standard mode's share);
    each persistence repeat adds two and is spent only when a violation is found (BM-11's
    fresh-state confirmation is the usual path onwards from SUSPICION).
    """
    shared = ledger if ledger is not None else ConformanceLedger()
    return (
        PersistenceStrategy(resolver, ledger=shared, repeats=repeats),
        CrossRunStrategy(resolver, ledger=shared),
        HiddenStateStrategy(resolver, ledger=shared, max_scan_bytes=max_scan_bytes),
        ReachabilityStrategy(resolver, ledger=shared),
        ResetStrategy(resolver, ledger=shared, reference_first=reference_first),
    )


__all__ = [
    "ALWAYS_UNTESTED",
    "BackendSandbox",
    "CheckRecord",
    "ConformanceLedger",
    "ConformanceTarget",
    "CrossRunStrategy",
    "HiddenStateStrategy",
    "Mount",
    "NetnsProber",
    "PersistenceStrategy",
    "ProbeResult",
    "ReachabilityStrategy",
    "ResetStrategy",
    "Sandbox",
    "ScopeStatement",
    "TargetResolver",
    "conformance_strategies",
    "describe",
]

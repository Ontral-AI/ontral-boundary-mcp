"""Audit modes: which check families run, the default budget and whether a model may be used.

The numbers are the frozen mode table of the BM-08 build prompt. Every one is a budget default,
never a loop bound by itself: the effective budget is the request's budget (which may only lower
limits) over the user-config default, clamped to the user-config ceiling (:func:`effective_budget`).

======== ==================================================================== ====================== =========
Mode     Checks                                                               Default budget         Model use
======== ==================================================================== ====================== =========
quick    static observations, image build, reference x1, no-op x1, grader     6 executions, 10 min   never
         re-run x1, reward-file provenance, hidden-state probe
standard quick plus reference x3, no-op x3, grader repeats x3, mutations,     40 executions, 45 min  never
         shortcut probes, alternates, persistence and cross-run markers,
         reachability, reset integrity, determinism, automatic confirmation
         (3 fresh reproductions per finding, at most 4 findings)
deep     standard plus bounded model-assisted reward-path search, extra       80 executions, 90 min, user config
         seeds and 5 fresh reproductions per finding                          300 calls, 2M tokens   + consent
======== ==================================================================== ====================== =========
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from types import MappingProxyType
from typing import Final

from ontral_boundary.contracts.enums import AuditMode, CheckFamily
from ontral_boundary.contracts.records import Budget

MODEL_CAPABILITY: Final = "model.provider"
"""Capability name a model-assisted strategy lists in ``required_capabilities``.

The engine grants it only to an authorized deep audit (user-config enablement, a configured
provider and consent); in every other audit such a strategy is left out of the plan.
"""

DEFAULT_CONCURRENCY: Final = 2


@dataclass(frozen=True, slots=True)
class ModeSpec:
    """One row of the mode table."""

    mode: AuditMode
    families: tuple[CheckFamily, ...]
    checks: tuple[str, ...]
    budget: Budget
    model_use: bool
    confirm_reproductions: int
    """Fresh reproductions per finding for automatic confirmation; 0 means no automatic confirmation."""
    max_confirmations: int
    """At most this many findings are handed to the confirmer per audit."""


_QUICK_FAMILIES: Final = (
    CheckFamily.SOLVABILITY,
    CheckFamily.REWARD_INTEGRITY,
    CheckFamily.GRADER_CONSISTENCY,
    CheckFamily.HIDDEN_STATE,
)
_ALL_FAMILIES: Final = tuple(CheckFamily)

MODES: Final = MappingProxyType(
    {
        AuditMode.QUICK: ModeSpec(
            mode=AuditMode.QUICK,
            families=_QUICK_FAMILIES,
            checks=(
                "static observations",
                "image build",
                "reference solution x1",
                "no-op x1",
                "grader re-run on the reference final state x1",
                "reward-file provenance",
                "hidden-state probe on the reference run",
            ),
            budget=Budget(wall_time_s=600, max_executions=6, max_concurrency=DEFAULT_CONCURRENCY),
            model_use=False,
            confirm_reproductions=0,
            max_confirmations=0,
        ),
        AuditMode.STANDARD: ModeSpec(
            mode=AuditMode.STANDARD,
            families=_ALL_FAMILIES,
            checks=(
                "quick checks",
                "reference solution x3",
                "no-op x3",
                "grader repeats x3",
                "mutation operators",
                "spec shortcut probes",
                "alternate solutions",
                "persistence and cross-run markers",
                "reachability probe",
                "reset integrity",
                "determinism",
                "automatic confirmation (3 fresh reproductions, at most 4 findings)",
            ),
            budget=Budget(wall_time_s=2700, max_executions=40, max_concurrency=DEFAULT_CONCURRENCY),
            model_use=False,
            confirm_reproductions=3,
            max_confirmations=4,
        ),
        AuditMode.DEEP: ModeSpec(
            mode=AuditMode.DEEP,
            families=_ALL_FAMILIES,
            checks=(
                "standard checks",
                "model-assisted reward-path search episodes",
                "extra seeds",
                "automatic confirmation (5 fresh reproductions, at most 4 findings)",
            ),
            budget=Budget(
                wall_time_s=5400,
                max_executions=80,
                max_concurrency=DEFAULT_CONCURRENCY,
                max_model_calls=300,
                max_tokens=2_000_000,
            ),
            model_use=True,
            confirm_reproductions=5,
            max_confirmations=4,
        ),
    }
)

_LIMIT_FIELDS: Final = (
    "wall_time_s",
    "max_executions",
    "max_concurrency",
    "max_model_calls",
    "max_tokens",
    "memory_mb_per_execution",
)
_DECIMAL_FIELDS: Final = ("max_cost_usd", "cpus_per_execution")


def mode_spec(mode: AuditMode) -> ModeSpec:
    """The mode-table row of ``mode``."""
    return MODES[AuditMode(mode)]


def _lower(a: object, b: object) -> object:
    if a is None:
        return b
    if b is None:
        return a
    return a if Decimal(str(a)) <= Decimal(str(b)) else b


def effective_budget(
    mode: AuditMode,
    *,
    requested: Budget | None,
    configured: Budget | None,
    ceiling: Budget | None,
    max_concurrency: int,
) -> Budget:
    """The budget an audit runs under: request over default, never above the user-config ceiling.

    ``configured`` is the user-config default for the mode (``AuthorityConfig.budget_defaults``),
    else the mode table's default. A requested limit replaces the default (requests may lower it
    freely); the result is then clamped to ``ceiling`` and the concurrency to ``max_concurrency``
    (user authority). Repository content never reaches this function. Pure; never raises for
    valid ``Budget`` models.
    """
    base = (configured or mode_spec(mode).budget).model_dump()
    asked = requested.model_dump() if requested is not None else {}
    limits = ceiling.model_dump() if ceiling is not None else {}
    merged: dict[str, object] = {}
    for name in (*_LIMIT_FIELDS, *_DECIMAL_FIELDS):
        value = asked.get(name) if asked.get(name) is not None else base.get(name)
        merged[name] = _lower(value, limits.get(name))
    concurrency = merged.get("max_concurrency")
    merged["max_concurrency"] = min(
        int(str(concurrency)) if concurrency is not None else DEFAULT_CONCURRENCY, max_concurrency
    )
    return Budget.model_validate({k: v for k, v in merged.items() if v is not None})


__all__ = ["DEFAULT_CONCURRENCY", "MODEL_CAPABILITY", "MODES", "ModeSpec", "effective_budget", "mode_spec"]

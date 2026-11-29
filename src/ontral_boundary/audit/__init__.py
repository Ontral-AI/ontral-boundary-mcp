"""BM-08 audit engine: plans, modes, budgets, lifecycle and verdicts.

Public entry points: :class:`~.lifecycle.AuditEngine` (``start``, ``wait``, ``status``,
``cancel``, ``record``, ``recover``), :class:`~.budget.BudgetLedger`, :func:`~.planner.build_plan`,
:func:`~.aggregate.aggregate`, the mode table in :mod:`.modes` and the concrete strategy context
:class:`~.context.StrategyContext` that BM-09/BM-10 strategies and the BM-11 confirmer run with.
"""

from .aggregate import AggregateResult, SpecView, aggregate
from .authorization import ConsentGate, ConsentRequired, ModelConsentRequest
from .budget import BudgetExhausted, BudgetLedger, ResourceKind
from .clock import Clock, SystemClock
from .context import CancelFlag, StrategyContext, Timeline
from .lifecycle import AuditEngine, EnvironmentVerifier, InspectionVerifier, SpecStatusSource
from .modes import MODEL_CAPABILITY, MODES, ModeSpec, effective_budget
from .planner import AuditPlan, PlanContext, PlanStep, UnplannedProperty, build_plan
from .results import AuditRecord
from .runner import StepState

__all__ = [
    "MODEL_CAPABILITY",
    "MODES",
    "AggregateResult",
    "AuditEngine",
    "AuditPlan",
    "AuditRecord",
    "BudgetExhausted",
    "BudgetLedger",
    "CancelFlag",
    "Clock",
    "ConsentGate",
    "ConsentRequired",
    "EnvironmentVerifier",
    "InspectionVerifier",
    "ModeSpec",
    "ModelConsentRequest",
    "PlanContext",
    "PlanStep",
    "ResourceKind",
    "SpecStatusSource",
    "SpecView",
    "StepState",
    "StrategyContext",
    "SystemClock",
    "Timeline",
    "UnplannedProperty",
    "aggregate",
    "build_plan",
    "effective_budget",
]

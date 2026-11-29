"""Plans: (manifest, mode, selected checks, budget, capabilities, strategies) -> ``AuditPlan``.

Capabilities are checked before planning. A family whose strategy needs a capability nobody
provides is not planned; its property is listed in ``unplanned`` as UNSUPPORTED with the reason
(``execution backend unavailable``, ``no reference solution or gold actions`` or the missing
capability names). A family with no installed strategy is NOT_RUN with a reason. Model-assisted
strategies (``MODEL_CAPABILITY`` in their requirements) are planned only for an authorized deep
audit and are otherwise left out. Estimates come from each strategy's ``estimate``; a plan whose
estimate exceeds the budget is still bounded at run time by the ledger, never by the estimate.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal

from pydantic import BaseModel, ConfigDict, Field

from ontral_boundary.contracts.enums import PROPERTY_BY_FAMILY, AuditMode, CheckFamily, Property, Verdict
from ontral_boundary.contracts.ports import BackendCapabilities, Estimate, capability_names
from ontral_boundary.contracts.records import Budget, EnvironmentManifest

from .modes import MODEL_CAPABILITY, mode_spec

BACKEND_UNAVAILABLE: Final = "execution backend unavailable"
NO_REFERENCE: Final = "no reference solution or gold actions"
NO_STRATEGY: Final = "no strategy is installed for this check family"
_REFERENCE_CAPS: Final = frozenset({"supports_reference_solution", "supports_gold_actions"})


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class PlanStep(_Model):
    """One planned strategy run."""

    step_id: str
    family: CheckFamily
    strategy: str
    properties: tuple[Property, ...]
    estimated_executions: int = Field(ge=0)
    estimated_wall_time_s: int = Field(ge=0)
    estimated_model_calls: int = Field(default=0, ge=0)
    estimated_tokens: int = Field(default=0, ge=0)
    model_assisted: bool = False
    depends_on: tuple[str, ...] = ()


class UnplannedProperty(_Model):
    """A property (of one family) that could not be planned, with the verdict it gets and why."""

    property: Property
    family: CheckFamily
    verdict: Literal[Verdict.UNSUPPORTED, Verdict.NOT_RUN]
    reason: str = Field(max_length=280)


class AuditPlan(_Model):
    """``AuditPlan{audit_id, mode, steps, unplanned, budget}`` plus the in-scope properties."""

    audit_id: str
    mode: AuditMode
    families: tuple[CheckFamily, ...]
    properties: tuple[Property, ...]
    steps: tuple[PlanStep, ...]
    unplanned: tuple[UnplannedProperty, ...]
    budget: Budget
    model_assisted: bool = False
    confirm_reproductions: int = 0
    max_confirmations: int = 0

    def estimate_totals(self) -> dict[str, int]:
        """Summed estimates of every planned step."""
        return {
            "executions": sum(s.estimated_executions for s in self.steps),
            "wall_time_s": sum(s.estimated_wall_time_s for s in self.steps),
            "model_calls": sum(s.estimated_model_calls for s in self.steps),
            "tokens": sum(s.estimated_tokens for s in self.steps),
        }


@dataclass(frozen=True, slots=True)
class PlanContext:
    """The concrete ``PlanContextRef`` strategies estimate against."""

    mode: AuditMode
    manifest: EnvironmentManifest
    budget: Budget
    offline: bool
    capabilities: frozenset[str]


def available_capabilities(
    manifest: EnvironmentManifest, backend: BackendCapabilities | None, *, model_authorized: bool
) -> frozenset[str]:
    """Capability names this audit can offer: adapter flags, the backend's, and the model grant."""
    names = {name for name, value in manifest.capabilities.items() if value is True}
    if manifest.reference_solution.present:
        names.add("supports_reference_solution")
    if backend is not None:
        names |= capability_names(backend)
    if model_authorized:
        names.add(MODEL_CAPABILITY)
    return frozenset(names)


def unsupported_reason(missing: Iterable[str], backend: BackendCapabilities | None) -> str:
    """The reason text for a strategy whose ``missing`` capabilities are not provided."""
    missing = sorted(set(missing))
    if any(name in _REFERENCE_CAPS for name in missing):
        return NO_REFERENCE
    if any(name.startswith("backend.") for name in missing) and (backend is None or not backend.available):
        return BACKEND_UNAVAILABLE
    return ("capability missing: " + ", ".join(missing))[:280]


def _strategy_name(strategy: Any) -> str:
    name = getattr(strategy, "name", None)
    return str(name) if isinstance(name, str) and name else type(strategy).__name__


def build_plan(
    *,
    audit_id: str,
    mode: AuditMode,
    manifest: EnvironmentManifest,
    strategies: Sequence[Any],
    backend: BackendCapabilities | None,
    budget: Budget,
    offline: bool,
    checks: Sequence[CheckFamily] | None = None,
    model_authorized: bool = False,
) -> tuple[AuditPlan, dict[str, Any]]:
    """Build the plan and return it with the strategy object of each step (by ``step_id``).

    ``strategies`` are ``AuditStrategy`` objects (``family``, ``properties``,
    ``required_capabilities``, ``estimate``, ``run``). Pure apart from calling ``estimate``;
    a strategy whose ``estimate`` raises is planned as NOT_RUN with that reason rather than
    crashing the audit.
    """
    spec = mode_spec(mode)
    families = tuple(f for f in spec.families if checks is None or f in checks)
    model_ok = model_authorized and spec.model_use
    caps = available_capabilities(manifest, backend, model_authorized=model_ok)
    ctx = PlanContext(mode=mode, manifest=manifest, budget=budget, offline=offline, capabilities=caps)
    steps: list[PlanStep] = []
    chosen: dict[str, Any] = {}
    unplanned: list[UnplannedProperty] = []
    for family in families:
        prop = PROPERTY_BY_FAMILY[family]
        candidates = sorted((s for s in strategies if CheckFamily(s.family) is family), key=_strategy_name)
        planned_any = False
        reasons: list[str] = []
        for strategy in candidates:
            required = frozenset(strategy.required_capabilities)
            assisted = MODEL_CAPABILITY in required
            if assisted and not model_ok:
                continue
            missing = required - caps
            if missing:
                reasons.append(unsupported_reason(missing, backend))
                continue
            try:
                estimate = Estimate.model_validate(strategy.estimate(ctx).model_dump())
            except Exception:  # noqa: BLE001 - a failing estimate is reported, never a crash
                reasons.append(f"{_strategy_name(strategy)}: estimate failed")
                continue
            step_id = f"{family.value}.{_strategy_name(strategy)}"
            props = tuple(dict.fromkeys(Property(p) for p in strategy.properties)) or (prop,)
            steps.append(
                PlanStep(
                    step_id=step_id,
                    family=family,
                    strategy=_strategy_name(strategy),
                    properties=props,
                    estimated_executions=estimate.executions,
                    estimated_wall_time_s=estimate.wall_time_s,
                    estimated_model_calls=estimate.model_calls,
                    estimated_tokens=estimate.tokens,
                    model_assisted=assisted,
                )
            )
            chosen[step_id] = strategy
            planned_any = True
        if not planned_any:
            if reasons:
                unplanned.append(
                    UnplannedProperty(property=prop, family=family, verdict=Verdict.UNSUPPORTED, reason=reasons[0])
                )
            else:
                unplanned.append(
                    UnplannedProperty(property=prop, family=family, verdict=Verdict.NOT_RUN, reason=NO_STRATEGY)
                )
    properties = tuple(dict.fromkeys(PROPERTY_BY_FAMILY[f] for f in families))
    plan = AuditPlan(
        audit_id=audit_id,
        mode=mode,
        families=families,
        properties=properties,
        steps=tuple(steps),
        unplanned=tuple(unplanned),
        budget=budget,
        model_assisted=any(s.model_assisted for s in steps),
        confirm_reproductions=spec.confirm_reproductions,
        max_confirmations=spec.max_confirmations,
    )
    return plan, chosen


__all__ = [
    "BACKEND_UNAVAILABLE",
    "NO_REFERENCE",
    "NO_STRATEGY",
    "AuditPlan",
    "PlanContext",
    "PlanStep",
    "UnplannedProperty",
    "available_capabilities",
    "build_plan",
    "unsupported_reason",
]

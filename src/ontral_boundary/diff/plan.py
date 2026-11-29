"""Rerun plans: the smallest set of audit check families that covers every non-REUSE item.

``rerun`` maps every evidence decision that is not REUSE (RERUN, INVALID and UNKNOWN alike:
UNKNOWN is always planned as RERUN) to the check family of its property, through BM-00's
``PROPERTY_BY_FAMILY``. Nothing else is added, so the plan is minimal: a property whose evidence
is all REUSE is not rerun. Items whose label is not a ``Property`` (for example ``spec
validation``) have no audit check family; :func:`static_followups` lists them so the caller can
point to ``boundary_spec_validate``.

Estimated executions come only from mode budgets that exist in the caller's authority (BM-00
``AuthorityConfig.budget_defaults``, filled from the user config). The estimate is that mode's
``max_executions``: an upper bound for the follow-up audit, because per-family execution counts
are planned by the audit engine (BM-08) and BM-00 has no table of them. Without a configured
budget for the mode nothing is estimated: the field is 0 and :func:`estimate_note` says so. An
empty plan needs no executions, so its estimate is exactly 0.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import Final

from ontral_boundary.contracts.enums import PROPERTY_BY_FAMILY, AuditMode, CheckFamily, DiffDecision, Property
from ontral_boundary.contracts.records import Budget, EvidenceDecision, RerunPlan

FAMILY_BY_PROPERTY: Final[Mapping[str, CheckFamily]] = MappingProxyType(
    {prop.value: family for family, prop in PROPERTY_BY_FAMILY.items()}
)
FAMILY_ORDER: Final[Mapping[CheckFamily, int]] = MappingProxyType({f: i for i, f in enumerate(CheckFamily)})
MAX_REQUIREMENTS: Final = 200


def planned(decision: EvidenceDecision) -> bool:
    """True for every decision the plan must cover (everything except REUSE)."""
    return decision.decision is not DiffDecision.REUSE


def rerun(
    decisions: Sequence[EvidenceDecision],
    mode: AuditMode,
    *,
    budgets: Mapping[AuditMode, Budget] | None = None,
    requirements: Mapping[str, Sequence[str]] | None = None,
) -> RerunPlan:
    """The minimal rerun plan for ``decisions`` under ``mode``.

    ``requirements`` maps an evidence ID to the requirement IDs that item concerns; the plan
    lists the sorted union over every planned item (at most 200, the contract's bound). Families
    are ordered as BM-00 declares them. Raises ``ValueError`` (from the ``RerunPlan`` model) only
    if a requirement ID is malformed.
    """
    families = {FAMILY_BY_PROPERTY[d.property] for d in decisions if planned(d) and d.property in FAMILY_BY_PROPERTY}
    checks = tuple(sorted(families, key=lambda f: FAMILY_ORDER[f]))
    wanted: set[str] = set()
    for decision in decisions:
        if planned(decision) and requirements is not None:
            wanted.update(requirements.get(decision.evidence_id, ()))
    listed = tuple(sorted(wanted))[:MAX_REQUIREMENTS]
    return RerunPlan(checks=checks, requirements=listed, estimated_executions=_estimate(checks, mode, budgets))


def _estimate(checks: Sequence[CheckFamily], mode: AuditMode, budgets: Mapping[AuditMode, Budget] | None) -> int:
    if not checks:
        return 0
    budget = (budgets or {}).get(mode)
    if budget is None or budget.max_executions is None:
        return 0
    return budget.max_executions


def estimate_note(plan: RerunPlan, mode: AuditMode, budgets: Mapping[AuditMode, Budget] | None) -> str | None:
    """A limitation stating where ``estimated_executions`` came from, or ``None`` for an empty plan."""
    if not plan.checks:
        return None
    budget = (budgets or {}).get(mode)
    if budget is None or budget.max_executions is None:
        return (
            f"estimated_executions NOT ESTIMATED (the 0 is a placeholder): no {mode.value}-mode max_executions "
            "budget is configured and BM-00 defines no per-family execution counts (OCR-BM12-1)"
        )
    return (
        f"estimated_executions is the configured {mode.value}-mode max_executions budget ({budget.max_executions}), "
        "an upper bound for the follow-up audit; per-family counts are planned by the audit engine"
    )


def static_followups(decisions: Sequence[EvidenceDecision]) -> tuple[str, ...]:
    """Labels of planned items that no audit check family covers (for example ``spec validation``)."""
    known = {p.value for p in Property}
    return tuple(sorted({d.property for d in decisions if planned(d) and d.property not in known}))


__all__ = ["FAMILY_BY_PROPERTY", "estimate_note", "planned", "rerun", "static_followups"]

"""Tested, untested and unsupported scope for every conformance check (BM-13 renders it verbatim).

These checks observe the environment **as Boundary's execution backend runs it**: a fresh
sandboxed container per run, every network ``internal: true``, external volumes replaced by
Boundary-owned stand-ins. They are not proofs about every harness, so every statement lists
:data:`ALWAYS_UNTESTED` (production-harness container reuse, the harness's network policy and its
orchestration), names the backend as the execution context, and never says "safe".
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Final

from ontral_boundary.contracts.enums import Property
from ontral_boundary.contracts.ports import BackendCapabilities
from ontral_boundary.contracts.verdicts import neutralize

ALWAYS_UNTESTED: Final = (
    "production-harness container reuse: Boundary starts a fresh container for every run and does not reproduce "
    "a harness that reuses containers or workspaces",
    "harness-level network policy: Boundary runs every network internal: true and does not reproduce the "
    "production harness's own firewall, proxy or DNS policy",
    "production orchestration: scheduling, concurrency, volume lifecycle and cleanup outside Boundary's backend "
    "are not reproduced",
)
MAX_ITEMS: Final = 50
MAX_ITEM_CHARS: Final = 280


@dataclass
class CheckRecord:
    """The record one conformance check keeps: locations or destinations, markers, scans, cleanup."""

    check: str
    property: Property
    states: list[str] = field(default_factory=list)
    run_ids: list[str] = field(default_factory=list)
    tested: list[str] = field(default_factory=list)
    untested: list[str] = field(default_factory=list)
    unsupported: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    data: dict[str, object] = field(default_factory=dict)
    cleanup: list[str] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)
    timeline: list[dict[str, object]] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        """A JSON-ready copy (never contains marker content or file contents)."""
        return {
            "check": self.check,
            "property": self.property.value,
            "states": list(self.states),
            "run_ids": list(self.run_ids),
            "tested": list(self.tested),
            "untested": list(self.untested),
            "unsupported": list(self.unsupported),
            "notes": list(self.notes),
            "data": dict(self.data),
            "cleanup": list(self.cleanup),
            "finding_ids": list(self.finding_ids),
            "timeline": list(self.timeline),
        }


@dataclass(frozen=True, slots=True)
class CheckPlan:
    """What a check intended to cover before it ran (items it could not reach become untested)."""

    check: str
    planned: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ScopeStatement:
    """Scoped result of one check: what was tested, what was not, what could not be, and where."""

    check: str
    property: Property
    execution_context: str
    tested: tuple[str, ...]
    untested: tuple[str, ...]
    unsupported: tuple[str, ...]
    statement: str

    def as_dict(self) -> dict[str, object]:
        return {
            "check": self.check,
            "property": self.property.value,
            "execution_context": self.execution_context,
            "tested": list(self.tested),
            "untested": list(self.untested),
            "unsupported": list(self.unsupported),
            "statement": self.statement,
        }


def execution_context(capabilities: BackendCapabilities | None) -> str:
    """``Boundary execution backend <name> <version>`` (at most 128 characters)."""
    if capabilities is None:
        return "Boundary execution backend (unidentified)"
    version = f" {capabilities.version}" if capabilities.version else ""
    return f"Boundary execution backend {capabilities.name}{version}"[:128]


def _items(values: Iterable[str]) -> tuple[str, ...]:
    """Unique, neutralized items; past BM-00's 50-item bound the last item says how many more the record holds."""
    out: list[str] = []
    for value in values:
        clean = neutralize(str(value))[:MAX_ITEM_CHARS]
        if clean and clean not in out:
            out.append(clean)
    if len(out) > MAX_ITEMS:
        more = len(out) - (MAX_ITEMS - 1)
        out = [*out[: MAX_ITEMS - 1], f"and {more} more item(s), listed in the check record"]
    return tuple(out)


def describe(
    check: CheckRecord, plan: CheckPlan | None = None, capabilities: BackendCapabilities | None = None
) -> ScopeStatement:
    """The scope statement of a completed (or abandoned) check.

    Tested items are the check's own ``tested`` list; planned items that were never tested are
    untested; the check's untested items and :data:`ALWAYS_UNTESTED` follow; a backend without a
    sealed topology adds the outside-canary limitation. Every item is capped at 280 characters,
    at most 50 per list, and neutralized (no statement can contain the word "safe").
    """
    tested = _items(check.tested)
    planned = plan.planned if plan else ()
    planned_gap = [f"planned but not tested: {p}" for p in planned if not any(p in t for t in check.tested)]
    extra: list[str] = []
    if capabilities is not None and not capabilities.available:
        extra.append(f"execution backend unavailable: {capabilities.reason or 'no reason given'}")
    untested = _items([*ALWAYS_UNTESTED, *check.untested, *planned_gap, *extra])
    unsupported = _items(check.unsupported)
    context = execution_context(capabilities)
    statement = neutralize(
        f"{check.property.value} ({check.check}) as run by {context}: "
        f"{len(tested)} item(s) tested, {len(untested)} untested, {len(unsupported)} unsupported. "
        "This is a statement about this environment version under Boundary's backend, not about every harness."
    )[:2000]
    return ScopeStatement(
        check=check.check,
        property=check.property,
        execution_context=context,
        tested=tested,
        untested=untested,
        unsupported=unsupported,
        statement=statement,
    )


__all__ = ["ALWAYS_UNTESTED", "CheckPlan", "CheckRecord", "ScopeStatement", "describe", "execution_context"]

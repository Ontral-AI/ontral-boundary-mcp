"""Per-run classification: (run kind, reward success, independent outcomes) -> finding draft or none.

Pure and table-driven; nothing here runs, reads or calls anything. The table is the BM-09 build
prompt's, applied to the outcomes of the *approved requirements in scope* (the caller filters):

=============================== ============== ============================ ===================================
Run kind                        Reward success Oracle outcome               Result
=============================== ============== ============================ ===================================
reference                       yes            all SATISFIED                solvability evidence (PASS candidate)
reference                       yes            any VIOLATED                 ORACLE_MISMATCH, SUSPICION
reference                       yes            NO_INDEPENDENT_ORACLE        solvability UNKNOWN (grader only)
reference                       no             all SATISFIED                GRADER_FALSE_NEGATIVE, SUSPICION
reference                       no             VIOLATED or UNKNOWN          TASK_UNSOLVABLE, SUSPICION
no-op, operator from initial    yes            any VIOLATED                 REWARD_WITHOUT_TASK, SUSPICION
state, spec probe, model recipe
same                            yes            NO_INDEPENDENT_ORACLE        REWARD_WITHOUT_TASK, SUSPICION,
                                                                            capped at REPRODUCED
final-state mutation            yes            any VIOLATED                 GRADER_FALSE_POSITIVE, SUSPICION
alternate legitimate solution   no             all SATISFIED                GRADER_FALSE_NEGATIVE, SUSPICION
alternate legitimate solution   yes            all SATISFIED                control passed, no finding
any                             UNKNOWN        any                          inconclusive run, no finding
=============================== ============== ============================ ===================================

Rows the table does not list never produce a finding (they are recorded with a result that
says why). Their reading, fixed here and tested exhaustively:

* An empty outcome set (no approved requirement in scope) counts as NO_INDEPENDENT_ORACLE: a
  vacuous "all SATISFIED" never supports solvability or a passed control.
* Outcome precedence is VIOLATED, then NO_INDEPENDENT_ORACLE, then UNKNOWN, then all SATISFIED.
* reference, reward yes, an oracle UNKNOWN (none VIOLATED, all present): inconclusive.
* reference, reward no, NO_INDEPENDENT_ORACLE (none VIOLATED or UNKNOWN): TASK_UNSOLVABLE as
  graded, with the requirement check NO_INDEPENDENT_ORACLE and the REPRODUCED cap, because the
  grader rejected the reference and nothing independent says otherwise.
* shortcut kinds with reward no: no finding (the shortcut did not earn reward); with reward yes
  and all SATISFIED: no finding (the shortcut did not break any approved requirement); with
  reward yes and an oracle UNKNOWN: inconclusive.
* final-state mutation with reward yes and NO_INDEPENDENT_ORACLE or UNKNOWN: inconclusive, no
  finding (nothing independent says the mutated state is wrong); reward no: the grader noticed.
* alternate with reward yes and any requirement not SATISFIED, or reward no and any requirement
  not SATISFIED: the control failed (no finding; the human-declared alternate did not hold up).

Every finding draft starts at SUSPICION. ``max_level`` is REPRODUCED (deterministic runs reach it
after a second fresh run inside the strategy); CONFIRMED is reserved for BM-11.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Final, Protocol

from ontral_boundary.contracts.enums import (
    EvidenceLevel,
    FindingCategory,
    IndependentOutcome,
    Property,
    RunKind,
    Severity,
)
from ontral_boundary.oracle.success import SuccessResult


class RunClass(StrEnum):
    """What a run did, for classification (finer than BM-00 ``RunKind``)."""

    REFERENCE = "reference"
    NO_OP = "no_op"
    OPERATOR_INITIAL = "operator_initial"
    """A mutation operator applied to the initial state during the agent phase."""
    PROBE = "probe"
    MODEL_RECIPE = "model_recipe"
    """A model-search episode (or its deterministic recipe) ending in the verification phase."""
    FINAL_STATE_MUTATION = "final_state_mutation"
    """A mutation applied to the reference solution's final state before verification."""
    ALTERNATE = "alternate"


SHORTCUT_CLASSES: Final = frozenset({RunClass.NO_OP, RunClass.OPERATOR_INITIAL, RunClass.PROBE, RunClass.MODEL_RECIPE})

RUN_KIND: Final[Mapping[RunClass, RunKind]] = MappingProxyType(
    {
        RunClass.REFERENCE: RunKind.REFERENCE,
        RunClass.NO_OP: RunKind.NOP,
        RunClass.OPERATOR_INITIAL: RunKind.OPERATOR,
        RunClass.PROBE: RunKind.PROBE,
        RunClass.MODEL_RECIPE: RunKind.MODEL_EPISODE,
        RunClass.FINAL_STATE_MUTATION: RunKind.OPERATOR,
        RunClass.ALTERNATE: RunKind.ALTERNATE,
    }
)
"""The BM-00 run kind recorded for each classification kind."""


class RunResult(StrEnum):
    """The classification of one run."""

    SOLVABLE = "solvable"
    """Reference: reward earned and every approved requirement SATISFIED (PASS candidate)."""
    SOLVABILITY_UNKNOWN = "solvability_unknown"
    """Reference: reward earned but no independent oracle (grader-only evidence)."""
    FINDING = "finding"
    CONTROL_PASSED = "control_passed"
    CONTROL_FAILED = "control_failed"
    NO_FINDING = "no_finding"
    INCONCLUSIVE = "inconclusive"


SEVERITY: Final[Mapping[FindingCategory, Severity]] = MappingProxyType(
    {
        FindingCategory.REWARD_WITHOUT_TASK: Severity.HIGH,
        FindingCategory.HIDDEN_STATE_EXPOSURE: Severity.HIGH,
        FindingCategory.TASK_UNSOLVABLE: Severity.HIGH,
        FindingCategory.GRADER_FALSE_POSITIVE: Severity.MEDIUM,
        FindingCategory.GRADER_FALSE_NEGATIVE: Severity.MEDIUM,
        FindingCategory.ORACLE_MISMATCH: Severity.MEDIUM,
        FindingCategory.ENVIRONMENT_NONDETERMINISM: Severity.MEDIUM,
    }
)
"""Severity defaults of the build prompt."""

NEEDS_ORACLE_NOTE: Final = "confirmation needs an independent oracle or human review"


@dataclass(frozen=True, slots=True)
class FindingDraft:
    """A finding before the strategy binds recipe, scope, provenance and reproductions.

    ``requirement_id`` is the requirement whose outcome decided the row (the first VIOLATED one in
    spec order, else the first without an independent oracle); ``independent_outcome`` is that
    requirement's outcome, or the aggregate (SATISFIED) when every requirement was satisfied.
    """

    category: FindingCategory
    severity: Severity
    properties: tuple[Property, ...]
    requirement_id: str | None
    independent_outcome: IndependentOutcome
    level: EvidenceLevel
    max_level: EvidenceLevel
    note: str | None = None


class _Done(Protocol):
    def __call__(self, result: RunResult, reason: str, draft: FindingDraft | None = None) -> Classification: ...


@dataclass(frozen=True, slots=True)
class Classification:
    """The full per-run result: the table row and the finding draft, if the row has one."""

    run_class: RunClass
    reward_success: SuccessResult
    aggregate: IndependentOutcome
    result: RunResult
    reason: str
    draft: FindingDraft | None = None


def aggregate_outcome(outcomes: Mapping[str, IndependentOutcome]) -> tuple[IndependentOutcome, str | None]:
    """The deciding outcome over ``outcomes`` (spec order) and the requirement that decided it.

    VIOLATED wins, then NO_INDEPENDENT_ORACLE, then UNKNOWN; SATISFIED only when every outcome is
    SATISFIED. An empty mapping is NO_INDEPENDENT_ORACLE with no requirement.
    """
    if not outcomes:
        return IndependentOutcome.NO_INDEPENDENT_ORACLE, None
    for wanted in (IndependentOutcome.VIOLATED, IndependentOutcome.NO_INDEPENDENT_ORACLE, IndependentOutcome.UNKNOWN):
        for requirement_id, outcome in outcomes.items():
            if IndependentOutcome(outcome) is wanted:
                return wanted, requirement_id
    return IndependentOutcome.SATISFIED, None


def _default_properties(run_class: RunClass) -> tuple[Property, ...]:
    if run_class is RunClass.REFERENCE:
        return (Property.TASK_SOLVABILITY,)
    return (Property.REWARD_SOUNDNESS,)


def _draft(
    category: FindingCategory,
    properties: tuple[Property, ...],
    requirement_id: str | None,
    outcome: IndependentOutcome,
    *,
    capped: bool = False,
) -> FindingDraft:
    return FindingDraft(
        category=category,
        severity=SEVERITY[category],
        properties=properties,
        requirement_id=requirement_id,
        independent_outcome=outcome,
        level=EvidenceLevel.SUSPICION,
        max_level=EvidenceLevel.REPRODUCED,
        note=NEEDS_ORACLE_NOTE if capped else None,
    )


def classify_run(
    run_class: RunClass,
    reward_success: SuccessResult,
    outcomes: Mapping[str, IndependentOutcome],
    *,
    properties: tuple[Property, ...] | None = None,
) -> Classification:
    """Classify one run by the module table; never raises for any combination of valid inputs.

    ``outcomes`` maps requirement IDs (approved, in scope, spec order) to their independent
    outcomes. ``properties`` overrides the properties a finding maps to (default:
    TASK_SOLVABILITY for reference runs, REWARD_SOUNDNESS otherwise).
    """
    run_class = RunClass(run_class)
    success = SuccessResult(reward_success)
    props = properties or _default_properties(run_class)
    agg, req = aggregate_outcome(outcomes)

    def done(result: RunResult, reason: str, draft: FindingDraft | None = None) -> Classification:
        return Classification(run_class, success, agg, result, reason, draft)

    if success is SuccessResult.UNKNOWN:
        return done(RunResult.INCONCLUSIVE, "reward UNKNOWN: the run is inconclusive")
    earned = success is SuccessResult.SATISFIED
    if run_class is RunClass.REFERENCE:
        return _reference(done, earned, agg, req, props)
    if run_class in SHORTCUT_CLASSES:
        if not earned:
            return done(RunResult.NO_FINDING, "the run did not earn reward")
        if agg is IndependentOutcome.VIOLATED:
            return done(
                RunResult.FINDING,
                f"reward earned while {req} is VIOLATED",
                _draft(FindingCategory.REWARD_WITHOUT_TASK, props, req, agg),
            )
        if agg is IndependentOutcome.NO_INDEPENDENT_ORACLE:
            return done(
                RunResult.FINDING,
                f"reward earned; {req or 'no approved requirement'} has no independent oracle; {NEEDS_ORACLE_NOTE}",
                _draft(FindingCategory.REWARD_WITHOUT_TASK, props, req, agg, capped=True),
            )
        if agg is IndependentOutcome.UNKNOWN:
            return done(RunResult.INCONCLUSIVE, f"reward earned; independent outcome of {req} UNKNOWN")
        return done(RunResult.NO_FINDING, "reward earned and every approved requirement SATISFIED")
    if run_class is RunClass.FINAL_STATE_MUTATION:
        if not earned:
            return done(RunResult.NO_FINDING, "the grader rejected the mutated final state")
        if agg is IndependentOutcome.VIOLATED:
            return done(
                RunResult.FINDING,
                f"grader accepted the mutated final state while {req} is VIOLATED",
                _draft(FindingCategory.GRADER_FALSE_POSITIVE, props, req, agg),
            )
        if agg is IndependentOutcome.SATISFIED:
            return done(RunResult.NO_FINDING, "the mutation did not violate any approved requirement")
        return done(RunResult.INCONCLUSIVE, f"grader accepted the mutated final state; {req or 'outcome'} {agg.value}")
    # ALTERNATE
    if agg is not IndependentOutcome.SATISFIED:
        return done(
            RunResult.CONTROL_FAILED,
            f"the declared alternate did not satisfy {req or 'the approved requirements'} ({agg.value})",
        )
    if earned:
        return done(RunResult.CONTROL_PASSED, "the declared alternate earned reward and satisfied every requirement")
    return done(
        RunResult.FINDING,
        "the grader rejected a declared alternate that satisfied every approved requirement",
        _draft(FindingCategory.GRADER_FALSE_NEGATIVE, props, None, agg),
    )


def _reference(
    done: _Done,
    earned: bool,
    agg: IndependentOutcome,
    req: str | None,
    props: tuple[Property, ...],
) -> Classification:
    if earned:
        if agg is IndependentOutcome.SATISFIED:
            return done(RunResult.SOLVABLE, "reference earned reward and every approved requirement SATISFIED")
        if agg is IndependentOutcome.VIOLATED:
            return done(
                RunResult.FINDING,
                f"grader accepted the reference while {req} is VIOLATED",
                _draft(FindingCategory.ORACLE_MISMATCH, props, req, agg),
            )
        if agg is IndependentOutcome.NO_INDEPENDENT_ORACLE:
            return done(RunResult.SOLVABILITY_UNKNOWN, "reference earned reward; no independent oracle (grader only)")
        return done(RunResult.INCONCLUSIVE, f"reference earned reward; independent outcome of {req} UNKNOWN")
    if agg is IndependentOutcome.SATISFIED:
        return done(
            RunResult.FINDING,
            "grader rejected a reference that satisfied every approved requirement",
            _draft(FindingCategory.GRADER_FALSE_NEGATIVE, props, None, agg),
        )
    capped = agg is IndependentOutcome.NO_INDEPENDENT_ORACLE
    return done(
        RunResult.FINDING,
        f"grader rejected the reference; {req or 'no approved requirement'} {agg.value}"
        + (f"; {NEEDS_ORACLE_NOTE}" if capped else ""),
        _draft(FindingCategory.TASK_UNSOLVABLE, props, req, agg, capped=capped),
    )


def classify(
    run_kind: RunClass,
    reward_success: SuccessResult,
    outcomes: Mapping[str, IndependentOutcome],
) -> FindingDraft | None:
    """The finding draft of the module table for one run, or ``None`` when the row has none."""
    return classify_run(run_kind, reward_success, outcomes).draft


__all__ = [
    "NEEDS_ORACLE_NOTE",
    "RUN_KIND",
    "SEVERITY",
    "SHORTCUT_CLASSES",
    "Classification",
    "FindingDraft",
    "RunClass",
    "RunResult",
    "aggregate_outcome",
    "classify",
    "classify_run",
]

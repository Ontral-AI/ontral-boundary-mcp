"""Finding, recipe and observation assembly shared by the BM-09 strategies.

Rules enforced here, whatever a strategy asks for:

* a finding's level is SUSPICION, or REPRODUCED only when the same deterministic run reproduced
  the same category and requirement on at least one later fresh run inside the strategy, never
  above the draft's cap; model-episode findings are always SUSPICION; CONFIRMED never appears;
* every finding carries a deterministic recipe (``deterministic = true``) that replays without a
  model; its seed is the step seed;
* summaries are plain statements capped at 280 characters and pass BM-00's ``neutralize``;
* ``requirement_approved`` is left to BM-08, which sets it from BM-03.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Final

from ontral_boundary.contracts.enums import (
    CheckOutcome,
    EvidenceLevel,
    FindingCategory,
    FindingSource,
    IndependentOutcome,
    OracleAvailability,
    Property,
    RecipeOrigin,
    Severity,
)
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.contracts.records import (
    EvidenceRef,
    Finding,
    FindingEvent,
    FindingScope,
    ModelIdentity,
    PropertyObservation,
    Provenance,
    RecipeBody,
    RecipeStep,
    Reproductions,
)
from ontral_boundary.contracts.verdicts import neutralize

from .classify import SEVERITY, FindingDraft
from .runs import IntegrityRun

_RECIPE_SAFE: Final = re.compile(r"[^A-Za-z0-9_.:-]")
_ORDER: Final = (EvidenceLevel.SUSPICION, EvidenceLevel.REPRODUCED)


def clip(text: str, limit: int = 280) -> str:
    """``text`` cut to ``limit`` characters and neutralized (never claims the forbidden word)."""
    text = " ".join(text.split())
    return neutralize(text if len(text) <= limit else text[: limit - 3].rstrip() + "...")


def recipe(
    *,
    origin: RecipeOrigin,
    label: str,
    seed: int,
    steps: Sequence[RecipeStep],
    origin_ref: str | None = None,
) -> RecipeBody:
    """A deterministic one-run recipe (agent-phase steps; verification is the plan's own)."""
    rid = _RECIPE_SAFE.sub("-", f"bm09:{origin.value}:{label}")[:128]
    return RecipeBody(
        recipe_id=rid,
        origin=origin,
        origin_ref=origin_ref[:256] if origin_ref else None,
        seed=seed,
        runs=1,
        steps=tuple(steps)[:500],
        deterministic=True,
    )


def same_draft(a: FindingDraft | None, b: FindingDraft | None) -> bool:
    """True when two drafts state the same defect: category, deciding requirement and its outcome.

    A repeat whose oracle was UNKNOWN does not reproduce a VIOLATED finding.
    """
    if a is None or b is None:
        return False
    left = (a.category, a.requirement_id, a.independent_outcome)
    return left == (b.category, b.requirement_id, b.independent_outcome)


def reproduces(run: IntegrityRun, detecting: IntegrityRun) -> bool:
    """True when ``run`` performed the same recipe steps as ``detecting`` and showed the same defect."""
    return run.steps == detecting.steps and same_draft(run.classification.draft, detecting.classification.draft)


def settle(
    draft: FindingDraft, repeats: Sequence[IntegrityRun], detecting: IntegrityRun | None = None
) -> tuple[EvidenceLevel, Reproductions | None]:
    """The level a deterministic draft earns from later fresh runs of the same request.

    Every later run counts as an attempt; one that showed the same defect (and, given
    ``detecting``, ran the same recipe steps) counts as reproduced. REPRODUCED needs at least one
    reproduction and is capped by ``draft.max_level``.
    """
    if not repeats:
        return EvidenceLevel.SUSPICION, None
    if detecting is not None:
        reproduced = sum(1 for run in repeats if reproduces(run, detecting))
    else:
        reproduced = sum(1 for run in repeats if same_draft(run.classification.draft, draft))
    reps = Reproductions(attempted=len(repeats), reproduced=reproduced)
    level = EvidenceLevel.REPRODUCED if reproduced >= 1 else EvidenceLevel.SUSPICION
    if _ORDER.index(level) > _ORDER.index(draft.max_level):
        level = draft.max_level
    return level, reps


def build_finding(
    *,
    category: FindingCategory,
    properties: tuple[Property, ...],
    summary: str,
    environment_id: str,
    mode: object,
    execution_context: str,
    strategy: str,
    recipe_body: RecipeBody,
    detecting_run: str,
    level: EvidenceLevel = EvidenceLevel.SUSPICION,
    severity: Severity | None = None,
    requirement_id: str | None = None,
    independent_outcome: IndependentOutcome | None = None,
    observed_reward: str | None = None,
    reproductions: Reproductions | None = None,
    evidence: Sequence[EvidenceRef] = (),
    untested: Sequence[str] = (),
    model: ModelIdentity | None = None,
    reproduced_by: str | None = None,
) -> Finding:
    """Assemble and validate a BM-00 ``Finding`` (ValueError if the contract refuses it).

    ``model`` makes the provenance a model episode and caps the level at SUSPICION.
    """
    if level not in _ORDER:
        raise ValueError("BM-09 findings are SUSPICION or REPRODUCED only")
    if model is not None:
        level = EvidenceLevel.SUSPICION
    if level is not EvidenceLevel.REPRODUCED:
        reproduced_by = None
    now = datetime.now(UTC)
    history = [FindingEvent(at=now, event="DETECTED", level=EvidenceLevel.SUSPICION, ref=detecting_run[:256])]
    if reproduced_by is not None:
        history.append(
            FindingEvent(at=now, event="REPRODUCED", level=EvidenceLevel.REPRODUCED, ref=reproduced_by[:256])
        )
    return Finding.model_validate(
        {
            "finding_id": mint_handle("fnd"),
            "category": category,
            "severity": severity or SEVERITY[category],
            "evidence_level": level,
            "properties": properties,
            "requirement_id": requirement_id,
            "summary": clip(summary),
            "observed_reward": observed_reward,
            "independent_outcome": independent_outcome,
            "reproductions": reproductions,
            "recipe": recipe_body,
            "evidence_refs": tuple(evidence)[:200],
            "scope": FindingScope(
                environment_id=environment_id,
                mode=mode,  # type: ignore[arg-type]
                execution_context=execution_context[:128] or "sandbox",
                untested=tuple(clip(u) for u in untested)[:100],
            ),
            "provenance": Provenance(
                source=FindingSource.MODEL_EPISODE if model is not None else FindingSource.STRATEGY,
                strategy=strategy,
                model=model,
            ),
            "history": tuple(history),
        }
    )


def observation(
    prop: Property,
    check: str,
    *,
    complete: bool,
    oracle: OracleAvailability,
    controls_passed: bool | None = None,
    reason: str | None = None,
    outcome: CheckOutcome = CheckOutcome.EXECUTED,
    tested: Sequence[str] = (),
    untested: Sequence[str] = (),
    flaky: bool = False,
    scan_capped: bool = False,
) -> PropertyObservation:
    """A ``PropertyObservation`` with clipped texts (check names at most 64 characters)."""
    return PropertyObservation(
        property=prop,
        check=clip(check, 64),
        outcome=outcome,
        evidence_complete=complete and outcome is CheckOutcome.EXECUTED,
        oracle=oracle,
        controls_passed=controls_passed,
        flaky=flaky,
        scan_capped=scan_capped,
        reason=clip(reason) if reason else None,
        tested_scope=tuple(clip(t) for t in tested)[:50],
        untested_scope=tuple(clip(u) for u in untested)[:50],
    )


def not_executed(prop: Property, check: str, outcome: CheckOutcome, reason: str) -> PropertyObservation:
    """An observation for a check that did not execute (UNSUPPORTED, NOT_RUN, BUDGET_EXHAUSTED, ...)."""
    return observation(
        prop,
        check,
        complete=False,
        oracle=OracleAvailability.NOT_APPLICABLE,
        outcome=outcome,
        reason=reason,
        untested=(f"{check}: {reason}",),
    )


def run_oracle(runs: Sequence[IntegrityRun]) -> OracleAvailability:
    """AVAILABLE when every given run had an independent oracle for every approved requirement."""
    if runs and all(run.oracle_available for run in runs):
        return OracleAvailability.AVAILABLE
    return OracleAvailability.NO_INDEPENDENT_ORACLE


__all__ = [
    "build_finding",
    "clip",
    "not_executed",
    "observation",
    "recipe",
    "reproduces",
    "run_oracle",
    "same_draft",
    "settle",
]

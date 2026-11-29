"""TASK_SOLVABILITY: reference-solution runs classified against independent oracles.

Quick mode runs the reference once; standard and deep run it three times on fresh state. Each run
is classified by :mod:`.classify` (reference rows). A finding (ORACLE_MISMATCH,
GRADER_FALSE_NEGATIVE, TASK_UNSOLVABLE) is reported once per (category, requirement): detected by
the first run that shows it, REPRODUCED when a later fresh run shows it again (at most SUSPICION
without one). Observations are BM-07's ``solvability_check`` for every approved requirement of
every completed run, so TASK_SOLVABILITY can only PASS when every reference run earned reward
with every approved requirement SATISFIED by an independent oracle.

Outcomes are also judged across the runs (:func:`observe_reference_runs`). An oracle that returned
UNKNOWN on every run that reached its oracles never decided anything, so the property is UNKNOWN,
with a reason naming that oracle (BM-00 rule 7 via an executed check without an independent
oracle). An oracle that was UNKNOWN on some runs and decided on others is flaky, so the property
is INCONCLUSIVE.

No reference solution: UNSUPPORTED with "no reference solution or gold actions"; other strategies
continue.

In standard mode the three reference runs are the audit's shared reference repeats
(:mod:`.repeats`); whichever of the three reference-repeat checks runs first produces them.

What the findings carry for BM-11's category rules (ruling 3, arch 09; design section 8 and D2):

* a GRADER_FALSE_NEGATIVE of either origin names the GFN anchor, the first approved
  ``success_condition`` in spec order (else the first approved requirement), as D2's G1 requires;
* a GRADER_FALSE_NEGATIVE from a declared alternate carries its clause ID (``A1``) in
  ``origin_ref``, with ``origin = alternate``, and its first evidence reference is the clause
  path's digest from the approved spec's referenced-file digests (kind
  :data:`ALTERNATE_PATH_REF_KIND`), so BM-11 can apply D2's "declared identically" rule;
* a TASK_UNSOLVABLE recipe ends with exactly one ``contracts.probes.capability_probe_step`` only when
  the detecting run and every run that reproduces it recorded the same cause (:mod:`.causes`);
  otherwise the recipe is byte-identical. BM-11 re-binds the cause in every run; the recipe never
  decides it.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import ClassVar, Final

from ontral_boundary.contracts.enums import (
    AuditMode,
    CheckFamily,
    CheckOutcome,
    FindingCategory,
    IndependentOutcome,
    OracleAvailability,
    Property,
    RecipeOrigin,
    RequirementKind,
    RunKind,
)
from ontral_boundary.contracts.errors import BoundaryError
from ontral_boundary.contracts.ports import Estimate, PlanContextRef, RunPlan
from ontral_boundary.contracts.probes import capability_probe_step
from ontral_boundary.contracts.records import EvidenceRef, PropertyObservation, RecipeStep
from ontral_boundary.oracle.results import solvability_check

from .base import IntegrityStrategy, Session, recipe_steps_for_plan
from .causes import agreed_cause, cause_text
from .classify import FindingDraft, RunClass, RunResult
from .findings import build_finding, not_executed, observation, recipe, reproduces, settle
from .repeats import DEFAULT_POOL, ReferencePool
from .runs import IntegrityRun, RunRequest, entry_phase, plan_for
from .target import TargetResolver

NO_REFERENCE: Final = "no reference solution or gold actions"
REFERENCE_REPEATS: Final = {AuditMode.QUICK: 1, AuditMode.STANDARD: 3, AuditMode.DEEP: 3}
ALTERNATE_PATH_REF_KIND: Final = "alternate_solution"
"""``EvidenceRef.kind`` of an alternate-origin finding's clause-path digest (BM-03's reference role name)."""


def _key(run: IntegrityRun) -> tuple[object, object] | None:
    draft = run.classification.draft
    return (draft.category, draft.requirement_id) if draft is not None else None


def _undetermined(run: IntegrityRun) -> bool:
    draft = run.classification.draft
    return draft is not None and draft.independent_outcome is IndependentOutcome.UNKNOWN


def report_findings(
    session: Session,
    runs: Sequence[IntegrityRun],
    plan: RunPlan,
    *,
    origin: RecipeOrigin,
    subject: str,
    untested: Sequence[str] = (),
    seed: int | None = None,
) -> None:
    """Add one finding per distinct (category, requirement) among ``runs`` (repeats of one request).

    The detecting run is the first one whose deciding outcome is determinate (not UNKNOWN), so an
    early run with a failing oracle never hides later runs that showed the violation; the runs
    after it are the reproduction attempts. ``seed`` is the seed the runs were made with (default:
    the step seed; shared reference repeats carry their producer's). See the module docstring for
    the GFN anchor, the alternate clause digest and the recorded TU cause.
    """
    keys: list[tuple[object, object]] = []
    for run in runs:
        draft = run.classification.draft
        if draft is not None and (draft.category, draft.requirement_id) not in keys:
            keys.append((draft.category, draft.requirement_id))
    for key in keys:
        indices = [i for i, r in enumerate(runs) if _key(r) == key]
        index = next((i for i in indices if not _undetermined(runs[i])), indices[0])
        run = runs[index]
        draft = run.classification.draft
        assert draft is not None  # noqa: S101 - narrowing: every index has a draft with this key
        later = list(runs[index + 1 :])
        level, reps = settle(draft, later, run)
        repro = next((r.run_id for r in later if reproduces(r, run)), None)
        steps, notes = recipe_steps_for_plan(plan, session)
        reward = run.reward_value
        text = f"{draft.category.value}: {run.classification.reason}"
        if reward is not None:
            text += f"; reward {reward}"
        if run.reward is not None and run.reward.written_in_phase == "agent":
            text += "; reward file written in the agent phase"
        text += f" ({subject}"
        text += f", reproduced {reps.reproduced}/{reps.attempted})" if reps is not None else ")"
        cause = agreed_cause(draft, run, later, reproduces)
        probe: tuple[RecipeStep, ...] = ()
        if cause is not None:  # the recorded cause: exactly one probe step, last (BM-11 re-binds it)
            entry = entry_phase(plan)
            probe = (capability_probe_step(cause, service=entry.service if entry is not None else None),)
            text += f"; {cause_text(cause)}"
        if draft.note and draft.note not in text:
            text += f"; {draft.note}"
        session.findings.append(
            build_finding(
                category=draft.category,
                properties=draft.properties,
                summary=text,
                environment_id=session.ctx.manifest.environment_id,
                mode=session.ctx.mode,
                execution_context=session.execution_context,
                strategy=session.strategy,
                recipe_body=recipe(
                    origin=origin,
                    label=run.label,
                    seed=session.ctx.seed if seed is None else seed,
                    steps=[*steps, *run.steps, *probe],
                    origin_ref=run.origin_ref,
                ),
                detecting_run=run.run_id,
                level=level,
                requirement_id=_false_negative_anchor(run, draft, session) or draft.requirement_id or _clause(run),
                independent_outcome=draft.independent_outcome,
                observed_reward=reward,
                reproductions=reps,
                evidence=[
                    *_alternate_path_refs(run, draft, session),
                    *(ref for r in (run, *later) for ref in r.evidence),
                ],
                untested=[*untested, *notes],
                reproduced_by=repro,
            )
        )


def _clause(run: IntegrityRun) -> str | None:
    """A declared alternate's clause ID (A1, ...): the approved item a false negative refers to."""
    return run.origin_ref if run.run_class is RunClass.ALTERNATE else None


def _false_negative_anchor(run: IntegrityRun, draft: FindingDraft, session: Session) -> str | None:
    """The GFN anchor of a false negative: the first approved success_condition in spec order.

    Both origins name it (decision D2 replaces G1: "the finding names the GFN anchor, and its origin
    is REFERENCE, or ALTERNATE with an ``origin_ref`` naming an ``alternate_solutions`` clause"); an
    alternate's clause stays in ``origin_ref``. Without an approved success condition, the first
    approved requirement (BM-11's G1 then refuses to confirm). Only GRADER_FALSE_NEGATIVE drafts are
    anchored here.
    """
    if draft.category is not FindingCategory.GRADER_FALSE_NEGATIVE:
        return None
    approved = [r for r in session.target.spec.spec.requirements if r.id in run.approved]
    success = next((r.id for r in approved if r.kind is RequirementKind.SUCCESS_CONDITION), None)
    return success if success is not None else next((r.id for r in approved), None)


def _alternate_path_refs(run: IntegrityRun, draft: FindingDraft, session: Session) -> tuple[EvidenceRef, ...]:
    """An alternate-origin false negative's clause-path digest, as the approved spec bound it (OCR-BM11-12).

    The digest is the one BM-03 bound into ``spec_id`` for the clause's ``path`` (reference role
    ``alternate_solution``). Nothing for any other draft, an unknown clause, or a path the spec
    bound as missing.
    """
    if draft.category is not FindingCategory.GRADER_FALSE_NEGATIVE or run.run_class is not RunClass.ALTERNATE:
        return ()
    loaded = session.target.spec
    clause = next((a for a in loaded.spec.alternate_solutions if a.id == run.origin_ref), None)
    if clause is None:
        return ()
    bound = next(
        (
            item
            for item in loaded.referenced
            if item.reference.role == "alternate_solution" and item.reference.path == clause.path
        ),
        None,
    )
    if bound is None or bound.missing:
        return ()
    return (EvidenceRef(kind=ALTERNATE_PATH_REF_KIND, digest=bound.digest),)


class SolvabilityStrategy(IntegrityStrategy):
    """``AuditStrategy`` for the ``solvability`` family (TASK_SOLVABILITY)."""

    name: ClassVar[str] = "reference_solvability"
    family: CheckFamily = CheckFamily.SOLVABILITY
    properties: tuple[Property, ...] = (Property.TASK_SOLVABILITY,)
    required_capabilities: frozenset[str] = frozenset({"backend.available", "supports_reference_solution"})

    def __init__(self, resolve: TargetResolver, *, pool: ReferencePool | None = None) -> None:
        super().__init__(resolve)
        self._pool = pool if pool is not None else DEFAULT_POOL

    def estimate(self, ctx: PlanContextRef) -> Estimate:
        runs = REFERENCE_REPEATS[AuditMode(ctx.mode)]
        return Estimate(executions=runs, wall_time_s=300 * runs)

    def execute(self, session: Session) -> None:
        ctx = session.ctx
        prop = Property.TASK_SOLVABILITY
        if not ctx.manifest.reference_solution.present:
            session.observations.append(
                not_executed(prop, "reference solution", CheckOutcome.UNSUPPORTED, NO_REFERENCE)
            )
            return
        try:
            plan = plan_for(ctx, session.target, RunKind.REFERENCE)
        except BoundaryError as exc:
            reason = f"reference run not plannable ({exc.code.value})"
            session.observations.append(not_executed(prop, "reference solution", CheckOutcome.UNSUPPORTED, reason))
            return
        shared = self._pool.reference_runs(session, plan, "reference")
        if shared is not None:  # standard mode: the audit's one set of reference repeats
            self._judge(session, shared.runs, shared.plan, seed=shared.seed)
            if shared.raised is not None:
                raise shared.raised
            return
        runs: list[IntegrityRun] = []
        try:
            for index in range(REFERENCE_REPEATS[AuditMode(ctx.mode)]):
                request = RunRequest(RunClass.REFERENCE, f"reference.{index + 1}", plan)
                runs.append(session.run(request))  # a loop keeps the earlier runs on a stop
        finally:  # a refused later run never loses what earlier runs showed
            self._judge(session, runs, plan, seed=ctx.seed)

    @staticmethod
    def _judge(session: Session, runs: Sequence[IntegrityRun], plan: RunPlan, *, seed: int) -> None:
        session.observations.extend(observe_reference_runs(runs))
        subject = f"{len(runs)} reference run(s)"
        report_findings(session, runs, plan, origin=RecipeOrigin.REFERENCE, subject=subject, seed=seed)


def _oracles_ran(run: IntegrityRun) -> bool:
    """True when the run reached its oracles: verification finished without an infrastructure error."""
    return run.reward is not None and run.error is None


def oracle_decisions(runs: Sequence[IntegrityRun]) -> dict[str, tuple[IndependentOutcome, ...]]:
    """Per approved requirement (spec order), its independent outcomes on the runs that reached their oracles."""
    found: dict[str, list[IndependentOutcome]] = {}
    for run in runs:
        if not _oracles_ran(run):
            continue
        for outcome in run.outcomes:
            if outcome.requirement_id in run.approved:
                found.setdefault(outcome.requirement_id, []).append(outcome.outcome)
    return {rid: tuple(seen) for rid, seen in found.items()}


def undecided_requirements(runs: Sequence[IntegrityRun]) -> list[str]:
    """Approved requirements whose oracle returned UNKNOWN on every run that reached its oracles.

    Such an oracle exists but never decided: never SATISFIED, never VIOLATED. A requirement that
    was UNKNOWN on some runs and decided on others is not listed (that oracle is flaky).
    """
    unknown = IndependentOutcome.UNKNOWN
    return [rid for rid, seen in oracle_decisions(runs).items() if seen and all(o is unknown for o in seen)]


def observe_reference_runs(runs: Sequence[IntegrityRun]) -> list[PropertyObservation]:
    """The TASK_SOLVABILITY observations of the executed reference runs, judged across the runs.

    Per run and approved requirement, BM-07's ``solvability_check`` (complete only for a SOLVABLE
    run). Two cross-run rules:

    * an oracle that was UNKNOWN on **every** run that reached its oracles answers nothing: its
      per-run checks are replaced by one executed ``oracle:<id> undecided`` check without an
      independent oracle, so BM-00 reports UNKNOWN ("cannot be answered with the available
      evidence", arch 07), never INCONCLUSIVE and never PASS;
    * an oracle that was UNKNOWN on some runs and decided on others is flaky: its UNKNOWN checks are
      marked ``flaky`` and stay incomplete, so BM-00 reports INCONCLUSIVE.
    """
    unknown = IndependentOutcome.UNKNOWN
    decisions = oracle_decisions(runs)
    undecided = set(undecided_requirements(runs))
    flaky = {rid for rid, seen in decisions.items() if unknown in seen and rid not in undecided}
    out: list[PropertyObservation] = []
    for number, run in enumerate(runs, start=1):
        out.extend(_observe(run, number, skip=undecided, flaky=flaky))
    out.extend(_undecided(rid, runs) for rid in decisions if rid in undecided)
    return out


def _undecided(requirement_id: str, runs: Sequence[IntegrityRun]) -> PropertyObservation:
    numbers: list[int] = []
    reasons: list[str] = []
    for number, run in enumerate(runs, start=1):
        if not _oracles_ran(run):
            continue
        for outcome in run.outcomes:
            if outcome.requirement_id == requirement_id:
                numbers.append(number)
                if outcome.reason:
                    reasons.append(outcome.reason)
    count = len(numbers)
    why = reasons[0] if reasons else "no reason given"
    return observation(
        Property.TASK_SOLVABILITY,
        f"oracle:{requirement_id} undecided",
        complete=False,
        oracle=OracleAvailability.NO_INDEPENDENT_ORACLE,
        reason=(
            f"the oracle for {requirement_id} did not decide on any reference run "
            f"({count} of {count} UNKNOWN: {why}); no independent outcome establishes task truth"
        ),
        tested=tuple(f"reference run {n}: {requirement_id} UNKNOWN" for n in numbers),
        untested=(f"{requirement_id}: oracle undecided on every reference run (UNKNOWN x{count})",),
    )


def _observe(run: IntegrityRun, number: int, *, skip: set[str], flaky: set[str]) -> list[PropertyObservation]:
    prop = Property.TASK_SOLVABILITY
    check = f"reference run {number}"
    if not _oracles_ran(run):
        return [
            observation(
                prop,
                check,
                complete=False,
                oracle=OracleAvailability.AVAILABLE,
                reason=run.classification.reason,
                tested=(f"{check}: inconclusive",),
            )
        ]
    if not run.approved:
        return [
            observation(
                prop,
                check,
                complete=False,
                oracle=OracleAvailability.NO_INDEPENDENT_ORACLE,
                reason="no approved requirement in scope",
                tested=(f"{check}: grader only",),
            )
        ]
    assert run.reward is not None  # noqa: S101 - narrowing: _oracles_ran checked it
    approved = [o for o in run.outcomes if o.requirement_id in run.approved]
    checks: list[PropertyObservation] = []
    for outcome in approved:
        if outcome.requirement_id in skip:
            continue
        obs = solvability_check(RunKind.REFERENCE, run.reward, run.success, outcome)
        complete = obs.evidence_complete and run.classification.result is RunResult.SOLVABLE
        varied = outcome.requirement_id in flaky and outcome.outcome is IndependentOutcome.UNKNOWN
        checks.append(
            obs.model_copy(
                update={
                    "evidence_complete": complete,
                    "flaky": varied,
                    "tested_scope": (f"{check}: {outcome.requirement_id}",),
                }
            )
        )
    missing = [rid for rid in run.approved if rid not in {o.requirement_id for o in approved}]
    if missing:
        checks.append(
            observation(
                prop,
                check,
                complete=False,
                oracle=OracleAvailability.AVAILABLE,
                reason=f"no independent outcome for {', '.join(missing)[:200]}",
            )
        )
    return checks


__all__ = [
    "ALTERNATE_PATH_REF_KIND",
    "NO_REFERENCE",
    "REFERENCE_REPEATS",
    "SolvabilityStrategy",
    "observe_reference_runs",
    "oracle_decisions",
    "report_findings",
    "undecided_requirements",
]

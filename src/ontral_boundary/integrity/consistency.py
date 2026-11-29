"""GRADER_CONSISTENCY and DETERMINISM: repeated grading and repeated reference runs.

``GraderConsistencyStrategy``
    With a sandbox that can commit state (``StateCommitter`` and ``can_commit_state``): run the
    reference solution, commit the final state before verification, then run ``k``
    verification-only runs from the committed image. Every verification grades the same final
    state, so differing rewards are grader nondeterminism. BM-05 cannot commit state today; the
    strategy then falls back to ``k`` fresh reference repeats and records the reduced coverage in
    ``untested_scope`` (differing rewards may then also come from the environment).
    ``k`` is 1 (committed) or 2 (fallback) in quick mode and 3 otherwise.

``DeterminismStrategy``
    ``k`` fresh reference runs with the same plan seed (3; 2 in quick mode); the reward and the
    approved requirements' independent outcomes must be identical across runs.

Standard mode pools reference repeats (:mod:`.repeats`). Without explicit ``repeats``, the
fallback here (no committing backend) and determinism judge the audit's one set of three fresh
reference runs, shared with TASK_SOLVABILITY, using the plan and seed those runs were made with.
The fallback then records :data:`POOLED_NOTE` instead of :data:`FALLBACK_NOTE`. Committed grading,
quick mode, deep mode and explicit ``repeats`` keep their own runs.

Differing results are ENVIRONMENT_NONDETERMINISM at SUSPICION, attached to the strategy's
property, with the observed distribution in the summary and a reference-run recipe. A run whose
reward is UNKNOWN is inconclusive and leaves the check incomplete; fewer than two observed
rewards is never evidence of consistency.
"""

from __future__ import annotations

import contextlib
from collections import Counter
from collections.abc import Sequence
from typing import ClassVar, Final

from ontral_boundary.audit.budget import LEDGER_CLOSED, WALL_TIME, BudgetExhausted
from ontral_boundary.contracts.enums import (
    AuditMode,
    CheckFamily,
    CheckOutcome,
    FindingCategory,
    IndependentOutcome,
    OracleAvailability,
    Property,
    RecipeOrigin,
    RunKind,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import BuiltImage, Estimate, PlanContextRef, RunPlan

from .base import IntegrityStrategy, Session, recipe_steps_for_plan
from .classify import RunClass
from .findings import build_finding, not_executed, observation, recipe
from .repeats import DEFAULT_POOL, PooledRuns, ReferencePool
from .runs import IntegrityRun, LiveRun, RunRequest, plan_for
from .target import StateCommitter, TargetResolver

NO_REFERENCE: Final = "no reference solution or gold actions"
IN_PLACE_NOTE: Final = (
    "grader repeats on a committed final state: quick mode re-ran the grader once on the same final "
    "state in the same container (not a committed copy; a grader that changes state can differ)"
)
COMMIT_FAILED_NOTE: Final = "committing the final state failed; fresh reference repeats were used"
FALLBACK_NOTE: Final = (
    "grader repeats on a committed final state: the backend cannot commit state, "
    "fresh reference repeats were used instead (reduced coverage)"
)
POOLED_NOTE: Final = (
    "grader repeats on a committed final state: the backend cannot commit state; "
    "the audit's reference repeats were used (reduced coverage)"
)
POOLED_HOW: Final = "fresh reference repeats shared by the audit's reference checks"


def _distribution(values: Sequence[str | None]) -> dict[str, int]:
    counts = Counter(v if v is not None else "UNKNOWN" for v in values)
    return dict(sorted(counts.items()))


def _describe(dist: dict[str, int]) -> str:
    return ", ".join(f"{k} x{v}" for k, v in dist.items())


def _reference_plan(session: Session, prop: Property, check: str) -> RunPlan | None:
    if not session.ctx.manifest.reference_solution.present:
        session.observations.append(not_executed(prop, check, CheckOutcome.UNSUPPORTED, NO_REFERENCE))
        return None
    try:
        return plan_for(session.ctx, session.target, RunKind.REFERENCE)
    except BoundaryError as exc:
        reason = f"reference run not plannable ({exc.code.value})"
        session.observations.append(not_executed(prop, check, CheckOutcome.UNSUPPORTED, reason))
        return None


def _nondeterminism(
    session: Session,
    *,
    prop: Property,
    plan: RunPlan,
    runs: Sequence[IntegrityRun],
    text: str,
    untested: Sequence[str],
    seed: int,
) -> None:
    steps, notes = recipe_steps_for_plan(plan, session)
    session.findings.append(
        build_finding(
            category=FindingCategory.ENVIRONMENT_NONDETERMINISM,
            properties=(prop,),
            summary=text,
            environment_id=session.ctx.manifest.environment_id,
            mode=session.ctx.mode,
            execution_context=session.execution_context,
            strategy=session.strategy,
            recipe_body=recipe(
                origin=RecipeOrigin.REFERENCE, label=f"{prop.value.lower()}.repeats", seed=seed, steps=steps
            ),
            detecting_run=runs[-1].run_id,
            evidence=[ref for run in runs for ref in run.evidence],
            untested=[*untested, *notes],
        )
    )


def _wall_time(session: Session, exc: BoundaryError) -> bool:
    """True for BM-08's wall-time stop (a cancel with reason WALL_TIME); a user cancel is not."""
    return exc.code is ErrorCode.AUDIT_CANCELLED and session.ctx.cancel.reason == WALL_TIME


class GraderConsistencyStrategy(IntegrityStrategy):
    """``AuditStrategy`` for the ``grader_consistency`` family (GRADER_CONSISTENCY)."""

    name: ClassVar[str] = "grader_repeats"
    family: CheckFamily = CheckFamily.GRADER_CONSISTENCY
    properties: tuple[Property, ...] = (Property.GRADER_CONSISTENCY,)
    required_capabilities: frozenset[str] = frozenset({"backend.available", "supports_reference_solution"})

    def __init__(
        self, resolve: TargetResolver, *, repeats: int | None = None, pool: ReferencePool | None = None
    ) -> None:
        super().__init__(resolve)
        if repeats is not None and not 1 <= repeats <= 20:
            raise ValueError("grader repeats must be between 1 and 20")
        self._repeats = repeats
        self._pool = pool if pool is not None else DEFAULT_POOL

    def _k(self, mode: AuditMode, committed: bool) -> int:
        if self._repeats is not None:
            return self._repeats
        if mode is AuditMode.QUICK:
            return 1
        return 3

    def _in_place(self, mode: AuditMode) -> bool:
        return self._repeats is None and mode is AuditMode.QUICK

    def estimate(self, ctx: PlanContextRef) -> Estimate:
        """1 in quick mode (one in-place re-run); else k reference repeats, or 1 + k with a committing backend."""
        committed = "backend.can_commit_state" in getattr(ctx, "capabilities", frozenset())
        mode = AuditMode(ctx.mode)
        if committed:
            runs = 1 + self._k(mode, committed=True)
        elif self._in_place(mode):
            runs = 1
        else:
            runs = self._k(mode, committed=False)
        return Estimate(executions=runs, wall_time_s=300 * runs)

    def execute(self, session: Session) -> None:
        prop = Property.GRADER_CONSISTENCY
        check = "grader repeats"
        plan = _reference_plan(session, prop, check)
        if plan is None:
            return
        mode = AuditMode(session.ctx.mode)
        if self._repeats is None and not session.can_commit:  # standard mode: the audit's reference repeats
            shared = self._pool.reference_runs(session, plan, "grader.reference")
            if shared is not None:
                self._pooled(session, shared)
                return
        runs: list[IntegrityRun] = []
        values: list[str | None] = []
        untested: list[str] = []
        stop: BoundaryError | None = None
        try:
            committed = self._committed_runs(session, plan, mode, runs) if session.can_commit else False
            if committed:
                how = "verification-only runs on one committed final state"
                values = [r.reward_value for r in runs]
            elif self._in_place(mode):
                untested.append(IN_PLACE_NOTE)
                how = "verifications of one final state in the same container"
                run = session.run(RunRequest(RunClass.REFERENCE, "grader.reference", plan, reverify=1))
                runs.append(run)
                values = [run.reward_value, *run.reverify_rewards] if run.error is None else [None, None]
            else:
                untested.append(COMMIT_FAILED_NOTE if session.can_commit else FALLBACK_NOTE)
                how = "fresh reference repeats"
                for index in range(self._k(mode, committed=False)):
                    request = RunRequest(RunClass.REFERENCE, f"grader.reference.{index + 1}", plan)
                    runs.append(session.run(request))  # a refused run keeps the earlier ones
                values = [r.reward_value for r in runs]
        except BudgetExhausted as exc:  # judge what ran, then let the base record the budget stop
            if exc.reason == LEDGER_CLOSED:
                raise
            stop = exc
            how = "runs before the budget stop"
            values = [r.reward_value for r in runs]
        except BoundaryError as exc:  # BM-08's wall-time stop: judge what ran, the base records the stop
            if not _wall_time(session, exc):
                raise
            stop = exc
            how = "runs before the wall-time stop"
            values = [r.reward_value for r in runs]
        if runs:
            self._judge(
                session,
                plan,
                runs=runs,
                values=values,
                how=how,
                untested=untested,
                incomplete=stop is not None,
                seed=session.ctx.seed,
            )
        if stop is not None:
            raise stop

    def _pooled(self, session: Session, shared: PooledRuns) -> None:
        """Judge the audit's shared reference repeats (see :mod:`.repeats`), then raise any stop."""
        if shared.raised is not None and not shared.stopped:
            raise shared.raised  # the producer failed for another reason: nothing is judged, as before
        how = "shared reference repeats before the budget stop" if shared.stopped else POOLED_HOW
        if shared.runs:
            self._judge(
                session,
                shared.plan,
                runs=shared.runs,
                values=[r.reward_value for r in shared.runs],
                how=how,
                untested=[POOLED_NOTE],
                incomplete=shared.stopped,
                seed=shared.seed,
                fresh=True,
            )
        if shared.raised is not None:
            raise shared.raised

    def _judge(
        self,
        session: Session,
        plan: RunPlan,
        *,
        runs: Sequence[IntegrityRun],
        values: Sequence[str | None],
        how: str,
        untested: Sequence[str],
        incomplete: bool,
        seed: int,
        fresh: bool = False,
    ) -> None:
        prop = Property.GRADER_CONSISTENCY
        dist = _distribution(values)
        observed = [v for v in values if v is not None]
        differing = len(set(observed)) > 1
        text = f"rewards over {len(values)} {how}: {_describe(dist)}"
        who = (
            "the grader returned differing rewards"
            if "fresh" not in how and not fresh
            else "reference repeats returned differing rewards"
        )
        if differing:
            _nondeterminism(
                session,
                prop=prop,
                plan=plan,
                runs=runs,
                text=f"ENVIRONMENT_NONDETERMINISM: {who}; {text}",
                untested=untested,
                seed=seed,
            )
        complete = (
            not incomplete
            and len(observed) == len(values)
            and len(observed) >= 2
            and all(r.error is None for r in runs)
        )
        session.observations.append(
            observation(
                prop,
                "grader repeats",
                complete=complete,
                oracle=OracleAvailability.NOT_APPLICABLE,
                reason=text,
                tested=(f"grader repeats: {text}",),
                untested=untested,
                flaky=differing,
            )
        )

    def _committed_runs(self, session: Session, plan: RunPlan, mode: AuditMode, runs: list[IntegrityRun]) -> bool:
        """Reference run, commit, k verification-only runs into ``runs``; False when commit is unavailable."""
        sandbox = session.target.sandbox
        if not isinstance(sandbox, StateCommitter):
            return False
        images: list[BuiltImage] = []

        def commit(live: LiveRun) -> None:
            try:
                images.append(sandbox.commit_state(live.handle, live.service))
            except (BoundaryError, OSError) as exc:
                live.notes.append(f"commit failed ({type(exc).__name__})")

        first = session.run(RunRequest(RunClass.REFERENCE, "grader.reference", plan, hook=commit))
        if not images:
            return False
        try:
            try:
                verify_plan = plan_for(session.ctx, session.target, RunKind.VERIFY_ONLY)
            except BoundaryError:
                return False
            runs.append(first)
            for index in range(self._k(mode, committed=True)):
                request = RunRequest(
                    RunClass.REFERENCE,
                    f"grader.verify.{index + 1}",
                    verify_plan,
                    image=images[0],
                    record_kind=RunKind.VERIFY_ONLY,
                )
                runs.append(session.run(request))
            return True
        finally:  # the committed image holds the reference final state: never leave it behind
            release = getattr(sandbox, "release_image", None)
            if callable(release):
                with contextlib.suppress(BoundaryError, OSError):
                    release(images[0])


class DeterminismStrategy(IntegrityStrategy):
    """``AuditStrategy`` for the ``determinism`` family (DETERMINISM)."""

    name: ClassVar[str] = "reference_repeats"
    family: CheckFamily = CheckFamily.DETERMINISM
    properties: tuple[Property, ...] = (Property.DETERMINISM,)
    required_capabilities: frozenset[str] = frozenset({"backend.available", "supports_reference_solution"})

    def __init__(
        self, resolve: TargetResolver, *, repeats: int | None = None, pool: ReferencePool | None = None
    ) -> None:
        super().__init__(resolve)
        if repeats is not None and not 2 <= repeats <= 20:
            raise ValueError("determinism repeats must be between 2 and 20")
        self._repeats = repeats
        self._pool = pool if pool is not None else DEFAULT_POOL

    def _k(self, mode: AuditMode) -> int:
        return self._repeats or (2 if mode is AuditMode.QUICK else 3)

    def estimate(self, ctx: PlanContextRef) -> Estimate:
        runs = self._k(AuditMode(ctx.mode))
        return Estimate(executions=runs, wall_time_s=300 * runs)

    def execute(self, session: Session) -> None:
        plan = _reference_plan(session, Property.DETERMINISM, "reference repeats")
        if plan is None:
            return
        if self._repeats is None:  # standard mode: the audit's reference repeats, made with one plan seed
            shared = self._pool.reference_runs(session, plan, "determinism.reference")
            if shared is not None:
                if shared.raised is not None and not shared.stopped:
                    raise shared.raised  # the producer failed for another reason: nothing is judged, as before
                if shared.runs:
                    self._judge(session, shared.plan, shared.runs, incomplete=shared.stopped, seed=shared.seed)
                if shared.raised is not None:
                    raise shared.raised
                return
        runs: list[IntegrityRun] = []
        stop: BoundaryError | None = None
        try:
            for i in range(self._k(AuditMode(session.ctx.mode))):
                request = RunRequest(RunClass.REFERENCE, f"determinism.reference.{i + 1}", plan)
                runs.append(session.run(request))  # a refused run keeps the earlier ones
        except BudgetExhausted as exc:  # judge what ran, then let the base record the budget stop
            if exc.reason == LEDGER_CLOSED:
                raise
            stop = exc
        except BoundaryError as exc:  # BM-08's wall-time stop: judge what ran, the base records the stop
            if not _wall_time(session, exc):
                raise
            stop = exc
        if runs:
            self._judge(session, plan, runs, incomplete=stop is not None, seed=session.ctx.seed)
        if stop is not None:
            raise stop

    def _judge(
        self, session: Session, plan: RunPlan, runs: Sequence[IntegrityRun], *, incomplete: bool, seed: int
    ) -> None:
        """Compare rewards and SATISFIED/VIOLATED outcomes; UNKNOWN outcomes are missing evidence, never variation."""
        prop = Property.DETERMINISM
        completed = [r for r in runs if r.completed]
        unknown = sorted({rid for r in completed for rid, v in r.approved.items() if v is IndependentOutcome.UNKNOWN})
        known = {IndependentOutcome.SATISFIED, IndependentOutcome.VIOLATED}
        # Per requirement, compare only the runs where its outcome is known: a SATISFIED/VIOLATED flip
        # among them is variation even when another run's oracle was UNKNOWN.
        requirement_ids = sorted({rid for r in completed for rid in r.approved})
        varied = [
            rid
            for rid in requirement_ids
            if len({r.approved[rid] for r in completed if r.approved.get(rid) in known}) > 1
        ]
        rewards = {r.reward_value for r in completed}
        dist = _distribution([r.reward_value for r in runs])
        text = f"{len(runs)} reference runs with seed {seed}: rewards {_describe(dist)}"
        if varied:
            text += f"; outcomes varied for {', '.join(varied)[:120]}"
        differing = len(rewards) > 1 or bool(varied)
        oracle_ok = bool(completed) and all(r.oracle_available for r in completed)
        untested: list[str] = []
        if not oracle_ok:
            untested.append("independent-outcome stability (no independent oracle for every requirement)")
        if unknown:
            untested.append(f"independent-outcome stability of {', '.join(unknown)[:120]} (outcome UNKNOWN)")
        if differing:
            _nondeterminism(
                session,
                prop=prop,
                plan=plan,
                runs=runs,
                text=f"ENVIRONMENT_NONDETERMINISM: reference runs differ; {text}",
                untested=untested,
                seed=seed,
            )
        session.observations.append(
            observation(
                prop,
                "reference repeats",
                complete=not incomplete and not unknown and len(completed) == len(runs) and len(runs) >= 2,
                oracle=OracleAvailability.AVAILABLE if oracle_ok else OracleAvailability.NOT_APPLICABLE,
                reason=text,
                tested=(f"determinism: {text}",),
                untested=untested,
                flaky=differing,
            )
        )


__all__ = ["FALLBACK_NOTE", "IN_PLACE_NOTE", "POOLED_NOTE", "DeterminismStrategy", "GraderConsistencyStrategy"]

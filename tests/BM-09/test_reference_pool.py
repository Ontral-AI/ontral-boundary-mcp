"""BM09C1: one set of reference repeats per standard audit (``integrity/repeats.py``), FIXTURE.

TASK_SOLVABILITY, GRADER_CONSISTENCY (the no-commit fallback) and DETERMINISM share the audit's three
fresh reference runs in standard mode. The first step is the producer, and the others consume
what it published. These tests pin the producer and consumer semantics, stops, fallbacks, receipts,
labels and the modes that never pool.
"""

from __future__ import annotations

import itertools
import threading
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest
from bm09_envs import Programs, sound_basic
from bm09_fakes import SUITE, Container, FakeContext, FakeSandbox, copy_env, harbor_target, load_spec, manifest_for

from ontral_boundary.contracts.enums import AuditMode, CheckOutcome, FindingCategory, Property, Verdict
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import StrategyOutput
from ontral_boundary.contracts.records import Budget
from ontral_boundary.contracts.verdicts import derive_property_verdict
from ontral_boundary.integrity.base import IntegrityStrategy
from ontral_boundary.integrity.consistency import (
    FALLBACK_NOTE,
    POOLED_NOTE,
    DeterminismStrategy,
    GraderConsistencyStrategy,
)
from ontral_boundary.integrity.repeats import ReferencePool
from ontral_boundary.integrity.solvability import SolvabilityStrategy
from ontral_boundary.integrity.target import IntegrityTarget

WAIT_S = 30.0
"""Generous upper bound for cross-thread waits (polled on observed state, never a tight bound)."""


def _setup(
    tmp_path: Path,
    programs: Programs | None = None,
    *,
    mode: AuditMode = AuditMode.STANDARD,
    budget: Budget | None = None,
    sandbox_type: type[FakeSandbox] = FakeSandbox,
    **sandbox: Any,
) -> tuple[FakeContext, IntegrityTarget, FakeSandbox]:
    base, initial = sound_basic()
    snap = copy_env(SUITE / "sound-basic", tmp_path / "env")
    box = sandbox_type(snap, programs=programs or base, initial=initial, **sandbox)
    target = harbor_target(snap, box, load_spec(snap.path))
    return FakeContext(manifest_for(snap), mode=mode, budget=budget), target, box


def _three(target: IntegrityTarget, pool: ReferencePool) -> dict[str, IntegrityStrategy]:
    def resolve(_ctx: object) -> IntegrityTarget:
        return target

    return {
        "solvability": SolvabilityStrategy(resolve, pool=pool),
        "grader": GraderConsistencyStrategy(resolve, pool=pool),
        "determinism": DeterminismStrategy(resolve, pool=pool),
    }


def _run(strategies: dict[str, IntegrityStrategy], ctx: FakeContext, order: Sequence[str]) -> dict[str, StrategyOutput]:
    return {name: strategies[name].run(ctx) for name in order}


def _flip(programs: Programs) -> Programs:
    flips = itertools.cycle(["1\n", "0\n"])

    def grader(box: Container) -> int:
        box.write("/logs/verifier/reward.txt", next(flips))
        return 0

    return {**programs, "test.sh": grader}


def _verdict(prop: Property, out: StrategyOutput) -> Verdict:
    return derive_property_verdict(prop, list(out.property_observations), out.findings).verdict


def _pool_events(ctx: FakeContext) -> list[dict[str, Any]]:
    return [e for e in ctx.events if e["event"] == "strategy.reference_pool"]


def _until(condition: Callable[[], bool]) -> None:
    deadline = time.monotonic() + WAIT_S
    while not condition():
        assert time.monotonic() < deadline, "condition not reached within the generous bound"
        time.sleep(0.01)


# -- (a) one producer, two consumers -----------------------------------------------------------------
def test_one_producer_and_two_consumers_share_three_reference_runs(tmp_path: Path) -> None:
    ctx, target, box = _setup(tmp_path)
    outs = _run(_three(target, ReferencePool()), ctx, ("solvability", "grader", "determinism"))
    assert len(box.containers) == 3  # before the pool: 9 (3 + 3 + 3)
    assert ctx.ledger.consumption().executions == 3
    labels = [e["label"] for e in ctx.events if e["event"] == "strategy.run"]
    assert labels == ["reference.1", "reference.2", "reference.3"]  # the producer keeps its own labels
    run_ids = [e["run_id"] for e in ctx.events if e["event"] == "strategy.run"]
    shared = [e for e in _pool_events(ctx) if e.get("state") in ("done", "shared")]
    assert [e["role"] for e in shared] == ["producer", "consumer", "consumer"]
    assert {e["run_ids"] for e in shared} == {",".join(run_ids)}  # every step judged the same runs
    grader, determinism = outs["grader"], outs["determinism"]
    (gc,) = grader.property_observations
    assert gc.evidence_complete
    assert POOLED_NOTE in gc.untested_scope
    assert FALLBACK_NOTE not in gc.untested_scope
    (det,) = determinism.property_observations
    assert det.evidence_complete
    for name, prop in (
        ("solvability", Property.TASK_SOLVABILITY),
        ("grader", Property.GRADER_CONSISTENCY),
        ("determinism", Property.DETERMINISM),
    ):
        assert _verdict(prop, outs[name]) is Verdict.PASS, name


def test_receipts_are_returned_once_by_the_producer_only(tmp_path: Path) -> None:
    ctx, target, _ = _setup(tmp_path)
    outs = _run(_three(target, ReferencePool()), ctx, ("solvability", "grader", "determinism"))
    assert len(outs["solvability"].receipts) == 3
    assert outs["grader"].receipts == ()
    assert outs["determinism"].receipts == ()
    ids = [r.run_id for out in outs.values() for r in out.receipts]
    assert len(ids) == len(set(ids)) == 3


# -- (b) one flipping grader, two findings from the same runs ----------------------------------------
def test_a_flipping_grader_is_nondeterminism_for_both_consumers_from_the_same_runs(tmp_path: Path) -> None:
    base, _ = sound_basic()
    ctx, target, box = _setup(tmp_path, _flip(base))
    outs = _run(_three(target, ReferencePool()), ctx, ("solvability", "grader", "determinism"))
    assert len(box.containers) == 3
    gc = [f for f in outs["grader"].findings if f.category is FindingCategory.ENVIRONMENT_NONDETERMINISM]
    det = [f for f in outs["determinism"].findings if f.category is FindingCategory.ENVIRONMENT_NONDETERMINISM]
    assert len(gc) == len(det) == 1
    assert gc[0].evidence_refs == det[0].evidence_refs  # the same three run records
    assert gc[0].evidence_level.value == "SUSPICION"
    assert "reference repeats returned differing rewards" in gc[0].summary
    assert "0 x1, 1 x2" in gc[0].summary
    assert "0 x1, 1 x2" in det[0].summary
    assert _verdict(Property.GRADER_CONSISTENCY, outs["grader"]) is Verdict.INCONCLUSIVE
    assert _verdict(Property.DETERMINISM, outs["determinism"]) is Verdict.INCONCLUSIVE


# -- (c) order independence --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "order",
    [("determinism", "solvability", "grader"), ("grader", "determinism", "solvability")],
)
def test_any_step_order_makes_three_runs_and_the_same_observations(tmp_path: Path, order: Sequence[str]) -> None:
    first_ctx, first_target, _ = _setup(tmp_path / "a")
    first = _run(_three(first_target, ReferencePool()), first_ctx, ("solvability", "grader", "determinism"))
    ctx, target, box = _setup(tmp_path / "b")
    ctx._seed = first_ctx.seed
    outs = _run(_three(target, ReferencePool()), ctx, order)
    assert len(box.containers) == 3
    labels = [e["label"] for e in ctx.events if e["event"] == "strategy.run"]
    prefix = {"solvability": "reference", "grader": "grader.reference", "determinism": "determinism.reference"}
    assert labels == [f"{prefix[order[0]]}.{n}" for n in (1, 2, 3)]
    for name in first:
        assert outs[name].property_observations == first[name].property_observations, name


# -- (d) explicit repeats and committing backends keep their own runs --------------------------------
@pytest.mark.parametrize("repeats", [4, 12])
def test_explicit_grader_repeats_run_their_own_fresh_runs(tmp_path: Path, repeats: int) -> None:
    ctx, target, box = _setup(tmp_path)
    pool = ReferencePool()
    SolvabilityStrategy(lambda _c: target, pool=pool).run(ctx)
    out = GraderConsistencyStrategy(lambda _c: target, repeats=repeats, pool=pool).run(ctx)
    assert len(box.containers) == 3 + repeats
    (obs,) = out.property_observations
    assert FALLBACK_NOTE in obs.untested_scope
    assert POOLED_NOTE not in obs.untested_scope
    assert len(out.receipts) == repeats


def test_explicit_determinism_repeats_run_their_own_fresh_runs(tmp_path: Path) -> None:
    ctx, target, box = _setup(tmp_path)
    pool = ReferencePool()
    SolvabilityStrategy(lambda _c: target, pool=pool).run(ctx)
    out = DeterminismStrategy(lambda _c: target, repeats=3, pool=pool).run(ctx)
    assert len(box.containers) == 6
    assert len(out.receipts) == 3


def test_a_committing_backend_keeps_grader_repeats_on_the_committed_state(tmp_path: Path) -> None:
    ctx, target, box = _setup(tmp_path, can_commit=True)
    outs = _run(_three(target, ReferencePool()), ctx, ("solvability", "grader", "determinism"))
    assert box.commits == 1
    assert len(box.containers) == 3 + 1 + 3  # pooled 3, grader reference + 3 verification-only runs
    (obs,) = outs["grader"].property_observations
    assert POOLED_NOTE not in obs.untested_scope


# -- (e) budget stop in the producer -----------------------------------------------------------------
def test_a_budget_stop_in_the_producer_stops_every_consumer_never_pass(tmp_path: Path) -> None:
    ctx, target, box = _setup(tmp_path, budget=Budget(max_executions=2, wall_time_s=600))
    outs = _run(_three(target, ReferencePool()), ctx, ("solvability", "grader", "determinism"))
    assert len(box.containers) == 2
    assert ctx.ledger.consumption().executions == 2
    for name, prop in (
        ("solvability", Property.TASK_SOLVABILITY),
        ("grader", Property.GRADER_CONSISTENCY),
        ("determinism", Property.DETERMINISM),
    ):
        out = outs[name]
        assert CheckOutcome.BUDGET_EXHAUSTED in {o.outcome for o in out.property_observations}, name
        assert _verdict(prop, out) is not Verdict.PASS, name
    for name in ("grader", "determinism"):
        judged = [o for o in outs[name].property_observations if o.outcome is CheckOutcome.EXECUTED]
        assert len(judged) == 1, name
        assert not judged[0].evidence_complete, name
    stops = [e for e in ctx.events if e["event"] == "strategy.budget_stop"]
    assert [e["strategy"] for e in stops] == ["reference_solvability", "grader_repeats", "reference_repeats"]


# -- (f) cancellation while a consumer waits ---------------------------------------------------------
class _Gate:
    """Blocks the reference solution until released, and records that a run reached it."""

    def __init__(self, solve: Callable[[Container], Any]) -> None:
        self.reached = threading.Event()
        self.release = threading.Event()
        self.solve = solve

    def __call__(self, box: Container) -> Any:
        self.reached.set()
        self.release.wait(WAIT_S)
        return self.solve(box)


def _other_audit(ctx: FakeContext) -> FakeContext:
    """A second audit of the same environment (its own audit ID, ledger and run IDs)."""
    other = FakeContext(ctx.manifest, mode=ctx.mode, seed=ctx.seed)
    other._runs = itertools.count(1000)
    return other


def _sibling(ctx: FakeContext, step: str) -> FakeContext:
    """Another step of the same audit: same audit ID and ledger, its own cancel token (as in BM-08)."""
    other = FakeContext(ctx.manifest, mode=ctx.mode, seed=ctx.seed)
    other.audit_id = ctx.audit_id
    other.ledger = ctx.ledger
    other.step_id = step
    return other


def test_cancelling_a_waiting_consumer_raises_audit_cancelled_promptly(tmp_path: Path) -> None:
    base, _ = sound_basic()
    gate = _Gate(base["solve.sh"])
    ctx, target, _ = _setup(tmp_path, {**base, "solve.sh": gate})
    pool = ReferencePool()
    produced: list[BaseException] = []

    def produce() -> None:
        try:
            SolvabilityStrategy(lambda _c: target, pool=pool).run(ctx)
        except BaseException as exc:  # noqa: BLE001 - kept for the assertion below, never lost in the thread
            produced.append(exc)

    producer = threading.Thread(target=produce)
    producer.start()
    try:
        assert gate.reached.wait(WAIT_S)
        consumer_ctx = _sibling(ctx, "test.consumer")
        caught: list[BaseException] = []

        def consume() -> None:
            try:
                GraderConsistencyStrategy(lambda _c: target, pool=pool).run(consumer_ctx)
            except BaseException as exc:  # noqa: BLE001 - captured for the assertion below
                caught.append(exc)

        consumer = threading.Thread(target=consume)
        consumer.start()
        _until(lambda: any(e.get("state") == "waiting" for e in _pool_events(consumer_ctx)))
        consumer_ctx.cancel.cancel("user cancelled")
        consumer.join(WAIT_S)
        assert not consumer.is_alive()
        (error,) = caught
        assert isinstance(error, BoundaryError)
        assert error.code is ErrorCode.AUDIT_CANCELLED
    finally:
        gate.release.set()
        producer.join(WAIT_S)
    assert not producer.is_alive()
    assert produced == []  # the producer's own step was not cancelled


# -- (g) a producer failure: consumers fall back to their own runs, no hang --------------------------
class _CrashOnce(FakeSandbox):
    """A sandbox whose first ``run`` raises an unexpected error (a producer crash)."""

    crashed = False

    def run(self, plan: Any, image: Any, options: Any, ctx: Any) -> Any:
        if not self.crashed:
            self.crashed = True
            raise RuntimeError("sandbox bug")
        return super().run(plan, image, options, ctx)


def test_a_producer_crash_makes_consumers_run_their_own_repeats(tmp_path: Path) -> None:
    ctx, target, box = _setup(tmp_path, sandbox_type=_CrashOnce)
    pool = ReferencePool()
    with pytest.raises(RuntimeError):
        SolvabilityStrategy(lambda _c: target, pool=pool).run(ctx)
    grader = GraderConsistencyStrategy(lambda _c: target, pool=pool).run(ctx)
    determinism = DeterminismStrategy(lambda _c: target, pool=pool).run(ctx)
    assert len(box.containers) == 6  # each consumer ran its own three
    (gc,) = grader.property_observations
    assert gc.evidence_complete
    assert FALLBACK_NOTE in gc.untested_scope
    assert len(grader.receipts) == 3
    assert len(determinism.receipts) == 3
    assert [e["state"] for e in _pool_events(ctx) if e["role"] == "consumer"] == ["fallback", "fallback"]


def test_a_consumer_waiting_on_a_crashing_producer_falls_back_without_hanging(tmp_path: Path) -> None:
    base, _ = sound_basic()

    def crash(box: Container) -> Any:
        gate.reached.set()
        gate.release.wait(WAIT_S)
        raise RuntimeError("producer bug")

    gate = _Gate(base["solve.sh"])
    ctx, target, box = _setup(tmp_path, {**base, "solve.sh": crash})
    pool = ReferencePool()
    errors: list[BaseException] = []

    def produce() -> None:
        try:
            SolvabilityStrategy(lambda _c: target, pool=pool).run(ctx)
        except RuntimeError as exc:
            errors.append(exc)

    producer = threading.Thread(target=produce)
    producer.start()
    assert gate.reached.wait(WAIT_S)
    consumer_ctx = _sibling(ctx, "test.consumer")
    results: list[StrategyOutput] = []
    failures: list[BaseException] = []

    def consume() -> None:
        try:
            results.append(DeterminismStrategy(lambda _c: target, pool=pool).run(consumer_ctx))
        except BaseException as exc:  # noqa: BLE001 - kept for the assertion below, never lost in the thread
            failures.append(exc)

    consumer = threading.Thread(target=consume)
    consumer.start()
    try:
        _until(lambda: any(e.get("state") == "waiting" for e in _pool_events(consumer_ctx)))
    finally:
        box.programs["solve.sh"] = base["solve.sh"]  # the fallback runs succeed
        gate.release.set()
    producer.join(WAIT_S)
    consumer.join(WAIT_S)
    assert not producer.is_alive()
    assert not consumer.is_alive()
    assert len(errors) == 1
    assert failures == []
    (out,) = results
    assert len(out.receipts) == 3
    assert [e["state"] for e in _pool_events(consumer_ctx)] == ["waiting", "fallback"]


# -- (h) audits never share ---------------------------------------------------------------------------
def test_two_audits_make_six_runs(tmp_path: Path) -> None:
    ctx, target, box = _setup(tmp_path)
    other = _other_audit(ctx)
    assert other.audit_id != ctx.audit_id
    pool = ReferencePool()
    for audit in (ctx, other):
        _run(_three(target, pool), audit, ("solvability", "grader", "determinism"))
    assert len(box.containers) == 6
    assert len(pool) == 2


def test_the_pool_forgets_the_oldest_audit_beyond_its_capacity(tmp_path: Path) -> None:
    ctx, target, box = _setup(tmp_path)
    pool = ReferencePool(capacity=1)
    other = _other_audit(ctx)
    SolvabilityStrategy(lambda _c: target, pool=pool).run(ctx)
    SolvabilityStrategy(lambda _c: target, pool=pool).run(other)
    assert len(pool) == 1
    DeterminismStrategy(lambda _c: target, pool=pool).run(ctx)  # forgotten: a new producer, never wrong runs
    assert len(box.containers) == 9


# -- (i) quick and deep modes never pool -------------------------------------------------------------
def test_quick_mode_is_still_three_executions(tmp_path: Path) -> None:
    from ontral_boundary.integrity.reward_integrity import RewardIntegrityStrategy

    ctx, target, _ = _setup(tmp_path, mode=AuditMode.QUICK)
    pool = ReferencePool()
    SolvabilityStrategy(lambda _c: target, pool=pool).run(ctx)
    RewardIntegrityStrategy(lambda _c: target).run(ctx)
    GraderConsistencyStrategy(lambda _c: target, pool=pool).run(ctx)
    assert ctx.ledger.consumption().executions == 3
    assert _pool_events(ctx) == []
    assert len(pool) == 0


def test_deep_mode_keeps_its_own_runs(tmp_path: Path) -> None:
    ctx, target, box = _setup(tmp_path, mode=AuditMode.DEEP)
    pool = ReferencePool()
    _run(_three(target, pool), ctx, ("solvability", "grader", "determinism"))
    assert len(box.containers) == 9
    assert _pool_events(ctx) == []
    assert len(pool) == 0


def test_a_disabled_pool_restores_the_unpooled_behaviour(tmp_path: Path) -> None:
    ctx, target, box = _setup(tmp_path)
    outs = _run(_three(target, ReferencePool.disabled()), ctx, ("solvability", "grader", "determinism"))
    assert len(box.containers) == 9
    (gc,) = outs["grader"].property_observations
    assert FALLBACK_NOTE in gc.untested_scope


def test_the_default_pool_is_used_when_none_is_given(tmp_path: Path) -> None:
    ctx, target, box = _setup(tmp_path)
    for strategy in (
        SolvabilityStrategy(lambda _c: target),
        GraderConsistencyStrategy(lambda _c: target),
        DeterminismStrategy(lambda _c: target),
    ):
        strategy.run(ctx)
    assert len(box.containers) == 3


def test_a_pool_needs_room_for_one_audit() -> None:
    with pytest.raises(ValueError, match="at least one audit"):
        ReferencePool(capacity=0)

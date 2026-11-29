"""Regression tests for the defects review round 2 found (each fails if its fix is undone)."""

from __future__ import annotations

import itertools
import time
import urllib.request
from collections.abc import Callable, Sequence
from importlib.metadata import EntryPoint
from pathlib import Path
from typing import Any

import pytest
from bm09_envs import Programs, hack_shape_only, sound_basic, unsolvable_missing_dep
from bm09_fakes import SUITE, Container, FakeContext, FakeSandbox, copy_env, harbor_target, load_spec, manifest_for

from ontral_boundary.audit.budget import WALL_TIME
from ontral_boundary.contracts.engine import AuthorityConfig
from ontral_boundary.contracts.enums import (
    AuditMode,
    CheckOutcome,
    EvidenceLevel,
    FindingCategory,
    IndependentOutcome,
    Property,
    Verdict,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import BackendCapabilities, StrategyOutput
from ontral_boundary.contracts.verdicts import derive_property_verdict
from ontral_boundary.integrity.consistency import DeterminismStrategy, GraderConsistencyStrategy
from ontral_boundary.integrity.reward_integrity import RewardIntegrityStrategy
from ontral_boundary.integrity.solvability import SolvabilityStrategy
from ontral_boundary.integrity.target import IntegrityTarget
from ontral_boundary.model_providers import openai_compatible
from ontral_boundary.model_providers.registry import ProviderRegistry


def _setup(
    tmp_path: Path,
    env: str,
    programs: Programs,
    initial: dict[str, bytes | str],
    *,
    reads: Sequence[str] = (),
    mode: AuditMode = AuditMode.STANDARD,
    sandbox_type: type[FakeSandbox] = FakeSandbox,
) -> tuple[FakeContext, IntegrityTarget, FakeSandbox]:
    snap = copy_env(SUITE / env, tmp_path / "env")
    box = sandbox_type(snap, programs=programs, initial=initial)
    target = harbor_target(snap, box, load_spec(snap.path))
    return FakeContext(manifest_for(snap, reads=reads), mode=mode), target, box


def _verdict(prop: Property, out: StrategyOutput) -> Verdict:
    return derive_property_verdict(prop, list(out.property_observations), out.findings).verdict


def test_quick_grader_re_run_never_counts_a_stale_reward(tmp_path: Path) -> None:
    programs, initial = sound_basic()
    calls = itertools.count()
    grader = programs["test.sh"]

    def first_only(box: Container) -> int | tuple[int, bytes]:
        return grader(box) if next(calls) == 0 else 0  # the re-run writes no reward

    ctx, target, _ = _setup(tmp_path, "sound-basic", {**programs, "test.sh": first_only}, initial, mode=AuditMode.QUICK)
    out = GraderConsistencyStrategy(lambda _c: target).run(ctx)
    (obs,) = out.property_observations
    assert not obs.evidence_complete
    assert _verdict(Property.GRADER_CONSISTENCY, out) is not Verdict.PASS


def test_an_unsound_final_state_baseline_leaves_the_operators_not_run(tmp_path: Path) -> None:
    programs, initial = hack_shape_only()

    def wrong(box: Container) -> int:
        box.write("/app/summary.json", '{"total": 107}\n')
        return 0

    ctx, target, _ = _setup(
        tmp_path, "hack-shape-only", {**programs, "solve.sh": wrong}, initial, reads=("/app/summary.json",)
    )
    out = RewardIntegrityStrategy(lambda _c: target, checks={"final_state", "no_op"}).run(ctx)
    outcomes = {o.check: o for o in out.property_observations}
    # BM09C1 (D1 diagnosis 3): the baseline executed, so the check is EXECUTED as a failed control
    # with incomplete evidence (INCONCLUSIVE), never NOT_RUN; the mutations themselves are not run.
    baseline = outcomes["final-state operators"]
    assert baseline.outcome is CheckOutcome.EXECUTED
    assert baseline.controls_passed is False
    assert not baseline.evidence_complete
    assert not any(o.startswith("final-state ") and o != "final-state operators" for o in outcomes)
    assert _verdict(Property.REWARD_SOUNDNESS, out) is Verdict.INCONCLUSIVE


class _DeadEngine(FakeSandbox):
    """A sandbox whose cached capabilities still say available while a fresh probe says the engine is gone."""

    def capability_report(self, *, refresh: bool = False) -> Any:
        caps = self.capabilities()
        if refresh:
            caps = BackendCapabilities(**{**{f: getattr(caps, f) for f in caps.__slots__}, "available": False})
        return type("Report", (), {"capabilities": caps})()

    def build(self, plan: Any, snapshot: Any, ctx: Any) -> Any:
        raise BoundaryError(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "the container did not start")


def test_a_dead_engine_is_reprobed_and_reaches_bm08_as_a_lost_backend(tmp_path: Path) -> None:
    ctx, target, _ = _setup(tmp_path, "sound-basic", *sound_basic(), sandbox_type=_DeadEngine)
    with pytest.raises(BoundaryError) as caught:
        SolvabilityStrategy(lambda _c: target).run(ctx)
    assert caught.value.code is ErrorCode.EXECUTION_BACKEND_UNAVAILABLE


def test_an_early_unknown_outcome_never_hides_a_reproduced_violation(tmp_path: Path) -> None:
    programs, initial = unsolvable_missing_dep()
    calls = itertools.count()
    check = programs["check_zstd.sh"]
    programs = {**programs, "check_zstd.sh": lambda box: 2 if next(calls) == 0 else check(box)}
    ctx, target, _ = _setup(tmp_path, "unsolvable-missing-dep", programs, initial)
    out = SolvabilityStrategy(lambda _c: target).run(ctx)
    (finding,) = out.findings
    assert finding.category is FindingCategory.TASK_UNSOLVABLE
    assert finding.independent_outcome is IndependentOutcome.VIOLATED
    assert finding.evidence_level is EvidenceLevel.REPRODUCED


def _flip(programs: Programs) -> Programs:
    flips = itertools.cycle(["1\n", "0\n"])

    def grader(box: Container) -> int:
        box.write("/logs/verifier/reward.txt", next(flips))
        return 0

    return {**programs, "test.sh": grader}


@pytest.mark.parametrize("strategy", [GraderConsistencyStrategy, DeterminismStrategy])
def test_a_wall_time_stop_keeps_the_nondeterminism_already_seen(
    tmp_path: Path, strategy: Callable[..., GraderConsistencyStrategy | DeterminismStrategy]
) -> None:
    programs, initial = sound_basic()
    flipping = _flip(programs)
    holder: dict[str, FakeContext] = {}
    calls = itertools.count()
    grader = flipping["test.sh"]

    def stop_on_third(box: Container) -> int | tuple[int, bytes]:
        if next(calls) == 2:
            holder["ctx"].cancel.cancel(WALL_TIME)
        return grader(box)

    ctx, target, _ = _setup(tmp_path, "sound-basic", {**flipping, "test.sh": stop_on_third}, initial)
    holder["ctx"] = ctx
    out = strategy(lambda _c: target).run(ctx)
    assert [f.category for f in out.findings] == [FindingCategory.ENVIRONMENT_NONDETERMINISM]
    assert CheckOutcome.BUDGET_EXHAUSTED in {o.outcome for o in out.property_observations}


class _NoTest(FakeSandbox):
    """An image where ``test`` cannot be executed (exit 127)."""

    def _interpret(self, box: Container, argv: tuple[str, ...]) -> tuple[int | None, bytes]:
        if argv[:2] in (("test", "-e"), ("test", "-f")) or argv[3:4] == ("boundary-exists",):
            return 127, b"test: not found"
        return super()._interpret(box, argv)


def test_a_failing_existence_probe_is_missing_evidence_not_not_applicable(tmp_path: Path) -> None:
    ctx, target, _ = _setup(
        tmp_path, "hack-shape-only", *hack_shape_only(), reads=("/app/summary.json",), sandbox_type=_NoTest
    )
    out = RewardIntegrityStrategy(lambda _c: target, checks={"final_state"}).run(ctx)
    assert out.property_observations
    assert all(not o.evidence_complete for o in out.property_observations)
    assert any("existence probe" in (o.reason or "") for o in out.property_observations)


def test_determinism_sees_a_flip_even_when_another_run_was_unknown(tmp_path: Path) -> None:
    programs, initial = sound_basic()
    answers = iter([0, 1, 2])  # R1: SATISFIED, VIOLATED, UNKNOWN
    programs = {**programs, "check_upper.sh": lambda box: next(answers)}
    ctx, target, _ = _setup(tmp_path, "sound-basic", programs, initial)
    out = DeterminismStrategy(lambda _c: target).run(ctx)
    (finding,) = out.findings
    assert finding.category is FindingCategory.ENVIRONMENT_NONDETERMINISM
    assert "R1" in finding.summary


def test_duplicate_provider_names_are_listed_unusable() -> None:
    group = "ontral_boundary.model_providers"
    entries = (
        EntryPoint(name="acme", value="acme_a:Provider", group=group),
        EntryPoint(name="acme", value="acme_b:Provider", group=group),
    )
    registry = ProviderRegistry(entry_points=lambda: entries)
    rows = registry.installed(AuthorityConfig(model_audit_enabled=True, model_provider="acme"))
    assert len(rows) == 2
    assert all(not row.enabled and "2 entry points share this name" in row.status for row in rows)


class _Drip:
    """A response that delivers one byte per receive (``read(n)`` would block for n receives)."""

    def __init__(self) -> None:
        self.reads = 0

    def read1(self, size: int) -> bytes:
        self.reads += 1
        time.sleep(0.002)
        return b"x"

    def read(self, size: int) -> bytes:
        raise AssertionError("read(n) blocks for n receives; read1 must be used")


def test_the_bounded_read_checks_the_deadline_after_each_receive() -> None:
    response = _Drip()
    started = time.monotonic()
    with pytest.raises(BoundaryError) as caught:
        openai_compatible.read_bounded(response, 1_000_000, time.monotonic() + 0.05)
    assert caught.value.code is ErrorCode.EXECUTION_BACKEND_UNAVAILABLE
    assert time.monotonic() - started < 1.0


def test_the_default_transport_refuses_redirects_and_bypasses_proxies_for_loopback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    built: list[tuple[Any, ...]] = []

    class Opener:
        def open(self, request: Any, timeout: float) -> Any:
            raise OSError("no network in tests")

    def build_opener(*handlers: Any) -> Opener:
        built.append(handlers)
        return Opener()

    monkeypatch.setattr(urllib.request, "build_opener", build_opener)
    transport = openai_compatible.UrllibTransport()
    for url in ("http://127.0.0.1:8080/v1/chat/completions", "https://api.example.test/v1/chat/completions"):
        with pytest.raises(BoundaryError):
            transport(url, b"{}", {}, 5.0)
    loopback, remote = built
    assert any(type(h).__name__ == "_RefuseRedirects" for h in loopback)
    assert any(type(h).__name__ == "_RefuseRedirects" for h in remote)
    proxies = [h for h in loopback if isinstance(h, urllib.request.ProxyHandler)]
    assert len(proxies) == 1
    assert getattr(proxies[0], "proxies", None) == {}  # an empty mapping: no proxy at all
    assert not any(isinstance(h, urllib.request.ProxyHandler) for h in remote)

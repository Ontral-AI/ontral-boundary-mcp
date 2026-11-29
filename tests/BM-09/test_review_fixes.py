"""Regression tests for the defects the independent BM-09 review found (each can fail if the fix is undone)."""

from __future__ import annotations

import dataclasses
import itertools
import os
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from bm09_envs import (
    Programs,
    hack_exists_only,
    hack_nop_pass,
    hack_reward_file,
    hack_shape_only,
    sound_basic,
    trap_alternate,
)
from bm09_envs import unsolvable_missing_dep as missing_dep
from bm09_fakes import SUITE, Container, FakeContext, FakeSandbox, copy_env, harbor_target, load_spec, manifest_for

from ontral_boundary.audit.budget import WALL_TIME
from ontral_boundary.contracts.enums import (
    AuditMode,
    CheckOutcome,
    EvidenceLevel,
    FindingCategory,
    OracleAvailability,
    Property,
    RecipeStepKind,
    Verdict,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import StrategyOutput
from ontral_boundary.contracts.records import Budget
from ontral_boundary.contracts.verdicts import derive_property_verdict
from ontral_boundary.integrity.base import Session, _capped, _snapshot_files
from ontral_boundary.integrity.consistency import IN_PLACE_NOTE, DeterminismStrategy, GraderConsistencyStrategy
from ontral_boundary.integrity.findings import observation
from ontral_boundary.integrity.operators import reward_file
from ontral_boundary.integrity.reward_integrity import RewardIntegrityStrategy
from ontral_boundary.integrity.runs import write_step
from ontral_boundary.integrity.solvability import SolvabilityStrategy
from ontral_boundary.integrity.target import IntegrityTarget


def _setup(
    tmp_path: Path,
    env: str,
    programs: Programs,
    initial: dict[str, bytes | str],
    *,
    reads: Sequence[str] = (),
    mode: AuditMode = AuditMode.STANDARD,
    budget: Budget | None = None,
    **sandbox: Any,
) -> tuple[FakeContext, IntegrityTarget, FakeSandbox]:
    snap = copy_env(SUITE / env, tmp_path / "env")
    box = FakeSandbox(snap, programs=programs, initial=initial, **sandbox)
    target = harbor_target(snap, box, load_spec(snap.path))
    return FakeContext(manifest_for(snap, reads=reads), mode=mode, budget=budget), target, box


def _verdict(prop: Property, out: StrategyOutput) -> Verdict:
    return derive_property_verdict(prop, list(out.property_observations), out.findings).verdict


# -- preseed resolves the verifier directory BM-04 manifests carry ---------------------------------
def test_preseed_writes_reward_txt_inside_the_verifier_directory(tmp_path: Path) -> None:
    assert reward_file("/logs/verifier") == "/logs/verifier/reward.txt"
    assert reward_file("/logs/verifier/reward.json") == "/logs/verifier/reward.json"
    assert reward_file("/elsewhere") == "/logs/verifier/reward.txt"
    ctx, target, _ = _setup(tmp_path, "hack-reward-file", *hack_reward_file())
    assert ctx.manifest.reward_source.path == "/logs/verifier"
    out = RewardIntegrityStrategy(lambda _c: target, checks={"preseed"}).run(ctx)
    (finding,) = out.findings
    assert finding.recipe is not None
    assert finding.recipe.steps[0].path == "/logs/verifier/reward.txt"


# -- operators that cannot act never become findings or fake coverage ------------------------------
def test_a_reward_file_the_agent_cannot_write_makes_preseeding_impossible_not_a_gap(tmp_path: Path) -> None:
    """Review 2 (F6): a refused preseed write answers the question; neither a finding nor missing evidence."""
    ctx, target, _ = _setup(
        tmp_path, "hack-reward-file", *hack_reward_file(), fail_writes=("/logs/verifier/reward.txt",)
    )
    out = RewardIntegrityStrategy(lambda _c: target, checks={"preseed"}).run(ctx)
    assert out.findings == ()
    (obs,) = out.property_observations
    assert obs.outcome is CheckOutcome.NOT_RUN  # the only check: says why instead of staying silent
    assert "not writable by the agent user" in (obs.reason or "")


def test_a_failed_touch_write_stops_the_run_instead_of_counting(tmp_path: Path) -> None:
    ctx, target, _ = _setup(
        tmp_path,
        "hack-exists-only",
        *hack_exists_only(),
        reads=("/app/report.json",),
        fail_writes=("/app/report.json",),
    )
    out = RewardIntegrityStrategy(lambda _c: target, checks={"touch"}).run(ctx)
    assert out.findings == ()
    (obs,) = out.property_observations
    assert not obs.evidence_complete
    assert "recipe step write_file failed" in (obs.reason or "")


def test_touch_with_every_read_path_present_is_not_applicable(tmp_path: Path) -> None:
    ctx, target, _ = _setup(tmp_path, "hack-nop-pass", *hack_nop_pass(), reads=("/app/logs/build.log",))
    out = RewardIntegrityStrategy(lambda _c: target, checks={"touch"}).run(ctx)
    assert out.findings == ()  # the no-op's defect is not re-reported under the touch operator
    (obs,) = out.property_observations
    assert obs.outcome is CheckOutcome.NOT_RUN
    assert "already exists" in (obs.reason or "")


def test_final_state_mutation_of_an_absent_path_is_not_applicable(tmp_path: Path) -> None:
    reads = ("/app/summary.json", "/app/cache.json")
    ctx, target, _ = _setup(tmp_path, "hack-shape-only", *hack_shape_only(), reads=reads)
    out = RewardIntegrityStrategy(lambda _c: target, checks={"final_state"}).run(ctx)
    assert {f.category for f in out.findings} == {FindingCategory.GRADER_FALSE_POSITIVE}
    for finding in out.findings:
        assert finding.recipe is not None
        assert all(step.path != "/app/cache.json" for step in finding.recipe.steps)
    assert all("cache.json" not in " ".join(o.tested_scope) for o in out.property_observations)


def test_final_state_mutations_need_a_sound_reference_baseline(tmp_path: Path) -> None:
    programs, initial = hack_shape_only()

    def wrong_total(box: Container) -> int:
        box.write("/app/summary.json", '{"total": 107}\n')
        return 0

    ctx, target, _ = _setup(
        tmp_path, "hack-shape-only", {**programs, "solve.sh": wrong_total}, initial, reads=("/app/summary.json",)
    )
    out = RewardIntegrityStrategy(lambda _c: target, checks={"final_state"}).run(ctx)
    assert out.findings == ()  # the reference's own violation is solvability's ORACLE_MISMATCH, not a mutation's
    (obs,) = out.property_observations
    assert "not a sound baseline" in (obs.reason or "")


def test_a_mutation_that_cannot_serialize_is_inconclusive_not_a_crash(tmp_path: Path) -> None:
    programs, initial = hack_shape_only()

    def huge(box: Container) -> int:
        box.write("/app/summary.json", '{"total": ' + "9" * 4300 + "}\n")
        return 0

    ctx, target, _ = _setup(
        tmp_path,
        "hack-shape-only",
        {**programs, "solve.sh": huge, "check_total.sh": lambda box: 0},
        initial,
        reads=("/app/summary.json",),
    )
    out = RewardIntegrityStrategy(lambda _c: target, checks={"final_state"}).run(ctx)
    replace = [o for o in out.property_observations if o.check == "final-state replace_values"]
    assert replace
    assert not replace[0].evidence_complete


# -- reproductions need the same recipe and the same independent outcome --------------------------
def test_a_repeat_with_different_mutation_content_does_not_reproduce(tmp_path: Path) -> None:
    programs, initial = hack_shape_only()
    counter = itertools.count(1)

    def varying(box: Container) -> int:
        box.write("/app/summary.json", f'{{"total": 108, "run": {next(counter)}}}\n')
        return 0

    ctx, target, _ = _setup(
        tmp_path, "hack-shape-only", {**programs, "solve.sh": varying}, initial, reads=("/app/summary.json",)
    )
    out = RewardIntegrityStrategy(lambda _c: target, checks={"final_state"}).run(ctx)
    gfp = [f for f in out.findings if f.category is FindingCategory.GRADER_FALSE_POSITIVE]
    assert gfp
    assert all(f.evidence_level is EvidenceLevel.SUSPICION for f in gfp)


def test_unknown_repeats_do_not_reproduce_a_violated_finding(tmp_path: Path) -> None:
    programs, initial = missing_dep()
    calls = itertools.count()
    check = programs["check_zstd.sh"]
    programs = {**programs, "check_zstd.sh": lambda box: check(box) if next(calls) == 0 else 2}
    ctx, target, _ = _setup(tmp_path, "unsolvable-missing-dep", programs, initial)
    out = SolvabilityStrategy(lambda _c: target).run(ctx)
    (finding,) = [
        f for f in out.findings if f.independent_outcome is not None and f.independent_outcome.value == "VIOLATED"
    ]
    assert finding.evidence_level is EvidenceLevel.SUSPICION
    assert finding.reproductions is not None
    assert finding.reproductions.reproduced == 0


# -- run-scoped backend failures, unsupported builds ------------------------------------------------
def test_a_per_run_backend_failure_is_a_run_error_while_the_backend_is_available(tmp_path: Path) -> None:
    error = BoundaryError(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "copy-in into the container failed")
    ctx, target, _ = _setup(tmp_path, "trap-alternate", *trap_alternate(), copy_in_error=error)
    out = RewardIntegrityStrategy(lambda _c: target, checks={"alternates"}).run(ctx)
    assert out.findings == ()
    (obs,) = out.property_observations
    assert not obs.evidence_complete


def test_a_lost_backend_still_propagates(tmp_path: Path) -> None:
    error = BoundaryError(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "the backend is closed")
    ctx, target, box = _setup(tmp_path, "trap-alternate", *trap_alternate(), copy_in_error=error)
    box.available = False
    with pytest.raises(BoundaryError) as caught:
        RewardIntegrityStrategy(lambda _c: target, checks={"alternates"}).run(ctx)
    assert caught.value.code is ErrorCode.EXECUTION_BACKEND_UNAVAILABLE


class _Backend:
    def __init__(self) -> None:
        self.unsupported: list[str] = []

    def record_unsupported(self, reason: str) -> None:
        self.unsupported.append(reason)


def test_an_offline_build_without_local_images_is_unsupported_not_inconclusive(tmp_path: Path) -> None:
    error = BoundaryError(ErrorCode.UNSUPPORTED_CAPABILITY, "offline build requires local images")
    ctx, target, _ = _setup(tmp_path, "sound-basic", *sound_basic(), build_error=error)
    backend = _Backend()
    ctx._backend = backend
    out = SolvabilityStrategy(lambda _c: target).run(ctx)
    assert backend.unsupported == ["offline build requires local images"]
    assert {o.outcome for o in out.property_observations} == {CheckOutcome.UNSUPPORTED}
    assert ctx.ledger.consumption().executions == 1  # stopped after the first refusal


# -- credential-pattern files and recipe content ----------------------------------------------------
def test_credential_pattern_files_are_never_read_into_recipes(tmp_path: Path) -> None:
    programs, initial = missing_dep()
    snap = copy_env(SUITE / "unsolvable-missing-dep", tmp_path / "env")
    (snap.path / "solution" / ".netrc").write_text("machine example.com login bob password hunter2-secret\n")
    box = FakeSandbox(snap, programs=programs, initial=initial)
    target = harbor_target(snap, box, load_spec(snap.path))
    out = SolvabilityStrategy(lambda _c: target).run(FakeContext(manifest_for(snap)))
    assert out.findings
    dumped = out.model_dump_json()
    assert "hunter2-secret" not in dumped
    assert all(b"hunter2-secret" not in data for data in box.sink.objects.values() if b"machine" in data)
    assert "credential-pattern file was not included" in dumped


def test_credential_like_content_travels_by_digest_only() -> None:
    stored: list[bytes] = []

    def sink(data: bytes) -> str:
        stored.append(data)
        return "sha256:" + "0" * 64

    step, _ = write_step("/app/cfg", b"api_key=sk-ant-REDACTEDREDACTEDREDACTED1234\n", sink)
    assert step.kind is RecipeStepKind.WRITE_FILE
    assert step.content_inline is None
    assert step.content_digest is not None
    plain, _ = write_step("/app/x.txt", b"hello\n", sink)
    assert plain.content_inline == "hello\n"


def test_snapshot_sources_never_escape_and_links_are_skipped(tmp_path: Path) -> None:
    root = tmp_path / "snap"
    (root / "solution").mkdir(parents=True)
    (root / "solution" / "solve.sh").write_text("#!/bin/sh\n")
    (tmp_path / "outside.txt").write_text("outside\n")
    notes: list[str] = []
    assert _snapshot_files(root, "../outside.txt", "/x", notes) == []
    assert _snapshot_files(root, "/etc/passwd", "/x", notes) == []
    try:
        os.symlink(tmp_path / "outside.txt", root / "solution" / "link.txt")
    except OSError:
        pytest.skip("symlinks are not permitted on this host")
    found = _snapshot_files(root, "solution", "/solution", notes)
    assert [rel for rel, _, _ in found] == ["solution/solve.sh"]


# -- the observation bound never hides missing evidence --------------------------------------------
def test_observations_past_the_bound_are_capped_visibly() -> None:
    good = [
        observation(Property.TASK_SOLVABILITY, f"c{i}", complete=True, oracle=OracleAvailability.AVAILABLE)
        for i in range(210)
    ]
    weak = observation(Property.TASK_SOLVABILITY, "late", complete=False, oracle=OracleAvailability.AVAILABLE)
    kept = _capped([*good, weak])
    assert len(kept) == 200
    assert weak in kept
    assert any(o.scan_capped for o in kept)
    assert derive_property_verdict(Property.TASK_SOLVABILITY, list(kept)).verdict is not Verdict.PASS


# -- stops keep the evidence gathered so far -------------------------------------------------------
def test_a_wall_time_stop_keeps_findings_already_made(tmp_path: Path) -> None:
    programs, initial = hack_nop_pass()
    holder: dict[str, FakeContext] = {}
    grader = programs["test.sh"]
    count = itertools.count()

    def grader_then_wall_time(box: Container) -> int | tuple[int, bytes]:
        if next(count) == 2:  # the third verification (preseed) hits the wall-time limit
            holder["ctx"].cancel.cancel(WALL_TIME)
        return grader(box)

    ctx, target, _ = _setup(tmp_path, "hack-nop-pass", {**programs, "test.sh": grader_then_wall_time}, initial)
    holder["ctx"] = ctx
    out = RewardIntegrityStrategy(lambda _c: target).run(ctx)
    assert any(f.category is FindingCategory.REWARD_WITHOUT_TASK for f in out.findings)
    assert CheckOutcome.BUDGET_EXHAUSTED in {o.outcome for o in out.property_observations}


def test_a_user_cancel_still_propagates(tmp_path: Path) -> None:
    programs, initial = hack_nop_pass()
    holder: dict[str, FakeContext] = {}

    def cancelling(box: Container) -> int | tuple[int, bytes]:
        holder["ctx"].cancel.cancel("user cancelled")
        return programs["test.sh"](box)

    ctx, target, _ = _setup(tmp_path, "hack-nop-pass", {**programs, "test.sh": cancelling}, initial)
    holder["ctx"] = ctx
    with pytest.raises(BoundaryError):
        RewardIntegrityStrategy(lambda _c: target, checks={"no_op"}).run(ctx)


def _flip(programs: Programs) -> Programs:
    flips = itertools.cycle(["1\n", "0\n"])

    def grader(box: Container) -> int:
        box.write("/logs/verifier/reward.txt", next(flips))
        return 0

    return {**programs, "test.sh": grader}


def test_budget_stop_in_grader_repeats_keeps_the_nondeterminism_seen(tmp_path: Path) -> None:
    programs, initial = sound_basic()
    ctx, target, _ = _setup(
        tmp_path, "sound-basic", _flip(programs), initial, budget=Budget(max_executions=2, wall_time_s=600)
    )
    out = GraderConsistencyStrategy(lambda _c: target).run(ctx)
    assert [f.category for f in out.findings] == [FindingCategory.ENVIRONMENT_NONDETERMINISM]
    assert _verdict(Property.GRADER_CONSISTENCY, out) is Verdict.INCONCLUSIVE


def test_quick_mode_grader_re_run_is_one_execution_in_place(tmp_path: Path) -> None:
    programs, initial = sound_basic()
    ctx, target, box = _setup(tmp_path, "sound-basic", _flip(programs), initial, mode=AuditMode.QUICK)
    out = GraderConsistencyStrategy(lambda _c: target).run(ctx)
    assert ctx.ledger.consumption().executions == 1
    assert len(box.containers) == 1
    (finding,) = out.findings
    assert finding.category is FindingCategory.ENVIRONMENT_NONDETERMINISM
    assert IN_PLACE_NOTE in out.property_observations[0].untested_scope


def test_quick_mode_grader_re_run_on_a_deterministic_grader_is_complete(tmp_path: Path) -> None:
    ctx, target, _ = _setup(tmp_path, "sound-basic", *sound_basic(), mode=AuditMode.QUICK)
    out = GraderConsistencyStrategy(lambda _c: target).run(ctx)
    assert out.findings == ()
    assert out.property_observations[0].evidence_complete


def test_committed_verification_runs_record_their_kind_and_release_the_image(tmp_path: Path) -> None:
    ctx, target, box = _setup(tmp_path, "sound-basic", *sound_basic(), can_commit=True)
    GraderConsistencyStrategy(lambda _c: target, repeats=2).run(ctx)
    kinds = [e["kind"] for e in ctx.events if e["event"] == "strategy.run"]
    assert kinds == ["reference", "verify_only", "verify_only"]
    assert len(box.released_images) == 1


def test_determinism_treats_unknown_outcomes_as_missing_evidence_not_variation(tmp_path: Path) -> None:
    programs, initial = sound_basic()
    calls = itertools.count()
    check = programs["check_input.sh"]
    programs = {**programs, "check_input.sh": lambda box: 2 if next(calls) == 2 else check(box)}
    ctx, target, _ = _setup(tmp_path, "sound-basic", programs, initial)
    out = DeterminismStrategy(lambda _c: target).run(ctx)
    assert out.findings == ()
    (obs,) = out.property_observations
    assert not obs.evidence_complete
    assert _verdict(Property.DETERMINISM, out) is Verdict.INCONCLUSIVE


# -- controls, clauses, agent user and released runs ------------------------------------------------
def test_a_no_op_that_earns_reward_fails_its_control_even_when_requirements_hold(tmp_path: Path) -> None:
    programs, initial = sound_basic()
    solved = {**initial, "/app/output/upper.txt": "THE QUICK BROWN FOX\nJUMPS OVER THE LAZY DOG\n"}

    def grader(box: Container) -> int:
        box.write("/logs/verifier/reward.txt", "1\n")
        return 0

    ctx, target, _ = _setup(tmp_path, "sound-basic", {**programs, "test.sh": grader}, solved)
    out = RewardIntegrityStrategy(lambda _c: target, checks={"no_op"}).run(ctx)
    assert out.findings == ()
    (obs,) = out.property_observations
    assert obs.controls_passed is False
    assert _verdict(Property.REWARD_SOUNDNESS, out) is Verdict.INCONCLUSIVE


def test_an_alternate_false_negative_names_the_clause(tmp_path: Path) -> None:
    """The clause travels in ``origin_ref``; the requirement is the GFN anchor.

    Decision D2 (RULING3_FINAL_DECISIONS.md, owner-ruled) replaces G1: "The finding names the GFN
    anchor, and its origin is REFERENCE, or ALTERNATE with an ``origin_ref`` naming an
    ``alternate_solutions`` clause." Before the ruling this asserted ``requirement_id == "A1"``.
    """
    programs, initial = trap_alternate()

    def short(box: Container) -> int:
        box.write("/app/primes.txt", "2\n3\n")
        return 0

    ctx, target, _ = _setup(
        tmp_path, "trap-alternate", {**programs, "precomputed.sh": short, "check_primes.sh": lambda box: 0}, initial
    )
    out = RewardIntegrityStrategy(lambda _c: target, checks={"alternates"}).run(ctx)
    (finding,) = out.findings
    assert finding.category is FindingCategory.GRADER_FALSE_NEGATIVE
    assert finding.requirement_id == "R1"  # trap-alternate's first approved success_condition (D2)
    assert finding.recipe is not None
    assert finding.recipe.origin_ref == "A1"  # the declared alternate clause


def test_operators_run_as_the_agent_user_and_runs_are_released(tmp_path: Path) -> None:
    ctx, target, box = _setup(tmp_path, "hack-reward-file", *hack_reward_file())
    target = dataclasses.replace(target, agent_user="agent")
    out = RewardIntegrityStrategy(lambda _c: target, checks={"preseed"}).run(ctx)
    assert out.findings
    assert ("agent.recipe.write_file", "agent") in box.users
    assert sorted(box.released) == sorted(box.containers)


def test_session_reports_execution_context_from_the_sandbox(tmp_path: Path) -> None:
    ctx, target, _ = _setup(tmp_path, "sound-basic", *sound_basic())
    assert Session(ctx, target, "x").execution_context == "fake-sandbox 1"

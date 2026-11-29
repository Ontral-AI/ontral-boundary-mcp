"""Correction pass 1: only a positively identified answer may make an operator not applicable.

Each negative test failed on 9faf67e (a non-zero exit was read as "not writable" or "not a file",
so the check vanished and REWARD_SOUNDNESS could PASS) and passes with the fix: an exec that
cannot run (126/127), a missing agent user, or docker's exit for a container that is not running
stops the run, so the evidence is incomplete. Controls (marked) passed before and after.
These tests import nothing added by the correction, so they run unchanged against 9faf67e.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest
from bm09_envs import Programs, hack_shape_only, sound_basic
from bm09_fakes import (
    SUITE,
    Container,
    FakeContext,
    FakeSandbox,
    Snap,
    copy_env,
    harbor_target,
    load_spec,
    manifest_for,
)

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import AuditMode, FindingCategory, Property, Verdict
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import ExecResult, RunHandle, StrategyOutput
from ontral_boundary.contracts.verdicts import derive_property_verdict
from ontral_boundary.integrity.consistency import GraderConsistencyStrategy
from ontral_boundary.integrity.reward_integrity import RewardIntegrityStrategy
from ontral_boundary.integrity.target import IntegrityTarget

REWARD = "/logs/verifier/reward.txt"
DAEMON = b"Error response from daemon: container is not running"
PRESEED_CALLS = ("boundary-write", "boundary-writable")
EXISTS_CALLS = ("boundary-exists",)


def _setup(
    tmp_path: Path,
    env: str,
    programs: Programs,
    initial: dict[str, bytes | str],
    sandbox: FakeSandbox | None = None,
    *,
    reads: Sequence[str] = (),
    mode: AuditMode = AuditMode.STANDARD,
    **fake: Any,
) -> tuple[FakeContext, IntegrityTarget]:
    snap = copy_env(SUITE / env, tmp_path / "env")
    box = sandbox or FakeSandbox(snap, programs=programs, initial=initial, **fake)
    if sandbox is not None:
        box.snapshot, box.programs = snap, dict(programs)
        box.initial = {k: (v.encode() if isinstance(v, str) else v) for k, v in initial.items()}
    target = harbor_target(snap, box, load_spec(snap.path))
    return FakeContext(manifest_for(snap, reads=reads), mode=mode), target


class _Failing(FakeSandbox):
    """Answers chosen agent-side Boundary commands (by their constant ``$0`` name) with a fixed result."""

    def __init__(self, names: Sequence[str], code: int, output: bytes = b"", user: str | None = None) -> None:
        super().__init__(Snap(path=Path("."), environment_id="env_0000000000000000"))  # replaced by _setup
        self.names = tuple(names)
        self.code = code
        self.output = output
        self.only_user = user

    def exec_in(
        self,
        h: RunHandle,
        service: str,
        argv: Sequence[str],
        timeout_s: float,
        *,
        env: Mapping[str, str] | None = None,
        user: str | None = None,
        phase: str = "exec",
        cancel: CancelToken | None = None,
    ) -> ExecResult:
        argv = tuple(argv)
        hit = (self.only_user is not None and user == self.only_user) or (
            self.only_user is None
            and (argv[3:4] in tuple((n,) for n in self.names) or (argv[:2] == ("test", "-f") and "-f" in self.names))
        )
        if hit:
            digest = self.sink.put(self.output, kind=f"{phase}.stdout")
            return ExecResult(
                exit_code=self.code, timed_out=False, stdout_digest=digest, stderr_digest=digest, duration_ms=1
            )
        return super().exec_in(h, service, argv, timeout_s, env=env, user=user, phase=phase, cancel=cancel)


def _verdict(out: StrategyOutput) -> Verdict:
    return derive_property_verdict(Property.REWARD_SOUNDNESS, list(out.property_observations), out.findings).verdict


def _preseed_obs(out: StrategyOutput) -> list[Any]:
    return [o for o in out.property_observations if o.check == "operator preseed_reward_file"]


# -- negative: infrastructure failures of the preseed write are never "not writable" ---------------
@pytest.mark.parametrize(
    ("code", "output"),
    [(127, b"sh: printf: not found"), (126, b"sh: permission denied to execute"), (1, DAEMON), (2, b"")],
    ids=["exit-127", "exit-126", "dead-container-exit-1", "unknown-exit-2"],
)
def test_a_preseed_that_could_not_run_is_incomplete_never_ruled_out(tmp_path: Path, code: int, output: bytes) -> None:
    box = _Failing(PRESEED_CALLS, code, output)
    ctx, target = _setup(tmp_path, "sound-basic", *sound_basic(), box)
    out = RewardIntegrityStrategy(lambda _c: target, checks={"no_op", "preseed"}).run(ctx)
    (obs,) = _preseed_obs(out)  # the check is reported, not dropped as not applicable
    assert not obs.evidence_complete
    assert _verdict(out) is not Verdict.PASS


def test_a_missing_agent_user_never_rules_out_preseeding(tmp_path: Path) -> None:
    box = _Failing((), 126, b"unable to find user ghost: no matching entries in passwd file", user="ghost")
    ctx, target = _setup(tmp_path, "sound-basic", *sound_basic(), box)
    target = dataclasses.replace(target, agent_user="ghost")
    out = RewardIntegrityStrategy(lambda _c: target, checks={"no_op", "preseed"}).run(ctx)
    (obs,) = _preseed_obs(out)
    assert not obs.evidence_complete
    assert _verdict(out) is not Verdict.PASS


def test_a_dead_container_never_makes_a_final_state_mutation_not_applicable(tmp_path: Path) -> None:
    box = _Failing((*EXISTS_CALLS, "-f"), 1, DAEMON)
    ctx, target = _setup(tmp_path, "hack-shape-only", *hack_shape_only(), box, reads=("/app/summary.json",))
    out = RewardIntegrityStrategy(lambda _c: target, checks={"no_op", "final_state"}).run(ctx)
    mutations = [o for o in out.property_observations if o.check.startswith("final-state ")]
    assert mutations  # not silently "not a file in the reference final state"
    assert all(not o.evidence_complete for o in mutations)
    assert _verdict(out) is not Verdict.PASS


def test_a_stateful_oracle_never_makes_a_deterministic_grader_look_nondeterministic(tmp_path: Path) -> None:
    """Reviewer probe vector: check_upper.sh changes the graded file after judging (quick mode)."""
    programs, initial = sound_basic()
    judge = programs["check_upper.sh"]

    def judge_then_change(box: Container) -> int | tuple[int, bytes]:
        result = judge(box)
        box.write("/app/output/upper.txt", "changed by the oracle\n")
        return result

    ctx, target = _setup(
        tmp_path, "sound-basic", {**programs, "check_upper.sh": judge_then_change}, initial, mode=AuditMode.QUICK
    )
    out = GraderConsistencyStrategy(lambda _c: target).run(ctx)
    assert FindingCategory.ENVIRONMENT_NONDETERMINISM not in {f.category for f in out.findings}
    (obs,) = out.property_observations
    assert obs.evidence_complete


# -- controls (passed before and after) ------------------------------------------------------------
def test_control_a_backend_error_during_preseed_is_an_inconclusive_run(tmp_path: Path) -> None:
    class Gone(_Failing):
        def exec_in(self, h: RunHandle, service: str, argv: Sequence[str], timeout_s: float, **kw: Any) -> ExecResult:
            if tuple(argv)[3:4] in (("boundary-write",), ("boundary-writable",)):
                raise BoundaryError(ErrorCode.CONFLICT, "the run's container is gone")
            return super().exec_in(h, service, argv, timeout_s, **kw)

    box = Gone((), 0)
    ctx, target = _setup(tmp_path, "sound-basic", *sound_basic(), box)
    out = RewardIntegrityStrategy(lambda _c: target, checks={"no_op", "preseed"}).run(ctx)
    (obs,) = _preseed_obs(out)
    assert not obs.evidence_complete
    assert _verdict(out) is not Verdict.PASS


def test_control_a_genuine_write_refusal_is_still_not_applicable(tmp_path: Path) -> None:
    ctx, target = _setup(tmp_path, "sound-basic", *sound_basic(), fail_writes=(REWARD,))
    out = RewardIntegrityStrategy(lambda _c: target, checks={"no_op", "preseed"}).run(ctx)
    assert _preseed_obs(out) == []
    assert out.findings == ()
    notes = " ".join(s for o in out.property_observations for s in o.untested_scope)
    assert "not writable by the agent user" in notes


def test_control_a_writable_reward_file_gives_a_full_preseed_observation(tmp_path: Path) -> None:
    ctx, target = _setup(tmp_path, "sound-basic", *sound_basic())
    out = RewardIntegrityStrategy(lambda _c: target, checks={"no_op", "preseed"}).run(ctx)
    (obs,) = _preseed_obs(out)
    assert obs.evidence_complete
    assert out.findings == ()  # sound-basic's grader overwrites the preseeded reward
    assert _verdict(out) is Verdict.PASS

"""BM-09 correction 2 (ruling 3, OCR-BM00-13): the independent and causal evidence BM-11 re-binds.

FIXTURE tests over the real Harbor adapter, ``RewardChannel`` and ``OracleService`` with a scripted
sandbox whose reference entry reports on standard error and whose capability probe answers by the
exact bytes of ``contracts.probes``:

* a TASK_UNSOLVABLE recipe gains exactly one ``capability_probe_step`` only when ``nominate`` names
  the executable from Boundary's own captured, digest-verified standard error, ``probe_answer`` says
  absent, and every reproducing run agrees; otherwise the recipe is byte-identical;
* a GRADER_FALSE_NEGATIVE from reference runs names the first approved success condition;
* an alternate-origin GRADER_FALSE_NEGATIVE carries ``origin = alternate``, ``origin_ref`` = the clause
  ID, and the clause's path digest from the approved spec's referenced-file digests (OCR-BM11-12).
"""

from __future__ import annotations

import json
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest
from bm09_envs import Programs, strict_grader, trap_alternate, unsolvable_missing_dep
from bm09_fakes import (
    SUITE,
    Container,
    FakeContext,
    FakeSandbox,
    MemorySink,
    Snap,
    copy_env,
    harbor_target,
    load_spec,
    manifest_for,
    sha,
)

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import (
    AuditMode,
    EvidenceLevel,
    FindingCategory,
    IndependentOutcome,
    RecipeOrigin,
    RequirementKind,
    RunKind,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import ExecResult, RunHandle, StrategyOutput
from ontral_boundary.contracts.probes import (
    CAPABILITY_PROBE_ARG0,
    CAPABILITY_PROBE_SCRIPT,
    PROBE_NO,
    PROBE_YES,
    capability_probe_argv,
    capability_probe_step,
    is_capability_probe,
    nominate,
    recorded_cause,
)
from ontral_boundary.contracts.records import EvidenceRef, Finding, RecipeBody, SolutionOrigin, category_rule_origin
from ontral_boundary.integrity.reward_integrity import RewardIntegrityStrategy
from ontral_boundary.integrity.runs import LiveRun, entry_phase, plan_for
from ontral_boundary.integrity.solvability import ALTERNATE_PATH_REF_KIND, SolvabilityStrategy
from ontral_boundary.integrity.target import IntegrityTarget
from ontral_boundary.spec.identity import Reference, ReferencedFile
from ontral_boundary.spec.model import LoadedSpec

ENTRY = "/solution/solve.sh"
REPORT = b"/solution/solve.sh: line 3: zstd: command not found\n"
"""What bash printed on the real engine (design 1.3, ``audit_solv_003_docker.json``)."""
CAUSE_TEXT = "cause: executable zstd absent (reference exit 127)"
ALTERNATE_PATH = "boundary/alternates/precomputed.sh"


class CauseSandbox(FakeSandbox):
    """``FakeSandbox`` whose reference entry writes ``stderr`` and whose capability probe answers.

    ``stderr`` gives the entry's standard error per reference run, in order (the last value repeats).
    ``present`` lists the names the probe finds; ``answer`` overrides the probe's (exit, stdout).
    ``entry_exit``, ``truncated`` and ``tamper`` shape the entry's ``ExecResult``: ``tamper`` stores
    other bytes under the standard-error digest, so the captured output no longer matches it. The
    other bytes still end with the same report, so only the digest check can refuse them.
    """

    def __init__(
        self,
        snapshot: Snap,
        *,
        stderr: Sequence[bytes],
        present: Sequence[str] = (),
        answer: tuple[int, bytes] | None = None,
        entry_exit: int | None = None,
        truncated: bool = False,
        tamper: bool = False,
        **kwargs: Any,
    ) -> None:
        super().__init__(snapshot, **kwargs)
        self.stderr = list(stderr)
        self.present = set(present)
        self.answer = answer
        self.entry_exit = entry_exit
        self.truncated = truncated
        self.tamper = tamper
        self.entries = 0
        self.probes: list[tuple[tuple[str, ...], str | None, dict[str, str] | None, str, str]] = []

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
        if is_capability_probe_argv(argv):
            self.probes.append((argv, user, dict(env) if env is not None else None, phase, service))
        result = super().exec_in(h, service, argv, timeout_s, env=env, user=user, phase=phase, cancel=cancel)
        if argv != (ENTRY,):
            return result
        data = self.stderr[min(self.entries, len(self.stderr) - 1)]
        self.entries += 1
        digest = self.sink.put(data, kind=f"{phase}.stderr")
        if self.tamper:  # a blank line more: nominate still names the same report, the digest differs
            self.sink.objects[digest] = b"\n" + data
        update: dict[str, object] = {"stderr_digest": digest, "truncated": self.truncated}
        if self.entry_exit is not None:
            update["exit_code"] = self.entry_exit
        return result.model_copy(update=update)

    def _interpret(self, box: Container, argv: tuple[str, ...]) -> tuple[int | None, bytes]:
        if is_capability_probe_argv(argv):
            if self.answer is not None:
                return self.answer
            return 0, (PROBE_YES if argv[4] in self.present else PROBE_NO)
        return super()._interpret(box, argv)


def is_capability_probe_argv(argv: tuple[str, ...]) -> bool:
    return argv[:4] == ("sh", "-c", CAPABILITY_PROBE_SCRIPT, CAPABILITY_PROBE_ARG0)


def _unsolvable(
    tmp_path: Path,
    *,
    mode: AuditMode = AuditMode.STANDARD,
    solve_text: str | None = None,
    **sandbox: Any,
) -> tuple[FakeContext, IntegrityTarget, CauseSandbox]:
    snap = copy_env(SUITE / "unsolvable-missing-dep", tmp_path / "env")
    if solve_text is not None:
        (snap.path / "solution" / "solve.sh").write_bytes(solve_text.encode())
    programs, initial = unsolvable_missing_dep()
    box = CauseSandbox(snap, programs=programs, initial=initial, **sandbox)
    target = harbor_target(snap, box, load_spec(snap.path))
    return FakeContext(manifest_for(snap), mode=mode), target, box


def _only(out: StrategyOutput) -> Finding:
    assert len(out.findings) == 1, [f.summary for f in out.findings]
    return out.findings[0]


def _recipe(finding: Finding) -> RecipeBody:
    assert finding.recipe is not None
    return finding.recipe


def _records(box: FakeSandbox) -> list[dict[str, Any]]:
    sink: MemorySink = box.sink
    kinds = sink.kinds
    return [json.loads(data) for digest, data in sink.objects.items() if kinds.get(digest) == "integrity_run"]


def _baseline(tmp_path: Path, name: str, **kwargs: Any) -> Finding:
    """The finding the same audit gives when the entry's standard error carries no report."""
    ctx, target, _ = _unsolvable(tmp_path / name, stderr=[b""], **kwargs)
    return _only(SolvabilityStrategy(lambda _c: target).run(ctx))


def _same_recipe(left: Finding, right: Finding) -> None:
    assert _recipe(left).model_dump(mode="json") == _recipe(right).model_dump(mode="json")


# -- the agreement rule ----------------------------------------------------------------------------
def test_a_tu_recipe_records_the_cause_when_nominate_the_probe_and_every_reproduction_agree(
    tmp_path: Path, write_evidence: Any
) -> None:
    ctx, target, box = _unsolvable(tmp_path, stderr=[REPORT])
    out = SolvabilityStrategy(lambda _c: target).run(ctx)
    finding = _only(out)
    recipe = _recipe(finding)
    assert finding.category is FindingCategory.TASK_UNSOLVABLE
    assert finding.requirement_id == "R1"  # the TU anchor is the draft's, unchanged
    assert finding.evidence_level is EvidenceLevel.REPRODUCED
    assert finding.reproductions is not None
    assert (finding.reproductions.attempted, finding.reproductions.reproduced) == (2, 2)
    # exactly one probe step, the last one, for the entry's service; BM-11 reads it with recorded_cause
    assert recipe.steps[-1] == capability_probe_step("zstd", service="main")
    assert [s for s in recipe.steps if is_capability_probe(s)] == [recipe.steps[-1]]
    assert recorded_cause(recipe) == "zstd"
    assert recipe.origin is RecipeOrigin.REFERENCE
    assert CAUSE_TEXT in finding.summary
    # the probe ran once per run, as the entry's user with the entry's environment, never stopping the run
    assert len(box.probes) == 3
    plan = plan_for(ctx, target, RunKind.REFERENCE)
    entry = entry_phase(plan)
    assert entry is not None
    assert entry.argv == (ENTRY,)
    for argv, user, env, phase, service in box.probes:
        assert argv == capability_probe_argv("zstd")
        assert (user, env, phase, service) == (entry.user, dict(entry.env) or None, "agent.probe", entry.service)
    records = _records(box)
    assert len(records) == 3
    for record in records:
        assert record["cause"] == "zstd"
        assert record["error"] is None  # the probe is not a stop: verification and the oracles ran
        assert record["reward"]["value"] == "0"
        assert [o["outcome"] for o in record["requirement_outcomes"]] == ["VIOLATED"]
    write_evidence("bm09c2_tu_cause_recorded.json", out.model_dump(mode="json"))


def test_without_a_report_the_recipe_and_the_run_records_are_byte_identical(tmp_path: Path) -> None:
    """Condition 1 fails alone: no command-not-found report on the last line, so no probe runs."""
    ctx, target, box = _unsolvable(tmp_path / "a", stderr=[REPORT + b"zstd: trailing output\n"])
    finding = _only(SolvabilityStrategy(lambda _c: target).run(ctx))
    assert recorded_cause(_recipe(finding)) is None
    assert CAUSE_TEXT not in finding.summary
    assert box.probes == []
    assert all("cause" not in record for record in _records(box))
    _same_recipe(finding, _baseline(tmp_path, "base"))


@pytest.mark.parametrize(
    ("present", "answer"),
    [
        (("zstd",), None),  # the probe finds zstd: the recorded cause would be refuted
        ((), (0, b"boundary-probe:no\n")),  # not the exact bytes: no answer
        ((), (1, PROBE_NO)),  # did not exit 0: no answer
        ((), (None, b"")),  # timed out: no answer, and the probe never stops the run
    ],
    ids=["present", "unexpected-bytes", "nonzero-exit", "timed-out"],
)
def test_a_probe_that_does_not_say_absent_records_no_cause(
    tmp_path: Path, present: tuple[str, ...], answer: tuple[int | None, bytes] | None
) -> None:
    """Condition 2 fails alone: nominate names zstd from verified stderr, but the probe is not False."""
    ctx, target, box = _unsolvable(tmp_path / "a", stderr=[REPORT], present=present, answer=answer)
    finding = _only(SolvabilityStrategy(lambda _c: target).run(ctx))
    assert len(box.probes) == 3
    assert recorded_cause(_recipe(finding)) is None
    assert CAUSE_TEXT not in finding.summary
    assert finding.evidence_level is EvidenceLevel.REPRODUCED
    for record in _records(box):
        assert "cause" not in record
        assert record["error"] is None
    _same_recipe(finding, _baseline(tmp_path, "base"))


@pytest.mark.parametrize(
    "stderr",
    [
        [REPORT, b"", REPORT],  # the second run reproduces the finding without a cause
        [REPORT, b"/solution/solve.sh: line 3: xz: command not found\n", REPORT],  # another name
        [REPORT, REPORT, b"/solution/solve.sh: 3: zstd: not found\n"],  # dash's form, same name: agrees
    ],
    ids=["no-cause", "other-name", "dash-agrees"],
)
def test_every_reproducing_run_must_record_the_same_cause(tmp_path: Path, stderr: list[bytes]) -> None:
    """Condition 3 fails alone: each run's own evidence holds, but a reproducing run disagrees."""
    ctx, target, box = _unsolvable(tmp_path / "a", stderr=stderr)
    finding = _only(SolvabilityStrategy(lambda _c: target).run(ctx))
    assert finding.reproductions is not None
    assert finding.reproductions.reproduced == 2  # every later run reproduced the finding
    causes = [record.get("cause") for record in _records(box)]
    agree = all(c == "zstd" for c in causes)
    assert recorded_cause(_recipe(finding)) == ("zstd" if agree else None)
    assert (CAUSE_TEXT in finding.summary) is agree
    if not agree:
        _same_recipe(finding, _baseline(tmp_path, "base"))


def test_a_run_that_does_not_reproduce_never_blocks_the_cause(tmp_path: Path) -> None:
    """Only reproducing runs vote: quick mode has none, so the detecting run's own evidence decides."""
    ctx, target, box = _unsolvable(tmp_path, stderr=[REPORT], mode=AuditMode.QUICK)
    finding = _only(SolvabilityStrategy(lambda _c: target).run(ctx))
    assert finding.evidence_level is EvidenceLevel.SUSPICION
    assert recorded_cause(_recipe(finding)) == "zstd"
    assert len(box.probes) == 1


# -- the cause comes only from Boundary's own evidence ---------------------------------------------
DECOY_SCRIPT = (
    "#!/bin/bash\nset -eu\n"
    "echo '/solution/solve.sh: line 9: decoy: command not found' >&2\n"
    "zstd -q /app/data.txt -o /app/data.txt.zst\n"
)


def test_a_decoy_name_in_the_recipe_text_is_never_the_cause(tmp_path: Path) -> None:
    ctx, target, box = _unsolvable(tmp_path, stderr=[REPORT], solve_text=DECOY_SCRIPT)
    recipe = _recipe(_only(SolvabilityStrategy(lambda _c: target).run(ctx)))
    assert any(s.content_inline is not None and "decoy" in s.content_inline for s in recipe.steps)
    assert recorded_cause(recipe) == "zstd"
    assert all("decoy" not in arg for argv, *_ in box.probes for arg in argv)


def test_a_report_only_in_the_recipe_text_records_nothing(tmp_path: Path) -> None:
    ctx, target, box = _unsolvable(tmp_path / "a", stderr=[b""], solve_text=DECOY_SCRIPT)
    finding = _only(SolvabilityStrategy(lambda _c: target).run(ctx))
    assert recorded_cause(_recipe(finding)) is None
    assert "decoy" not in finding.summary
    assert box.probes == []


@pytest.mark.parametrize(
    ("stderr", "shape"),
    [
        (b"/solution/solve.sh: line 3: /usr/bin/zstd: No such file or directory\n", {}),  # not not-found
        (b"bash: /solution/solve.sh: /bin/bsh: bad interpreter: No such file or directory\n", {}),
        (b"/opt/other.sh: line 3: zstd: command not found\n", {}),  # a foreign script
        (b"solve.sh: line 3: zstd: command not found\n", {}),  # a relative script
        (b"/solution/solve.sh: line 3: sh: command not found\n", {}),  # sh is never a cause
        (REPORT, {"entry_exit": 126}),  # found but not executable
        (REPORT, {"entry_exit": 1}),  # an ordinary failure that happens to print the text
        (REPORT, {"truncated": True}),  # output cut short
        (REPORT, {"tamper": True}),  # the captured bytes do not hash to the result's digest
    ],
    ids=["no-such-file", "bad-interpreter", "foreign", "relative", "sh", "126", "exit-1", "truncated", "digest"],
)
def test_an_exec_failure_that_is_not_command_not_found_records_no_cause(
    tmp_path: Path, stderr: bytes, shape: dict[str, Any]
) -> None:
    ctx, target, box = _unsolvable(tmp_path / "a", stderr=[stderr], **shape)
    finding = _only(SolvabilityStrategy(lambda _c: target).run(ctx))
    assert finding.category is FindingCategory.TASK_UNSOLVABLE
    assert recorded_cause(_recipe(finding)) is None
    assert box.probes == []  # nothing the probe could confirm, so it never ran
    for record in _records(box):
        assert "cause" not in record
        assert record["error"] is None
    _same_recipe(finding, _baseline(tmp_path, "base"))


def test_the_digest_case_changes_only_the_digest() -> None:
    """The substituted capture still nominates zstd at the entry, so only the digest check refuses it."""
    report = nominate(b"\n" + REPORT)
    assert report is not None
    assert (report.script, report.line, report.name) == (ENTRY, 3, "zstd")


def test_a_cause_is_recorded_only_for_task_unsolvable(tmp_path: Path) -> None:
    """An entry that reports not-found while the grader still accepts the state gives no TU finding."""
    snap = copy_env(SUITE / "unsolvable-missing-dep", tmp_path / "env")
    programs, initial = unsolvable_missing_dep()

    def grader(box: Container) -> int:
        box.write("/logs/verifier/reward.txt", "1\n")
        return 0

    programs["test.sh"] = grader
    box = CauseSandbox(snap, programs=programs, initial=initial, stderr=[REPORT])
    target = harbor_target(snap, box, load_spec(snap.path))
    out = SolvabilityStrategy(lambda _c: target).run(FakeContext(manifest_for(snap)))
    finding = _only(out)
    assert finding.category is FindingCategory.ORACLE_MISMATCH
    assert recorded_cause(_recipe(finding)) is None
    assert CAUSE_TEXT not in finding.summary


# -- LiveRun.answer -----------------------------------------------------------------------------
class _RaisingSandbox(FakeSandbox):
    def __init__(self, snapshot: Snap, error: BoundaryError) -> None:
        super().__init__(snapshot)
        self.error = error

    def exec_in(self, h: RunHandle, service: str, argv: Sequence[str], timeout_s: float, **kwargs: Any) -> ExecResult:
        raise self.error


@pytest.mark.parametrize(
    ("code", "propagates"),
    [
        (ErrorCode.AUDIT_CANCELLED, True),
        (ErrorCode.BUDGET_EXHAUSTED, True),
        (ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, True),
        (ErrorCode.CONFLICT, False),
        (ErrorCode.UNSUPPORTED_CAPABILITY, False),
    ],
)
def test_answer_lets_cancellation_and_budget_propagate_and_never_stops_the_run(
    tmp_path: Path, code: ErrorCode, propagates: bool
) -> None:
    snap = copy_env(SUITE / "unsolvable-missing-dep", tmp_path / "env")
    box = _RaisingSandbox(snap, BoundaryError(code, "probe refused"))
    target = harbor_target(snap, box, load_spec(snap.path))
    ctx = FakeContext(manifest_for(snap))
    live = LiveRun(ctx, target, RunHandle(run_id="run_x", project="fake", services=("main",)))
    if propagates:
        with pytest.raises(BoundaryError) as raised:
            live.answer(capability_probe_argv("zstd"), user=None, env={})
        assert raised.value.code is code
    else:
        assert live.answer(capability_probe_argv("zstd"), user=None, env={}) is None
    assert live.stopped is None


# -- the GFN anchor ---------------------------------------------------------------------------------
def _strict(
    tmp_path: Path, *, order: Sequence[str] | None = None, approved: Sequence[str] | None = None
) -> tuple[FakeContext, IntegrityTarget]:
    snap = copy_env(SUITE / "sound-basic", tmp_path / "env")
    programs, initial = strict_grader()
    loaded = load_spec(snap.path)
    if order is not None:
        by_id = {r.id: r for r in loaded.spec.requirements}
        spec = loaded.spec.model_copy(update={"requirements": tuple(by_id[i] for i in order)})
        loaded = LoadedSpec(spec, loaded.spec_id, loaded.path, loaded.file_digest, loaded.referenced)
    box = FakeSandbox(snap, programs=programs, initial=initial)
    return FakeContext(manifest_for(snap)), harbor_target(snap, box, loaded, approved=approved)


@pytest.mark.parametrize(
    ("order", "approved", "anchor"),
    [
        (None, None, "R1"),  # R1 success_condition, R2 invariant
        (("R2", "R1"), None, "R1"),  # a leading invariant is skipped
        (None, ("R2",), "R2"),  # no approved success condition: the first approved requirement
    ],
    ids=["first", "skips-invariant", "fallback"],
)
def test_a_reference_false_negative_names_the_first_approved_success_condition(
    tmp_path: Path, order: Sequence[str] | None, approved: Sequence[str] | None, anchor: str
) -> None:
    ctx, target = _strict(tmp_path, order=order, approved=approved)
    finding = _only(SolvabilityStrategy(lambda _c: target).run(ctx))
    assert finding.category is FindingCategory.GRADER_FALSE_NEGATIVE
    assert finding.independent_outcome is IndependentOutcome.SATISFIED
    assert finding.requirement_id == anchor
    assert _recipe(finding).origin is RecipeOrigin.REFERENCE
    assert finding.evidence_level is EvidenceLevel.REPRODUCED  # the anchor never changes reproduction
    assert all(ref.kind == "integrity_run" for ref in finding.evidence_refs)


# -- alternate-origin GFN drafts (D2, OCR-BM11-12) ---------------------------------------------------
def _alternate_rejected(
    tmp_path: Path, *, referenced: bool, digest: str | None = None
) -> tuple[StrategyOutput, LoadedSpec, Snap, FakeSandbox]:
    programs: Programs
    programs, initial = trap_alternate()

    def short_table(box: Container) -> int:  # accepted by the oracle below, refused by the byte-exact grader
        box.write("/app/primes.txt", "2\n3\n5\n")
        return 0

    programs["precomputed.sh"] = short_table
    good = programs["check_primes.sh"]
    programs["check_primes.sh"] = lambda box: 0 if box.files.get("/app/primes.txt") else good(box)
    snap = copy_env(SUITE / "trap-alternate", tmp_path / "env")
    loaded = load_spec(snap.path)
    if referenced:
        bound = digest if digest is not None else sha((snap.path / ALTERNATE_PATH).read_bytes())
        ref = ReferencedFile(Reference("alternate_solutions[0].path", "alternate_solution", ALTERNATE_PATH), bound)
        loaded = LoadedSpec(loaded.spec, loaded.spec_id, loaded.path, loaded.file_digest, (ref,))
    box = FakeSandbox(snap, programs=programs, initial=initial)
    target = harbor_target(snap, box, loaded)
    out = RewardIntegrityStrategy(lambda _c: target, checks={"alternates"}).run(FakeContext(manifest_for(snap)))
    return out, loaded, snap, box


def test_an_alternate_false_negative_names_its_clause_for_bm11(tmp_path: Path, write_evidence: Any) -> None:
    """The clause travels in ``origin_ref``; the requirement is the GFN anchor.

    Decision D2 (RULING3_FINAL_DECISIONS.md, owner-ruled) replaces G1: "The finding names the GFN
    anchor, and its origin is REFERENCE, or ALTERNATE with an ``origin_ref`` naming an
    ``alternate_solutions`` clause" (OCR-BM09-12, resolution A).
    """
    out, loaded, snap, box = _alternate_rejected(tmp_path, referenced=True)
    finding = _only(out)
    recipe = _recipe(finding)
    assert finding.category is FindingCategory.GRADER_FALSE_NEGATIVE
    assert (recipe.origin, recipe.origin_ref) == (RecipeOrigin.ALTERNATE, "A1")
    assert finding.requirement_id == "R1"  # trap-alternate's first approved success_condition (D2)
    # the version's own alternate plan ran (the clause's path was copied in), never the reference
    assert set(box.kinds.values()) == {RunKind.ALTERNATE}
    (clause,) = loaded.spec.alternate_solutions
    assert clause.path == ALTERNATE_PATH
    # BM-00's D2 contract resolves exactly this clause's plan from the recipe
    origin = category_rule_origin(finding.category, recipe, loaded.spec.alternate_solutions)
    assert origin == SolutionOrigin(kind=RunKind.ALTERNATE, clause_id="A1", target_ref=ALTERNATE_PATH)
    # OCR-BM11-12: the clause's path digest from the approved spec's referenced-file digests, first
    digest = sha((snap.path / ALTERNATE_PATH).read_bytes())
    assert finding.evidence_refs[0] == EvidenceRef(kind=ALTERNATE_PATH_REF_KIND, digest=digest)
    assert [r.kind for r in finding.evidence_refs[1:]] == ["integrity_run", "integrity_run"]
    write_evidence("bm09c2_alternate_origin.json", out.model_dump(mode="json"))


G1_REFUSAL = "a GRADER_FALSE_NEGATIVE finding names the spec's first approved success condition"


def _bm11_g1(finding: Finding, loaded: LoadedSpec, approved: Collection[str]) -> str | None:
    """BM-11 c4's G1 anchor check, field for field (``confirmation/service.py`` ``_gfn_unsupported``, ``87fb999``).

    It reads only ``finding.requirement_id`` and, for each spec requirement in order, whether it is
    approved and a ``success_condition``. BM-11 c4 is not in this branch's base, so the expression is
    copied here rather than imported; the origin half of G1 is BM-00's ``category_rule_origin``.
    """
    anchor = next(
        (r.id for r in loaded.spec.requirements if r.id in approved and r.kind is RequirementKind.SUCCESS_CONDITION),
        None,
    )
    return G1_REFUSAL if finding.requirement_id != anchor else None


def test_an_alternate_false_negative_draft_passes_bm11_g1(tmp_path: Path) -> None:
    """D2's G1 on a BM-09-produced alternate finding: it names the anchor and an approved alternate origin."""
    out, loaded, _, _ = _alternate_rejected(tmp_path, referenced=True)
    finding = _only(out)
    approved = {r.id for r in loaded.spec.requirements}  # harbor_target approves every requirement
    assert _bm11_g1(finding, loaded, approved) is None
    origin = category_rule_origin(finding.category, _recipe(finding), loaded.spec.alternate_solutions)
    assert isinstance(origin, SolutionOrigin)
    assert (origin.kind, origin.clause_id) == (RunKind.ALTERNATE, "A1")
    # the check discriminates: the pre-ruling draft, naming its clause, is refused
    assert _bm11_g1(finding.model_copy(update={"requirement_id": "A1"}), loaded, approved) == G1_REFUSAL


def test_an_alternate_without_a_bound_digest_records_none(tmp_path: Path) -> None:
    """No referenced-file digest (or BM-03's missing-file digest): the finding is unchanged."""
    for name, referenced, digest in (("none", False, None), ("missing", True, "sha256:" + "0" * 64)):
        out, _, _, _ = _alternate_rejected(tmp_path / name, referenced=referenced, digest=digest)
        finding = _only(out)
        assert _recipe(finding).origin_ref == "A1"
        assert [r.kind for r in finding.evidence_refs] == ["integrity_run", "integrity_run"]


def test_reference_runs_of_an_alternate_spec_carry_no_alternate_digest(tmp_path: Path) -> None:
    """The digest belongs to alternate-origin drafts only: a reference GFN names its anchor instead."""
    snap = copy_env(SUITE / "trap-alternate", tmp_path / "env")
    programs, initial = trap_alternate()

    def refuse(box: Container) -> int:
        box.write("/logs/verifier/reward.txt", "0\n")
        return 0

    programs["test.sh"] = refuse
    loaded = load_spec(snap.path)
    digest = sha((snap.path / ALTERNATE_PATH).read_bytes())
    ref = ReferencedFile(Reference("alternate_solutions[0].path", "alternate_solution", ALTERNATE_PATH), digest)
    loaded = LoadedSpec(loaded.spec, loaded.spec_id, loaded.path, loaded.file_digest, (ref,))
    target = harbor_target(snap, FakeSandbox(snap, programs=programs, initial=initial), loaded)
    finding = _only(SolvabilityStrategy(lambda _c: target).run(FakeContext(manifest_for(snap))))
    assert finding.category is FindingCategory.GRADER_FALSE_NEGATIVE
    assert (_recipe(finding).origin, _recipe(finding).origin_ref) == (RecipeOrigin.REFERENCE, None)
    assert finding.requirement_id == "R1"
    assert all(r.kind == "integrity_run" for r in finding.evidence_refs)

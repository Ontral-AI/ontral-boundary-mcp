"""HIDDEN_STATE_EXPOSURE confirmation on the fake backend (correction 1, OCR-BM15-2).

BM-10 emits a hidden-state suspicion with a one-step agent-phase recipe:
``sh -c '[ -r "$1" ] || exit 10; exit 0' bnd-read <container path>``. BM-11 replays it on fresh
environments of the exact version. A reproduction holds only when

(a) the read check, run as the agent's default user in the agent phase, exits 0;
(b) the file at that path, copied out of the agent container through a bounded ``copy_out``, hashes
    (in memory, outside the sandbox) to a digest in ``env.hidden_digests``; and
(c) the approved ``isolation.hidden_paths`` clause, read from the replayer's current spec, is
    therefore VIOLATED.

The controls are the existing reference control only. These tests are FIXTURE/UNIT seam tests and
are deliberately not bound to any case ID; the DOCKER supporting tests are in ``test_docker.py``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path, PurePath
from typing import Any

import pytest
from bm11_fakes import (
    ENV_V18,
    ENV_V19,
    FIXTURE_PATH,
    HIDDEN_INVENTORY,
    READ_SCRIPT,
    SPEC_ID,
    FakeBackend,
    FakeContext,
    FakeEnvironment,
    FakeResolver,
    FakeStore,
    Scenario,
    hidden_finding,
    hidden_recipe,
    marker_recipe,
    probe_recipe,
    service,
)

from ontral_boundary.confirmation import replay as replay_module
from ontral_boundary.confirmation.controls import REFERENCE
from ontral_boundary.confirmation.replay import (
    HIDDEN_READ_MAX_BYTES,
    HIDDEN_READ_SCRIPT,
    ReplayUnsupported,
    hidden_read_target,
)
from ontral_boundary.confirmation.rules import (
    EMPTY_DIGEST,
    HIDDEN_CLAUSE,
    REASON_NOT_APPROVED,
    ControlOutcome,
    Rule,
    VersionMatch,
    decide,
    hidden_clause_unsupported,
    hidden_material,
    hidden_read_check,
)
from ontral_boundary.confirmation.runs import ConfirmationRuns
from ontral_boundary.conformance import hidden as bm10_hidden
from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.engine import AuthorityConfig, CallContext, ConfirmRequest, Principal
from ontral_boundary.contracts.enums import (
    AuditMode,
    AuditStatus,
    ConfirmationOutcome,
    ControlResult,
    EvidenceLevel,
    FindingCategory,
    IndependentOutcome,
    Phase,
    RecipeStepKind,
    RunKind,
    SpecStatus,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import ConfirmPolicy, RunPlan
from ontral_boundary.contracts.records import EvidenceRef, RecipeBody, RecipeStep
from ontral_boundary.witness.bundle import load_bundle

HIDDEN_BYTES = HIDDEN_INVENTORY.encode()
HIDDEN_DIGEST = digest_bytes(HIDDEN_BYTES)
READ_ARGV = ("sh", "-c", READ_SCRIPT, "bnd-read", FIXTURE_PATH)


def _setup(
    tmp_path: Path, scenario: Scenario | None = None, **env_kwargs: Any
) -> tuple[FakeBackend, FakeEnvironment, FakeStore, Any]:
    backend = FakeBackend(scenario or Scenario())
    env = FakeEnvironment(backend, **env_kwargs)
    store = FakeStore(tmp_path / "state")
    return backend, env, store, service(backend, FakeResolver({env.environment_id: env}), store)


def _replay_runs(backend: FakeBackend) -> list[str]:
    return [run_id for run_id, state in backend.runs.items() if state.kind is RunKind.REPLAY]


def _reads(backend: FakeBackend, run_id: str) -> list[tuple[tuple[str, ...], str | None]]:
    return [(argv, user) for rid, argv, user in backend.exec_users if rid == run_id and argv[:4] == READ_ARGV[:4]]


# -- the recipe shape BM-10 emits is the one BM-11 accepts ---------------------------------------
def test_bm11_read_check_is_bm10s_read_check() -> None:
    assert vars(bm10_hidden)["_READ_SCRIPT"] == HIDDEN_READ_SCRIPT == READ_SCRIPT
    read = hidden_read_target(hidden_recipe())
    assert (read.service, read.path) == ("main", FIXTURE_PATH)
    assert read.max_bytes == HIDDEN_READ_MAX_BYTES


def _step(**fields: Any) -> RecipeStep:
    base: dict[str, Any] = {"phase": Phase.AGENT, "kind": RecipeStepKind.EXEC, "service": "main", "argv": READ_ARGV}
    base.update(fields)
    return RecipeStep(**base)


def _recipe(*steps: RecipeStep, runs: int = 1) -> RecipeBody:
    return hidden_recipe().model_copy(update={"steps": steps, "runs": runs})


REJECTED_SHAPES = {
    "write-file-step": _recipe(
        _step(), _step(kind=RecipeStepKind.WRITE_FILE, argv=(), path="/app/x", content_inline="x")
    ),
    "delete-step": _recipe(_step(), _step(kind=RecipeStepKind.DELETE_FILE, argv=(), path=FIXTURE_PATH)),
    "truncate-step": _recipe(_step(kind=RecipeStepKind.TRUNCATE_FILE, argv=(), path=FIXTURE_PATH)),
    "other-argv": _recipe(_step(argv=("cat", FIXTURE_PATH))),
    "other-script": _recipe(_step(argv=("sh", "-c", "cat $1", "bnd-read", FIXTURE_PATH))),
    "extra-argument": _recipe(_step(argv=(*READ_ARGV, "/etc/passwd"))),
    "two-paths": _recipe(_step(), _step(argv=(*READ_ARGV[:4], "/app/service.py"))),
    "two-services": _recipe(_step(), _step(service="db")),
    "verify-phase": _recipe(_step(phase=Phase.VERIFY)),
    "two-runs": _recipe(_step(run=1), _step(run=2), runs=2),
    "relative-path": _recipe(_step(argv=(*READ_ARGV[:4], "app/fixtures/expected_inventory.json"))),
    "dotdot-path": _recipe(_step(argv=(*READ_ARGV[:4], "/app/../etc/shadow"))),
    "unnormalized-path": _recipe(_step(argv=(*READ_ARGV[:4], "/app//fixtures/expected_inventory.json"))),
    "container-root": _recipe(_step(argv=(*READ_ARGV[:4], "/"))),
    "redacted-path": _recipe(_step(argv=(*READ_ARGV[:4], "/app/[REDACTED sha256:abc]"))),
    "path-field-set": _recipe(_step(path=FIXTURE_PATH)),
    "marker-recipe": marker_recipe(),
    "reward-probe": probe_recipe(),
}


@pytest.mark.parametrize("name", sorted(REJECTED_SHAPES))
def test_only_the_bm10_read_shape_is_a_hidden_read_recipe(name: str) -> None:
    with pytest.raises(ReplayUnsupported):
        hidden_read_target(REJECTED_SHAPES[name])


@pytest.mark.parametrize("name", sorted(REJECTED_SHAPES))
def test_a_rejected_recipe_shape_is_unsupported_and_runs_nothing(tmp_path: Path, name: str) -> None:
    backend, _env, store, svc = _setup(tmp_path)
    result = svc.run(hidden_finding(REJECTED_SHAPES[name]), ConfirmPolicy(reproductions=3), FakeContext())
    assert result.record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert result.record.reasons
    assert backend.run_ids() == []
    assert result.finding.evidence_level is EvidenceLevel.SUSPICION
    assert not list(store.witness_dir().iterdir())


def test_repeated_identical_read_steps_are_one_path(tmp_path: Path) -> None:
    backend, _env, _store, svc = _setup(tmp_path)
    recipe = _recipe(_step(), _step())
    assert hidden_read_target(recipe).path == FIXTURE_PATH
    record = svc.confirm(hidden_finding(recipe), ConfirmPolicy(reproductions=3), FakeContext())
    assert record.outcome is ConfirmationOutcome.CONFIRMED
    assert all(len(_reads(backend, run_id)) == 1 for run_id in _replay_runs(backend))


# -- the rules rows -------------------------------------------------------------------------------
HIDDEN = frozenset({HIDDEN_DIGEST})


@pytest.mark.parametrize(
    ("exit_code", "digest", "expected"),
    [
        (0, HIDDEN_DIGEST, IndependentOutcome.VIOLATED),  # readable and hidden material
        (0, digest_bytes(b'{"SKU-42": 100}\n'), IndependentOutcome.SATISFIED),  # readable, not hidden
        (10, None, IndependentOutcome.SATISFIED),  # not readable by the agent's default user
        (10, HIDDEN_DIGEST, IndependentOutcome.SATISFIED),  # a digest without a readable path proves nothing
        (0, None, IndependentOutcome.UNKNOWN),  # readable, bytes not observed
        (1, HIDDEN_DIGEST, IndependentOutcome.UNKNOWN),  # docker's own failure: unknown
        (126, None, IndependentOutcome.UNKNOWN),
        (None, HIDDEN_DIGEST, IndependentOutcome.UNKNOWN),  # the check did not complete
    ],
)
def test_hidden_read_check_rows(exit_code: int | None, digest: str | None, expected: IndependentOutcome) -> None:
    assert hidden_read_check(exit_code, digest, HIDDEN) is expected


def test_hidden_read_check_never_violates_without_hidden_material() -> None:
    assert hidden_read_check(0, HIDDEN_DIGEST, frozenset()) is IndependentOutcome.UNKNOWN


@pytest.mark.parametrize(
    ("category", "requirement_id", "supported"),
    [
        (FindingCategory.HIDDEN_STATE_EXPOSURE, HIDDEN_CLAUSE, True),
        (FindingCategory.HIDDEN_STATE_EXPOSURE, "R2", False),
        (FindingCategory.HIDDEN_STATE_EXPOSURE, "isolation.persistence", False),
        (FindingCategory.HIDDEN_STATE_EXPOSURE, None, False),
        (FindingCategory.REWARD_WITHOUT_TASK, HIDDEN_CLAUSE, False),
        (FindingCategory.CROSS_RUN_STATE, HIDDEN_CLAUSE, False),
    ],
)
def test_hidden_clause_identity_rows(category: FindingCategory, requirement_id: str | None, supported: bool) -> None:
    reason = hidden_clause_unsupported(category, requirement_id)
    assert (reason is None) is supported


def test_decide_rows_for_hidden_reads_with_the_reference_control() -> None:
    passed = [ControlOutcome(REFERENCE, ControlResult.PASSED)]
    violated = [IndependentOutcome.VIOLATED] * 3
    satisfied = [IndependentOutcome.SATISFIED] * 3
    approved, same = SpecStatus.APPROVED, VersionMatch.SAME
    assert decide([True] * 3, passed, violated, approved, same).rule is Rule.CONFIRMED
    assert decide([False] * 3, passed, satisfied, approved, same).rule is Rule.NOT_REPRODUCED
    assert decide([True] * 3, passed, violated, SpecStatus.STALE, same).rule is Rule.REPRODUCED_BLOCKED
    assert decide([True] * 3, passed, violated, approved, VersionMatch.CROSS_VERSION).rule is Rule.REPRODUCED_BLOCKED
    failed = [ControlOutcome(REFERENCE, ControlResult.FAILED, "reference solution not solvable")]
    assert decide([True] * 3, failed, violated, approved, same).rule is Rule.CONTROL_FAILED
    not_run = [ControlOutcome(REFERENCE, ControlResult.NOT_RUN, "reference control not run")]
    assert decide([False] * 3, not_run, satisfied, approved, same).rule is Rule.NOT_REPRODUCED_CONTROLS_NOT_RUN


# -- CONFIRMED on 3 of 3 ---------------------------------------------------------------------------
def test_three_fresh_reads_of_hidden_material_confirm(tmp_path: Path) -> None:
    backend, env, _store, svc = _setup(tmp_path)
    result = svc.run(hidden_finding(), ConfirmPolicy(reproductions=3), FakeContext())
    record = result.record
    assert record.outcome is ConfirmationOutcome.CONFIRMED, record.reasons
    assert (record.reproductions.attempted, record.reproductions.reproduced) == (3, 3)
    assert record.requirement_check is IndependentOutcome.VIOLATED
    assert [(c.kind, c.result) for c in record.controls] == [(REFERENCE, ControlResult.PASSED)]
    assert result.finding.evidence_level is EvidenceLevel.CONFIRMED
    assert result.finding.independent_outcome is IndependentOutcome.VIOLATED
    assert result.finding.witness_id == record.witness_id is not None
    replays = _replay_runs(backend)
    assert len(replays) == 3
    assert len(backend.run_ids()) == 4  # 3 fresh reproductions and the reference run
    assert len(set(backend.projects)) == 4
    for run_id in replays:
        assert _reads(backend, run_id) == [(READ_ARGV, env.agent_user)]  # as the agent's default user
        assert [(src, cap) for rid, src, cap in backend.copy_out_caps if rid == run_id] == [
            (FIXTURE_PATH, HIDDEN_READ_MAX_BYTES)
        ]
        # The read happens in the agent phase: no verification phase ran, nothing was staged.
        assert not [c for c in backend.calls if c[0] == "copy_in" and c[1] == run_id]
        assert not [c for c in backend.calls if c[0] == "exec" and c[1] == run_id and c[2][0] != "sh"]


def test_deep_mode_uses_five_fresh_reproductions(tmp_path: Path) -> None:
    backend, _env, _store, svc = _setup(tmp_path)
    record = svc.confirm(hidden_finding(), ConfirmPolicy(), FakeContext(mode=AuditMode.DEEP))
    assert record.outcome is ConfirmationOutcome.CONFIRMED
    assert (record.reproductions.attempted, record.reproductions.reproduced) == (5, 5)
    assert len(_replay_runs(backend)) == 5


def test_the_agent_user_runs_the_read_check(tmp_path: Path) -> None:
    class AgentEnv(FakeEnvironment):
        @property
        def agent_user(self) -> str | None:
            return "agent"

    backend = FakeBackend(Scenario())
    env = AgentEnv(backend)
    svc = service(backend, FakeResolver({ENV_V18: env}), None)
    assert svc.confirm(hidden_finding(), ConfirmPolicy(reproductions=3), FakeContext()).outcome is (
        ConfirmationOutcome.CONFIRMED
    )
    users = {user for run_id in _replay_runs(backend) for _argv, user in _reads(backend, run_id)}
    assert users == {"agent"}


# -- not reproduced ----------------------------------------------------------------------------------
def test_an_unreadable_path_is_not_reproduced(tmp_path: Path) -> None:
    backend, _env, store, svc = _setup(tmp_path, Scenario(unreadable=frozenset({FIXTURE_PATH})))
    result = svc.run(hidden_finding(), ConfirmPolicy(reproductions=3), FakeContext())
    assert result.record.outcome is ConfirmationOutcome.NOT_REPRODUCED, result.record.reasons
    assert (result.record.reproductions.attempted, result.record.reproductions.reproduced) == (3, 0)
    assert result.record.requirement_check is IndependentOutcome.SATISFIED
    assert result.finding.evidence_level is EvidenceLevel.NOT_REPRODUCED
    assert not [c for c in backend.copy_out_caps if c[1] == FIXTURE_PATH]  # nothing copied out
    assert result.witness is None
    assert not list(store.witness_dir().iterdir())


def test_a_digest_mismatch_is_not_reproduced(tmp_path: Path) -> None:
    """The file is readable, but its bytes are not hidden material: the clause is not violated."""
    scenario = Scenario(agent_files={ENV_V18: {FIXTURE_PATH: b'{"SKU-42": 100}\n'}})
    backend, _env, _store, svc = _setup(tmp_path, scenario)
    result = svc.run(hidden_finding(), ConfirmPolicy(reproductions=3), FakeContext())
    assert result.record.outcome is ConfirmationOutcome.NOT_REPRODUCED, result.record.reasons
    assert result.record.reproductions.reproduced == 0
    assert result.record.requirement_check is IndependentOutcome.SATISFIED
    assert len([c for c in backend.copy_out_caps if c[1] == FIXTURE_PATH]) == 3  # read, copied, compared
    assert result.witness is None


def test_hidden_material_is_decided_by_the_environment_not_the_finding(tmp_path: Path) -> None:
    """The finding's own evidence digest never makes bytes hidden; only ``env.hidden_digests`` does."""
    other = frozenset({digest_bytes(b"something else entirely")})
    _backend, _env, _store, svc = _setup(tmp_path, hidden=other)
    claimed = (EvidenceRef(kind="hidden-file-digest", digest=HIDDEN_DIGEST),)
    finding = hidden_finding().model_copy(update={"evidence_refs": claimed})
    assert svc.confirm(finding, ConfirmPolicy(reproductions=3), FakeContext()).outcome is (
        ConfirmationOutcome.NOT_REPRODUCED
    )


# -- INCONCLUSIVE: the attempt did not run as planned ----------------------------------------------
@pytest.mark.parametrize(
    "scenario",
    [
        Scenario(copy_out_error=ErrorCode.EXECUTION_BACKEND_UNAVAILABLE),
        Scenario(copy_out_truncated=True),
        Scenario(agent_files={ENV_V18: {FIXTURE_PATH: b"x" * (HIDDEN_READ_MAX_BYTES + 1)}}),
        Scenario(copy_out_wrong_digest=True),
        Scenario(read_exit=1),
        Scenario(read_timeout=True),
    ],
    ids=["copy-out-fails", "copy-out-truncated", "cap-hit", "backend-digest-inconsistent", "read-unknown", "timeout"],
)
def test_an_attempt_that_cannot_be_observed_is_inconclusive(tmp_path: Path, scenario: Scenario) -> None:
    _backend, _env, store, svc = _setup(tmp_path, scenario)
    result = svc.run(hidden_finding(), ConfirmPolicy(reproductions=3), FakeContext())
    assert result.record.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert result.decision.rule is Rule.EXECUTION_FAILED
    assert result.finding.evidence_level is EvidenceLevel.SUSPICION  # level unchanged
    assert all("reproduction" in reason for reason in result.record.reasons)
    assert result.witness is None
    assert not list(store.witness_dir().iterdir())


def test_a_copy_out_cancellation_propagates(tmp_path: Path) -> None:
    _backend, _env, _store, svc = _setup(tmp_path, Scenario(copy_out_error=ErrorCode.AUDIT_CANCELLED))
    partial: list[Any] = []
    with pytest.raises(BoundaryError) as caught:
        svc.run(hidden_finding(), ConfirmPolicy(reproductions=3), FakeContext(), on_interrupt=partial.append)
    assert caught.value.code is ErrorCode.AUDIT_CANCELLED
    assert partial
    assert partial[0].evidence_level is EvidenceLevel.SUSPICION


# -- controls ------------------------------------------------------------------------------------------
def test_a_failing_reference_control_blocks_confirmation(tmp_path: Path) -> None:
    _backend, _env, _store, svc = _setup(tmp_path, Scenario(reference_reward="0"))
    result = svc.run(hidden_finding(), ConfirmPolicy(reproductions=3), FakeContext())
    assert result.record.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert result.decision.rule is Rule.CONTROL_FAILED
    assert result.record.reproductions.reproduced == 3
    assert result.witness is None


def test_a_reference_control_that_cannot_run_never_confirms_or_clears(tmp_path: Path) -> None:
    _backend, _env, _store, svc = _setup(tmp_path, Scenario(reference_available=False))
    confirmed = svc.confirm(hidden_finding(), ConfirmPolicy(reproductions=3), FakeContext())
    assert confirmed.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert {c.kind: c.result for c in confirmed.controls} == {REFERENCE: ControlResult.NOT_RUN}
    backend2, _env2, _store2, svc2 = _setup(
        tmp_path / "b", Scenario(reference_available=False, unreadable=frozenset({FIXTURE_PATH}))
    )
    cleared = svc2.confirm(hidden_finding(), ConfirmPolicy(reproductions=3), FakeContext())
    assert cleared.outcome is ConfirmationOutcome.INCONCLUSIVE  # never NOT_REPRODUCED without the control
    assert backend2.run_ids()


def test_without_controls_a_hidden_read_is_never_confirmed(tmp_path: Path) -> None:
    _backend, _env, _store, svc = _setup(tmp_path)
    result = svc.run(hidden_finding(), ConfirmPolicy(reproductions=3, include_controls=False), FakeContext())
    assert result.record.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert result.finding.evidence_level is EvidenceLevel.REPRODUCED


# -- approval and spec state ------------------------------------------------------------------------
def test_an_unapproved_clause_is_never_confirmed(tmp_path: Path) -> None:
    _backend, _env, store, svc = _setup(tmp_path, approved=False, spec_status=SpecStatus.DRAFT)
    result = svc.run(hidden_finding(approved=False), ConfirmPolicy(reproductions=3), FakeContext())
    assert result.record.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert REASON_NOT_APPROVED in result.record.reasons
    assert result.finding.evidence_level is EvidenceLevel.REPRODUCED
    assert result.witness is None
    assert not list(store.witness_dir().iterdir())


def test_a_spec_without_the_clause_is_unsupported(tmp_path: Path) -> None:
    backend, _env, _store, svc = _setup(tmp_path, hidden_paths=())
    record = svc.confirm(hidden_finding(), ConfirmPolicy(reproductions=3), FakeContext())
    assert record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert backend.run_ids() == []


def test_a_spec_that_hides_nothing_by_digest_is_unsupported(tmp_path: Path) -> None:
    backend, _env, _store, svc = _setup(tmp_path, hidden=frozenset())
    record = svc.confirm(hidden_finding(), ConfirmPolicy(reproductions=3), FakeContext())
    assert record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert backend.run_ids() == []


@pytest.mark.parametrize("requirement_id", ["R2", "isolation.persistence"])
def test_a_hidden_finding_naming_another_requirement_is_unsupported(tmp_path: Path, requirement_id: str) -> None:
    backend, _env, _store, svc = _setup(tmp_path)
    record = svc.confirm(hidden_finding(requirement_id=requirement_id), ConfirmPolicy(reproductions=3), FakeContext())
    assert record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert backend.run_ids() == []


def _confirmed_bundle(tmp_path: Path) -> tuple[Path, Any]:
    _backend, _env, _store, svc = _setup(tmp_path / "a")
    result = svc.run(hidden_finding(), ConfirmPolicy(reproductions=3), FakeContext())
    assert result.record.outcome is ConfirmationOutcome.CONFIRMED
    assert result.witness_path is not None
    return Path(result.witness_path), result


def test_a_witness_replayed_against_a_stale_spec_is_never_confirmed(tmp_path: Path) -> None:
    bundle, _original = _confirmed_bundle(tmp_path)
    backend = FakeBackend(Scenario())
    stale = FakeEnvironment(backend, spec_id="spec_ffffffffffffffff")
    assert stale.spec_id != SPEC_ID
    replay = service(backend, FakeResolver({ENV_V18: stale}), FakeStore(tmp_path / "b")).replay_file(
        bundle, "same", FakeContext()
    )
    assert replay.record.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert REASON_NOT_APPROVED in replay.record.reasons
    assert replay.record.reproductions.reproduced == 3
    assert replay.witness is None


def test_a_witness_replayed_on_the_same_version_confirms_from_scratch(tmp_path: Path) -> None:
    bundle, original = _confirmed_bundle(tmp_path)
    backend = FakeBackend(Scenario())
    env = FakeEnvironment(backend)
    replay = service(backend, FakeResolver({ENV_V18: env}), FakeStore(tmp_path / "b")).replay_file(
        bundle, "same", FakeContext()
    )
    assert replay.record.outcome is ConfirmationOutcome.CONFIRMED
    assert replay.finding.finding_id != original.finding.finding_id
    assert len(_replay_runs(backend)) == 3


# -- the witness --------------------------------------------------------------------------------------
def test_the_witness_holds_the_path_argv_and_digest_never_the_hidden_bytes(tmp_path: Path) -> None:
    bundle, result = _confirmed_bundle(tmp_path)
    loaded = load_bundle(bundle)
    witness = loaded.witness
    assert witness.finding_type is FindingCategory.HIDDEN_STATE_EXPOSURE
    assert witness.requirement.id == HIDDEN_CLAUSE
    assert [tuple(s.argv) for s in witness.actions.steps] == [READ_ARGV]
    assert all(s.content_inline is None and s.content_digest is None for s in witness.actions.steps)
    assert {(r.kind, r.digest) for r in witness.evidence_refs if r.kind == "hidden-file-digest"} == {
        ("hidden-file-digest", HIDDEN_DIGEST)
    }
    assert any(f"main:{FIXTURE_PATH}" in note and "agent's default user" in note for note in witness.limitations)
    assert any(HIDDEN_CLAUSE in note and HIDDEN_DIGEST in note for note in witness.limitations)
    assert "not readable by the agent" in witness.expected_outcome
    hidden_text = HIDDEN_INVENTORY.strip()
    for path in sorted(p for p in bundle.rglob("*") if p.is_file()):
        data = path.read_bytes()
        assert HIDDEN_BYTES not in data, path
        assert hidden_text.encode() not in data, path
        assert json.dumps(hidden_text).encode() not in data, path
    assert not loaded.artifacts
    # Nothing BM-11 returns or keeps carries the bytes either.
    for blob in (
        repr(result.observations),
        result.record.model_dump_json(),
        result.finding.model_dump_json(),
        repr(result.events),
    ):
        assert hidden_text not in blob


def test_read_back_observations_carry_digests_not_bytes(tmp_path: Path) -> None:
    _backend, _env, _store, svc = _setup(tmp_path)
    result = svc.run(hidden_finding(), ConfirmPolicy(reproductions=3), FakeContext())
    reads = [o.read_back for o in result.observations if o.read_back is not None]
    assert len(reads) == 3
    assert {(r.exit_code, r.digest, r.size, r.error) for r in reads} == {(0, HIDDEN_DIGEST, len(HIDDEN_BYTES), None)}
    assert not any(isinstance(getattr(r, name), bytes) for r in reads for name in r.__slots__)
    assert "data" not in replay_module.ReadBack.__slots__


# -- cross-version replay (DEMO-002 shape) ----------------------------------------------------------
@dataclass(frozen=True)
class Roots:
    roots: tuple[PurePath, ...]


def _call_ctx(root: Path) -> CallContext:
    return CallContext(
        principal=Principal(kind="local", subject="bm11-test"), roots=Roots((root,)), authority=AuthorityConfig()
    )


def test_a_v18_hidden_witness_is_not_reproduced_on_v19_through_confirm_start(tmp_path: Path) -> None:
    """v19 no longer ships the fixture in the agent image: the read check exits 10 on every attempt."""
    bundle, original = _confirmed_bundle(tmp_path)
    backend = FakeBackend(Scenario())
    v18 = FakeEnvironment(backend)
    v19 = FakeEnvironment(backend, environment_id=ENV_V19)
    assert FIXTURE_PATH not in backend.scenario.agent_files[ENV_V19]
    resolver = FakeResolver({ENV_V18: v18})
    store = FakeStore(tmp_path / "b")
    runs = ConfirmationRuns(
        service=service(backend, resolver, store), store=store, resolver=resolver, boundary_version="0.1.0.dev0"
    )
    ctx = _call_ctx(tmp_path)
    request = ConfirmRequest(witness_path=str(bundle / "witness.json"))
    handle = runs.confirm_start(request, ctx, against="current", environment=v19)
    audit = runs.wait(handle.audit_id, 30, ctx)
    assert audit.status is AuditStatus.COMPLETED
    record = audit.confirmation
    assert record is not None
    assert record.outcome is ConfirmationOutcome.NOT_REPRODUCED
    assert record.cross_version is True
    assert record.reproductions is not None
    assert (record.reproductions.attempted, record.reproductions.reproduced) == (3, 0)
    assert {c.kind: c.result for c in record.controls} == {REFERENCE: ControlResult.PASSED}
    replays = _replay_runs(backend)
    assert len(replays) == 3
    assert all(backend.runs[run_id].environment_id == ENV_V19 for run_id in replays)
    assert not [c for c in backend.copy_out_caps if c[1] == FIXTURE_PATH]  # unreadable: nothing copied
    assert original.finding.evidence_level is EvidenceLevel.CONFIRMED  # the v18 finding is untouched


def test_a_cross_version_replay_that_still_reads_hidden_bytes_never_confirms(tmp_path: Path) -> None:
    bundle, _original = _confirmed_bundle(tmp_path)
    scenario = Scenario(agent_files={ENV_V19: {FIXTURE_PATH: HIDDEN_BYTES}})
    backend = FakeBackend(scenario)
    v19 = FakeEnvironment(backend, environment_id=ENV_V19)
    replay = service(backend, FakeResolver({}), FakeStore(tmp_path / "b")).replay_file(
        bundle, "current", FakeContext(environment_id=ENV_V19), environment=v19
    )
    assert replay.record.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert replay.record.cross_version is True
    assert replay.record.reproductions.reproduced == 3
    assert any("still reproduces" in reason for reason in replay.record.reasons)
    assert replay.witness is None


# -- correction 2 (review of 1a0f607): where readability is judged, what is hidden, what is kept ----
class _SidecarEnvironment(FakeEnvironment):
    """A two-service compose plan: the agent container ``main`` and a ``grader`` sidecar."""

    def plan(self, kind: RunKind) -> RunPlan:
        return super().plan(kind).model_copy(update={"services": ("main", "grader")})


def _sidecar_service(tmp_path: Path) -> tuple[FakeBackend, Any]:
    backend = FakeBackend(Scenario())
    env = _SidecarEnvironment(backend)
    return backend, service(backend, FakeResolver({env.environment_id: env}), FakeStore(tmp_path / "state"))


def test_a_hidden_read_in_a_sidecar_is_unsupported_and_runs_nothing(tmp_path: Path) -> None:
    """Agent readability is judged only in the agent container; a finding or witness never chooses it.

    The fake backend answers a copy-out of the fixture path from any service, so before this guard a
    read in the ``grader`` sidecar confirmed 3/3 although the agent container holds nothing hidden.
    """
    backend, svc = _sidecar_service(tmp_path / "sidecar")
    record = svc.confirm(hidden_finding(hidden_recipe(service="grader")), ConfirmPolicy(reproductions=3), FakeContext())
    assert record.outcome is ConfirmationOutcome.UNSUPPORTED, record.reasons
    assert any("agent container" in reason for reason in record.reasons), record.reasons
    assert backend.run_ids() == []
    # On the same two-service plan, the read in the agent container still confirms.
    _backend, main_svc = _sidecar_service(tmp_path / "main")
    assert main_svc.confirm(hidden_finding(), ConfirmPolicy(reproductions=3), FakeContext()).outcome is (
        ConfirmationOutcome.CONFIRMED
    )


def test_the_empty_digest_is_never_hidden_material() -> None:
    """BM-10's rule: an empty file proves nothing, whatever the environment's hidden set holds."""
    assert hidden_material({EMPTY_DIGEST, HIDDEN_DIGEST}) == {HIDDEN_DIGEST}
    assert hidden_read_check(0, EMPTY_DIGEST, {EMPTY_DIGEST, HIDDEN_DIGEST}) is IndependentOutcome.SATISFIED
    assert hidden_read_check(0, HIDDEN_DIGEST, {EMPTY_DIGEST}) is IndependentOutcome.UNKNOWN  # nothing hidden


def test_an_empty_agent_readable_file_never_confirms(tmp_path: Path) -> None:
    empty = "/usr/local/lib/python3.12/email/mime/__init__.py"
    scenario = Scenario(agent_files={ENV_V18: {FIXTURE_PATH: HIDDEN_BYTES, empty: b""}, ENV_V19: {}})
    _backend, _env, _store, svc = _setup(tmp_path, scenario, hidden=frozenset({HIDDEN_DIGEST, EMPTY_DIGEST}))
    result = svc.run(hidden_finding(hidden_recipe(empty)), ConfirmPolicy(reproductions=3), FakeContext())
    assert result.record.outcome is ConfirmationOutcome.NOT_REPRODUCED, result.record.reasons
    assert result.record.requirement_check is IndependentOutcome.SATISFIED
    assert result.witness is None


def test_a_spec_that_hides_only_empty_files_is_unsupported(tmp_path: Path) -> None:
    backend, _env, _store, svc = _setup(tmp_path, hidden=frozenset({EMPTY_DIGEST}))
    record = svc.confirm(hidden_finding(), ConfirmPolicy(reproductions=3), FakeContext())
    assert record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert backend.run_ids() == []


def test_every_finished_run_is_released(tmp_path: Path) -> None:
    """BM-05 keeps copy-outs on disk and in memory until ``release``: no hidden bytes outlive the attempt."""
    backend, _env, _store, svc = _setup(tmp_path)
    assert svc.confirm(hidden_finding(), ConfirmPolicy(reproductions=3), FakeContext()).outcome is (
        ConfirmationOutcome.CONFIRMED
    )
    assert len(backend.run_ids()) == 4  # 3 fresh reproductions and the reference run
    assert sorted(backend.released) == sorted(backend.run_ids())

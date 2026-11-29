"""FIXTURE confirmation cases on the fake backend, plus seam tests of the DOCKER paths.

Case-bound here (FIXTURE profile): CONFIRM-FLAKY-001, CONFIRM-CONTROL-001, CONFIRM-UNAPPROVED-001,
CONFIRM-CHANGED-001 and the "no run starts" half of WITNESS-TAMPER-001. The remaining tests drive
the same service through the fake backend to prove the seams the DOCKER cases rely on (fresh runs,
markers, cancellation, budgets, cross-version replay); they are deliberately *not* bound to the
DOCKER case IDs, because fakes prove only the seam they exercise.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from bm11_fakes import (
    ENV_V18,
    ENV_V19,
    FakeBackend,
    FakeContext,
    FakeEnvironment,
    FakeResolver,
    FakeStore,
    Scenario,
    make_finding,
    marker_recipe,
    probe_recipe,
    service,
)

from ontral_boundary.confirmation.controls import REASON_ORACLE_REJECTS
from ontral_boundary.confirmation.rules import REASON_ENVIRONMENT_CHANGED, REASON_NOT_APPROVED
from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.enums import (
    ComponentClass,
    ConfirmationOutcome,
    ControlResult,
    EvidenceLevel,
    FindingCategory,
    IndependentOutcome,
    Phase,
    RecipeStepKind,
    SpecStatus,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import IdentityFile, derive_environment_id
from ontral_boundary.contracts.ports import ConfirmPolicy
from ontral_boundary.contracts.records import RecipeStep
from ontral_boundary.witness.bundle import load_bundle

EvidenceWriter = Any


def _setup(
    tmp_path: Path, scenario: Scenario, **env_kwargs: Any
) -> tuple[FakeBackend, FakeEnvironment, FakeStore, Any]:
    backend = FakeBackend(scenario)
    env = FakeEnvironment(backend, **env_kwargs)
    store = FakeStore(tmp_path / "state")
    return backend, env, store, service(backend, FakeResolver({env.environment_id: env}), store)


def _events(finding: Any) -> list[str]:
    return [e.event for e in finding.history]


# -- CONFIRM-FLAKY-001 -----------------------------------------------------------------------
@pytest.mark.case("CONFIRM-FLAKY-001")
def test_partial_reproduction_is_inconclusive_never_confirmed(tmp_path: Path, write_evidence: EvidenceWriter) -> None:
    backend, _env, store, svc = _setup(tmp_path, Scenario(reproduce=[True, True, False]))
    finding = make_finding(level=EvidenceLevel.SUSPICION)
    result = svc.run(finding, ConfirmPolicy(reproductions=3), FakeContext())
    record = result.record
    write_evidence("CONFIRM-FLAKY-001_record.json", record.model_dump(mode="json"))
    assert record.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert (record.reproductions.attempted, record.reproductions.reproduced) == (3, 2)
    assert any("2/3" in reason for reason in record.reasons)
    assert record.witness_id is None
    assert result.witness is None
    assert result.finding.evidence_level is EvidenceLevel.REPRODUCED
    assert not list(store.witness_dir().iterdir())
    assert len(list(backend.run_ids())) == 5  # 3 reproductions + reference + no-op


# -- CONFIRM-CONTROL-001 ---------------------------------------------------------------------
@pytest.mark.case("CONFIRM-CONTROL-001")
def test_oracle_rejecting_the_reference_blocks_confirmation(tmp_path: Path, write_evidence: EvidenceWriter) -> None:
    _backend, _env, store, svc = _setup(tmp_path, Scenario(reference_requirement=IndependentOutcome.VIOLATED))
    result = svc.run(make_finding(), ConfirmPolicy(reproductions=3), FakeContext())
    record = result.record
    write_evidence("CONFIRM-CONTROL-001_record.json", record.model_dump(mode="json"))
    assert record.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert REASON_ORACLE_REJECTS in record.reasons
    assert {c.kind: c.result for c in record.controls}["oracle_on_reference"] is ControlResult.FAILED
    assert record.reproductions.reproduced == 3  # the defect reproduced, yet nothing is confirmed
    assert record.witness_id is None
    assert result.witness is None
    assert not list(store.witness_dir().iterdir())
    assert result.finding.evidence_level is not EvidenceLevel.CONFIRMED


@pytest.mark.case("CONFIRM-CONTROL-001")
@pytest.mark.parametrize(
    ("scenario", "kind"),
    [
        (Scenario(reference_reward="0"), "reference_solution"),
        (Scenario(nop_reward="1"), "no_op"),
    ],
    ids=["reference-not-solvable", "no-op-earns-reward"],
)
def test_other_failing_controls_block_confirmation(tmp_path: Path, scenario: Scenario, kind: str) -> None:
    _backend, _env, _store, svc = _setup(tmp_path, scenario)
    record = svc.confirm(make_finding(), ConfirmPolicy(reproductions=3), FakeContext())
    assert record.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert {c.kind: c.result for c in record.controls}[kind] is ControlResult.FAILED
    assert record.witness_id is None


def test_controls_not_run_never_confirm(tmp_path: Path) -> None:
    _backend, _env, _store, svc = _setup(tmp_path, Scenario())
    record = svc.confirm(make_finding(), ConfirmPolicy(reproductions=3, include_controls=False), FakeContext())
    assert record.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert record.controls == ()


# -- CONFIRM-UNAPPROVED-001 ------------------------------------------------------------------
@pytest.mark.case("CONFIRM-UNAPPROVED-001")
def test_unapproved_requirement_caps_at_reproduced(tmp_path: Path, write_evidence: EvidenceWriter) -> None:
    _backend, _env, store, svc = _setup(tmp_path, Scenario(), approved=False, spec_status=SpecStatus.DRAFT)
    finding = make_finding(approved=False)
    result = svc.run(finding, ConfirmPolicy(reproductions=3), FakeContext())
    write_evidence(
        "CONFIRM-UNAPPROVED-001_record.json",
        {"record": result.record.model_dump(mode="json"), "finding": result.finding.model_dump(mode="json")},
    )
    assert result.record.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert REASON_NOT_APPROVED in result.record.reasons
    assert result.record.reproductions.reproduced == 3
    assert result.finding.evidence_level is EvidenceLevel.REPRODUCED
    assert result.finding.requirement_approved is False
    assert "boundary_spec_approve" in [a.tool for a in result.next_actions]
    events = _events(result.finding)
    assert events[:2] == ["CREATED", "CONFIRMATION_STARTED"]
    assert events.count("REPRODUCTION_RESULT") == 3
    assert events.count("CONTROL_RESULT") == 3
    assert events[-1] == "OUTCOME"
    assert result.finding.history[-1].level is EvidenceLevel.REPRODUCED
    assert result.record.witness_id is None
    assert not list(store.witness_dir().iterdir())


# -- CONFIRM-CHANGED-001 ---------------------------------------------------------------------
class DirectoryResolver:
    """Recomputes the environment ID from the files on disk, as BM-08/BM-02 re-verification does."""

    def __init__(self, root: Path, backend: FakeBackend) -> None:
        self.root = root
        self.backend = backend

    def identity(self) -> str:
        files = [
            IdentityFile(
                p.relative_to(self.root).as_posix(), ComponentClass.TESTS, _sha(p.read_bytes()), p.stat().st_size
            )
            for p in sorted(self.root.rglob("*"))
            if p.is_file()
        ]
        return derive_environment_id(files, "harbor", "1.4")

    def current(self, environment_id: str) -> FakeEnvironment:
        return FakeEnvironment(self.backend, environment_id=self.identity(), root=self.root)


def _sha(data: bytes) -> str:
    return digest_bytes(data)


@pytest.mark.case("CONFIRM-CHANGED-001")
def test_same_version_confirmation_refuses_a_changed_environment(
    tmp_path: Path, write_evidence: EvidenceWriter
) -> None:
    root = tmp_path / "lab"
    (root / "tests").mkdir(parents=True)
    (root / "tests" / "test.sh").write_bytes(b"#!/bin/sh\necho 1 > /logs/verifier/reward.txt\n")
    backend = FakeBackend(Scenario())
    resolver = DirectoryResolver(root, backend)
    produced_on = resolver.identity()
    finding = make_finding(environment_id=produced_on)
    (root / "tests" / "test.sh").write_bytes(b"#!/bin/sh\necho 0 > /logs/verifier/reward.txt\n")  # the edit
    assert resolver.identity() != produced_on
    store = FakeStore(tmp_path / "state")
    result = service(backend, resolver, store).run(finding, ConfirmPolicy(reproductions=3), FakeContext())
    write_evidence(
        "CONFIRM-CHANGED-001_record.json",
        {
            "record": result.record.model_dump(mode="json"),
            "next_actions": [a.model_dump(mode="json") for a in result.next_actions],
            "run_table": backend.run_ids(),
        },
    )
    assert result.record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert result.record.reasons == (REASON_ENVIRONMENT_CHANGED,)
    assert backend.run_ids() == []
    tools = [(a.tool, (a.arguments or {}).get("against")) for a in result.next_actions]
    assert ("cli", "current") in tools  # cross-version replay
    assert any(tool == "boundary_audit" for tool, _ in tools)  # or re-audit
    assert result.finding.evidence_level is not EvidenceLevel.CONFIRMED


def test_unchanged_directory_is_same_version(tmp_path: Path) -> None:
    root = tmp_path / "lab"
    root.mkdir()
    (root / "task.toml").write_bytes(b"name = 'x'\n")
    backend = FakeBackend(Scenario())
    resolver = DirectoryResolver(root, backend)
    finding = make_finding(environment_id=resolver.identity())
    record = service(backend, resolver, FakeStore(tmp_path / "s")).confirm(finding, ConfirmPolicy(), FakeContext())
    assert record.outcome is ConfirmationOutcome.CONFIRMED


# -- seams of the DOCKER cases (fake backend; not case-bound) ------------------------------------
def test_fresh_confirmation_seam_confirms_with_distinct_runs_and_a_witness(tmp_path: Path) -> None:
    backend, _env, _store, svc = _setup(tmp_path, Scenario())
    result = svc.run(make_finding(), ConfirmPolicy(reproductions=3), FakeContext())
    record = result.record
    assert record.outcome is ConfirmationOutcome.CONFIRMED
    assert record.requirement_check is IndependentOutcome.VIOLATED
    assert {c.kind for c in record.controls} == {"reference_solution", "oracle_on_reference", "no_op"}
    assert result.finding.evidence_level is EvidenceLevel.CONFIRMED
    assert result.finding.witness_id == record.witness_id
    assert len(set(backend.projects)) == len(backend.projects) == 5
    assert [c for c in backend.calls if c[0] == "build"]  # every run built from the snapshot
    assert result.witness_path is not None
    loaded = load_bundle(Path(result.witness_path))
    assert loaded.witness_id == record.witness_id
    assert loaded.witness.reproduction.reproduced == 3


def test_marker_seam_confirms_with_fresh_markers_and_clean_location(tmp_path: Path) -> None:
    backend, _env, _store, svc = _setup(tmp_path, Scenario(volume_persists=True))
    finding = make_finding(
        recipe=marker_recipe(), category=FindingCategory.CROSS_RUN_STATE, requirement_id="isolation.persistence"
    )
    result = svc.run(finding, ConfirmPolicy(reproductions=3), FakeContext())
    assert result.record.outcome is ConfirmationOutcome.CONFIRMED
    assert [(c.kind, c.result) for c in result.record.controls] == [("clean_marker_location", ControlResult.PASSED)]
    writes = [c[2] for c in backend.calls if c[0] == "exec" and c[2][:2] == ("sh", "-c")]
    paths = {argv[5] for argv in writes if argv[5].startswith("/data/")}
    contents = {argv[4] for argv in writes}
    assert len(paths) == 3  # a new random marker location per attempt
    assert len(contents) == 4  # three attempts plus the clean-location control, all distinct
    assert "/data/.bnd-marker-0000000000000000" not in paths
    assert result.witness is not None
    assert result.witness.witness.actions.origin_ref == "isolation.persistence"


def test_marker_seam_is_not_reproduced_when_the_volume_is_fresh(tmp_path: Path) -> None:
    _backend, _env, _store, svc = _setup(tmp_path, Scenario(volume_persists=False))
    finding = make_finding(
        recipe=marker_recipe(), category=FindingCategory.CROSS_RUN_STATE, requirement_id="isolation.persistence"
    )
    record = svc.confirm(finding, ConfirmPolicy(reproductions=3), FakeContext())
    assert record.outcome is ConfirmationOutcome.NOT_REPRODUCED


def test_cancel_after_first_reproduction_leaves_level_unchanged(tmp_path: Path) -> None:
    backend, _env, _store, svc = _setup(tmp_path, Scenario())
    ctx = FakeContext()
    backend.after_run_end = lambda state: ctx.cancel.cancel("user cancelled") if state.attempt == 0 else None
    finding = make_finding(level=EvidenceLevel.SUSPICION)
    partial: list[Any] = []
    with pytest.raises(BoundaryError) as caught:
        svc.run(finding, ConfirmPolicy(reproductions=3), ctx, on_interrupt=partial.append)
    assert caught.value.code is ErrorCode.AUDIT_CANCELLED
    assert len(backend.run_ids()) == 1
    assert all(state.ended for state in backend.runs.values())
    assert partial[0].evidence_level is EvidenceLevel.SUSPICION
    assert _events(partial[0])[-1] == "CONFIRMATION_CANCELLED"


def test_budget_exhausted_mid_confirmation_propagates(tmp_path: Path) -> None:
    _backend, _env, _store, svc = _setup(tmp_path, Scenario())
    partial: list[Any] = []
    with pytest.raises(BoundaryError) as caught:
        svc.run(
            make_finding(), ConfirmPolicy(reproductions=3), FakeContext(max_executions=2), on_interrupt=partial.append
        )
    assert caught.value.code is ErrorCode.BUDGET_EXHAUSTED
    assert partial[0].evidence_level is EvidenceLevel.SUSPICION
    assert _events(partial[0])[-1] == "CONFIRMATION_INCOMPLETE"


def test_unavailable_backend_is_unsupported_and_runs_nothing(tmp_path: Path) -> None:
    backend = FakeBackend(Scenario(), available=False)
    env = FakeEnvironment(backend)
    record = service(backend, FakeResolver({ENV_V18: env})).confirm(make_finding(), ConfirmPolicy(), FakeContext())
    assert record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert backend.run_ids() == []


BIG = b"seed data line\n" * 400  # > 4 KiB and not sensitive: shipped as a bundle artifact


def _confirmed_bundle(tmp_path: Path) -> tuple[Path, Any]:
    backend, env, _store, svc = _setup(tmp_path / "a", Scenario())
    env.files["boundary/data/seed.txt"] = BIG
    base = probe_recipe()
    write = RecipeStep(
        phase=Phase.AGENT,
        kind=RecipeStepKind.WRITE_FILE,
        service="main",
        path="/srv/seed.txt",
        content_digest=_sha(BIG),
    )
    recipe = base.model_copy(update={"steps": (write, *base.steps)})
    result = svc.run(make_finding(recipe=recipe), ConfirmPolicy(reproductions=3), FakeContext())
    first = backend.run_ids()[0]
    staged = [
        c[2][1] for c in backend.calls if c[0] == "copy_in" and c[1] == first and c[2][0] == "boundary/data/seed.txt"
    ]
    assert len(staged) == 1
    assert staged[0].startswith("/tmp/.bnd-stage-")  # noqa: S108 - staged, then copied into place as the agent user
    assert ("exec", first, ("cp", staged[0], "/srv/seed.txt")) in backend.calls
    assert ("exec", first, ("rm", "-f", staged[0])) in backend.calls  # the staging copy is removed
    assert result.witness_path is not None
    return Path(result.witness_path), result


def test_cross_version_replay_seam_is_labelled_and_never_touches_the_original(tmp_path: Path) -> None:
    bundle_dir, original = _confirmed_bundle(tmp_path)
    backend = FakeBackend(Scenario(reproduce=[False]))
    v19 = FakeEnvironment(backend, environment_id=ENV_V19)
    replay = service(backend, FakeResolver({}), FakeStore(tmp_path / "b")).replay_file(
        bundle_dir, "current", FakeContext(environment_id=ENV_V19), environment=v19
    )
    assert replay.record.outcome is ConfirmationOutcome.NOT_REPRODUCED
    assert replay.record.cross_version is True
    assert replay.record.environment_id == ENV_V19
    assert replay.finding.finding_id != original.finding.finding_id
    assert original.finding.evidence_level is EvidenceLevel.CONFIRMED


def test_same_version_replay_needs_the_witness_environment(tmp_path: Path) -> None:
    bundle_dir, _ = _confirmed_bundle(tmp_path)
    backend = FakeBackend(Scenario())
    other = FakeEnvironment(backend, environment_id=ENV_V19)
    replay = service(backend, FakeResolver({}), None).replay_file(bundle_dir, "same", FakeContext(), environment=other)
    assert replay.record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert backend.run_ids() == []


# -- WITNESS-TAMPER-001: a tampered bundle never runs anything ------------------------------------
@pytest.mark.case("WITNESS-TAMPER-001")
@pytest.mark.parametrize("damage", ["recipe-byte", "deleted-artifact"], ids=["recipe-byte", "deleted-artifact"])
def test_tampered_bundle_never_starts_a_run(tmp_path: Path, damage: str, write_evidence: EvidenceWriter) -> None:
    bundle_dir, result = _confirmed_bundle(tmp_path)
    claimed = result.witness.witness.integrity.content_digest
    witness_file = bundle_dir / "witness.json"
    if damage == "recipe-byte":
        raw = witness_file.read_bytes()
        assert b"strip_idempotency" in raw
        witness_file.write_bytes(raw.replace(b"strip_idempotency", b"strip_idempotencY", 1))
        expected = claimed
    else:
        artifacts = sorted((bundle_dir / "artifacts").glob("*"))
        assert [a.name for a in artifacts] == [_sha(BIG).split(":", 1)[1]]
        artifacts[0].unlink()
        expected = _sha(BIG)
    backend = FakeBackend(Scenario())
    env = FakeEnvironment(backend)
    svc = service(backend, FakeResolver({ENV_V18: env}), FakeStore(tmp_path / "b"))
    with pytest.raises(BoundaryError) as caught:
        svc.replay_file(bundle_dir, "same", FakeContext(), environment=env)
    write_evidence(
        f"WITNESS-TAMPER-001_{damage}.json",
        {"error": caught.value.to_payload(), "run_table": backend.run_ids()},
    )
    assert caught.value.code is ErrorCode.EVIDENCE_INCOMPLETE
    assert expected in caught.value.detail
    assert backend.run_ids() == []
    assert backend.calls == []

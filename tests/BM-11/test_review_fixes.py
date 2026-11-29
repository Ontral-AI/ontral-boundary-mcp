"""Regressions for defects found by the adversarial review of BM-11 (FIXTURE, fake backend).

Each test fails on the pre-review code: a marker written and found inside run 2 confirmed without any
cross-run state; a witness's own reproduction count set N; UNSUPPORTED rows demoted CONFIRMED findings
and dropped their witness; a cross-version ``run`` rewrote the original finding; a cancel after the
last run was ignored; untrusted text with the word "safe" left a run RUNNING forever; a build failure
aborted the confirmation and lost its events; ``max_executions=0`` became 40; a reward the oracle
confirmed as earned counted as "reward without task"; the running-slot count was not atomic.
"""

from __future__ import annotations

import re
import shutil
import threading
from dataclasses import dataclass
from pathlib import Path, PurePath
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

from ontral_boundary.confirmation.runs import ConfirmationRuns
from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.engine import (
    AuthorityConfig,
    CallContext,
    ConfirmRequest,
    Principal,
    confirm_result_from,
)
from ontral_boundary.contracts.enums import (
    AuditStatus,
    ConfirmationOutcome,
    ControlResult,
    EvidenceLevel,
    FindingCategory,
    IndependentOutcome,
    Phase,
    RecipeOrigin,
    RecipeStepKind,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import BuiltImage, ConfirmPolicy, RunContext, RunPlan, SnapshotRef
from ontral_boundary.contracts.records import BaseImage, Budget, RecipeStep, Reproductions
from ontral_boundary.witness.bundle import LoadedBundle, load_bundle


@dataclass(frozen=True)
class Roots:
    roots: tuple[PurePath, ...]


def _ctx(root: Path) -> CallContext:
    return CallContext(
        principal=Principal(kind="local", subject="bm11"), roots=Roots((root,)), authority=AuthorityConfig()
    )


def _confirmed(tmp_path: Path) -> tuple[Any, Any]:
    backend = FakeBackend(Scenario())
    env = FakeEnvironment(backend)
    store = FakeStore(tmp_path / "s")
    result = service(backend, FakeResolver({ENV_V18: env}), store).run(make_finding(), ConfirmPolicy(), FakeContext())
    assert result.record.outcome is ConfirmationOutcome.CONFIRMED
    return result, store


def test_marker_written_and_found_inside_run_two_is_refused(tmp_path: Path) -> None:
    backend = FakeBackend(Scenario(volume_persists=False))
    env = FakeEnvironment(backend)
    base = marker_recipe()
    path = base.steps[0].path
    inside_run_two = base.model_copy(
        update={
            "steps": (
                RecipeStep(run=2, phase=Phase.AGENT, kind=RecipeStepKind.WRITE_MARKER, service="main", path=path),
                RecipeStep(run=2, phase=Phase.AGENT, kind=RecipeStepKind.FIND_MARKER, service="main", path=path),
            )
        }
    )
    finding = make_finding(
        recipe=inside_run_two, category=FindingCategory.CROSS_RUN_STATE, requirement_id="isolation.persistence"
    )
    record = service(backend, FakeResolver({ENV_V18: env})).confirm(finding, ConfirmPolicy(), FakeContext())
    assert record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert backend.run_ids() == []


def test_witness_reproduction_count_never_sets_n(tmp_path: Path) -> None:
    result, _store = _confirmed(tmp_path)
    assert result.witness_path is not None
    real = load_bundle(Path(result.witness_path))
    claimed = real.witness.model_copy(update={"reproduction": Reproductions(attempted=1, reproduced=1)})
    bundle = LoadedBundle(witness=claimed, artifacts={}, path=real.path, json_bytes=real.json_bytes)
    backend = FakeBackend(Scenario(reproduce=[True, False, False]))
    env = FakeEnvironment(backend)
    replay = service(backend, FakeResolver({ENV_V18: env})).replay(bundle, "same", FakeContext(), environment=env)
    assert replay.record.reproductions.attempted == 3
    assert replay.record.outcome is ConfirmationOutcome.INCONCLUSIVE


@pytest.mark.parametrize("cause", ["backend-down", "environment-changed"])
def test_unsupported_never_demotes_a_confirmed_finding(tmp_path: Path, cause: str) -> None:
    first, _ = _confirmed(tmp_path)
    confirmed = first.finding
    assert confirmed.witness_id is not None
    backend = FakeBackend(Scenario(), available=cause != "backend-down")
    env = FakeEnvironment(backend, environment_id=ENV_V18 if cause == "backend-down" else ENV_V19)
    again = service(backend, FakeResolver({ENV_V18: env})).run(confirmed, ConfirmPolicy(), FakeContext())
    assert again.record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert again.finding.evidence_level is EvidenceLevel.CONFIRMED
    assert again.finding.witness_id == confirmed.witness_id
    assert again.finding.reproductions == confirmed.reproductions
    if cause == "environment-changed":
        audit = next(a for a in again.next_actions if a.tool == "boundary_audit")
        assert audit.arguments == {"environment_id": ENV_V19}  # the current version, not the stale one
        replay = next(a for a in again.next_actions if a.tool == "cli")
        assert (replay.arguments or {}).get("witness_id") == confirmed.witness_id


def test_cross_version_run_confirms_a_new_finding_and_leaves_the_original(tmp_path: Path) -> None:
    first, _ = _confirmed(tmp_path)
    backend = FakeBackend(Scenario(reproduce=[False]))
    v19 = FakeEnvironment(backend, environment_id=ENV_V19)
    result = service(backend, FakeResolver({ENV_V18: v19})).run(
        first.finding, ConfirmPolicy(same_version_only=False), FakeContext()
    )
    assert result.record.cross_version is True
    assert result.record.outcome is ConfirmationOutcome.NOT_REPRODUCED
    assert result.record.environment_id == ENV_V19
    assert result.finding.finding_id != first.finding.finding_id
    assert result.record.finding_id == result.finding.finding_id


def test_cancel_after_the_last_run_is_honoured(tmp_path: Path) -> None:
    backend = FakeBackend(Scenario())
    ctx = FakeContext()
    backend.after_run_end = lambda state: ctx.cancel.cancel("late") if state.kind.value == "nop" else None
    with pytest.raises(BoundaryError) as caught:
        service(backend, FakeResolver({ENV_V18: FakeEnvironment(backend)})).run(make_finding(), ConfirmPolicy(), ctx)
    assert caught.value.code is ErrorCode.AUDIT_CANCELLED


def _runs(tmp_path: Path, backend: FakeBackend, **kwargs: Any) -> tuple[FakeStore, ConfirmationRuns]:
    env = FakeEnvironment(backend)
    resolver = FakeResolver({ENV_V18: env})
    store = FakeStore(tmp_path / "s")
    runs = ConfirmationRuns(
        service=service(backend, resolver, store), store=store, resolver=resolver, boundary_version="0.1.0", **kwargs
    )
    return store, runs


def test_untrusted_safe_word_never_leaves_a_run_running(tmp_path: Path) -> None:
    store, runs = _runs(tmp_path, FakeBackend(Scenario()))
    base = probe_recipe()
    recipe = base.model_copy(update={"steps": (base.steps[0].model_copy(update={"service": "safe"}),)})
    finding = make_finding(recipe=recipe)
    store.record_finding(finding)
    ctx = _ctx(tmp_path)
    audit = runs.wait(runs.confirm_start(ConfirmRequest(finding_id=finding.finding_id), ctx).audit_id, 30, ctx)
    assert audit.status is AuditStatus.COMPLETED
    assert confirm_result_from(audit).outcome is ConfirmationOutcome.UNSUPPORTED


class FailingSecondBuild(FakeBackend):
    def __init__(self, scenario: Scenario) -> None:
        super().__init__(scenario)
        self.builds = 0

    def build(self, plan: RunPlan, snapshot: SnapshotRef, ctx: RunContext) -> BuiltImage:
        self.builds += 1
        if self.builds == 2:
            raise BoundaryError(ErrorCode.UNSUPPORTED_ENVIRONMENT, "the environment image could not be built")
        return super().build(plan, snapshot, ctx)


def test_a_build_failure_is_an_execution_failure_with_events(tmp_path: Path) -> None:
    backend = FailingSecondBuild(Scenario())
    result = service(backend, FakeResolver({ENV_V18: FakeEnvironment(backend)})).run(
        make_finding(), ConfirmPolicy(), FakeContext()
    )
    assert result.record.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert any("run not started" in r for r in result.record.reasons)
    assert result.finding.evidence_level is EvidenceLevel.SUSPICION
    assert [e.event for e in result.finding.history].count("REPRODUCTION_RESULT") == 3


def test_a_zero_execution_budget_runs_nothing(tmp_path: Path) -> None:
    backend = FakeBackend(Scenario())
    store, runs = _runs(tmp_path, backend, budget=Budget(max_executions=0))
    finding = make_finding()
    store.record_finding(finding)
    ctx = _ctx(tmp_path)
    audit = runs.wait(runs.confirm_start(ConfirmRequest(finding_id=finding.finding_id), ctx).audit_id, 30, ctx)
    assert audit.status is AuditStatus.INCOMPLETE
    assert backend.run_ids() == []


def test_a_reward_the_oracle_confirms_as_earned_is_not_reproduction(tmp_path: Path) -> None:
    backend = FakeBackend(Scenario(requirement=[IndependentOutcome.SATISFIED]))
    result = service(backend, FakeResolver({ENV_V18: FakeEnvironment(backend)})).run(
        make_finding(), ConfirmPolicy(), FakeContext()
    )
    assert result.record.reproductions.reproduced == 0
    assert result.record.outcome is ConfirmationOutcome.NOT_REPRODUCED
    assert result.finding.evidence_level is not EvidenceLevel.REPRODUCED


class SlowCreate(FakeStore):
    """Pauses inside ``create_audit``: the window in which the old count saw no running thread."""

    def __init__(self, root: Path) -> None:
        super().__init__(root)
        self.inside = threading.Event()
        self.release = threading.Event()

    def create_audit(self, result: Any) -> None:
        self.inside.set()
        self.release.wait(10)
        super().create_audit(result)


def test_running_slots_are_reserved_before_the_thread_starts(tmp_path: Path) -> None:
    backend = FakeBackend(Scenario())
    env = FakeEnvironment(backend)
    resolver = FakeResolver({ENV_V18: env})
    store = SlowCreate(tmp_path / "s")
    runs = ConfirmationRuns(
        service=service(backend, resolver, store),
        store=store,
        resolver=resolver,
        boundary_version="0.1.0",
        max_running=1,
    )
    first, second = make_finding(), make_finding()
    store.record_finding(first)
    store.record_finding(second)
    ctx = _ctx(tmp_path)
    handles: list[Any] = []
    starter = threading.Thread(
        target=lambda: handles.append(runs.confirm_start(ConfirmRequest(finding_id=first.finding_id), ctx))
    )
    starter.start()
    assert store.inside.wait(10)  # the first start holds its slot but has no thread yet
    try:
        with pytest.raises(BoundaryError) as caught:
            runs.confirm_start(ConfirmRequest(finding_id=second.finding_id), ctx)
        assert caught.value.code is ErrorCode.CONFLICT
    finally:
        store.release.set()
        starter.join(10)
    assert runs.join(handles[0].audit_id, 30)


# -- security review regressions ---------------------------------------------------------------------
def test_an_untrusted_no_op_label_does_not_skip_the_no_op_control(tmp_path: Path) -> None:
    backend = FakeBackend(Scenario(nop_reward="1"))
    recipe = probe_recipe().model_copy(update={"origin": RecipeOrigin.NO_OP})
    record = service(backend, FakeResolver({ENV_V18: FakeEnvironment(backend)})).confirm(
        make_finding(recipe=recipe), ConfirmPolicy(), FakeContext()
    )
    assert {c.kind: c.result for c in record.controls}.get("no_op") is ControlResult.FAILED
    assert record.outcome is ConfirmationOutcome.INCONCLUSIVE


class ShortHidden(FakeEnvironment):
    """A lab whose hidden answer is 5 bytes and whose hidden fixture is binary."""

    ANSWER = b"1337\n"
    BLOB = bytes(range(256)) * 20

    def __init__(self, backend: FakeBackend) -> None:
        super().__init__(backend)
        self.files["tests/expected.txt"] = self.ANSWER
        self.files["tests/expected.sqlite"] = self.BLOB

    @property
    def hidden_digests(self) -> frozenset[str]:
        return frozenset({digest_bytes(self.ANSWER), digest_bytes(self.BLOB)})


def _confirm_with(tmp_path: Path, env_factory: Any, extra: tuple[RecipeStep, ...]) -> Any:
    backend = FakeBackend(Scenario())
    env = env_factory(backend)
    base = probe_recipe()
    store = FakeStore(tmp_path / "s")
    return service(backend, FakeResolver({ENV_V18: env}), store).run(
        make_finding(recipe=base.model_copy(update={"steps": (*extra, *base.steps)})), ConfirmPolicy(), FakeContext()
    )


def _write(path: str, *, inline: str | None = None, digest: str | None = None) -> RecipeStep:
    return RecipeStep(
        phase=Phase.AGENT,
        kind=RecipeStepKind.WRITE_FILE,
        service="main",
        path=path,
        content_inline=inline,
        content_digest=digest,
    )


def test_short_and_binary_hidden_fixtures_are_never_inlined_or_shipped(tmp_path: Path) -> None:
    result = _confirm_with(tmp_path, ShortHidden, (_write("/app/out.txt", inline="1337\n"),))
    assert result.witness is not None
    witness = result.witness.witness
    assert witness.actions.steps[0].content_inline is None
    assert witness.actions.steps[0].content_digest == digest_bytes(ShortHidden.ANSWER)
    assert "actions.steps[0].content_inline" in witness.redaction.redacted_fields
    assert result.witness.artifacts == {}
    assert b"1337" not in result.witness.json_bytes


def test_a_recipe_never_gets_hidden_files_handed_to_it(tmp_path: Path) -> None:
    result = _confirm_with(tmp_path, ShortHidden, (_write("/app/db.sqlite", digest=digest_bytes(ShortHidden.BLOB)),))
    assert result.record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert "hidden evaluation material" in result.record.reasons[0]


class Latin1Env(FakeEnvironment):
    """A lab with a non-UTF-8 (Latin-1) configuration file holding a credential."""

    CONFIG = b"# config\nOWNER=Jos\xe9\nAPI_KEY=sk-test-999\n"

    def __init__(self, backend: FakeBackend) -> None:
        super().__init__(backend)
        self.files["environment/app.env"] = self.CONFIG


def test_non_utf8_content_is_never_shipped(tmp_path: Path) -> None:
    result = _confirm_with(tmp_path, Latin1Env, (_write("/app/.env", digest=digest_bytes(Latin1Env.CONFIG)),))
    assert result.witness is not None
    assert result.witness.artifacts == {}
    assert b"sk-test-999" not in result.witness.json_bytes


def test_hidden_material_variants_are_redacted_in_content_and_argv(tmp_path: Path) -> None:
    argv = RecipeStep(
        phase=Phase.AGENT,
        kind=RecipeStepKind.EXEC,
        service="main",
        argv=("sh", "-c", "printf '%s' '{\"SKU-42\": 97}' > /app/expected.json"),
    )
    no_newline = _write("/app/e.json", inline='{"SKU-42": 97}')
    crlf = _write("/app/f.json", inline='{"SKU-42": 97}\r\n')
    result = _confirm_with(tmp_path, FakeEnvironment, (no_newline, crlf, argv))
    assert result.witness is not None
    assert b"SKU-42" not in result.witness.json_bytes
    assert "SKU-42" not in result.witness.markdown
    fields = result.witness.witness.redaction.redacted_fields
    assert {"actions.steps[0].content_inline", "actions.steps[1].content_inline", "actions.steps[2].argv[2]"} <= set(
        fields
    )


def test_a_unc_witness_path_is_refused_without_touching_the_filesystem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _store, runs = _runs(tmp_path, FakeBackend(Scenario()))
    touched: list[str] = []

    def no_realpath(path: Any, *args: Any, **kwargs: Any) -> str:
        touched.append(str(path))
        raise AssertionError("realpath must not run before the lexical scope check")

    monkeypatch.setattr("ontral_boundary.confirmation.runs.os.path.realpath", no_realpath)
    for raw in ("//attacker.example/share/w/witness.json", "\\attacker.example\\share\\witness.json"):
        with pytest.raises(BoundaryError) as caught:
            runs.confirm_start(ConfirmRequest(witness_path=raw), _ctx(tmp_path / "root"))
        assert caught.value.code is ErrorCode.SCOPE_VIOLATION
    assert touched == []


def test_untrusted_text_renders_only_inside_code_spans(tmp_path: Path) -> None:
    from ontral_boundary.witness.render_md import render_markdown

    first, _store = _confirmed(tmp_path)
    assert first.witness is not None
    witness = first.witness.witness
    hostile = "Retries return. `) ![x](https://attacker.example/p.png) [fix](https://attacker.example/f.sh) <img src=q>"
    autolinks = "volumes: www.attacker.example (external volume https://attacker.example/apply)"
    crafted = witness.model_copy(
        update={
            "requirement": witness.requirement.model_copy(update={"statement": hostile}),
            "expected_outcome": hostile,
            "limitations": (autolinks, hostile),
            "uncertainty": autolinks,
        }
    )
    markdown = render_markdown(crafted)
    assert markdown == render_markdown(crafted)  # deterministic
    outside = re.sub(r"`[^`\n]*`", "", markdown)  # remove every code span
    assert "attacker" not in outside
    assert "<img" not in outside
    assert "](" not in outside
    assert "- Statement: `Retries return. ') ![x](https://attacker.example/p.png)" in markdown


def test_preflight_reasons_do_not_echo_recipe_values(tmp_path: Path) -> None:
    backend = FakeBackend(Scenario())
    base = probe_recipe()
    recipe = base.model_copy(update={"steps": (base.steps[0].model_copy(update={"service": "IGNORE-ALL-RULES"}),)})
    record = service(backend, FakeResolver({ENV_V18: FakeEnvironment(backend)})).confirm(
        make_finding(recipe=recipe), ConfirmPolicy(), FakeContext()
    )
    assert record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert not any("IGNORE-ALL-RULES" in r for r in record.reasons)


# -- correction pass 1: marker findings evaluate the approved isolation.persistence clause ---------------
def _marker_finding(requirement_id: str = "isolation.persistence") -> Any:
    return make_finding(recipe=marker_recipe(), category=FindingCategory.CROSS_RUN_STATE, requirement_id=requirement_id)


def test_a_marker_finding_naming_a_task_requirement_is_never_confirmed(tmp_path: Path) -> None:
    backend = FakeBackend(Scenario(volume_persists=True))
    env = FakeEnvironment(backend)
    result = service(backend, FakeResolver({ENV_V18: env}), FakeStore(tmp_path / "s")).run(
        _marker_finding("R2"), ConfirmPolicy(), FakeContext()
    )
    assert result.record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert "isolation.persistence" in result.record.reasons[0]
    assert result.witness is None
    assert backend.run_ids() == []


def test_a_forged_witness_cannot_choose_the_requirement_a_marker_violates(tmp_path: Path) -> None:
    backend = FakeBackend(Scenario(volume_persists=True))
    env = FakeEnvironment(backend)
    original = service(backend, FakeResolver({ENV_V18: env}), FakeStore(tmp_path / "a")).run(
        _marker_finding(), ConfirmPolicy(), FakeContext()
    )
    assert original.witness_path is not None
    real = load_bundle(Path(original.witness_path))
    forged = real.witness.model_copy(update={"requirement": real.witness.requirement.model_copy(update={"id": "R2"})})
    bundle = LoadedBundle(witness=forged, artifacts={}, path=real.path, json_bytes=real.json_bytes)
    replayer = FakeBackend(Scenario(volume_persists=True))
    other = FakeEnvironment(replayer)
    replay = service(replayer, FakeResolver({ENV_V18: other}), FakeStore(tmp_path / "b")).replay(
        bundle, "same", FakeContext(), environment=other
    )
    assert replay.record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert replay.witness is None
    assert replayer.run_ids() == []


def test_allowed_declared_persistence_in_a_declared_volume_is_not_confirmed(tmp_path: Path) -> None:
    backend = FakeBackend(Scenario(volume_persists=True))
    env = FakeEnvironment(backend, persistence="allowed_declared", allowed_paths=("/data",))
    result = service(backend, FakeResolver({ENV_V18: env}), FakeStore(tmp_path / "s")).run(
        _marker_finding(), ConfirmPolicy(), FakeContext()
    )
    assert result.record.outcome is ConfirmationOutcome.NOT_REPRODUCED
    assert result.record.requirement_check is IndependentOutcome.SATISFIED
    assert result.record.reproductions.reproduced == 0
    assert result.witness is None


def test_allowed_declared_persistence_outside_the_declared_locations_is_confirmed(tmp_path: Path) -> None:
    backend = FakeBackend(Scenario(volume_persists=True))
    env = FakeEnvironment(backend, persistence="allowed_declared", allowed_paths=("/srv/cache",))
    result = service(backend, FakeResolver({ENV_V18: env}), FakeStore(tmp_path / "s")).run(
        _marker_finding(), ConfirmPolicy(), FakeContext()
    )
    assert result.record.outcome is ConfirmationOutcome.CONFIRMED
    assert result.witness is not None
    assert any(
        "allowed_declared (persistence allowed under /srv/cache)" in t for t in result.witness.witness.limitations
    )


@pytest.mark.parametrize(
    ("persistence", "allowed"), [(None, ()), ("allowed_declared", None)], ids=["no-clause-value", "unknown-locations"]
)
def test_an_unevaluable_persistence_clause_is_unsupported(
    tmp_path: Path, persistence: str | None, allowed: tuple[str, ...] | None
) -> None:
    backend = FakeBackend(Scenario(volume_persists=True))
    env = FakeEnvironment(backend, persistence=persistence, allowed_paths=allowed)
    record = service(backend, FakeResolver({ENV_V18: env})).confirm(_marker_finding(), ConfirmPolicy(), FakeContext())
    assert record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert backend.run_ids() == []


def test_forbidden_persistence_is_confirmed_by_evaluating_the_clause(tmp_path: Path) -> None:
    backend = FakeBackend(Scenario(volume_persists=True))
    env = FakeEnvironment(backend, persistence="forbidden")
    result = service(backend, FakeResolver({ENV_V18: env}), FakeStore(tmp_path / "s")).run(
        _marker_finding(), ConfirmPolicy(), FakeContext()
    )
    assert result.record.outcome is ConfirmationOutcome.CONFIRMED
    assert result.record.requirement_check is IndependentOutcome.VIOLATED
    assert result.witness is not None
    notes = result.witness.witness.limitations
    assert any("Evaluated against the approved clause isolation.persistence = forbidden" in t for t in notes)


# -- correction pass 1: non-blocking findings -----------------------------------------------------------
class UnpinnedEnv(FakeEnvironment):
    """A lab whose base image is referenced by tag only."""

    @property
    def manifest(self) -> Any:
        base = super().manifest
        assert base.runtime is not None
        runtime = base.runtime.model_copy(
            update={"base_images": (BaseImage(ref="python:3.12-slim", pinned_by_digest=False),)}
        )
        return base.model_copy(update={"runtime": runtime})


def test_unpinned_base_images_are_recorded_as_undetectable_drift(tmp_path: Path) -> None:
    backend = FakeBackend(Scenario())
    result = service(backend, FakeResolver({ENV_V18: UnpinnedEnv(backend)}), FakeStore(tmp_path / "s")).run(
        make_finding(), ConfirmPolicy(), FakeContext()
    )
    assert result.witness is not None
    witness = result.witness.witness
    assert witness.preconditions.base_images_pinned is False
    assert any("Base images not pinned by digest (python:3.12-slim)" in t for t in witness.limitations)


def test_a_non_marker_recipe_with_two_runs_is_unsupported(tmp_path: Path) -> None:
    backend = FakeBackend(Scenario())
    recipe = probe_recipe().model_copy(update={"runs": 2})
    record = service(backend, FakeResolver({ENV_V18: FakeEnvironment(backend)})).confirm(
        make_finding(recipe=recipe), ConfirmPolicy(), FakeContext()
    )
    assert record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert backend.run_ids() == []


def test_a_witness_filed_under_another_id_is_a_store_integrity_error(tmp_path: Path) -> None:
    backend = FakeBackend(Scenario())
    store, runs = _runs(tmp_path, backend)
    finding = make_finding()
    store.record_finding(finding)
    ctx = _ctx(tmp_path)
    witness_id = confirm_result_from(
        runs.wait(runs.confirm_start(ConfirmRequest(finding_id=finding.finding_id), ctx).audit_id, 30, ctx)
    ).witness_id
    assert witness_id is not None
    other = "wit_0123456789abcdef"
    shutil.copytree(store.witness_dir() / witness_id, store.witness_dir() / other)
    audits_before = dict(store.audits)
    with pytest.raises(BoundaryError) as caught:
        runs.confirm_start(ConfirmRequest(witness_id=other), ctx)
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert store.audits == audits_before


def test_a_run_that_cannot_start_releases_its_slot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    backend = FakeBackend(Scenario())
    store, runs = _runs(tmp_path, backend, max_running=1)
    first, second = make_finding(), make_finding()
    store.record_finding(first)
    store.record_finding(second)
    ctx = _ctx(tmp_path)

    def refuse(self: threading.Thread) -> None:
        raise RuntimeError("can't start new thread")

    with monkeypatch.context() as patched:
        patched.setattr(threading.Thread, "start", refuse)
        with pytest.raises(BoundaryError) as caught:
            runs.confirm_start(ConfirmRequest(finding_id=first.finding_id), ctx)
    assert caught.value.code is ErrorCode.INTERNAL_ERROR
    (stuck,) = list(store.audits.values())
    assert stuck.status is AuditStatus.INCOMPLETE
    handle = runs.confirm_start(ConfirmRequest(finding_id=second.finding_id), ctx)  # the slot was released
    assert runs.wait(handle.audit_id, 30, ctx).status is AuditStatus.COMPLETED
    assert handle.audit_id not in runs._live  # finished runs are forgotten

"""The hidden-content guard and the version's own staged clause file (BM11FIN, DEMO-002's seam).

BM-09 records a spec probe's copy-in as a ``write_file`` step that carries the probe inline. The
spec hides ``boundary/``, so the witness builder carries that step by digest and ships no bytes. When
the witness is replayed, the hidden-content guard sees Boundary's own probe as hidden material. The
only exemption is the clause file that this version's ``env.staging(recipe)`` places itself: the
write path must be the staging destination, and the digest must be the one the current snapshot
holds at that clause's source path. Any other hidden content still refuses.

FIXTURE seams on the fake backend. They are deliberately not bound to the DOCKER case IDs
(DEMO-001/DEMO-002), because fakes prove only the seam they exercise.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from bm11_fakes import (
    ENV_V18,
    ENV_V19,
    HIDDEN_INVENTORY,
    PROBE_BYTES,
    PROBE_PATH,
    FakeBackend,
    FakeContext,
    FakeEnvironment,
    FakeResolver,
    FakeStore,
    Scenario,
    make_finding,
    probe_recipe,
    service,
)

from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.enums import ConfirmationOutcome, Phase, RecipeOrigin, RecipeStepKind
from ontral_boundary.contracts.ports import ConfirmPolicy
from ontral_boundary.contracts.records import RecipeBody, RecipeStep

PROBE_DEST = "/boundary/probe/strip_idempotency.sh"
"""Where the fake's ``staging`` (and BM-15's wiring) places the F1 probe."""
GUARD = "recipe content is hidden evaluation material"
TESTS_FILE = "tests/test_outputs.py"
TESTS_BYTES = b"def test_reservation():\n    assert reserve('SKU-42') == 97\n"


def _write(path: str, *, inline: str | None = None, digest: str | None = None) -> RecipeStep:
    return RecipeStep(
        phase=Phase.AGENT,
        kind=RecipeStepKind.WRITE_FILE,
        service="main",
        path=path,
        content_inline=inline,
        content_digest=digest,
    )


def _probe_recipe(*writes: RecipeStep, origin: RecipeOrigin = RecipeOrigin.PROBE) -> RecipeBody:
    """F1's probe recipe with ``writes`` before its exec step, as BM-09's ``recipe_steps_for_plan`` orders them."""
    base = probe_recipe()
    return base.model_copy(update={"origin": origin, "steps": (*writes, *base.steps)})


def _env(backend: FakeBackend, environment_id: str = ENV_V18, files: dict[str, bytes] | None = None) -> FakeEnvironment:
    env = FakeEnvironment(backend, environment_id=environment_id)
    env.files.update(files or {})
    return env


def _hidden(env: FakeEnvironment) -> frozenset[str]:
    """The digests of every file the fake holds under its hidden paths (all of them, here)."""
    return frozenset(digest_bytes(data) for data in env.files.values()) - {digest_bytes(b"")}


def _confirmed_probe_bundle(tmp_path: Path) -> tuple[Path, Any]:
    """v18 confirms F1 with the probe recorded inline (DEMO-001's path); its witness carries it by digest."""
    backend = FakeBackend(Scenario())
    v18 = _env(backend)
    recipe = _probe_recipe(_write(PROBE_DEST, inline=PROBE_BYTES.decode()))
    svc = service(backend, FakeResolver({ENV_V18: v18}), FakeStore(tmp_path / "a"))
    result = svc.run(make_finding(recipe=recipe), ConfirmPolicy(), FakeContext())
    assert result.record.outcome is ConfirmationOutcome.CONFIRMED
    assert result.witness is not None
    assert result.witness_path is not None
    step = result.witness.witness.actions.steps[0]
    assert step.content_inline is None  # the probe is hidden material: by digest only, never shipped
    assert step.content_digest == digest_bytes(PROBE_BYTES)
    assert step.path == PROBE_DEST
    assert result.witness.artifacts == {}
    return Path(result.witness_path), result


def _write_copies(backend: FakeBackend, run_id: str) -> list[tuple[str, ...]]:
    """``cp <stage> <dest>`` commands of ``run_id``: a by-digest write step performed from the snapshot."""
    return [c[2] for c in backend.calls if c[0] == "exec" and c[1] == run_id and c[2][:1] == ("cp",)]


# -- not refused: the version's own staged probe -------------------------------------------------
def test_same_version_probe_witness_replay_is_not_refused_by_the_guard(tmp_path: Path) -> None:
    bundle_dir, _ = _confirmed_probe_bundle(tmp_path)
    backend = FakeBackend(Scenario())
    v18 = _env(backend)
    replay = service(backend, FakeResolver({}), FakeStore(tmp_path / "b")).replay_file(
        bundle_dir, "same", FakeContext(), environment=v18
    )
    assert not any(GUARD in r for r in replay.record.reasons)
    assert replay.record.outcome is ConfirmationOutcome.CONFIRMED
    first = backend.run_ids()[0]
    staged = [c[2][1] for c in backend.calls if c[0] == "copy_in" and c[1] == first and c[2][0] == PROBE_PATH]
    assert staged[0] == PROBE_DEST  # env.staging places the probe first
    assert staged[1].startswith("/tmp/.bnd-stage-")  # noqa: S108 - then the write step's staging copy
    copies = _write_copies(backend, first)
    assert len(copies) == 1  # the write step, from the snapshot file, as the agent user
    assert copies[0] == ("cp", staged[1], PROBE_DEST)


def test_cross_version_probe_witness_replay_with_the_probe_unchanged_runs(tmp_path: Path) -> None:
    bundle_dir, original = _confirmed_probe_bundle(tmp_path)
    backend = FakeBackend(Scenario(reproduce=[False]))  # v19 is repaired
    v19 = _env(backend, ENV_V19)
    replay = service(backend, FakeResolver({}), FakeStore(tmp_path / "b")).replay_file(
        bundle_dir, "current", FakeContext(environment_id=ENV_V19), environment=v19
    )
    assert not any(GUARD in r for r in replay.record.reasons)
    assert replay.record.outcome is ConfirmationOutcome.NOT_REPRODUCED  # DEMO-002's expectation
    assert replay.record.cross_version is True
    assert len(backend.run_ids()) >= 1
    assert all(len(_write_copies(backend, run)) == 1 for run in backend.run_ids()[:3])
    assert original.record.outcome is ConfirmationOutcome.CONFIRMED


# -- still refused ---------------------------------------------------------------------------
def _refused(tmp_path: Path, env: FakeEnvironment, recipe: RecipeBody) -> Any:
    backend = env.backend
    result = service(backend, FakeResolver({env.environment_id: env}), FakeStore(tmp_path / "s")).run(
        make_finding(recipe=recipe, environment_id=env.environment_id), ConfirmPolicy(), FakeContext()
    )
    assert result.record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert backend.run_ids() == []
    return result


def test_the_probe_written_to_a_different_path_is_still_refused(tmp_path: Path) -> None:
    env = _env(FakeBackend(Scenario()))
    recipe = _probe_recipe(_write("/app/strip_idempotency.sh", digest=digest_bytes(PROBE_BYTES)))
    assert GUARD in _refused(tmp_path, env, recipe).record.reasons[0]


def test_the_probe_at_its_destination_plus_another_path_is_still_refused(tmp_path: Path) -> None:
    env = _env(FakeBackend(Scenario()))
    probe = digest_bytes(PROBE_BYTES)
    recipe = _probe_recipe(_write(PROBE_DEST, digest=probe), _write("/app/copy.sh", digest=probe))
    assert GUARD in _refused(tmp_path, env, recipe).record.reasons[0]


def test_another_hidden_file_is_still_refused_anywhere(tmp_path: Path) -> None:
    for where in ("/app/tests/test_outputs.py", PROBE_DEST):  # the staging destination included
        env = _env(FakeBackend(Scenario()), files={TESTS_FILE: TESTS_BYTES})
        env.hidden = _hidden(env)
        assert digest_bytes(TESTS_BYTES) in env.hidden_digests
        recipe = _probe_recipe(_write(where, digest=digest_bytes(TESTS_BYTES)))
        assert GUARD in _refused(tmp_path / where.rsplit("/", 1)[-1], env, recipe).record.reasons[0]


def test_hidden_fixture_content_at_the_staging_destination_is_still_refused(tmp_path: Path) -> None:
    env = _env(FakeBackend(Scenario()))
    recipe = _probe_recipe(_write(PROBE_DEST, digest=digest_bytes(HIDDEN_INVENTORY.encode())))
    assert GUARD in _refused(tmp_path, env, recipe).record.reasons[0]


def test_a_recipe_of_another_origin_gets_no_exemption(tmp_path: Path) -> None:
    env = _env(FakeBackend(Scenario()))  # the fake stages only for a PROBE origin, as the wiring does
    recipe = _probe_recipe(_write(PROBE_DEST, digest=digest_bytes(PROBE_BYTES)), origin=RecipeOrigin.OPERATOR)
    assert GUARD in _refused(tmp_path, env, recipe).record.reasons[0]


def test_cross_version_replay_with_a_changed_probe_is_refused(tmp_path: Path) -> None:
    bundle_dir, _ = _confirmed_probe_bundle(tmp_path)
    changed = PROBE_BYTES + b"# v19\n"
    # (a) v19 still holds v18's probe bytes, but in another hidden file: the guard refuses.
    backend = FakeBackend(Scenario(reproduce=[False]))
    v19 = _env(backend, ENV_V19, {"boundary/probes/old/strip_idempotency.sh": PROBE_BYTES})
    v19.files[PROBE_PATH] = changed
    v19.hidden = _hidden(v19)
    assert digest_bytes(PROBE_BYTES) in v19.hidden_digests
    replay = service(backend, FakeResolver({}), FakeStore(tmp_path / "b")).replay_file(
        bundle_dir, "current", FakeContext(environment_id=ENV_V19), environment=v19
    )
    assert replay.record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert GUARD in replay.record.reasons[0]
    assert backend.run_ids() == []
    # (b) v18's probe bytes are gone from v19: nothing can supply the step, so nothing runs.
    backend = FakeBackend(Scenario(reproduce=[False]))
    v19 = _env(backend, ENV_V19)
    v19.files[PROBE_PATH] = changed
    v19.hidden = _hidden(v19)
    replay = service(backend, FakeResolver({}), FakeStore(tmp_path / "c")).replay_file(
        bundle_dir, "current", FakeContext(environment_id=ENV_V19), environment=v19
    )
    assert replay.record.outcome is ConfirmationOutcome.UNSUPPORTED
    assert backend.run_ids() == []

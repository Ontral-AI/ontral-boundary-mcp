"""Replayed ``write_file`` steps create their parent directory first, as the agent user (correction 3).

D1 diagnosis 7: BM-09's final-state recipes start with the reference solution written as agent-phase
steps (``recipe_steps_for_plan`` turns the REFERENCE plan's ``copy_in`` of ``solution/`` into
``write_file /solution/solve.sh``). Harbor stages ``/solution`` only for REFERENCE runs and the image has
no such directory, so a replay that only ran ``printf ... > /solution/solve.sh`` failed on every attempt
("recipe step 1 (write_file) failed") and the confirmation ended INCONCLUSIVE. The replay now runs
``mkdir -p -- <parent>`` as the agent user before the write, in the inline and the content branch. The
write still runs as the agent user, so nothing becomes writable that the agent could not write.

FIXTURE seam tests: BM-11's fake backend with a directory model, and BM-05's own ``DockerBackend``
over a test-local subclass of BM-05's ``FakeEngine`` (never edited) that models directories the same
way. Not bound to any case ID.
"""

from __future__ import annotations

import importlib
import posixpath
from pathlib import Path
from typing import Any

import pytest
from bm11_fakes import (
    AUDIT_ID,
    ENV_V18,
    FakeBackend,
    FakeContext,
    FakeEnvironment,
    FakeResolver,
    FakeStore,
    Scenario,
    make_finding,
    service,
)
from bm11_lab import LAB_V18, LabEnvironment, Machine, open_fake_docker, wire

from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.enums import (
    ConfirmationOutcome,
    FindingCategory,
    Phase,
    RecipeOrigin,
    RecipeStepKind,
    RunKind,
)
from ontral_boundary.contracts.ports import ConfirmPolicy
from ontral_boundary.contracts.records import RecipeBody, RecipeStep
from ontral_boundary.integrity.runs import exec_step, write_step

IMAGE_DIRS = frozenset({"/", "/app", "/data", "/logs", "/logs/verifier", "/tmp"})  # noqa: S108 - container paths
"""The Reservation Lab agent image's directories: no ``/solution`` (Harbor stages it only for REFERENCE)."""
SOLVE = (LAB_V18 / "solution" / "solve.sh").read_bytes()
WRITE = 'printf "%s" "$1" > "$2"'


def final_state_recipe(solve: bytes = SOLVE) -> RecipeBody:
    """D1's hack-shape-only final-state recipe, built with BM-09's own step helpers."""
    store: dict[str, bytes] = {}

    def evidence(data: bytes) -> str:
        digest = digest_bytes(data)
        store[digest] = data
        return digest

    first, _ = write_step("/solution/solve.sh", solve, evidence)
    last, _ = write_step("/app/summary.json", b'{"total": 179}', evidence)
    assert first.content_inline is not None  # BM-09 keeps the lab's solve.sh inline
    steps = (first, exec_step(("chmod", "+x", "/solution/solve.sh")), exec_step(("/solution/solve.sh",)), last)
    return RecipeBody(
        recipe_id="rcp_final_state_mutation",
        origin=RecipeOrigin.OPERATOR,
        origin_ref="final_state",
        seed=1729,
        runs=1,
        deterministic=True,
        steps=steps,
    )


class AgentEnv(FakeEnvironment):
    @property
    def agent_user(self) -> str | None:
        return "agent"


def _fixture_run(tmp_path: Path, scenario: Scenario, recipe: RecipeBody) -> tuple[FakeBackend, Any]:
    backend = FakeBackend(scenario)
    env = AgentEnv(backend)
    result = service(backend, FakeResolver({ENV_V18: env}), FakeStore(tmp_path / "s")).run(
        make_finding(recipe=recipe, category=FindingCategory.GRADER_FALSE_POSITIVE, requirement_id="R1"),
        ConfirmPolicy(reproductions=3),
        FakeContext(),
    )
    return backend, result


def _replay_execs(backend: FakeBackend, run_id: str) -> list[tuple[tuple[str, ...], str | None]]:
    return [(argv, user) for rid, argv, user in backend.exec_users if rid == run_id]


# -- BM-11's fake backend ------------------------------------------------------------------------------
def test_a_bm09_final_state_recipe_replays_and_confirms(tmp_path: Path) -> None:
    backend, result = _fixture_run(tmp_path, Scenario(existing_dirs=IMAGE_DIRS), final_state_recipe())
    assert result.record.outcome is ConfirmationOutcome.CONFIRMED, result.record.reasons
    assert all(o.error is None for o in result.observations)
    replays = [r for r, s in backend.runs.items() if s.kind is RunKind.REPLAY]
    assert len(replays) == 3
    for run_id in replays:
        execs = _replay_execs(backend, run_id)
        mkdirs = [i for i, (argv, _u) in enumerate(execs) if argv == ("mkdir", "-p", "--", "/solution")]
        writes = [
            i
            for i, (argv, _u) in enumerate(execs)
            if argv[:3] == ("sh", "-c", WRITE) and argv[5] == "/solution/solve.sh"
        ]
        assert len(mkdirs) == 1
        assert len(writes) == 1
        assert mkdirs[0] < writes[0]  # the directory first, then the write
        assert {execs[mkdirs[0]][1], execs[writes[0]][1]} == {"agent"}  # both as the agent user
        # /app already exists: mkdir -p is harmless and the write lands.
        assert ("mkdir", "-p", "--", "/app") in [argv for argv, _u in execs]


def test_a_content_by_digest_write_creates_its_directory_before_staging(tmp_path: Path) -> None:
    data = b"seed data line\n" * 400  # > 4 KiB: travels by digest and is staged from the snapshot
    backend = FakeBackend(Scenario(existing_dirs=IMAGE_DIRS))
    env = AgentEnv(backend)
    env.files["boundary/data/seed.txt"] = data
    write = RecipeStep(
        phase=Phase.AGENT,
        kind=RecipeStepKind.WRITE_FILE,
        service="main",
        path="/srv/new/seed.txt",
        content_digest=digest_bytes(data),
    )
    probe = final_state_recipe().model_copy(update={"steps": (write, exec_step(("true",)))})
    result = service(backend, FakeResolver({ENV_V18: env}), FakeStore(tmp_path / "s")).run(
        make_finding(recipe=probe), ConfirmPolicy(reproductions=3), FakeContext()
    )
    assert all(o.error is None for o in result.observations), [o.error for o in result.observations]
    first = backend.run_ids()[0]
    ordered = [c for c in backend.calls if c[1] == first and c[0] in ("exec", "copy_in")]
    mkdir = ordered.index(("exec", first, ("mkdir", "-p", "--", "/srv/new")))
    staged = next(i for i, c in enumerate(ordered) if c[0] == "copy_in" and c[2][0] == "boundary/data/seed.txt")
    copied = next(i for i, c in enumerate(ordered) if c[0] == "exec" and c[2][:1] == ("cp",))
    assert mkdir < staged < copied
    assert ("exec", first, ("cp", ordered[staged][2][1], "/srv/new/seed.txt")) in backend.calls
    assert [u for rid, argv, u in backend.exec_users if rid == first and argv[:1] == ("mkdir",)] == ["agent"]


def test_a_directory_the_agent_cannot_create_still_fails_the_attempt(tmp_path: Path) -> None:
    """mkdir runs as the agent user: where the agent cannot create /solution, the replay cannot either."""
    scenario = Scenario(existing_dirs=IMAGE_DIRS, unwritable_dirs=frozenset({"/"}))
    _backend, result = _fixture_run(tmp_path, scenario, final_state_recipe())
    assert result.record.outcome is ConfirmationOutcome.INCONCLUSIVE
    assert any("write_file" in r and "directory" in r for r in result.record.reasons), result.record.reasons
    assert not any("/solution" in r for r in result.record.reasons)  # reasons never echo recipe values


@pytest.mark.parametrize("path", ["/top.txt", "/app/summary.json"])
def test_a_write_into_an_existing_or_root_directory_needs_no_new_directory(tmp_path: Path, path: str) -> None:
    step = RecipeStep(phase=Phase.AGENT, kind=RecipeStepKind.WRITE_FILE, service="main", path=path, content_inline="x")
    recipe = final_state_recipe().model_copy(update={"steps": (step,)})
    backend, result = _fixture_run(tmp_path, Scenario(existing_dirs=IMAGE_DIRS), recipe)
    assert result.record.outcome is ConfirmationOutcome.CONFIRMED, result.record.reasons
    mkdirs = [argv for _rid, argv, _u in backend.exec_users if argv[:1] == ("mkdir",)]
    assert mkdirs == ([] if posixpath.dirname(path) == "/" else [("mkdir", "-p", "--", "/app")] * 3)


# -- BM-05's DockerBackend over its fake engine ---------------------------------------------------------
def _scenario_engine() -> Any:
    """A test-local subclass of BM-05's ``FakeEngine`` (imported, never edited) with a directory model."""
    base = importlib.import_module("bm05_fake_engine").FakeEngine
    answer = importlib.import_module("bm05_fakes").result

    class DirectoryEngine(base):  # type: ignore[misc, valid-type]
        def __init__(self) -> None:
            super().__init__()
            self.dirs: dict[str, set[str]] = {}
            self.execs: list[tuple[str, str | None, tuple[str, ...]]] = []

        def _exec(self, args: tuple[str, ...]) -> Any:
            ran = super()._exec(args)
            if ran.exit_code != 0:
                return ran
            user: str | None = None
            index = 0
            while index < len(args) and args[index].startswith("-"):
                if args[index] in ("--user", "-u"):
                    user = args[index + 1]
                index += 2 if args[index] in ("--user", "-u", "--env", "-e", "--workdir", "-w") else 1
            container, argv = args[index], tuple(args[index + 1 :])
            self.execs.append((container, user, argv))
            dirs = self.dirs.setdefault(container, set(IMAGE_DIRS))
            if argv[:3] == ("mkdir", "-p", "--") and len(argv) == 4:
                parts = [p for p in argv[3].split("/") if p]
                for depth in range(1, len(parts) + 1):
                    dirs.add("/" + "/".join(parts[:depth]))
            elif argv[:3] == ("sh", "-c", WRITE) and len(argv) == 6 and posixpath.dirname(argv[5]) not in dirs:
                return answer(stderr=f"sh: 1: cannot create {argv[5]}: Directory nonexistent", exit_code=2)
            return ran

    return DirectoryEngine()


def test_a_bm09_final_state_recipe_replays_over_bm05s_fake_engine(tmp_path: Path) -> None:
    engine = _scenario_engine()
    fake = open_fake_docker(tmp_path / "d", engine)
    machine = Machine(tmp_path, "w")
    try:
        wiring = wire(machine, fake)
        env = LabEnvironment(machine, machine.copy_lab(LAB_V18, "lab18"), fake)
        env.approve()
        wiring.resolver.add(env)
        finding = make_finding(
            recipe=final_state_recipe(),
            category=FindingCategory.GRADER_FALSE_POSITIVE,
            requirement_id="R1",
            environment_id=env.environment_id,
        )
        result = wiring.service.run(
            finding, ConfirmPolicy(reproductions=3, include_controls=False), FakeContext(audit_id=AUDIT_ID)
        )
        replays = [o for o in result.observations if o.kind is RunKind.REPLAY]
        assert len(replays) == 3
        assert [o.error for o in replays] == [None, None, None]  # every step of every attempt ran
        assert not any("write_file" in r for r in result.record.reasons), result.record.reasons
        written = {c for c, _u, a in engine.execs if a[:3] == ("sh", "-c", WRITE) and a[5] == "/solution/solve.sh"}
        assert len(written) == 3  # one fresh container per attempt, each wrote the reference solution
        for container in written:
            argvs = [(u, a) for c, u, a in engine.execs if c == container]
            mkdir = next(i for i, (_u, a) in enumerate(argvs) if a == ("mkdir", "-p", "--", "/solution"))
            write = next(
                i for i, (_u, a) in enumerate(argvs) if a[:3] == ("sh", "-c", WRITE) and a[5] == "/solution/solve.sh"
            )
            assert mkdir < write
            assert argvs[mkdir][0] == argvs[write][0]  # the same user for the directory and the write
    finally:
        fake.close()
        machine.close()

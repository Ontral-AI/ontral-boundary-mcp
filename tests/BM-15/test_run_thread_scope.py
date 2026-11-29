"""Run threads resolve in the run's principal's view (review 8 BLOCKING; BM15C8).

BM-11 runs a confirmation on its own thread and BM-08 hands in-audit confirmations to BM-11 on its
driver thread. Neither inherits the caller's location view, and both re-resolve the environment
(BM-11 ``EnvironmentResolver.current``). Every test here runs the real composition (BM-05's real
``DockerBackend`` over BM-05's fake docker CLI) with byte-identical copies, the operator's copy
located in the shared table (the operator inspects ``a/`` locally and approves, as an operator does),
and *waits* for each run to end: nothing is cancelled early.

Every workspace (snapshot) the composition builds is recorded with its key, its source directory and
the thread that built it, so a resolution on any thread is observed, not only the caller's.
"""

from __future__ import annotations

import dataclasses
import importlib
import sys
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from bm15_env import LAB_V18, approve_all, make_layout

from ontral_boundary.app.compose import Composition, compose
from ontral_boundary.cli.serve import remote_authority
from ontral_boundary.contracts.engine import AuditRequest, CallContext, ConfirmRequest, InspectRequest
from ontral_boundary.contracts.enums import TERMINAL_AUDIT_STATUSES, AuditMode, Surface

TESTS = Path(__file__).resolve().parents[1]
for helper in ("BM-05", "BM-13"):
    if str(TESTS / helper) not in sys.path:
        sys.path.append(str(TESTS / helper))
ISSUER = "https://issuer.example"


def _factory(config: Any, sink: Any) -> Any:
    fakes = importlib.import_module("bm05_fakes")
    from ontral_boundary.execution.run import DockerBackend

    return DockerBackend(config, cli=fakes.backend_cli(), resolution=fakes.recorded_resolution(), sink=sink)


def _ctx(composition: Composition, subject: str, root: Path) -> CallContext:
    from ontral_boundary.remote.principals import policy_for
    from ontral_boundary.remote.settings import PrincipalConfig

    policy = policy_for(
        PrincipalConfig(subject=subject, roots=(str(root),)), ISSUER, remote_authority(composition.config.authority)
    )
    return dataclasses.replace(
        composition.context(Surface.MCP), principal=policy.principal, roots=policy.roots, authority=policy.authority
    )


def _finished(engine: Any, audit_id: str, ctx: CallContext) -> Any:
    result = engine.audit_wait(audit_id, 100, ctx)
    while result.status not in TERMINAL_AUDIT_STATUSES:
        result = engine.audit_wait(audit_id, 100, ctx)
    return result


@dataclass(frozen=True)
class Built:
    key: str
    environment_id: str
    source: Path
    thread: str


@dataclass
class World:
    composition: Composition
    paths: dict[str, Path]
    ids: dict[str, str]
    ctxs: dict[str, CallContext]
    settings: Any
    builds: list[Built] = field(default_factory=list)

    @property
    def engine(self) -> Any:
        return self.composition.engine


@pytest.fixture(scope="module")
def world(tmp_path_factory: pytest.TempPathFactory) -> Iterator[World]:
    base = tmp_path_factory.mktemp("runscope")
    layout = make_layout(base, ("a", LAB_V18), ("c", LAB_V18), ("d", LAB_V18), ("o", LAB_V18), ("e", LAB_V18))
    for name in ("d", "o"):  # dave's copy and the operator's byte-identical copy of it
        instruction = layout.root / name / "instruction.md"
        instruction.write_text(instruction.read_text(encoding="utf-8") + "\nDave's task.\n", encoding="utf-8")
    settings = layout.settings(docker_search_path=None)
    composition = compose(settings, backend_factory=_factory)
    engine = composition.engine
    builds: list[Built] = []
    original = engine.workspaces._build

    def recording(environment_id: str, key: str, manifest: Any) -> Any:
        built = original(environment_id, key, manifest)
        builds.append(Built(key, environment_id, Path(built.source).resolve(), threading.current_thread().name))
        return built

    engine.workspaces._build = recording  # type: ignore[method-assign]
    try:
        local = composition.context()
        mine = engine.inspect(InspectRequest(path=str(layout.root / "a")), local)  # the operator's copy, located
        assert mine.spec.spec_id is not None
        approve_all(engine, local, mine.spec.spec_id)
        ctxs = {
            "alice": _ctx(composition, "alice", layout.root / "a"),
            "carol": _ctx(composition, "carol", layout.root / "c"),
            "dave": _ctx(composition, "dave", layout.root / "d"),
            "local": local,
        }
        carols = engine.inspect(InspectRequest(path=str(layout.root / "c")), ctxs["carol"])
        assert (carols.environment_id, carols.spec.spec_id) == (mine.environment_id, mine.spec.spec_id)
        yield World(
            composition=composition,
            paths={name: (layout.root / name).resolve() for name in ("a", "c", "d", "o", "e")},
            ids={"env": mine.environment_id, "spec": mine.spec.spec_id},
            ctxs=ctxs,
            settings=settings,
            builds=builds,
        )
    finally:
        engine.workspaces._build = original  # type: ignore[method-assign]
        engine.close()


def _since(w: World, mark: int) -> list[Built]:
    return list(w.builds[mark:])


def _own_finding(w: World, who: str) -> str:
    engine, ctx = w.engine, w.ctxs[who]
    audit = engine.audit_start(AuditRequest(environment_id=w.ids["env"], mode=AuditMode.QUICK, wait_s=0), ctx)
    _finished(engine, audit.audit_id, ctx)
    with engine.sessions.open() as store:
        found: list[str] = [f.finding_id for f in store.findings.query(audit_id=audit.audit_id)]
    assert found, "the fake backend's quick audit produced a finding"
    return found[-1]


def _within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def test_an_awaited_confirmation_of_an_own_finding_runs_only_on_the_callers_copy(world: World) -> None:
    """Review 8 (A): carol's awaited confirm-by-finding built confirm6 from alice's/the operator's ``a/``."""
    engine, carol = world.engine, world.ctxs["carol"]
    finding = _own_finding(world, "carol")
    mark = len(world.builds)
    run = engine.confirm_start(ConfirmRequest(finding_id=finding, reproductions=1, wait_s=0), carol)
    result = _finished(engine, run.audit_id, carol)
    built = _since(world, mark)
    on_run_thread = [b for b in built if b.thread.startswith("bm11-confirm-")]
    assert on_run_thread, ("the run thread resolved and built a workspace", built, result.status)
    assert {b.source for b in built} == {world.paths["c"]}, built


def test_a_standard_audit_confirms_its_findings_on_the_callers_copy(world: World) -> None:
    """Review 8 (A): carol's STANDARD audit built its in-audit confirmations (confirm7-9) from ``a/``."""
    engine, carol = world.engine, world.ctxs["carol"]
    mark = len(world.builds)
    handle = engine.audit_start(AuditRequest(environment_id=world.ids["env"], mode=AuditMode.STANDARD, wait_s=0), carol)
    result = _finished(engine, handle.audit_id, carol)
    built = _since(world, mark)
    confirmations = [b for b in built if b.key.startswith("confirm")]
    assert confirmations, ("BM-08 handed findings to BM-11", built, result.status)
    assert all(b.thread.startswith("bm08-") for b in confirmations), confirmations
    assert {b.source for b in built} == {world.paths["c"]}, built


def test_the_operators_own_confirmation_still_runs_on_the_operators_copy(world: World) -> None:
    """Byte-identical copies, the operator's located: a local run resolves in the shared table, as before."""
    engine, local = world.engine, world.ctxs["local"]
    finding = _own_finding(world, "local")
    mark = len(world.builds)
    run = engine.confirm_start(ConfirmRequest(finding_id=finding, reproductions=1, wait_s=0), local)
    _finished(engine, run.audit_id, local)
    built = _since(world, mark)
    assert [b for b in built if b.thread.startswith("bm11-confirm-")], built
    assert {b.source for b in built} == {world.paths["a"]}, built


def test_identical_copies_resolve_per_principal_when_runs_interleave(world: World) -> None:
    """Carol's and alice's STANDARD audits on identical content, concurrently: each run builds only its own copy."""
    engine = world.engine
    alice, carol = world.ctxs["alice"], world.ctxs["carol"]
    engine.inspect(InspectRequest(path=str(world.paths["a"])), alice)
    mark = len(world.builds)
    handles = {
        who: engine.audit_start(
            AuditRequest(environment_id=world.ids["env"], mode=AuditMode.STANDARD, wait_s=0), world.ctxs[who]
        ).audit_id
        for who in ("carol", "alice")
    }
    for who, audit_id in handles.items():
        _finished(engine, audit_id, world.ctxs[who])
    built = _since(world, mark)
    assert [b for b in built if b.key.startswith("confirm")], built
    own = {"carol": world.paths["c"], "alice": world.paths["a"]}
    for b in built:
        owner = next((who for who, audit_id in handles.items() if b.key == audit_id or audit_id in b.thread), None)
        if owner is not None:
            assert b.source == own[owner], (owner, b)
    assert engine.locations.path_of(world.ids["env"]) is not None
    assert Path(str(engine.locations.path_of(world.ids["env"]))).resolve() == world.paths["a"]
    del alice, carol


def _bundle(parent: Path, environment_id: str, spec_id: str) -> Path:
    """A real BM-11 witness bundle (BM-13's lab helper) whose subject names ``environment_id`` and ``spec_id``."""
    bm13 = importlib.import_module("bm13_lab")
    from ontral_boundary.witness.bundle import write_bundle

    subject = bm13.synthetic_subject().model_copy(update={"environment_id": environment_id, "spec_id": spec_id})
    finding = bm13.synthetic_findings(subject, summary_extra="dave's own")[0]
    return write_bundle(bm13._built_witness(finding, "cnf_F1", subject), parent)


def test_a_stale_own_witness_never_replays_on_the_operators_identical_copy(world: World) -> None:
    """Review 8 (C): dave's stale v1 witness replayed on ``o/``, the operator's byte-identical copy of v1."""
    engine, dave, local = world.engine, world.ctxs["dave"], world.ctxs["local"]
    v1 = engine.inspect(InspectRequest(path=str(world.paths["d"])), dave)
    operators = engine.inspect(InspectRequest(path=str(world.paths["o"])), local)
    assert operators.environment_id == v1.environment_id, "byte-identical copies"
    bundle = _bundle(world.paths["d"] / "wits", v1.environment_id, str(v1.spec.spec_id))
    instruction = world.paths["d"] / "instruction.md"
    instruction.write_text(instruction.read_text(encoding="utf-8") + "\nv2.\n", encoding="utf-8")
    v2 = engine.inspect(InspectRequest(path=str(world.paths["d"])), dave)
    assert v2.environment_id != v1.environment_id
    mark = len(world.builds)
    run = engine.confirm_start(ConfirmRequest(witness_path=str(bundle), reproductions=1, wait_s=0), dave)
    _finished(engine, run.audit_id, dave)
    built = _since(world, mark)
    assert all(_within(b.source, world.paths["d"]) for b in built), built
    assert not [b for b in built if b.source == world.paths["o"]], built


# --------------------------------------------------------------------------------------------
# The invariant, structurally: no resolution for a remote run happens without its principal's view
# --------------------------------------------------------------------------------------------
def test_no_remote_flow_ever_resolves_outside_its_principals_view(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every location read made while only carol is served (any thread) runs inside carol's own view.

    The flows cover every boundary where work leaves carol's request thread: BM-08's driver and
    step threads (a STANDARD audit and its in-audit confirmations), BM-11's run thread (an awaited
    confirm-by-finding), waits, cancellation, BM-13's evidence build and BM-12's diff.
    """
    from ontral_boundary.app.locations import LocationIndex
    from ontral_boundary.contracts.engine import DiffBaseRef, DiffRequest, EvidenceRequest, GetRequest

    engine, carol = world.engine, world.ctxs["carol"]
    reads: list[tuple[str, str | None]] = []
    path_of, environment_of_spec = LocationIndex.path_of, LocationIndex.environment_of_spec

    def note() -> None:
        view = LocationIndex.active_view()
        reads.append((threading.current_thread().name, None if view is None else view.key))

    def spied_path_of(self: LocationIndex, environment_id: str) -> str | None:
        note()
        return path_of(self, environment_id)

    def spied_spec(self: LocationIndex, spec_id: str) -> str | None:
        note()
        return environment_of_spec(self, spec_id)

    monkeypatch.setattr(LocationIndex, "path_of", spied_path_of)
    monkeypatch.setattr(LocationIndex, "environment_of_spec", spied_spec)
    carol_key = engine._principal_key(carol)
    request = AuditRequest(environment_id=world.ids["env"], mode=AuditMode.STANDARD, wait_s=0)
    standard = engine.audit_start(request, carol).audit_id
    _finished(engine, standard, carol)
    with engine.sessions.open() as store:
        finding = [f.finding_id for f in store.findings.query(audit_id=standard)][-1]
    confirming = engine.confirm_start(ConfirmRequest(finding_id=finding, reproductions=1, wait_s=0), carol)
    _finished(engine, confirming.audit_id, carol)
    cancelled = engine.confirm_start(ConfirmRequest(finding_id=finding, reproductions=1, wait_s=0), carol)
    engine.cancel(cancelled.audit_id, "boundary test", carol)
    _finished(engine, cancelled.audit_id, carol)
    engine.evidence_build(EvidenceRequest(audit_id=standard), carol, allow_incomplete=True)
    engine.diff(DiffRequest(base=DiffBaseRef(audit_id=standard), target_path=str(world.paths["c"])), carol)
    engine.get(GetRequest(id=world.ids["env"]), carol)
    threads = {name for name, _ in reads}
    assert any(name.startswith("bm08-") for name in threads), threads
    assert any(name.startswith("bm11-confirm-") for name in threads), threads
    outside = [read for read in reads if read[1] != carol_key]
    assert not outside, outside


# --------------------------------------------------------------------------------------------
# A missing or invalid binding fails closed (unit level, on BM-15's index alone)
# --------------------------------------------------------------------------------------------
SHARED_ENV = "env_" + "a" * 16


def _index(tmp_path: Path, owner: Any = None) -> Any:
    from ontral_boundary.app.locations import LocationIndex

    index = LocationIndex(tmp_path, scope=None)
    index.owner_check = owner or (lambda _principal, _key: False)
    index.remember(SHARED_ENV, str(tmp_path / "shared"))  # the operator's copy, in the shared table
    return index


def _other_thread(call: Any) -> Any:
    box: list[Any] = []

    def target() -> None:
        try:
            box.append(call())
        except BaseException as exc:  # noqa: BLE001 - handed back to the test thread
            box.append(exc)

    thread = threading.Thread(target=target, name="bm15-test-worker")
    thread.start()
    thread.join(timeout=60)
    assert box, "the worker thread finished"
    return box[0]


def _not_found(outcome: Any) -> bool:
    from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

    return isinstance(outcome, BoundaryError) and outcome.code is ErrorCode.NOT_FOUND


def test_an_unbound_run_resolves_nothing_on_any_thread(tmp_path: Path) -> None:
    index = _index(tmp_path)
    assert index.path_of(SHARED_ENV) is not None, "outside any scope, the shared table answers (local direct use)"

    def resolve() -> Any:
        with index.run_scope("aud_unbound", SHARED_ENV):
            return index.locate(SHARED_ENV)

    assert _not_found(_other_thread(resolve))
    with index.run_scope(None, SHARED_ENV):
        assert index.path_of(SHARED_ENV) is None, "a run without a key resolves nothing"


def test_a_run_bound_with_no_principal_context_fails_closed(tmp_path: Path) -> None:
    index = _index(tmp_path)
    index.bind_run("confirm1")  # no view and no local scope on this thread
    assert _not_found(_other_thread(lambda: index.locate_run(SHARED_ENV, "confirm1")))


def test_a_remote_bound_run_resolves_only_in_its_view_and_a_local_one_in_the_shared_table(tmp_path: Path) -> None:
    from ontral_boundary.contracts.engine import Principal

    index = _index(tmp_path)
    carol = Principal(kind="remote", issuer=ISSUER, subject="carol")
    with index.scoped("carol", carol):
        index.remember(SHARED_ENV, str(tmp_path / "carol"))
        index.bind_run("aud_carol")
        index.bind_run("aud_carol_unseen")
    with index.local_scope("operator", Principal(kind="local", subject="operator")):
        index.bind_run("aud_local")
    assert Path(_other_thread(lambda: index.locate_run(SHARED_ENV, "aud_carol"))) == tmp_path / "carol"
    assert Path(_other_thread(lambda: index.locate_run(SHARED_ENV, "aud_local"))) == tmp_path / "shared"
    other = "env_" + "b" * 16
    index.remember(other, str(tmp_path / "shared-other"))
    assert _not_found(_other_thread(lambda: index.locate_run(other, "aud_carol_unseen"))), "never the shared table"


def test_a_handle_owned_by_no_view_and_no_local_caller_fails_closed(tmp_path: Path) -> None:
    """BM-08 audits resolve through their handle; a handle nobody in this process owns resolves nothing."""
    from ontral_boundary.contracts.engine import Principal

    owners = {"aud_bm08": "operator"}
    index = _index(tmp_path, owner=lambda principal, key: owners.get(key) == principal.subject)
    assert _not_found(_other_thread(lambda: index.locate_run(SHARED_ENV, "aud_bm08")))
    with index.local_scope("operator", Principal(kind="local", subject="operator")):
        pass
    assert Path(_other_thread(lambda: index.locate_run(SHARED_ENV, "aud_bm08"))) == tmp_path / "shared"


# --------------------------------------------------------------------------------------------
# Concurrent remote principals on byte-identical copies, across threads and replicas
# --------------------------------------------------------------------------------------------
def test_interleaved_principals_across_threads_and_replicas_never_cross(world: World) -> None:
    """Alice, carol and erin, on byte-identical copies, start STANDARD audits concurrently on two replicas.

    Replica 2 is a second composition over the same state and config directories (a stateless HTTP
    replica); each principal inspects on the replica that serves it. Every workspace any run builds,
    on any thread of either replica, comes from the copy of the principal whose run it is.
    """
    from concurrent.futures import ThreadPoolExecutor

    engine1 = world.engine
    replica = compose(world.settings, backend_factory=_factory, run_recovery=False)
    engine2 = replica.engine
    builds: list[tuple[str, Built]] = []
    originals: dict[str, tuple[Any, Any]] = {}

    def recorder(name: str, original: Any) -> Any:
        def recording(environment_id: str, key: str, manifest: Any) -> Any:
            built = original(environment_id, key, manifest)
            source = Path(built.source).resolve()
            builds.append((name, Built(key, environment_id, source, threading.current_thread().name)))
            return built

        return recording

    for name, engine in (("r1", engine1), ("r2", engine2)):
        originals[name] = (engine, engine.workspaces._build)
        engine.workspaces._build = recorder(name, engine.workspaces._build)  # type: ignore[method-assign]
    try:
        roots = {who: world.paths[letter] for who, letter in (("alice", "a"), ("carol", "c"), ("erin", "e"))}
        ctxs = {who: _ctx(world.composition, who, root) for who, root in roots.items()}
        plan = [("alice", engine1), ("carol", engine2), ("erin", engine1), ("carol", engine1), ("alice", engine2)]
        for who, engine in plan:
            seen = engine.inspect(InspectRequest(path=str(roots[who])), ctxs[who])
            assert seen.environment_id == world.ids["env"], "byte-identical copies share the ID"

        def start(item: tuple[str, Any]) -> tuple[str, Any, str]:
            who, engine = item
            request = AuditRequest(environment_id=world.ids["env"], mode=AuditMode.STANDARD, wait_s=0)
            return who, engine, engine.audit_start(request, ctxs[who]).audit_id

        with ThreadPoolExecutor(max_workers=len(plan)) as pool:
            started = list(pool.map(start, plan))
        for who, engine, audit_id in started:
            _finished(engine, audit_id, ctxs[who])
        owner = {audit_id: who for who, _, audit_id in started}
        attributed: list[tuple[str, Built]] = []
        for replica_name, b in builds:
            run = b.key if b.key in owner else next((a for a in owner if b.thread.endswith(a)), None)
            assert run is not None, ("every build belongs to a run", replica_name, b)
            attributed.append((owner[run], b))
            assert b.source == roots[owner[run]], (replica_name, owner[run], b)
        assert {who for who, _ in attributed} == set(roots), attributed
        assert any(b.key.startswith("confirm") for _, b in attributed), "in-audit confirmations ran"
        assert {name for name, _ in builds} == {"r1", "r2"}, "both replicas ran work"
    finally:
        for engine, original in originals.values():
            engine.workspaces._build = original
        engine2.close()

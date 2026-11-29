"""Remote handle isolation over every ID-bearing operation, through the real composition (BM15C6, invariant 1).

The engine is composed for real, with BM-05's real ``DockerBackend`` over BM-05's fake docker CLI
(``tests/BM-05/bm05_fakes.backend_cli``, read and never edited). There are two remote principals,
each with BM-16's own derivation (``remote.principals.policy_for``) over the HTTP template's
authority:

* alice, rooted at ``a/``, owns an environment, its spec, a draft, a quick audit and its finding,
  an evidence packet, a diff, a confirmation run, and a real BM-11 witness (built by BM-13's lab
  helper, stored where the composition keeps witnesses, and bound to alice);
* bob, rooted at ``b/``, owns only his own copy of the lab (a different instruction text, so a
  different environment ID).

For every operation and ID kind in :data:`CASES` (the handoff's invariant table):
* bob's call with alice's ID gets exactly the NOT_FOUND that a random unknown ID of the same kind
  gets;
* alice's data is unchanged: her records, her spec status and the set of audits this process runs;
* alice's own call still passes the choke point.

A structural test checks that every public engine operation carries the rule decorator, so a new
operation cannot skip the choke point.
"""

from __future__ import annotations

import dataclasses
import functools
import importlib
import json
import secrets
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from bm15_env import LAB_V18, approve_all, make_layout

from ontral_boundary.app import engine as engine_module
from ontral_boundary.app.compose import Composition, compose
from ontral_boundary.cli.serve import remote_authority
from ontral_boundary.contracts.engine import (
    AuditRequest,
    CallContext,
    ConfirmRequest,
    DiffBaseRef,
    DiffRequest,
    EngineAPI,
    EvidenceRequest,
    GetRequest,
    HumanApproval,
    InspectRequest,
    SpecDraftRequest,
    SpecValidateRequest,
    VerifyRequest,
)
from ontral_boundary.contracts.enums import TERMINAL_AUDIT_STATUSES, ApprovalChannel, AuditMode, Surface
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.store.handles import NOT_FOUND_DETAIL

TESTS = Path(__file__).resolve().parents[1]
for helper in ("BM-05", "BM-13"):
    if str(TESTS / helper) not in sys.path:
        sys.path.append(str(TESTS / helper))
ISSUER = "https://issuer.example"


def _factory(config: Any, sink: Any) -> Any:
    fakes = importlib.import_module("bm05_fakes")
    from ontral_boundary.execution.run import DockerBackend

    return DockerBackend(config, cli=fakes.backend_cli(), resolution=fakes.recorded_resolution(), sink=sink)


def _unknown(kind: str) -> str:
    """A random, well-formed ID of ``kind`` that nobody produced."""
    if kind in ("env", "spec", "evp", "dif", "wit"):
        return f"{kind}_{secrets.token_hex(8)}"
    return mint_handle("fnd" if kind == "fnd" else "aud")


@dataclass
class World:
    composition: Composition
    alice: CallContext
    bob: CallContext
    ids: dict[str, str]
    paths: dict[str, Path]
    bob_env: str
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def engine(self) -> Any:
        return self.composition.engine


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


def _bundle(parent: Path, environment_id: str, spec_id: str, *, extra: str = "") -> Path:
    """A real BM-11 witness bundle (BM-13's lab helper) whose subject names ``environment_id`` and ``spec_id``."""
    bm13 = importlib.import_module("bm13_lab")
    from ontral_boundary.witness.bundle import write_bundle

    subject = bm13.synthetic_subject().model_copy(update={"environment_id": environment_id, "spec_id": spec_id})
    finding = bm13.synthetic_findings(subject, summary_extra=extra)[0]
    built = bm13._built_witness(finding, "cnf_F1", subject)
    return write_bundle(built, parent)


def _witness(world_state: Path, environment_id: str, spec_id: str) -> str:
    """A real BM-11 witness bundle of alice's environment in the composition's witness directory."""
    return _bundle(world_state / "witnesses", environment_id, spec_id).name


@pytest.fixture(scope="module")
def world(tmp_path_factory: pytest.TempPathFactory) -> Iterator[World]:
    base = tmp_path_factory.mktemp("isolation")
    layout = make_layout(base, ("a", LAB_V18), ("b", LAB_V18), ("c", LAB_V18))
    instruction = layout.root / "b" / "instruction.md"
    instruction.write_text(instruction.read_text(encoding="utf-8") + "\nBob's copy.\n", encoding="utf-8")
    spec = layout.root / "b" / "boundary.spec.toml"  # bob's own spec, so alice's spec ID is foreign to him
    spec.write_text(spec.read_text(encoding="utf-8").replace('statement = "After', 'statement = "Bob: After'), "utf-8")
    composition = compose(layout.settings(docker_search_path=None), backend_factory=_factory)
    engine = composition.engine
    try:
        alice = _ctx(composition, "alice", layout.root / "a")
        bob = _ctx(composition, "bob", layout.root / "b")
        mine = engine.inspect(InspectRequest(path=str(layout.root / "a")), alice)
        assert mine.spec.spec_id is not None
        # The operator approves locally, after a local inspection: a remote inspection never writes the
        # location the local operator resolves (BM15C7).
        engine.inspect(InspectRequest(path=str(layout.root / "a")), composition.context())
        approve_all(engine, composition.context(), mine.spec.spec_id)
        draft = engine.spec_draft(SpecDraftRequest(environment_id=mine.environment_id), alice)
        audit = engine.audit_start(
            AuditRequest(environment_id=mine.environment_id, mode=AuditMode.QUICK, wait_s=0), alice
        ).audit_id
        _finished(engine, audit, alice)
        with engine.sessions.open() as store:
            findings = [f.finding_id for f in store.findings.query(audit_id=audit)]
        assert findings, "the fake backend's audit produced a finding"
        packet = engine.evidence_build(EvidenceRequest(audit_id=audit), alice, allow_incomplete=True).packet_id
        diffed = engine.diff(DiffRequest(base=DiffBaseRef(audit_id=audit), target_path=str(layout.root / "a")), alice)
        confirming = engine.confirm_start(ConfirmRequest(finding_id=findings[-1], reproductions=1, wait_s=0), alice)
        engine.cancel(confirming.audit_id, "isolation fixture", alice)
        _finished(engine, confirming.audit_id, alice)
        witness = _witness(composition.state_dir, mine.environment_id, mine.spec.spec_id)
        with engine.sessions.open() as store:
            store.handles.bind(witness, alice.principal)  # as BM-15 binds a witness of alice's finding
        theirs = engine.inspect(InspectRequest(path=str(layout.root / "b")), bob)
        assert theirs.environment_id != mine.environment_id
        yield World(
            composition=composition,
            alice=alice,
            bob=bob,
            ids={
                "env": mine.environment_id,
                "spec": mine.spec.spec_id,
                "draft": draft.draft_spec_id,
                "aud": audit,
                "fnd": findings[-1],
                "evp": packet,
                "dif": diffed.diff_id,
                "cnf": confirming.audit_id,
                "wit": witness,
            },
            paths={"a": layout.root / "a", "b": layout.root / "b", "c": layout.root / "c"},
            bob_env=theirs.environment_id,
            extra={"carol": _ctx(composition, "carol", layout.root / "c"), "bob_spec": theirs.spec.spec_id},
        )
    finally:
        engine.close()


def _snapshot(w: World) -> str:
    """Alice's data as alice reads it: her records, her spec's status, and the audits this process runs."""
    engine = w.engine
    records = {
        kind: engine.get(GetRequest(id=w.ids[kind], max_bytes=200_000), w.alice).content
        for kind in ("env", "spec", "aud", "fnd", "evp", "dif", "cnf")
    }
    validated = engine.spec_validate(SpecValidateRequest(environment_id=w.ids["env"]), w.alice)
    return json.dumps(
        {"records": records, "spec": validated.model_dump(mode="json"), "owned": sorted(engine._owned)},
        sort_keys=True,
        default=str,
    )


def _approval(w: World, spec_id: str, ctx: CallContext) -> HumanApproval:
    from datetime import UTC, datetime

    return HumanApproval(
        spec_id=spec_id,
        binding_digest="sha256:" + "0" * 64,
        decision="approve",
        approved_requirement_ids=("R1",),
        channel=ApprovalChannel.MCP_ELICITATION,
        principal=ctx.principal,
        decided_at=datetime.now(UTC),
    )


Call = Callable[[World, str, CallContext], Any]


def _uri(template: str) -> Call:
    return lambda w, i, c: w.engine.read_resource(template.format(id=i), c)


CASES: list[tuple[str, str, Call]] = [
    # (operation, ID kind, call with that ID)
    ("get", "env", lambda w, i, c: w.engine.get(GetRequest(id=i), c)),
    ("get", "spec", lambda w, i, c: w.engine.get(GetRequest(id=i), c)),
    ("get", "aud", lambda w, i, c: w.engine.get(GetRequest(id=i), c)),
    ("get", "fnd", lambda w, i, c: w.engine.get(GetRequest(id=i), c)),
    ("get", "evp", lambda w, i, c: w.engine.get(GetRequest(id=i), c)),
    ("get", "dif", lambda w, i, c: w.engine.get(GetRequest(id=i), c)),
    ("read_resource environment", "env", _uri("boundary://environment/{id}")),
    ("read_resource spec", "spec", _uri("boundary://spec/{id}")),
    ("read_resource audit", "aud", _uri("boundary://audit/{id}")),
    ("read_resource audit findings", "aud", _uri("boundary://audit/{id}/findings")),
    ("read_resource audit timeline", "aud", _uri("boundary://audit/{id}/timeline")),
    ("read_resource finding", "fnd", _uri("boundary://finding/{id}")),
    ("read_resource evidence", "evp", _uri("boundary://evidence/{id}")),
    ("read_resource evidence report", "evp", _uri("boundary://evidence/{id}/report")),
    ("read_resource diff", "dif", _uri("boundary://diff/{id}")),
    ("read_resource witness", "wit", _uri("boundary://witness/{id}")),
    ("read_resource witness markdown", "wit", _uri("boundary://witness/{id}/markdown")),
    ("spec_draft", "env", lambda w, i, c: w.engine.spec_draft(SpecDraftRequest(environment_id=i), c)),
    ("spec_draft_toml", "env", lambda w, i, c: w.engine.spec_draft_toml(SpecDraftRequest(environment_id=i), c)),
    ("spec_validate", "env", lambda w, i, c: w.engine.spec_validate(SpecValidateRequest(environment_id=i), c)),
    ("spec_approval_request", "spec", lambda w, i, c: w.engine.spec_approval_request(i, None, c)),
    ("spec_approve", "spec", lambda w, i, c: w.engine.spec_approve(_approval(w, i, c), c)),
    (
        "audit_start environment_id",
        "env",
        lambda w, i, c: w.engine.audit_start(AuditRequest(environment_id=i, mode=AuditMode.QUICK, wait_s=0), c),
    ),
    (
        "audit_start spec_id",
        "spec",
        lambda w, i, c: w.engine.audit_start(
            AuditRequest(environment_id=w.bob_env if c is w.bob else w.ids["env"], spec_id=i, wait_s=0), c
        ),
    ),
    ("audit_status", "aud", lambda w, i, c: w.engine.audit_status(i, c)),
    ("audit_wait", "aud", lambda w, i, c: w.engine.audit_wait(i, 0, c)),
    ("cancel", "aud", lambda w, i, c: w.engine.cancel(i, "probe", c)),
    ("audit_status confirmation run", "cnf", lambda w, i, c: w.engine.audit_status(i, c)),
    ("cancel confirmation run", "cnf", lambda w, i, c: w.engine.cancel(i, "probe", c)),
    ("confirm_start finding_id", "fnd", lambda w, i, c: w.engine.confirm_start(ConfirmRequest(finding_id=i), c)),
    ("confirm_start witness_id", "wit", lambda w, i, c: w.engine.confirm_start(ConfirmRequest(witness_id=i), c)),
    (
        "confirm_replay finding_id",
        "fnd",
        lambda w, i, c: w.engine.confirm_replay(ConfirmRequest(finding_id=i), c, against="same"),
    ),
    (
        "diff base.audit_id",
        "aud",
        lambda w, i, c: w.engine.diff(DiffRequest(base=DiffBaseRef(audit_id=i), target_path=str(_own(w, c))), c),
    ),
    (
        "diff base.environment_id",
        "env",
        lambda w, i, c: w.engine.diff(DiffRequest(base=DiffBaseRef(environment_id=i), target_path=str(_own(w, c))), c),
    ),
    (
        "diff target_environment_id",
        "env",
        lambda w, i, c: w.engine.diff(
            DiffRequest(base=DiffBaseRef(environment_id=_own_env(w, c)), target_environment_id=i), c
        ),
    ),
    (
        "evidence_build",
        "aud",
        lambda w, i, c: w.engine.evidence_build(EvidenceRequest(audit_id=i), c, allow_incomplete=True),
    ),
    ("verify packet_id", "evp", lambda w, i, c: w.engine.verify(VerifyRequest(packet_id=i), c)),
    (
        "deep_consent_request environment_id",
        "env",
        lambda w, i, c: w.engine.deep_consent_request(
            AuditRequest(environment_id=i, mode=AuditMode.DEEP, wait_s=0), ApprovalChannel.MCP_ELICITATION, c
        ),
    ),
    (
        "deep_consent_request spec_id",
        "spec",
        lambda w, i, c: w.engine.deep_consent_request(
            AuditRequest(environment_id=_own_env(w, c), spec_id=i, mode=AuditMode.DEEP, wait_s=0),
            ApprovalChannel.MCP_ELICITATION,
            c,
        ),
    ),
]
START_OPERATIONS = ("audit_start", "confirm_start", "confirm_replay")


def _own(w: World, ctx: CallContext) -> Path:
    return w.paths["b"] if ctx is w.bob else w.paths["a"]


def _own_env(w: World, ctx: CallContext) -> str:
    return w.bob_env if ctx is w.bob else w.ids["env"]


def _as_owner(call: Callable[[], Any]) -> Any:
    """The owner's call's result, or the ``BoundaryError`` an owner module raised."""
    try:
        return call()
    except BoundaryError as exc:
        return exc


def _choked(outcome: Any) -> bool:
    return isinstance(outcome, BoundaryError) and NOT_FOUND_DETAIL in outcome.message


def _refusal(call: Callable[[], Any]) -> str:
    with pytest.raises(BoundaryError) as caught:
        call()
    assert caught.value.code is ErrorCode.NOT_FOUND, caught.value
    return caught.value.message


@pytest.mark.parametrize(("operation", "kind", "call"), CASES, ids=[f"{op}[{kind}]" for op, kind, _ in CASES])
def test_a_foreign_id_is_an_unknown_id_and_changes_nothing(world: World, operation: str, kind: str, call: Call) -> None:
    owned = "spec" if kind == "spec" else kind
    target = world.ids[owned]
    before = _snapshot(world)
    foreign = _refusal(lambda: call(world, target, world.bob))
    unknown = _refusal(lambda: call(world, _unknown(kind if kind != "cnf" else "aud"), world.bob))
    assert foreign == unknown, (foreign, unknown)
    assert NOT_FOUND_DETAIL in foreign, foreign
    assert _snapshot(world) == before, "bob's call changed nothing of alice's"

    # The owner's own call passes the choke point (it may still fail for an owner module's reason).
    outcome = _as_owner(lambda: call(world, target, world.alice))
    assert not _choked(outcome), f"{operation}: the owner was refused at the choke point"
    if operation.startswith(START_OPERATIONS) and hasattr(outcome, "audit_id"):
        world.engine.cancel(outcome.audit_id, "isolation test over", world.alice)
        _finished(world.engine, outcome.audit_id, world.alice)


def test_the_draft_spec_id_is_bound_to_its_drafter(world: World) -> None:
    unknown = _refusal(lambda: world.engine.get(GetRequest(id=_unknown("spec")), world.bob))
    own = _as_owner(lambda: world.engine.spec_approval_request(world.ids["draft"], None, world.alice))
    assert not _choked(own), "alice passes the choke point for her own draft"
    assert _refusal(lambda: world.engine.spec_approval_request(world.ids["draft"], None, world.bob)) == unknown


def test_a_remote_approval_never_approves_another_principals_identical_copy(world: World) -> None:
    """Approvals belong to the spec's content: carol (alice's byte-identical copy) must not approve alice's spec.

    Adversarial self-check (BM15C6): before the refusal, carol's valid approval moved alice's spec from
    DRAFT to APPROVED. Until BM-03 scopes approvals per principal (OCR-BM15-13), remote approval is
    refused for every remote caller, and nothing of alice's changes.
    """
    from datetime import UTC, datetime

    from ontral_boundary.app.engine import REMOTE_APPROVAL_REFUSAL

    engine, carol = world.engine, world.extra["carol"]
    engine.inspect(InspectRequest(path=str(world.paths["c"])), carol)
    request = engine.spec_approval_request(world.ids["spec"], None, carol)
    approval = HumanApproval(
        spec_id=request.spec_id,
        binding_digest=request.binding_digest,
        decision="decline",
        approved_requirement_ids=(),
        channel=ApprovalChannel.MCP_ELICITATION,
        principal=carol.principal,
        decided_at=datetime.now(UTC),
    )
    before = _snapshot(world)
    as_alice = approval.model_copy(update={"principal": world.alice.principal})
    for caller, decided in ((carol, approval), (world.alice, as_alice)):
        with pytest.raises(BoundaryError) as caught:
            engine.spec_approve(decided, caller)
        assert caught.value.code is ErrorCode.AUTHORIZATION_REQUIRED
        assert REMOTE_APPROVAL_REFUSAL in caught.value.message
    assert _snapshot(world) == before, "alice's spec status is unchanged"


def test_every_public_operation_goes_through_the_choke_point() -> None:
    marked = {
        name
        for name in dir(engine_module.Engine)
        if not name.startswith("_")
        and getattr(getattr(engine_module.Engine, name), engine_module.REMOTE_RULES_MARK, False)
    }
    protocol = {name for name in dir(EngineAPI) if not name.startswith("_")}
    assert protocol <= marked, protocol - marked
    assert marked == set(engine_module.REMOTE_ID_RULES), marked ^ set(engine_module.REMOTE_ID_RULES)
    lifecycle = {"close", "owned_running", "shutdown_owned"}  # no caller-supplied IDs; never an MCP tool
    public = {
        n for n in dir(engine_module.Engine) if not n.startswith("_") and callable(getattr(engine_module.Engine, n))
    }
    assert public - marked == lifecycle, public - marked
    covered = {op.split(" ")[0] for op, _kind, _call in CASES}
    # inspect and repository_warnings take paths only; deep_consent takes no ID (the ledger is keyed by the
    # caller, so a foreign binding digest is an unknown one: test_deep_consent_wiring.py covers it).
    exempt = {"inspect", "repository_warnings", "deep_consent"}
    assert engine_module.REMOTE_ID_RULES["deep_consent"][0]({}) == ()
    assert covered >= set(engine_module.REMOTE_ID_RULES) - exempt, set(engine_module.REMOTE_ID_RULES) - covered


# ---------------------------------------------------------------------------------------------------
# Byte-identical content across principals (BM15C7): every resolution path stays in the caller's scope.


def _new_sources(engine: Any, before: set[tuple[str, str]]) -> dict[tuple[str, str], Path]:
    """The source directory of every workspace (snapshot) built since ``before``."""
    return {key: Path(ws.source).resolve() for key, ws in list(engine.workspaces._cache.items()) if key not in before}


def _carol_inspects(w: World) -> CallContext:
    carol: CallContext = w.extra["carol"]
    seen = w.engine.inspect(InspectRequest(path=str(w.paths["c"])), carol)
    assert (seen.environment_id, seen.spec.spec_id) == (w.ids["env"], w.ids["spec"]), "identical content, same IDs"
    return carol


def test_identical_content_resolves_only_in_the_callers_own_scope(world: World) -> None:
    """Carol's copy is byte-identical to alice's: the same env_ and spec_ IDs, bound to both.

    Each remote operation runs on the caller's own copy (including the snapshot BM-08 builds on its
    driver thread), and no remote call rewrites the location the local operator resolves.
    """
    engine, env_id, spec_id = world.engine, world.ids["env"], world.ids["spec"]
    operator_path = engine.locations.path_of(env_id)
    assert operator_path is not None
    assert Path(operator_path).resolve() == world.paths["a"].resolve()
    carol = _carol_inspects(world)
    engine.inspect(InspectRequest(path=str(world.paths["a"])), world.alice)
    assert engine.spec_approval_request(spec_id, None, carol).spec_id == spec_id
    for caller, own in ((carol, "c"), (world.alice, "a")):
        before = set(engine.workspaces._cache)
        handle = engine.audit_start(AuditRequest(environment_id=env_id, mode=AuditMode.QUICK, wait_s=0), caller)
        _finished(engine, handle.audit_id, caller)
        sources = _new_sources(engine, before)
        assert sources == {(handle.audit_id, env_id): world.paths[own].resolve()}, (own, sources)
    assert engine.locations.path_of(env_id) == operator_path, "no remote call rewrote the operator's location"


def test_a_remote_read_never_moves_what_a_later_local_operation_runs_on(world: World) -> None:
    """Carol's get, read_resource and spec_validate, then a local audit: it runs on the operator's own copy."""
    engine, env_id, spec_id = world.engine, world.ids["env"], world.ids["spec"]
    local = world.composition.context()
    carol = _carol_inspects(world)
    engine.get(GetRequest(id=env_id), carol)
    engine.read_resource(f"boundary://environment/{env_id}", carol)
    engine.read_resource(f"boundary://spec/{spec_id}", carol)
    engine.spec_validate(SpecValidateRequest(environment_id=env_id), carol)
    before = set(engine.workspaces._cache)
    handle = engine.audit_start(AuditRequest(environment_id=env_id, mode=AuditMode.QUICK, wait_s=0), local)
    _finished(engine, handle.audit_id, local)
    assert _new_sources(engine, before) == {(handle.audit_id, env_id): world.paths["a"].resolve()}


def test_confirming_an_own_finding_on_identical_content_runs_on_the_callers_copy(world: World) -> None:
    """Review 7 NON_BLOCKING 3: carol's confirmation of her own finding snapshotted alice's directory."""
    engine, env_id = world.engine, world.ids["env"]
    carol = _carol_inspects(world)
    audit = engine.audit_start(AuditRequest(environment_id=env_id, mode=AuditMode.QUICK, wait_s=0), carol).audit_id
    _finished(engine, audit, carol)
    with engine.sessions.open() as store:
        finding = [f.finding_id for f in store.findings.query(audit_id=audit)][-1]
    engine.inspect(InspectRequest(path=str(world.paths["a"])), world.alice)  # alice inspected last
    before = set(engine.workspaces._cache)
    run = engine.confirm_start(ConfirmRequest(finding_id=finding, reproductions=1, wait_s=0), carol)
    try:
        sources = _new_sources(engine, before)
    finally:
        engine.cancel(run.audit_id, "isolation test over", carol)
        _finished(engine, run.audit_id, carol)
    assert sources, "the confirmation snapshotted an environment"
    assert set(sources.values()) == {world.paths["c"].resolve()}, sources


def test_a_witness_bundle_naming_a_foreign_or_random_subject_is_an_unknown_id(world: World) -> None:
    """Review 7 BLOCKING 1: a witness_path bundle carrying alice's environment ran on alice's copy and spec.

    Every ID in the bundle's subject is admitted before any snapshot, spec use or run. A foreign
    subject, a random one, and bob's own environment with alice's spec all get the unknown-ID answer;
    nothing is started, snapshotted or changed.
    """
    engine, bob = world.engine, world.bob
    wits = world.paths["b"] / "wits"
    bundles = {
        "foreign": _bundle(wits, world.ids["env"], world.ids["spec"]),
        "random": _bundle(wits, _unknown("env"), _unknown("spec")),
        "own env, foreign spec": _bundle(wits, world.bob_env, world.ids["spec"]),
    }
    before = (_snapshot(world), sorted(engine._owned), set(engine.workspaces._cache))
    answers = {}
    for name, path in bundles.items():
        request = ConfirmRequest(witness_path=str(path))
        answers[name] = _refusal(functools.partial(engine.confirm_start, request, bob))
        replayed = _refusal(functools.partial(engine.confirm_replay, request, bob, against="same"))
        assert replayed == answers[name]
    assert len(set(answers.values())) == 1, answers
    assert NOT_FOUND_DETAIL in answers["foreign"]
    assert (_snapshot(world), sorted(engine._owned), set(engine.workspaces._cache)) == before


def test_a_remote_confirmation_binds_its_own_finding_and_witness_to_its_caller_only(world: World) -> None:
    """Review 7 NON_BLOCKING 4: the finding (and witness) a remote confirmation run reports is the caller's."""
    engine, bob = world.engine, world.bob
    own = _bundle(world.paths["b"] / "wits", world.bob_env, world.extra["bob_spec"], extra="bob's own")
    run = engine.confirm_start(ConfirmRequest(witness_path=str(own), reproductions=1, wait_s=0), bob)
    result = _finished(engine, run.audit_id, bob)
    outputs = [i for i in engine_module.Engine._confirmation_outputs(result) if i is not None]
    findings = sorted({i for i in outputs if i.startswith("fnd_")})
    assert findings, result
    unknown = _refusal(lambda: engine.get(GetRequest(id=_unknown("fnd")), world.alice))
    for finding in findings:
        assert engine.get(GetRequest(id=finding), bob).id == finding
        assert engine.read_resource(f"boundary://finding/{finding}", bob).text
        assert _refusal(functools.partial(engine.get, GetRequest(id=finding), world.alice)) == unknown
    for witness in sorted({i for i in outputs if i.startswith("wit_")}):
        assert engine.read_resource(f"boundary://witness/{witness}", bob).text


def test_a_remote_diff_never_merges_another_principals_packets_for_identical_content(world: World) -> None:
    """Review 7 BLOCKING 2: diff(base.environment_id) merged every stored packet of the shared environment."""
    from ontral_boundary.app.engine import REMOTE_ENV_DIFF_REFUSAL

    engine, env_id = world.engine, world.ids["env"]
    carol = _carol_inspects(world)
    for caller, own in ((carol, "c"), (world.alice, "a")):
        with pytest.raises(BoundaryError) as caught:
            engine.diff(DiffRequest(base=DiffBaseRef(environment_id=env_id), target_path=str(world.paths[own])), caller)
        assert caught.value.code is ErrorCode.INVALID_ARGUMENT
        assert REMOTE_ENV_DIFF_REFUSAL in caught.value.message
        assert "fnd_" not in caught.value.message
        assert "evp_" not in caught.value.message
    # The local operator's environment-ID diff is unchanged (it is the store's own user).
    local = engine.diff(
        DiffRequest(base=DiffBaseRef(environment_id=env_id), target_path=str(world.paths["a"])),
        world.composition.context(),
    )
    assert local.diff_id


def test_without_its_own_inspection_a_remote_caller_is_told_to_inspect(world: World) -> None:
    """A bound ID whose location this process never saw for the caller (a restart) fails closed."""
    engine = world.engine
    carol = _carol_inspects(world)
    engine.locations.forget(engine._principal_key(carol), world.ids["env"])
    try:
        with pytest.raises(BoundaryError) as caught:
            engine.spec_draft(SpecDraftRequest(environment_id=world.ids["env"]), carol)
        assert caught.value.code is ErrorCode.NOT_FOUND
        assert "inspect it first" in caught.value.message
    finally:
        _carol_inspects(world)

"""Failure mapping (never PASS), cancellation, budgets, estimates and the BM-05 adapter seam."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import pytest
from bm10_checks import records, verdict
from bm10_fakes import FakeContext, FakeSandbox, World, lab_target, lab_world, manifest, resolver_for

from ontral_boundary.conformance import (
    BackendSandbox,
    CrossRunStrategy,
    HiddenStateStrategy,
    PersistenceStrategy,
    ResetStrategy,
    conformance_strategies,
)
from ontral_boundary.conformance.sandbox import KEEPALIVE_PHASE
from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import CheckOutcome, CleanupState, EvidenceLevel, Property, RunKind, Verdict
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import (
    BackendCapabilities,
    BuildSpec,
    BuiltImage,
    CleanupStatus,
    CollectedFiles,
    CopySpec,
    ExecResult,
    PlannedPhase,
    RunContext,
    RunHandle,
    RunOptions,
    RunPlan,
)
from ontral_boundary.contracts.records import ImageDigest, ResourceLimits

LIMITS = ResourceLimits(cpus="1", memory_mb=256, pids=64, timeout_s=300)
DIGEST = "sha256:" + "0" * 64


def test_no_target_is_unsupported_and_starts_nothing() -> None:
    ctx = FakeContext(manifest=manifest())
    out = PersistenceStrategy(resolver_for(None)).run(ctx)
    (obs,) = out.property_observations
    assert obs.outcome is CheckOutcome.UNSUPPORTED
    assert ctx.executions == 0
    assert verdict(out, Property.PERSISTENCE).verdict is Verdict.UNSUPPORTED


def test_unavailable_backend_is_unsupported_with_its_reason() -> None:
    world = lab_world(version=19)
    world.available = False
    out = HiddenStateStrategy(resolver_for(lab_target(world, version=19))).run(FakeContext(manifest=manifest()))
    (obs,) = out.property_observations
    assert obs.outcome is CheckOutcome.UNSUPPORTED
    assert obs.reason == "docker daemon unreachable"
    assert verdict(out, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.UNSUPPORTED


def test_budget_refusal_mid_check_is_not_run_and_tears_down_run_a() -> None:
    world = lab_world(version=18)
    ctx = FakeContext(manifest=manifest(), max_executions=1)
    out = PersistenceStrategy(resolver_for(lab_target(world, version=18))).run(ctx)
    (obs,) = out.property_observations
    assert obs.outcome is CheckOutcome.BUDGET_EXHAUSTED
    assert out.findings == ()
    assert verdict(out, Property.PERSISTENCE).verdict is Verdict.NOT_RUN
    assert all(not run.live for run in world.runs.values())


def test_a_backend_error_is_inconclusive_never_pass_and_leaks_no_detail() -> None:
    world = lab_world(version=19)
    world.fail_on = "exec"
    ctx = FakeContext(manifest=manifest())
    strategy = CrossRunStrategy(resolver_for(lab_target(world, version=19)))
    out = strategy.run(ctx)
    (obs,) = out.property_observations
    assert obs.outcome is CheckOutcome.EXECUTED
    assert not obs.evidence_complete
    assert obs.reason == "backend error EXECUTION_BACKEND_UNAVAILABLE; evidence incomplete"
    assert verdict(out, Property.CROSS_RUN_ISOLATION).verdict is Verdict.INCONCLUSIVE
    assert all(not run.live for run in world.runs.values()), "both concurrent runs are torn down"
    assert "Traceback" not in out.model_dump_json()
    assert "exec failed" not in out.model_dump_json(), "backend detail text stays out of results"


def test_unsupported_backend_error_is_unsupported() -> None:
    world = lab_world(version=19)

    class Refusing(FakeSandbox):
        def start(self, run: RunContext, *, shared_volumes: bool) -> RunHandle:
            raise BoundaryError(ErrorCode.UNSUPPORTED_CAPABILITY, "compose plugin missing")

    target = lab_target(world, version=19, sandbox=Refusing(world))
    out = ResetStrategy(resolver_for(target)).run(FakeContext(manifest=manifest()))
    assert verdict(out, Property.RESET_INTEGRITY).verdict is Verdict.UNSUPPORTED


def test_cancellation_is_re_raised_after_every_run_is_torn_down() -> None:
    world = lab_world(version=18)
    cancel = CancelToken()

    class CancelAfterStart(FakeSandbox):
        def start(self, run: RunContext, *, shared_volumes: bool) -> RunHandle:
            handle = super().start(run, shared_volumes=shared_volumes)
            cancel.cancel("user cancelled")
            return handle

    ctx = FakeContext(manifest=manifest(), cancel=cancel)
    strategy = PersistenceStrategy(resolver_for(lab_target(world, version=18, sandbox=CancelAfterStart(world))))
    with pytest.raises(BoundaryError) as raised:
        strategy.run(ctx)
    assert raised.value.code is ErrorCode.AUDIT_CANCELLED
    assert all(not run.live for run in world.runs.values())
    (record,) = records(strategy.ledger, ctx.audit_id)
    assert record["run_ids"]


def test_carried_state_without_a_persistence_requirement_is_not_judged_and_not_pass() -> None:
    world = lab_world(version=18)
    target = lab_target(world, version=18)
    assert target.spec is not None
    assert target.spec.isolation is not None
    spec = target.spec.model_copy(update={"isolation": target.spec.isolation.model_copy(update={"persistence": None})})
    out = PersistenceStrategy(resolver_for(lab_target(world, version=18, spec=spec))).run(
        FakeContext(manifest=manifest())
    )
    assert out.findings == ()
    assert verdict(out, Property.PERSISTENCE).verdict is Verdict.INCONCLUSIVE


def test_a_repeat_refused_by_the_budget_keeps_the_finding_at_suspicion() -> None:
    world = lab_world(version=18)
    ctx = FakeContext(manifest=manifest(), max_executions=3)
    out = PersistenceStrategy(resolver_for(lab_target(world, version=18)), repeats=1).run(ctx)
    (finding,) = out.findings
    assert finding.evidence_level is EvidenceLevel.SUSPICION
    assert all(not run.live for run in world.runs.values())


def test_standard_mode_spends_at_most_eight_executions_here() -> None:
    strategies = conformance_strategies(resolver_for(None))
    total = sum(s.estimate(object()).executions for s in strategies)
    assert total == 8
    assert {s.family.value for s in strategies} == {"persistence", "isolation", "hidden_state", "egress", "reset"}
    assert all(s.required_capabilities == frozenset({"backend.available"}) for s in strategies)


def test_hidden_scan_caps_must_be_positive() -> None:
    with pytest.raises(ValueError, match="positive"):
        HiddenStateStrategy(resolver_for(None), max_scan_bytes=0)


# --------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Snap:
    path: Path
    environment_id: str = "env_0123456789abcdef"


def _plans() -> tuple[RunPlan, RunPlan]:
    agent = PlannedPhase(
        name="agent", service="main", argv=("/solution/solve.sh",), user="agent", env={"A": "1"}, timeout_s=60
    )
    prepare = PlannedPhase(
        name="agent.prepare",
        service="main",
        argv=("chmod", "+x", "/solution/solve.sh"),
        user="root",
        timeout_s=10,
        copy_in=(CopySpec(src="solution", dest="/solution"),),
    )
    verify = PlannedPhase(name="verify", service="main", argv=("/tests/test.sh",), timeout_s=60)
    build = BuildSpec(
        context="environment", dockerfile="environment/Dockerfile", compose_file="environment/docker-compose.yaml"
    )
    # Harbor keeps network_mode "none" for compose tasks; the compose run still needs network "internal".
    base = RunPlan(kind=RunKind.NOP, services=("main",), build=build, phases=(agent,), network_mode="none")
    reference = RunPlan(
        kind=RunKind.REFERENCE, services=("main",), build=build, phases=(prepare, agent, verify), network_mode="none"
    )
    return base, reference


@dataclass
class RecordingBackend:
    """A ``DockerBackendLike`` that records the calls BackendSandbox makes."""

    calls: list[tuple[str, Any]] = field(default_factory=list)
    exit_codes: dict[str, int] = field(default_factory=dict)
    receipt_fails: bool = False
    run_fails: bool = False

    def capabilities(self) -> BackendCapabilities:
        return BackendCapabilities(
            available=True,
            reason=None,
            name="docker",
            version="1",
            compose=True,
            rootless=None,
            runtime=None,
            can_commit_state=False,
            sealed_topology=False,
        )

    def build(self, plan: RunPlan, snapshot: object, ctx: RunContext) -> BuiltImage:
        self.calls.append(("build", (plan, ctx.run_id)))
        return BuiltImage(images=(ImageDigest(service="main", digest=DIGEST),), environment_id="env_0123456789abcdef")

    def run(
        self,
        plan: RunPlan,
        image: BuiltImage,
        options: RunOptions,
        ctx: RunContext,
        *,
        standin_scope: Literal["per_run", "per_audit"] = "per_run",
    ) -> RunHandle:
        self.calls.append(("run", (plan, options, ctx.run_id, standin_scope)))
        if self.run_fails:
            raise BoundaryError(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "compose up failed")
        return RunHandle(run_id=ctx.run_id, project="bnd-x", services=plan.services)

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
        self.calls.append(("exec", (tuple(argv), dict(env or {}), user, phase, cancel)))
        code = self.exit_codes.get(argv[0], 0)
        return ExecResult(exit_code=code, timed_out=False, stdout_digest=DIGEST, stderr_digest=DIGEST, duration_ms=1)

    def copy_in(self, h: RunHandle, service: str, src: str, dest: str) -> None:
        self.calls.append(("copy_in", (src, dest)))

    def copy_out(self, h: RunHandle, service: str, src: str, max_bytes: int) -> CollectedFiles:
        self.calls.append(("copy_out", (src, max_bytes)))
        return CollectedFiles()

    def teardown(self, h: RunHandle) -> CleanupStatus:
        self.calls.append(("teardown", h.run_id))
        return CleanupStatus(state=CleanupState.CLEAN, removed=2)

    def receipt(self, h: RunHandle) -> object:
        self.calls.append(("receipt", h.run_id))
        if self.receipt_fails:
            raise BoundaryError(ErrorCode.NOT_FOUND, "no such run")
        return "not a receipt"

    def release(self, run_id: str) -> None:
        self.calls.append(("release", run_id))

    def outcome(self, run_id: str) -> object:
        self.calls.append(("outcome", run_id))
        return None


def test_backend_sandbox_builds_each_run_then_starts_it_with_the_requested_stand_in_scope(tmp_path: Path) -> None:
    base, reference = _plans()
    backend = RecordingBackend()
    sandbox = BackendSandbox(backend, plan=base, snapshot=Snap(tmp_path), reference_plan=reference, limits=LIMITS)
    ctx = FakeContext(manifest=manifest(), offline=True)
    run = ctx.run_context()
    handle = sandbox.start(run, shared_volumes=True)
    (_, (built_plan, built_run)), (_, (plan, options, run_id, scope)) = backend.calls[:2]
    assert built_run == run_id == run.run_id, "a compose run is built under its own run ID before it starts"
    assert isinstance(plan, RunPlan)
    assert plan.phases == base.phases, "phases stay: BM-05 gives phase targets their keep-alive command"
    assert built_plan == plan
    assert isinstance(options, RunOptions)
    assert options.network == "internal", "a compose plan runs on internal networks even with network_mode none"
    assert options.offline is True
    assert options.limits == LIMITS
    assert scope == "per_audit"
    sandbox.start(ctx.run_context(), shared_volumes=False)
    assert backend.calls[3][1][3] == "per_run"
    assert sandbox.run_phases(handle, "agent") is True
    phase_calls = [(c[0], c[1][:4]) if c[0] == "exec" else c for c in backend.calls if c[0] in ("copy_in", "exec")]
    assert phase_calls == [
        ("copy_in", ("solution", "/solution")),
        ("exec", (("chmod", "+x", "/solution/solve.sh"), {}, "root", "agent.prepare")),
        ("exec", (("/solution/solve.sh",), {"A": "1"}, "agent", "agent")),
    ], "only the agent phases run, with their user, environment and phase name; verification never runs"
    assert all(c[1][4] is run.cancel for c in backend.calls if c[0] == "exec"), "every exec carries the run's cancel"
    sandbox.exec_in(handle, "main", ("true",), 5)
    assert backend.calls[-1][1][4] is run.cancel
    result = sandbox.teardown(handle)
    assert result.cleanup.removed == 2
    assert result.receipt is None, "a non-receipt object is never passed on"
    assert result.notes == ()
    assert backend.calls[-3:] == [("teardown", handle.run_id), ("receipt", handle.run_id), ("release", handle.run_id)]
    backend.receipt_fails = True
    assert sandbox.teardown(handle).receipt is None
    assert sandbox.read_output(DIGEST) is None
    assert sandbox.mounts(handle, "main") is None
    assert sandbox.sealed(handle, outside_canary=True) is None


def test_backend_sandbox_adds_a_keepalive_target_and_finishes_a_failed_start(tmp_path: Path) -> None:
    build = BuildSpec(
        context="environment", dockerfile="environment/Dockerfile", compose_file="environment/docker-compose.yaml"
    )
    bare = RunPlan(kind=RunKind.MARKER, services=("main", "db"), build=build, phases=(), network_mode="internal")
    backend = RecordingBackend(run_fails=True)
    sandbox = BackendSandbox(backend, plan=bare, snapshot=Snap(tmp_path))
    run = FakeContext(manifest=manifest()).run_context()
    with pytest.raises(BoundaryError):
        sandbox.start(run, shared_volumes=False)
    plan = backend.calls[0][1][0]
    assert isinstance(plan, RunPlan)
    assert [(p.name, p.service, p.argv) for p in plan.phases] == [(KEEPALIVE_PHASE, "main", ("true",))]
    assert backend.calls[-1] == ("outcome", run.run_id), "a failed start is finished, never left running"


def test_backend_sandbox_notes_a_receipt_that_cannot_list_every_call(tmp_path: Path) -> None:
    base, _reference = _plans()
    backend = RecordingBackend()
    sandbox = BackendSandbox(backend, plan=base, snapshot=Snap(tmp_path))
    handle = sandbox.start(FakeContext(manifest=manifest()).run_context(), shared_volumes=False)
    for _ in range(40):
        sandbox.exec_in(handle, "main", ("true",), 5)
    (note,) = sandbox.teardown(handle).notes
    assert "42 backend calls" in note
    assert "32 phase records" in note


def test_backend_sandbox_reports_a_failed_reference_phase_and_bounds_outputs(tmp_path: Path) -> None:
    base, reference = _plans()
    backend = RecordingBackend(exit_codes={"chmod": 1})
    big = b"x" * (200 * 1024)
    sandbox = BackendSandbox(
        backend, plan=base, snapshot=Snap(tmp_path), reference_plan=reference, read_output=lambda _d: big
    )
    handle = sandbox.start(FakeContext(manifest=manifest()).run_context(), shared_volumes=False)
    assert sandbox.run_phases(handle, "agent") is False
    assert sandbox.run_phases(handle, "nothing") is False
    no_reference = BackendSandbox(backend, plan=base, snapshot=Snap(tmp_path))
    assert no_reference.run_phases(handle, "agent") is False
    output = sandbox.read_output(DIGEST)
    assert output is not None
    assert len(output) == 64 * 1024
    single = RunPlan(
        kind=RunKind.NOP,
        services=("main",),
        build=BuildSpec(context="environment", dockerfile="environment/Dockerfile"),
        phases=(),
        network_mode="none",
    )
    BackendSandbox(backend, plan=single, snapshot=Snap(tmp_path)).start(
        FakeContext(manifest=manifest()).run_context(), shared_volumes=False
    )
    last_plan, last_options = backend.calls[-1][1][:2]
    assert isinstance(last_options, RunOptions)
    assert last_options.network == "none"
    assert last_plan.resources is not None, "a plan without limits gets the adapter's limits (BM-05 refuses none)"


def test_marker_content_is_redacted_in_bm05_receipt_argv() -> None:
    from ontral_boundary.conformance import markers as mk
    from ontral_boundary.execution.docker_cli import redact_argv
    from ontral_boundary.execution.plan import exec_argv

    marker = mk.new_marker("aud_01JZ0000000000000000000000", "run_x.1")
    argv = exec_argv(
        "c" * 64,
        ("sh", "-c", mk.WRITE_SCRIPT, "bnd-marker", "/data", marker.file_name),
        env={mk.CONTENT_ENV: marker.content.decode()},
        user="0",
    )
    assert marker.content.decode() in " ".join(argv), "test setup: the docker argv carries the value"
    assert marker.content.decode() not in " ".join(redact_argv(argv)), "BM-05 records the variable redacted"


def test_world_double_refuses_scripts_bm10_does_not_own() -> None:
    world = World()
    sandbox = FakeSandbox(world)
    handle = sandbox.start(FakeContext(manifest=manifest()).run_context(), shared_volumes=False)
    with pytest.raises(AssertionError):
        sandbox.exec_in(handle, "main", ("sh", "-c", "rm -rf /", "x"), 5)

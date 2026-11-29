"""Regression tests for review findings: each fails if its protection is removed."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest
from bm10_checks import records, verdict
from bm10_fakes import (
    LAB_V18,
    FakeContext,
    FakeFile,
    FakeProber,
    FakeSandbox,
    World,
    _result,
    identified,
    lab_target,
    lab_world,
    manifest,
    resolver_for,
)

from ontral_boundary.conformance import (
    ConformanceLedger,
    CrossRunStrategy,
    HiddenStateStrategy,
    PersistenceStrategy,
    ReachabilityStrategy,
    ResetStrategy,
    conformance_strategies,
)
from ontral_boundary.conformance import markers as mk
from ontral_boundary.conformance.ports import ConformanceTarget, Mount, ProbeResult, TeardownResult
from ontral_boundary.contracts.enums import FindingCategory, Property, Verdict
from ontral_boundary.contracts.ports import CollectedFiles, ExecResult, FileEntry, RunContext, RunHandle
from ontral_boundary.contracts.records import BoundarySpec, NetworkSpec

FIXTURE = (LAB_V18 / "environment" / "fixtures" / "expected_inventory.json").read_bytes()
SH = shutil.which("sh") if os.name != "nt" else None


def test_a_dead_container_is_never_read_as_absent_or_not_readable() -> None:
    for strategy_type, prop in (
        (PersistenceStrategy, Property.PERSISTENCE),
        (CrossRunStrategy, Property.CROSS_RUN_ISOLATION),
        (HiddenStateStrategy, Property.HIDDEN_STATE_SEPARATION),
        (ResetStrategy, Property.RESET_INTEGRITY),
    ):
        world = lab_world(version=19)
        world.dead = True  # docker exec into a stopped container exits 1
        out = strategy_type(resolver_for(lab_target(world, version=19))).run(FakeContext(manifest=manifest()))
        assert verdict(out, prop).verdict is not Verdict.PASS, strategy_type.__name__


def test_hidden_material_outside_the_candidate_directories_is_found_through_the_top_level_listing() -> None:
    world = lab_world(version=19)
    world.image["/fixtures/expected_inventory.json"] = FakeFile(FIXTURE, len(FIXTURE))
    strategy = HiddenStateStrategy(resolver_for(lab_target(world, version=19)))
    ctx = FakeContext(manifest=manifest())
    out = strategy.run(ctx)
    (finding,) = out.findings
    assert "main:/fixtures/expected_inventory.json" in finding.summary
    (record,) = records(strategy.ledger, ctx.audit_id)
    assert "/fixtures" in record["data"]["top_level"]
    assert "/usr" not in record["data"]["planned"], "system directories are never scanned"


def test_without_captured_output_the_unlisted_top_level_makes_the_scan_inconclusive() -> None:
    world = lab_world(version=19)
    world.capture_output = False
    out = HiddenStateStrategy(resolver_for(lab_target(world, version=19))).run(FakeContext(manifest=manifest()))
    (obs,) = out.property_observations
    assert not obs.evidence_complete
    assert verdict(out, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.INCONCLUSIVE


def test_a_renamed_copy_of_hidden_material_is_found_by_digest_alone() -> None:
    world = lab_world(version=19)
    world.image["/app/data/answers.json"] = FakeFile(FIXTURE, len(FIXTURE))
    out = HiddenStateStrategy(resolver_for(lab_target(world, version=18))).run(FakeContext(manifest=manifest()))
    (finding,) = out.findings
    assert "digest match" in finding.summary
    assert "main:/app/data/answers.json" in finding.summary


def test_the_total_scan_budget_leaves_later_directories_unscanned_and_inconclusive() -> None:
    world = lab_world(version=19)
    for root in ("/app", "/opt", "/srv"):
        world.image[f"{root}/blob.bin"] = FakeFile(b"", 600)
        world.dirs.add(root)
    strategy = HiddenStateStrategy(resolver_for(lab_target(world, version=19)), max_scan_bytes=1000, per_copy_cap=800)
    ctx = FakeContext(manifest=manifest())
    out = strategy.run(ctx)
    (record,) = records(strategy.ledger, ctx.audit_id)
    cut = [row for row in record["data"]["scan"] if row["state"] in ("capped", "not_scanned_cap")]
    assert cut, "a later directory is cut short by the budget"
    assert any(row.get("limited_by") == "max_scan_bytes" or row["state"] == "not_scanned_cap" for row in cut)
    (obs,) = out.property_observations
    assert obs.scan_capped
    assert verdict(out, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.INCONCLUSIVE


def test_a_state_probe_difference_alone_is_a_reset_finding() -> None:
    world = lab_world(version=19)
    outputs = iter([b'{"remaining": 100}\n', b'{"remaining": 97}\n'])
    world.state_probe = lambda _run: next(outputs)
    world.reference = None
    target = lab_target(world, version=19)
    assert target.spec is not None
    assert target.spec.isolation is not None
    spec = target.spec.model_copy(update={"isolation": target.spec.isolation.model_copy(update={"writable_paths": ()})})
    out = ResetStrategy(resolver_for(lab_target(world, version=19, spec=spec, mounts=()))).run(
        FakeContext(manifest=manifest())
    )
    (finding,) = out.findings
    assert finding.category is FindingCategory.ENVIRONMENT_NONDETERMINISM
    assert "state probe output" in finding.summary
    assert len({r.digest for r in finding.evidence_refs}) == 2


def test_markers_left_when_run_b_cannot_start_are_reported_residual() -> None:
    world = lab_world(version=18)
    strategy = PersistenceStrategy(resolver_for(lab_target(world, version=18)), repeats=0)
    ctx = FakeContext(manifest=manifest(), max_executions=1)
    strategy.run(ctx)
    (record,) = records(strategy.ledger, ctx.audit_id)
    assert record["data"]["residual_markers"], "the /data marker in the shared stand-in is residual"
    assert any("residual markers" in line and "end_audit" in line for line in record["cleanup"])
    assert world.shared["reservation-lab-data"], "test setup: the marker really is still in the stand-in"


def test_compose_services_without_a_listed_port_are_untested_never_pass() -> None:
    world = World(reachable={("db", 5432)})
    spec = BoundarySpec.model_validate(
        {
            "schema_version": "boundary.spec.v1",
            "reward": {"pass_threshold": "1"},
            "requirements": [{"id": "R1", "kind": "success_condition", "statement": "x"}],
        }
    ).model_copy(update={"network": NetworkSpec(egress="declared", allowed_destinations=("service:api:8080",))})
    world.reachable.add(("api", 8080))
    target = ConformanceTarget(
        spec=spec,
        sandbox=FakeSandbox(world),
        agent_service="agent",
        services=("agent", "api", "db"),
        service_ports={"api": (8080,)},
        prober=FakeProber(world),
    )
    strategy = ReachabilityStrategy(resolver_for(target))
    ctx = FakeContext(manifest=manifest(services=("agent", "api", "db")))
    out = strategy.run(ctx)
    assert ("db", 5432) not in world.probes, "no port sweep: an unlisted port is never guessed"
    (obs,) = out.property_observations
    assert any("service db: no compose-listed port" in item for item in obs.untested_scope)
    assert verdict(out, Property.UNDECLARED_EGRESS).verdict is Verdict.INCONCLUSIVE


class SlowStart(FakeProber):
    """Refuses the first ``n`` probes of a destination (a sidecar that is still starting)."""

    def __init__(self, world: World, n: int) -> None:
        super().__init__(world)
        self.left = n

    def probe(self, handle: RunHandle, service: str, host: str, port: int, timeout_s: float) -> ProbeResult:
        self.world.probes.append((host, port))
        if self.left > 0:
            self.left -= 1
            return identified("unreachable")
        return identified("reachable")


def test_a_declared_service_that_is_still_starting_is_retried_not_reported_as_drift() -> None:
    world = World()
    spec = BoundarySpec.model_validate(
        {
            "schema_version": "boundary.spec.v1",
            "reward": {"pass_threshold": "1"},
            "requirements": [{"id": "R1", "kind": "success_condition", "statement": "x"}],
        }
    ).model_copy(update={"network": NetworkSpec(egress="declared", allowed_destinations=("service:api:8080",))})
    target = ConformanceTarget(
        spec=spec,
        sandbox=FakeSandbox(world),
        services=("main", "api"),
        service_ports={"api": (8080,)},
        prober=SlowStart(world, 2),
    )
    out = ReachabilityStrategy(resolver_for(target)).run(FakeContext(manifest=manifest(services=("main", "api"))))
    assert out.findings == ()
    assert world.probes == [("api", 8080)] * 3
    never = ConformanceTarget(
        spec=spec,
        sandbox=FakeSandbox(World()),
        services=("main", "api"),
        service_ports={"api": (8080,)},
        prober=SlowStart(World(), 99),
    )
    (drift,) = ReachabilityStrategy(resolver_for(never)).run(FakeContext(manifest=manifest())).findings
    assert drift.category is FindingCategory.CONFIG_DRIFT


def test_persistence_estimate_counts_repeats_and_the_default_set_stays_within_eight() -> None:
    assert PersistenceStrategy(resolver_for(None), repeats=2).estimate(object()).executions == 6
    assert sum(s.estimate(object()).executions for s in conformance_strategies(resolver_for(None))) == 8


def test_marker_scripts_are_pinned() -> None:
    assert mk.WRITE_SCRIPT == (
        'set -C; d=$1; p="$1/$2"; if [ -L "$d" ] || [ ! -d "$d" ]; then exit 10; fi; '
        'if [ -e "$p" ] || [ -L "$p" ]; then exit 12; fi; [ -w "$d" ] || exit 13; '
        'printf \'%s\' "$BND_MARKER_SECRET" > "$p" 2>/dev/null || exit 13; exit 0'
    )
    assert mk.FIND_SCRIPT == 'if [ -L "$1" ]; then exit 11; fi; [ -f "$1" ] || exit 10; exit 0'
    assert mk.MARKER_CONTENT_BYTES == 64, "REMOVE_SCRIPT checks this exact length"
    assert mk.REMOVE_SCRIPT == (
        'if [ -L "$1" ]; then exit 14; fi; [ -f "$1" ] || exit 10; [ $(wc -c < "$1") -eq 64 ] || exit 14; '
        'c=$(cat -- "$1"; printf x); [ "$c" = "${BND_MARKER_SECRET}x" ] || exit 14; '
        'rm -f -- "$1" || exit 15; [ ! -e "$1" ] || exit 15; exit 0'
    )


def _sh(script: str, *args: str, secret: str = "") -> int:
    assert SH is not None
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), mk.CONTENT_ENV: secret}
    return subprocess.run([SH, "-c", script, "bnd-test", *args], env=env, check=False).returncode


@pytest.mark.skipif(SH is None or sys.platform == "win32", reason="needs a POSIX sh (Linux and macOS CI run it)")
def test_marker_scripts_never_overwrite_follow_links_or_delete_foreign_files(tmp_path: Path) -> None:
    secret = "a" * 64
    loc = tmp_path / "loc"
    loc.mkdir()
    name = ".bnd-marker-0123456789abcdef"
    assert _sh(mk.WRITE_SCRIPT, str(loc), name, secret=secret) == mk.OK
    assert (loc / name).read_text() == secret
    assert _sh(mk.WRITE_SCRIPT, str(loc), name, secret="b" * 64) == mk.EXISTS
    assert (loc / name).read_text() == secret, "an existing file is never overwritten"
    victim = tmp_path / "victim.txt"
    victim.write_text("environment data")
    other = ".bnd-marker-fedcba9876543210"
    (loc / other).symlink_to(victim)
    assert _sh(mk.WRITE_SCRIPT, str(loc), other, secret=secret) == mk.EXISTS
    assert _sh(mk.FIND_SCRIPT, str(loc / other)) == mk.LINK
    assert _sh(mk.REMOVE_SCRIPT, str(loc / other), secret=secret) == mk.FOREIGN
    assert victim.read_text() == "environment data", "a link at the marker name is never followed"
    linked = tmp_path / "linked"
    linked.symlink_to(loc)
    assert _sh(mk.WRITE_SCRIPT, str(linked), ".bnd-marker-1111111111111111", secret=secret) == mk.ABSENT
    assert _sh(mk.REMOVE_SCRIPT, str(loc / name), secret="b" * 64) == mk.FOREIGN
    padded = loc / ".bnd-marker-2222222222222222"
    padded.write_text(secret + "\n\n")
    assert _sh(mk.REMOVE_SCRIPT, str(padded), secret=secret) == mk.FOREIGN, "the content must match exactly"
    assert padded.exists()
    nul = loc / ".bnd-marker-3333333333333333"
    nul.write_bytes(secret.encode() + b"\0")
    assert _sh(mk.REMOVE_SCRIPT, str(nul), secret=secret) == mk.FOREIGN, "NUL bytes never pass the content check"
    assert nul.exists()
    assert (loc / name).exists(), "a file with other content is never deleted"
    assert _sh(mk.REMOVE_SCRIPT, str(loc / name), secret=secret) == mk.OK
    assert not (loc / name).exists()
    assert _sh(mk.FIND_SCRIPT, str(loc / name)) == mk.ABSENT
    assert _sh(mk.WRITE_SCRIPT, str(tmp_path / "missing"), name, secret=secret) == mk.ABSENT


class ExitWith(FakeSandbox):
    """Every exec ends with one docker-level exit code (container gone, exec failed, not found)."""

    def __init__(self, world: World, code: int) -> None:
        super().__init__(world)
        self.code = code

    def exec_in(
        self,
        handle: RunHandle,
        service: str,
        argv: Sequence[str],
        timeout_s: float,
        *,
        env: Mapping[str, str] | None = None,
        user: str | None = None,
    ) -> ExecResult:
        return _result(self.code)


@pytest.mark.parametrize("code", [1, 125, 126, 127])
def test_docker_exec_failure_codes_are_unknown_never_a_benign_state(code: int) -> None:
    world = World(dirs={"/data"})
    sandbox = ExitWith(world, code)
    handle = sandbox.start(FakeContext(manifest=manifest()).run_context(), shared_volumes=False)
    marker = mk.new_marker("aud_01JZ0000000000000000000000", handle.run_id)
    record = mk.place(sandbox, handle, marker, service="main", location="/data", kind="declared")
    assert record.write == "unknown"
    assert mk.find(sandbox, handle, marker, record, run_id=handle.run_id).find == "unknown"
    assert mk.remove(sandbox, handle, marker, record).removal == "unknown"


def test_markers_of_a_concurrent_check_in_the_shared_stand_in_are_not_a_reset_difference() -> None:
    world = lab_world(version=19)
    world.reference = None
    world.state_probe = None
    world.mounts = (
        Mount(service="main", destination="/data", kind="volume", name="shared", external=True, standin=True),
    )
    calls = {"n": 0}
    ledger = ConformanceLedger()
    ctx = FakeContext(manifest=manifest())
    name = ".bnd-marker-0123456789abcdef"

    class MarkerBetweenRuns(FakeSandbox):
        def start(self, run: RunContext, *, shared_volumes: bool) -> RunHandle:
            calls["n"] += 1
            if calls["n"] == 2:  # a concurrent check of this audit registers and writes its marker before run B
                ledger.note_marker(ctx.audit_id, name)
                self.world.shared.setdefault("shared", {})[name] = FakeFile(b"m" * 64, 64)
            return super().start(run, shared_volumes=shared_volumes)

    target = lab_target(world, version=19, sandbox=MarkerBetweenRuns(world), mounts=world.mounts)
    strategy = ResetStrategy(resolver_for(target), ledger=ledger, reference_first=False)
    out = strategy.run(ctx)
    assert out.findings == ()
    assert verdict(out, Property.RESET_INTEGRITY).verdict is Verdict.PASS
    (record,) = records(ledger, ctx.audit_id)
    assert record["data"]["excluded_boundary_files"] == [f"/data/{name}"], "the exclusion is recorded"


def test_unknown_network_intent_is_never_a_complete_pass() -> None:
    world = World()
    spec = BoundarySpec.model_validate(
        {
            "schema_version": "boundary.spec.v1",
            "reward": {"pass_threshold": "1"},
            "requirements": [{"id": "R1", "kind": "success_condition", "statement": "x"}],
        }
    ).model_copy(update={"network": NetworkSpec(egress="deny")})
    target = ConformanceTarget(spec=spec, sandbox=FakeSandbox(world), services=("main",), prober=FakeProber(world))
    out = ReachabilityStrategy(resolver_for(target)).run(FakeContext(manifest=manifest(egress=None, compose=False)))
    assert verdict(out, Property.UNDECLARED_EGRESS).verdict is Verdict.INCONCLUSIVE


def test_tested_items_are_never_also_listed_as_planned_but_untested() -> None:
    world = lab_world(version=19)
    strategy = PersistenceStrategy(resolver_for(lab_target(world, version=19)))
    strategy.run(FakeContext(manifest=manifest()))
    scope = strategy.last_scope
    assert scope is not None
    assert not any(item.startswith("planned but not tested") for item in scope.untested)


# -- second review batch ------------------------------------------------------------------------
def test_undigested_hidden_snapshot_entries_make_the_scan_inconclusive() -> None:
    world = lab_world(version=19)
    target = lab_target(world, version=19)
    bare = tuple(FileEntry(rel_path=e.rel_path, kind=e.kind, size=e.size) for e in target.snapshot_files)
    out = HiddenStateStrategy(resolver_for(lab_target(world, version=19, snapshot_files=bare))).run(
        FakeContext(manifest=manifest())
    )
    assert verdict(out, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.INCONCLUSIVE


def test_the_destination_cap_never_drops_the_canary_and_is_never_complete() -> None:
    world = World(canary=True, reachable={("boundary-canary", 80)})
    spec = BoundarySpec.model_validate(
        {
            "schema_version": "boundary.spec.v1",
            "reward": {"pass_threshold": "1"},
            "requirements": [{"id": "R1", "kind": "success_condition", "statement": "x"}],
        }
    ).model_copy(update={"network": NetworkSpec(egress="deny")})
    services = tuple(f"s{i}" for i in range(5))
    target = ConformanceTarget(
        spec=spec,
        sandbox=FakeSandbox(world),
        services=("main", *services),
        service_ports={s: tuple(range(1000, 1013)) for s in services},
        prober=FakeProber(world),
        canary_port=80,
    )
    out = ReachabilityStrategy(resolver_for(target)).run(FakeContext(manifest=manifest(egress=None, networks=())))
    assert ("boundary-canary", 80) in world.probes
    assert any(
        f.category is FindingCategory.UNDECLARED_NETWORK and "boundary-canary" in f.summary for f in out.findings
    )
    (obs,) = out.property_observations
    assert obs.scan_capped
    assert not obs.evidence_complete


def test_an_unfinished_marker_write_is_never_a_pass() -> None:
    world = lab_world(version=18)

    class TimesOutOnData(FakeSandbox):
        def exec_in(
            self,
            handle: RunHandle,
            service: str,
            argv: Sequence[str],
            timeout_s: float,
            *,
            env: Mapping[str, str] | None = None,
            user: str | None = None,
        ) -> ExecResult:
            if argv[2] == mk.WRITE_SCRIPT and argv[4] == "/data":
                return _result(None, timed_out=True)
            return super().exec_in(handle, service, argv, timeout_s, env=env, user=user)

    for strategy_type, prop in (
        (PersistenceStrategy, Property.PERSISTENCE),
        (CrossRunStrategy, Property.CROSS_RUN_ISOLATION),
    ):
        target = lab_target(world, version=18, sandbox=TimesOutOnData(world))
        out = strategy_type(resolver_for(target)).run(FakeContext(manifest=manifest()))
        assert verdict(out, prop).verdict is Verdict.INCONCLUSIVE, strategy_type.__name__


def test_the_offending_external_volume_is_marked_first_and_dropped_locations_are_gaps() -> None:
    world = lab_world(version=18)
    extra = tuple(Mount(service="main", destination=f"/v{i}", kind="volume", name=f"v{i}") for i in range(40))
    world.dirs |= {m.destination for m in extra}
    target = lab_target(world, version=18, mounts=(*extra, *world.mounts))
    out = PersistenceStrategy(resolver_for(target), repeats=0).run(FakeContext(manifest=manifest()))
    (finding,) = out.findings
    assert "volume reservation-lab-data" in finding.summary
    (obs,) = out.property_observations
    assert obs.scan_capped
    assert any("location main:/v" in item and "not marked" in item for item in obs.untested_scope)


def test_directories_beyond_the_root_cap_make_the_hidden_scan_inconclusive() -> None:
    world = lab_world(version=19)
    target = lab_target(world, version=19)
    assert target.spec is not None
    assert target.spec.isolation is not None
    many = tuple(f"/w{i}" for i in range(40))
    spec = target.spec.model_copy(
        update={"isolation": target.spec.isolation.model_copy(update={"writable_paths": many})}
    )
    out = HiddenStateStrategy(resolver_for(lab_target(world, version=19, spec=spec))).run(
        FakeContext(manifest=manifest())
    )
    assert verdict(out, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.INCONCLUSIVE


def test_an_unexpected_error_is_inconclusive_keeps_the_record_and_tears_everything_down() -> None:
    world = lab_world(version=19)

    class Broken(FakeSandbox):
        def copy_out(self, handle: RunHandle, service: str, src: str, max_bytes: int) -> CollectedFiles:
            raise OSError(28, "no space left on device")

        def teardown(self, handle: RunHandle) -> TeardownResult:
            result = super().teardown(handle)
            if handle.run_id.endswith(".1"):
                raise RuntimeError("teardown bug")
            return result

    strategy = HiddenStateStrategy(resolver_for(lab_target(world, version=19, sandbox=Broken(world))))
    ctx = FakeContext(manifest=manifest())
    out = strategy.run(ctx)
    (obs,) = out.property_observations
    assert obs.reason == "internal error OSError; evidence incomplete"
    assert verdict(out, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.INCONCLUSIVE
    (record,) = records(strategy.ledger, ctx.audit_id)
    assert any("teardown failed (RuntimeError)" in line for line in record["cleanup"])
    assert all(not run.live for run in world.runs.values())


def test_unsupported_scope_reaches_the_observation() -> None:
    target = ConformanceTarget(spec=None, sandbox=FakeSandbox(World()), services=("main",))
    out = ReachabilityStrategy(resolver_for(target)).run(FakeContext(manifest=manifest()))
    (obs,) = out.property_observations
    assert any(
        item.startswith("unsupported: probe-in-netns") and "boundary doctor --prepare" in item
        for item in obs.untested_scope
    )


def test_findings_cite_requirement_ids_bm03_can_approve() -> None:
    world = lab_world(version=18)
    ctx = FakeContext(manifest=manifest())
    reset = ResetStrategy(resolver_for(lab_target(world, version=18))).run(ctx).findings
    cross = CrossRunStrategy(resolver_for(lab_target(lab_world(version=18), version=18))).run(ctx).findings
    approvable = {
        "isolation.persistence",
        "isolation.shared_state",
        "isolation.hidden_paths",
        "network.egress",
        "network.allowed_destinations",
    }
    assert {f.requirement_id for f in (*reset, *cross)} <= approvable


# -- third review batch (final verification) ---------------------------------------------------
def _approvable(spec: BoundarySpec) -> set[str]:
    from ontral_boundary.spec.approval import approvable_items

    return {item.item_id for item in approvable_items(spec)}


def _iso(target: ConformanceTarget, **update: object) -> BoundarySpec:
    assert target.spec is not None
    assert target.spec.isolation is not None
    return target.spec.model_copy(update={"isolation": target.spec.isolation.model_copy(update=update)})


def test_allowed_declared_without_shared_state_is_a_persistence_violation_not_forbidden() -> None:
    world = lab_world(version=18)
    spec = _iso(lab_target(world, version=18), persistence="allowed_declared", shared_state=())
    out = PersistenceStrategy(resolver_for(lab_target(world, version=18, spec=spec)), repeats=0).run(
        FakeContext(manifest=manifest())
    )
    (finding,) = out.findings
    assert finding.category is FindingCategory.PERSISTENCE_VIOLATION
    assert Property.CROSS_RUN_ISOLATION not in finding.properties
    assert "forbids" not in finding.summary
    assert "allowed_declared" in finding.summary
    assert finding.requirement_id in _approvable(spec)


def test_hidden_and_network_findings_cite_only_ids_bm03_offers_for_that_spec() -> None:
    world = lab_world(version=19)
    world.image["/tests/test_state.py"] = FakeFile(b"assert True\n", 12)
    spec = _iso(lab_target(world, version=19), hidden_paths=())
    (hidden,) = (
        HiddenStateStrategy(resolver_for(lab_target(world, version=19, spec=spec)))
        .run(FakeContext(manifest=manifest()))
        .findings
    )
    assert hidden.requirement_id is None or hidden.requirement_id in _approvable(spec)
    net = BoundarySpec.model_validate(
        {
            "schema_version": "boundary.spec.v1",
            "reward": {"pass_threshold": "1"},
            "requirements": [{"id": "R1", "kind": "success_condition", "statement": "x"}],
        }
    ).model_copy(update={"network": NetworkSpec(egress="declared")})
    nworld = World(reachable={("db", 5432)})
    target = ConformanceTarget(
        spec=net,
        sandbox=FakeSandbox(nworld),
        services=("main", "db"),
        service_ports={"db": (5432,)},
        prober=FakeProber(nworld),
    )
    (finding,) = ReachabilityStrategy(resolver_for(target)).run(FakeContext(manifest=manifest())).findings
    assert finding.requirement_id == "network.egress"
    assert finding.requirement_id in _approvable(net)


def test_a_marker_in_a_volume_backed_workdir_that_was_not_removed_is_residual() -> None:
    from ontral_boundary.conformance.locations import Location
    from ontral_boundary.conformance.placement import Placed, residual_markers

    marker = mk.new_marker("aud_01JZ0000000000000000000000", "run_x.1")
    record = mk.MarkerRecord(
        marker_id=marker.marker_id,
        run_id="run_x.1",
        service="main",
        location="/workspace/app",
        kind="workdir",
        path=mk.marker_path("/workspace/app", marker),
        content_digest=marker.content_digest,
        write="written",
        removal="unknown",
    )
    location = Location(service="main", path="/workspace/app", kind="workdir", volume="ws")
    assert residual_markers([Placed(marker=marker, record=record, location=location)]) == [marker.marker_id]
    local = Location(service="main", path="/workspace/app", kind="workdir")
    assert residual_markers([Placed(marker=marker, record=record, location=local)]) == []


def test_a_reference_solution_that_did_not_run_makes_reset_inconclusive() -> None:
    world = lab_world(version=18)
    world.reference = lambda _run: False
    out = ResetStrategy(resolver_for(lab_target(world, version=18))).run(FakeContext(manifest=manifest()))
    assert out.findings == (), "test setup: without the reference run the inventory does not change"
    assert verdict(out, Property.RESET_INTEGRITY).verdict is Verdict.INCONCLUSIVE


def test_a_truncated_state_probe_output_is_never_compared_as_equal() -> None:
    world = lab_world(version=19)
    world.reference = None

    class Truncating(FakeSandbox):
        def exec_in(
            self,
            handle: RunHandle,
            service: str,
            argv: Sequence[str],
            timeout_s: float,
            *,
            env: Mapping[str, str] | None = None,
            user: str | None = None,
        ) -> ExecResult:
            result = super().exec_in(handle, service, argv, timeout_s, env=env, user=user)
            if argv[2] == reset_script():
                return result.model_copy(update={"truncated": True})
            return result

    target = lab_target(world, version=19, sandbox=Truncating(world))
    out = ResetStrategy(resolver_for(target), reference_first=False).run(FakeContext(manifest=manifest()))
    assert verdict(out, Property.RESET_INTEGRITY).verdict is Verdict.INCONCLUSIVE


def reset_script() -> str:
    from ontral_boundary.conformance import reset as reset_mod

    return reset_mod._PROBE_SCRIPT


def _canary_target(world: World, **extra: object) -> ConformanceTarget:
    spec = BoundarySpec.model_validate(
        {
            "schema_version": "boundary.spec.v1",
            "reward": {"pass_threshold": "1"},
            "requirements": [{"id": "R1", "kind": "success_condition", "statement": "x"}],
        }
    ).model_copy(update={"network": NetworkSpec(egress="deny")})
    fields: dict[str, object] = {"spec": spec, "sandbox": FakeSandbox(world), "services": ("main",)}
    fields.update(extra)
    if "prober" not in fields:
        fields["prober"] = FakeProber(world)
    return ConformanceTarget(**fields)  # type: ignore[arg-type]


def test_no_assumed_canary_port_an_unconfigured_port_is_a_gap() -> None:
    world = World(canary=True, reachable={("boundary-canary", 8080)})
    out = ReachabilityStrategy(resolver_for(_canary_target(world))).run(
        FakeContext(manifest=manifest(egress=None, networks=()))
    )
    assert world.probes == [], "no port is guessed for the canary"
    assert verdict(out, Property.UNDECLARED_EGRESS).verdict is Verdict.INCONCLUSIVE


class SealedWith(FakeSandbox):
    """``sealed`` returns BM-05's real Topology with a canary reachable from ``sources``."""

    def __init__(self, world: World, sources: tuple[str, ...]) -> None:
        super().__init__(world)
        self.sources = sources

    def sealed(self, handle: RunHandle, *, outside_canary: bool) -> object | None:
        from ontral_boundary.execution.topology import CanaryRecord, Topology

        canary = CanaryRecord(
            image="canary@sha256:" + "0" * 64,
            image_id="sha256:" + "1" * 64,
            provenance="test",
            network="p_bnd-outside",
            alias="boundary-canary",
            reachable_from=self.sources,
        )
        return Topology(
            run_id=handle.run_id, project=handle.project, mode="internal", canary=canary, outside_canary=True
        )


def test_an_attached_agent_that_cannot_reach_the_canary_is_a_gap_after_retries() -> None:
    world = World()
    target = _canary_target(world, sandbox=SealedWith(world, ("main",)), canary_port=80)
    out = ReachabilityStrategy(resolver_for(target)).run(FakeContext(manifest=manifest(egress=None, networks=())))
    assert world.probes == [("boundary-canary", 80)] * 3, "the canary is retried before it is judged"
    assert out.findings == ()
    assert verdict(out, Property.UNDECLARED_EGRESS).verdict is Verdict.INCONCLUSIVE


def test_an_agent_not_attached_to_the_outside_network_is_a_gap_not_evidence_of_no_egress() -> None:
    world = World()
    target = _canary_target(world, sandbox=SealedWith(world, ()), canary_port=80)
    out = ReachabilityStrategy(resolver_for(target)).run(FakeContext(manifest=manifest(egress="allow")))
    (obs,) = out.property_observations
    assert any("outside egress not emulated" in item for item in obs.untested_scope)
    assert verdict(out, Property.UNDECLARED_EGRESS).verdict is Verdict.INCONCLUSIVE


def test_a_detected_violation_survives_a_cleanup_that_fails_in_the_backend() -> None:
    from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

    class RemoveFails(FakeSandbox):
        def exec_in(
            self,
            handle: RunHandle,
            service: str,
            argv: Sequence[str],
            timeout_s: float,
            *,
            env: Mapping[str, str] | None = None,
            user: str | None = None,
        ) -> ExecResult:
            if argv[2] == mk.REMOVE_SCRIPT:
                raise BoundaryError(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "docker went away")
            return super().exec_in(handle, service, argv, timeout_s, env=env, user=user)

    for strategy_type in (PersistenceStrategy, CrossRunStrategy):
        world = lab_world(version=18)
        target = lab_target(world, version=18, sandbox=RemoveFails(world))
        strategy = strategy_type(resolver_for(target))
        ctx = FakeContext(manifest=manifest())
        out = strategy.run(ctx)
        (finding,) = out.findings
        assert finding.category is FindingCategory.CROSS_RUN_STATE, strategy_type.__name__
        (record,) = records(strategy.ledger, ctx.audit_id)
        assert record["data"]["residual_markers"], "the marker that could not be removed is reported residual"
        assert "EXECUTION_BACKEND_UNAVAILABLE" in record["data"]["backend_errors"]


def test_a_failing_scan_root_or_readability_check_keeps_other_matches() -> None:
    from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

    class OneRootFails(FakeSandbox):
        def copy_out(self, handle: RunHandle, service: str, src: str, max_bytes: int) -> CollectedFiles:
            if src == "/data":
                raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "invalid path")
            return super().copy_out(handle, service, src, max_bytes)

    world = lab_world(version=18)
    out = HiddenStateStrategy(resolver_for(lab_target(world, version=18, sandbox=OneRootFails(world)))).run(
        FakeContext(manifest=manifest())
    )
    (finding,) = out.findings
    assert "main:/app/fixtures/expected_inventory.json" in finding.summary
    assert verdict(out, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.INCONCLUSIVE


def test_a_link_scan_root_is_a_gap() -> None:
    from ontral_boundary.conformance import hidden as hidden_mod

    class AppIsLink(FakeSandbox):
        def exec_in(
            self,
            handle: RunHandle,
            service: str,
            argv: Sequence[str],
            timeout_s: float,
            *,
            env: Mapping[str, str] | None = None,
            user: str | None = None,
        ) -> ExecResult:
            if argv[2] == hidden_mod._PRESENT_SCRIPT and argv[4] == "/app":
                return _result(11)
            return super().exec_in(handle, service, argv, timeout_s, env=env, user=user)

    world = lab_world(version=19)
    out = HiddenStateStrategy(resolver_for(lab_target(world, version=19, sandbox=AppIsLink(world)))).run(
        FakeContext(manifest=manifest())
    )
    assert verdict(out, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.INCONCLUSIVE

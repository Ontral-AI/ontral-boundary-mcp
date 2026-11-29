"""Maintenance pass 1 regressions: no skipped, sliced or capped item disappears without disclosure.

Every test here failed on 236bcd1 (proved on an exported copy, see docs/modules/BM-10.md).
"""

from __future__ import annotations

import re
from collections.abc import Mapping

import pytest
from bm10_checks import records, verdict
from bm10_fakes import (
    LAB_V18,
    FakeContext,
    FakeFile,
    FakeProber,
    FakeSandbox,
    World,
    lab_target,
    lab_world,
    manifest,
    resolver_for,
)

from ontral_boundary.conformance import ConformanceLedger, HiddenStateStrategy, ReachabilityStrategy, ResetStrategy
from ontral_boundary.conformance.hidden import NOT_SCANNED, SYSTEM_TOP_LEVEL
from ontral_boundary.conformance.locations import discover
from ontral_boundary.conformance.ports import ConformanceTarget, Mount, ProbeResult
from ontral_boundary.conformance.scope import CheckRecord, describe
from ontral_boundary.contracts.enums import CheckOutcome, FindingCategory, Property, Verdict
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import RunContext, RunHandle
from ontral_boundary.contracts.records import BoundarySpec

FIXTURE = (LAB_V18 / "environment" / "fixtures" / "expected_inventory.json").read_bytes()
SKIPPED_BEFORE_UNDISCLOSED = ("boot", "run", "lib32", "lib64", "libx32")


def _place(world: World, directory: str) -> None:
    world.image[f"{directory}/expected_inventory.json"] = FakeFile(FIXTURE, len(FIXTURE))
    world.dirs.add(directory)


# -- 1. system directories: one source of truth for skipped and disclosed -------------------------
@pytest.mark.parametrize("name", SKIPPED_BEFORE_UNDISCLOSED)
def test_a_skipped_system_directory_is_named_in_untested_scope(name: str) -> None:
    world = lab_world(version=19)
    _place(world, f"/{name}/tests")
    out = HiddenStateStrategy(resolver_for(lab_target(world, version=18))).run(FakeContext(manifest=manifest()))
    (obs,) = out.property_observations
    assert any(f"/{name} " in item and "not scanned" in item for item in obs.untested_scope), name
    rendered = verdict(out, Property.HIDDEN_STATE_SEPARATION)
    assert any(f"/{name} " in item for item in rendered.untested_scope), "BM-13 renders it from the property row"


def test_the_skipped_set_and_its_disclosure_are_the_same_set() -> None:
    disclosed = set(re.findall(r"/([a-z0-9]+)", NOT_SCANNED.split(";", 1)[0]))
    assert disclosed == set(SYSTEM_TOP_LEVEL)
    world = lab_world(version=19)
    for name in SYSTEM_TOP_LEVEL:
        world.dirs.add(f"/{name}")
    strategy = HiddenStateStrategy(resolver_for(lab_target(world, version=19)))
    ctx = FakeContext(manifest=manifest())
    strategy.run(ctx)
    (record,) = records(strategy.ledger, ctx.audit_id)
    planned = set(record["data"]["planned"])
    assert not planned & {f"/{name}" for name in SYSTEM_TOP_LEVEL}, "no system directory is scanned"
    named = {name for name in SYSTEM_TOP_LEVEL if any(f"system directory /{name} " in u for u in record["untested"])}
    assert named == set(SYSTEM_TOP_LEVEL), "every listed, skipped system directory is named"


# -- 2. declared paths and mounts past index 100 ---------------------------------------------------
def test_a_declared_writable_path_at_index_100_is_scanned() -> None:
    world = lab_world(version=19)
    _place(world, "/run/hid")
    base = lab_target(world, version=18)
    assert base.spec is not None
    assert base.spec.isolation is not None
    paths = (*base.spec.isolation.writable_paths, *(f"/data/w{i}" for i in range(100)), "/run/hid")
    assert paths.index("/run/hid") >= 100
    spec = base.spec.model_copy(update={"isolation": base.spec.isolation.model_copy(update={"writable_paths": paths})})
    out = HiddenStateStrategy(resolver_for(lab_target(world, version=18, spec=spec))).run(
        FakeContext(manifest=manifest())
    )
    (finding,) = out.findings
    assert "main:/run/hid/expected_inventory.json" in finding.summary


def test_an_agent_mount_past_index_100_is_scanned() -> None:
    world = lab_world(version=19)
    _place(world, "/run/m")
    mounts = (
        *(Mount(service="main", destination=f"/data/m{i}", kind="volume", name=f"m{i}") for i in range(101)),
        Mount(service="main", destination="/run/m", kind="volume", name="late"),
    )
    out = HiddenStateStrategy(resolver_for(lab_target(world, version=18, mounts=mounts))).run(
        FakeContext(manifest=manifest())
    )
    (finding,) = out.findings
    assert "main:/run/m/expected_inventory.json" in finding.summary


def test_mounts_past_the_declared_bound_are_a_gap() -> None:
    world = lab_world(version=19)
    mounts = tuple(Mount(service="main", destination=f"/data/m{i}", kind="volume", name=f"m{i}") for i in range(210))
    out = HiddenStateStrategy(resolver_for(lab_target(world, version=19, mounts=mounts))).run(
        FakeContext(manifest=manifest())
    )
    assert verdict(out, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.INCONCLUSIVE


# -- 3. oracle paths that cannot be used ----------------------------------------------------------
@pytest.mark.parametrize("path", ["/oracles/check.py", "../oracle/check.py"])
def test_an_unusable_oracle_path_is_a_gap(path: str) -> None:
    world = lab_world(version=19)
    base = lab_target(world, version=19)
    assert base.spec is not None
    first = base.spec.requirements[0]
    assert first.oracle is not None
    changed = first.model_copy(update={"oracle": first.oracle.model_copy(update={"path": path})})
    spec = base.spec.model_copy(update={"requirements": (changed, *base.spec.requirements[1:])})
    out = HiddenStateStrategy(resolver_for(lab_target(world, version=19, spec=spec))).run(
        FakeContext(manifest=manifest())
    )
    (obs,) = out.property_observations
    assert any("hidden path" in item and "oracle" in item for item in obs.untested_scope)
    assert verdict(out, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.INCONCLUSIVE


# -- same pattern elsewhere: bounded lists say what they left out ---------------------------------
def test_more_than_50_untested_items_end_with_a_disclosed_remainder() -> None:
    record = CheckRecord(check="hidden_state", property=Property.HIDDEN_STATE_SEPARATION)
    record.untested.extend(f"item {i}" for i in range(80))
    scope = describe(record)
    assert len(scope.untested) == 50
    assert scope.untested[-1].startswith("and ")
    assert "more item(s)" in scope.untested[-1]


def test_more_than_50_dropped_locations_end_with_a_disclosed_remainder() -> None:
    mounts = [Mount(service="main", destination=f"/v{i}", kind="volume", name=f"v{i}") for i in range(300)]
    plan = discover(agent_service="main", spec=None, mounts=mounts, mounts_source="static")
    assert len(plan.dropped) == 50
    assert plan.dropped[-1].startswith("and ")


# -- optional 4: an absent probe capability stays UNSUPPORTED --------------------------------------
class UnsupportedProber(FakeProber):
    def probe(self, handle: RunHandle, service: str, host: str, port: int, timeout_s: float) -> ProbeResult:
        if host == "cache":
            raise BoundaryError(ErrorCode.UNSUPPORTED_CAPABILITY, "probe image missing")
        return super().probe(handle, service, host, port, timeout_s)


def _net_target(
    world: World, services: tuple[str, ...], ports: Mapping[str, tuple[int, ...]], network: Mapping[str, object]
) -> ConformanceTarget:
    spec = BoundarySpec.model_validate(
        {
            "schema_version": "boundary.spec.v1",
            "reward": {"pass_threshold": "1"},
            "requirements": [{"id": "R1", "kind": "success_condition", "statement": "x"}],
            "network": network,
        }
    )
    return ConformanceTarget(
        spec=spec, sandbox=FakeSandbox(world), services=services, service_ports=ports, prober=UnsupportedProber(world)
    )


def test_a_prober_without_the_capability_is_unsupported_not_inconclusive() -> None:
    world = World()
    target = _net_target(world, ("main", "cache"), {"cache": (6379,)}, {"egress": "deny"})
    out = ReachabilityStrategy(resolver_for(target)).run(FakeContext(manifest=manifest()))
    (obs,) = out.property_observations
    assert obs.outcome is CheckOutcome.UNSUPPORTED
    assert verdict(out, Property.UNDECLARED_EGRESS).verdict is Verdict.UNSUPPORTED


def test_an_unsupported_destination_keeps_the_findings_of_the_others() -> None:
    world = World(reachable={("api", 8080), ("db", 5432)})
    ports = {"api": (8080,), "db": (5432,), "cache": (6379,)}
    network = {"egress": "declared", "allowed_destinations": ["service:api:8080"]}
    target = _net_target(world, ("main", "api", "db", "cache"), ports, network)
    out = ReachabilityStrategy(resolver_for(target)).run(FakeContext(manifest=manifest()))
    assert [f.category for f in out.findings] == [FindingCategory.UNDECLARED_NETWORK]
    (obs,) = out.property_observations
    assert obs.reason == "1 destination(s) unsupported"
    assert any(item.startswith("unsupported: cache:6379") for item in obs.untested_scope)


# -- optional 5: excluded Boundary files are disclosed in untested scope ---------------------------
def test_excluded_boundary_files_are_listed_in_untested_scope() -> None:
    world = lab_world(version=19)
    world.reference = None
    world.state_probe = None
    world.mounts = (
        Mount(service="main", destination="/data", kind="volume", name="shared", external=True, standin=True),
    )
    ledger = ConformanceLedger()
    ctx = FakeContext(manifest=manifest())
    name = ".bnd-marker-fedcba9876543210"
    starts = {"n": 0}

    class MarkerBeforeB(FakeSandbox):
        def start(self, run: RunContext, *, shared_volumes: bool) -> RunHandle:
            starts["n"] += 1
            if starts["n"] == 2:
                ledger.note_marker(ctx.audit_id, name)
                self.world.shared.setdefault("shared", {})[name] = FakeFile(b"m" * 64, 64)
            return super().start(run, shared_volumes=shared_volumes)

    target = lab_target(world, version=19, sandbox=MarkerBeforeB(world), mounts=world.mounts)
    out = ResetStrategy(resolver_for(target), ledger=ledger, reference_first=False).run(ctx)
    (obs,) = out.property_observations
    assert any("Boundary-owned file" in item and name in item for item in obs.untested_scope)

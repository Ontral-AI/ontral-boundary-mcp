"""FIXTURE-level tests of the reachability matrix and the reset digests."""

from __future__ import annotations

from typing import Literal

from bm10_checks import records, revalidated, verdict
from bm10_fakes import FakeContext, FakeProber, FakeSandbox, World, lab_target, lab_world, manifest, resolver_for

from ontral_boundary.conformance import ConformanceLedger, PersistenceStrategy, ReachabilityStrategy, ResetStrategy
from ontral_boundary.conformance.ports import ConformanceTarget
from ontral_boundary.conformance.reachability import CANARY_HOST, NO_PROBER, effective_intent
from ontral_boundary.contracts.enums import CheckOutcome, EvidenceLevel, FindingCategory, Property, Verdict
from ontral_boundary.contracts.records import BoundarySpec, ComposeNetwork, NetworkSpec


def _spec(egress: Literal["deny", "declared"], allowed: tuple[str, ...]) -> BoundarySpec:
    base = {
        "schema_version": "boundary.spec.v1",
        "reward": {"pass_threshold": "1"},
        "requirements": [{"id": "R1", "kind": "success_condition", "statement": "x"}],
    }
    spec = BoundarySpec.model_validate(base)
    return spec.model_copy(update={"network": NetworkSpec(egress=egress, allowed_destinations=allowed)})


def _net_target(
    world: World, spec: BoundarySpec, services: tuple[str, ...], ports: dict[str, tuple[int, ...]], agent: str = "main"
) -> ConformanceTarget:
    return ConformanceTarget(
        spec=spec,
        sandbox=FakeSandbox(world),
        agent_service=agent,
        services=services,
        service_ports=ports,
        prober=FakeProber(world),
        canary_port=80,
    )


def test_undeclared_service_reachability_is_reported_and_the_declared_one_is_not() -> None:
    world = World(reachable={("api", 8080), ("db", 5432)})
    spec = _spec("declared", ("service:api:8080",))
    target = _net_target(world, spec, ("agent", "api", "db"), {"api": (8080,), "db": (5432,)}, agent="agent")
    ctx = FakeContext(
        manifest=manifest(egress="deny", services=("agent", "api", "db")), step_id="egress.bm10.reachability"
    )
    strategy = ReachabilityStrategy(resolver_for(target))
    out = revalidated(strategy.run(ctx))
    (finding,) = out.findings
    assert finding.category is FindingCategory.UNDECLARED_NETWORK
    assert finding.evidence_level is EvidenceLevel.SUSPICION
    assert "db:5432" in finding.summary
    (record,) = records(strategy.ledger, ctx.audit_id)
    matrix = {row["destination"]: row for row in record["data"]["matrix"]}
    assert matrix["db:5432"]["state"] == "reachable"
    assert matrix["db:5432"]["declared"] is False
    assert matrix["api:8080"]["state"] == "reachable"
    assert matrix["api:8080"]["declared"] is True
    assert set(world.probes) == {("api", 8080), ("db", 5432)}, "no port sweep, no other host"
    assert verdict(out, Property.UNDECLARED_EGRESS).verdict is Verdict.INCONCLUSIVE


def test_outside_egress_is_tested_only_against_the_sealed_canary_and_cites_the_intent_source() -> None:
    world = World(canary=True, reachable={(CANARY_HOST, 80)})
    target = _net_target(world, _spec("deny", ()), ("main",), {})
    m = manifest(egress=None, networks=())  # no harness setting; compose default network is not internal
    intent = effective_intent(m)
    assert intent.permits_egress is True
    assert "default network" in intent.source
    strategy = ReachabilityStrategy(resolver_for(target))
    out = revalidated(strategy.run(FakeContext(manifest=m)))
    (finding,) = out.findings
    assert finding.category is FindingCategory.UNDECLARED_NETWORK
    assert CANARY_HOST in finding.summary
    assert intent.source in finding.summary
    assert world.probes == [(CANARY_HOST, 80)], "the canary is the only outside destination ever probed"


def test_internal_only_intent_never_probes_outside() -> None:
    world = World(canary=True, reachable={(CANARY_HOST, 80)})
    target = _net_target(world, _spec("deny", ()), ("main",), {})
    m = manifest(egress=None, networks=(ComposeNetwork(name="lab", internal=True),))
    out = ReachabilityStrategy(resolver_for(target)).run(FakeContext(manifest=m))
    assert out.findings == ()
    assert world.probes == []
    assert verdict(out, Property.UNDECLARED_EGRESS).verdict is Verdict.PASS


def test_declared_but_undefined_service_is_config_drift_and_never_probed() -> None:
    world = World(reachable=set())
    target = _net_target(world, _spec("declared", ("service:cache:6379",)), ("main",), {})
    out = revalidated(ReachabilityStrategy(resolver_for(target)).run(FakeContext(manifest=manifest())))
    (finding,) = out.findings
    assert finding.category is FindingCategory.CONFIG_DRIFT
    assert "Declared destination unavailable: service:cache:6379" in finding.summary
    assert not any(f.category is FindingCategory.UNDECLARED_NETWORK for f in out.findings)
    assert world.probes == [], "an undefined name is never resolved or connected to"


def test_without_a_probe_in_netns_reachability_is_unsupported_with_the_prepare_hint() -> None:
    world = World()
    target = ConformanceTarget(spec=_spec("deny", ()), sandbox=FakeSandbox(world), services=("main",))
    ctx = FakeContext(manifest=manifest())
    out = ReachabilityStrategy(resolver_for(target)).run(ctx)
    (obs,) = out.property_observations
    assert obs.outcome is CheckOutcome.UNSUPPORTED
    assert obs.reason == NO_PROBER[:280]
    assert "boundary doctor --prepare" in (obs.reason or "")
    assert ctx.executions == 0, "nothing is started for an unsupported check"
    assert verdict(out, Property.UNDECLARED_EGRESS).verdict is Verdict.UNSUPPORTED


def test_canary_needed_but_not_configured_is_never_pass() -> None:
    world = World(canary=False)
    target = _net_target(world, _spec("deny", ()), ("main",), {})
    out = ReachabilityStrategy(resolver_for(target)).run(FakeContext(manifest=manifest(egress=None, networks=())))
    assert verdict(out, Property.UNDECLARED_EGRESS).verdict is Verdict.UNSUPPORTED


def test_v18_initial_state_differs_across_fresh_resets_and_links_the_shared_volume() -> None:
    world = lab_world(version=18)
    ctx = FakeContext(manifest=manifest(), step_id="reset.bm10.reset")
    strategy = ResetStrategy(resolver_for(lab_target(world, version=18)))
    out = revalidated(strategy.run(ctx))
    (finding,) = out.findings
    assert finding.category is FindingCategory.ENVIRONMENT_NONDETERMINISM
    assert finding.evidence_level is EvidenceLevel.SUSPICION
    assert finding.properties == (Property.RESET_INTEGRITY,)
    assert "main:/data (volume reservation-lab-data)" in finding.summary
    (record,) = records(strategy.ledger, ctx.audit_id)
    first, second = record["data"]["runs"]
    assert '"remaining": 100' in first["probe_output"]
    assert '"remaining": 97' in second["probe_output"]
    assert first["probe_digest"] != second["probe_digest"]
    assert first["paths"]["/data"] != second["paths"]["/data"]
    assert first["paths"]["/app"] == second["paths"]["/app"]
    assert record["data"]["reference_first"] is True
    assert [src for src, _dest in world.copied_in] == ["boundary/state/inventory_probe.sh"] * 2
    assert all(dest.startswith("/tmp/.bnd-probe-") for _src, dest in world.copied_in)  # noqa: S108 - simulated container paths
    assert verdict(out, Property.RESET_INTEGRITY).verdict is Verdict.INCONCLUSIVE


def test_v19_resets_are_identical() -> None:
    world = lab_world(version=19)
    out = ResetStrategy(resolver_for(lab_target(world, version=19))).run(FakeContext(manifest=manifest()))
    assert out.findings == ()
    assert verdict(out, Property.RESET_INTEGRITY).verdict is Verdict.PASS


def test_reset_attaches_to_an_existing_persistence_finding_for_the_same_volume() -> None:
    world = lab_world(version=18)
    target = lab_target(world, version=18)
    ledger = ConformanceLedger()
    ctx = FakeContext(manifest=manifest())
    (p_finding,) = PersistenceStrategy(resolver_for(target), ledger=ledger, repeats=0).run(ctx).findings
    strategy = ResetStrategy(resolver_for(target), ledger=ledger)
    out = strategy.run(ctx)
    assert out.findings == ()
    record = records(ledger, ctx.audit_id)[-1]
    assert record["data"]["attached_to"] == [p_finding.finding_id]

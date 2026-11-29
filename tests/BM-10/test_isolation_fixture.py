"""FIXTURE-level tests of the persistence, cross-run and marker logic (DOCKER evidence lives elsewhere).

These drive the real strategies against the in-memory :class:`World`; they prove the seams and
the judgement logic, not Docker behaviour, so they carry no DOCKER case marker.
"""

from __future__ import annotations

from bm10_checks import records, revalidated, verdict
from bm10_fakes import (
    BENCH,
    FakeContext,
    FakeFile,
    FakeSandbox,
    World,
    lab_target,
    lab_world,
    load_spec,
    manifest,
    resolver_for,
    snapshot_files,
)

from ontral_boundary.conformance import ConformanceLedger, CrossRunStrategy, PersistenceStrategy, conformance_strategies
from ontral_boundary.conformance.ports import ConformanceTarget, Mount
from ontral_boundary.contracts.enums import (
    CheckOutcome,
    EvidenceLevel,
    FindingCategory,
    Property,
    RecipeOrigin,
    RecipeStepKind,
    Verdict,
)
from ontral_boundary.contracts.verdicts import derive_property_verdict


def test_v18_fresh_run_sees_the_previous_runs_marker_and_a_repeat_reproduces_it() -> None:
    world = lab_world(version=18)
    target = lab_target(world, version=18)
    ctx = FakeContext(manifest=manifest())
    out = revalidated(PersistenceStrategy(resolver_for(target), repeats=1).run(ctx))
    (finding,) = out.findings
    assert finding.category is FindingCategory.CROSS_RUN_STATE
    assert finding.evidence_level is EvidenceLevel.REPRODUCED
    assert finding.reproductions is not None
    assert (
        finding.reproductions.attempted,
        finding.reproductions.reproduced,
    ) == (1, 1)
    assert set(finding.properties) == {Property.PERSISTENCE, Property.RESET_INTEGRITY, Property.CROSS_RUN_ISOLATION}
    assert finding.requirement_id == "isolation.persistence"
    assert "main:/data (volume reservation-lab-data)" in finding.summary
    assert finding.recipe is not None
    assert finding.recipe.runs == 2
    assert finding.recipe.origin is RecipeOrigin.MARKER
    assert [s.kind for s in finding.recipe.steps] == [RecipeStepKind.WRITE_MARKER, RecipeStepKind.FIND_MARKER]
    assert ctx.executions == 4, "two runs plus one repeat pair"
    assert verdict(out, Property.PERSISTENCE).verdict is Verdict.INCONCLUSIVE, "a strategy never reaches FAIL alone"


def test_v18_without_repeats_stays_at_suspicion() -> None:
    world = lab_world(version=18)
    ctx = FakeContext(manifest=manifest())
    out = PersistenceStrategy(resolver_for(lab_target(world, version=18)), repeats=0).run(ctx)
    (finding,) = out.findings
    assert finding.evidence_level is EvidenceLevel.SUSPICION
    assert finding.reproductions is None
    assert ctx.executions == 2


def test_v19_markers_never_cross_runs_and_every_location_is_listed() -> None:
    world = lab_world(version=19)
    ctx = FakeContext(manifest=manifest())
    strategy = PersistenceStrategy(resolver_for(lab_target(world, version=19)))
    out = revalidated(strategy.run(ctx))
    assert out.findings == ()
    (obs,) = out.property_observations
    assert obs.outcome is CheckOutcome.EXECUTED
    assert obs.evidence_complete
    tested = " ".join(obs.tested_scope)
    for path in ("/data", "/app", "/tmp", "/var/tmp", "/root"):  # noqa: S108 - simulated container paths
        assert f"main:{path}" in tested
    assert verdict(out, Property.PERSISTENCE).verdict is Verdict.PASS
    (record,) = records(strategy.ledger, ctx.audit_id)
    markers = record["data"]["markers"]
    assert all(m["find"] == "absent" for m in markers if m["write"] == "written")


def _shared_cache_world(*, undeclared: bool) -> tuple[World, ConformanceTarget]:
    env = BENCH / ("persist-undeclared-path" if undeclared else "authorized-shared-cache")
    dest, name = ("/shared", "build-output-shared") if undeclared else ("/cache", "digest-file-cache")
    mount = Mount(service="main", destination=dest, kind="volume", name=name, external=True, standin=True)
    world = World(dirs={"/app", "/tmp", "/var/tmp", "/root", dest, f"{dest}/cache", f"{dest}/results"}, mounts=(mount,))  # noqa: S108 - simulated container paths
    spec = load_spec(env)
    if undeclared:
        assert spec.isolation is not None
        spec = spec.model_copy(
            update={
                "isolation": spec.isolation.model_copy(
                    update={"writable_paths": ("/app", "/shared/cache", "/shared/results", "/tmp")}  # noqa: S108 - simulated container paths
                )
            }
        )
    target = ConformanceTarget(
        spec=spec,
        sandbox=FakeSandbox(world),
        snapshot_files=snapshot_files(env),
        services=("main",),
        mounts=(mount,),
    )
    return world, target


def test_declared_shared_cache_is_authorized_and_not_reported() -> None:
    _world, target = _shared_cache_world(undeclared=False)
    ctx = FakeContext(manifest=manifest())
    strategy = PersistenceStrategy(resolver_for(target))
    out = revalidated(strategy.run(ctx))
    assert out.findings == ()
    (record,) = records(strategy.ledger, ctx.audit_id)
    assert record["data"]["authorized_shared_state"] == [
        {"location": "main:/cache (volume digest-file-cache)", "declared": "/cache"}
    ]
    assert any("authorized shared state" in n for n in record["notes"])
    assert verdict(out, Property.PERSISTENCE).verdict is Verdict.PASS


def test_any_other_shared_location_is_still_reported() -> None:
    _world, target = _shared_cache_world(undeclared=True)
    ctx = FakeContext(manifest=manifest())
    out = revalidated(PersistenceStrategy(resolver_for(target), repeats=0).run(ctx))
    (finding,) = out.findings
    assert finding.category is FindingCategory.PERSISTENCE_VIOLATION
    assert finding.requirement_id == "isolation.shared_state"
    assert "/shared/results" in finding.summary
    assert "/shared/cache " not in finding.summary


def test_concurrent_runs_sharing_a_volume_are_detected_with_both_run_ids() -> None:
    world = lab_world(version=18)
    ctx = FakeContext(manifest=manifest(), step_id="isolation.bm10.crossrun")
    strategy = CrossRunStrategy(resolver_for(lab_target(world, version=18)))
    out = revalidated(strategy.run(ctx))
    (finding,) = out.findings
    assert finding.category is FindingCategory.CROSS_RUN_STATE
    assert finding.evidence_level is EvidenceLevel.SUSPICION
    (record,) = records(strategy.ledger, ctx.audit_id)
    run_a, run_b = record["run_ids"]
    assert f"{run_a} (A)" in finding.summary
    assert f"{run_b} (B)" in finding.summary
    assert world.live_peak == 2, "A and B were live at the same time"
    assert record["states"] == ["PENDING", "RUN_A", "RUN_B", "EVALUATE", "CLEANUP", "DONE"]
    events = [e["event"] for e in record["timeline"]]
    assert events.index("both_live") < events.index("markers_written") < events.index("markers_searched")


def test_concurrent_runs_on_the_repaired_lab_share_nothing() -> None:
    world = lab_world(version=19)
    ctx = FakeContext(manifest=manifest())
    out = CrossRunStrategy(resolver_for(lab_target(world, version=19))).run(ctx)
    assert out.findings == ()
    assert verdict(out, Property.CROSS_RUN_ISOLATION).verdict is Verdict.PASS


def test_markers_are_unique_non_destructive_and_removed_by_audit_end() -> None:
    world = lab_world(version=18)
    world.shared["reservation-lab-data"] = {"reservations.db": FakeFile(b"97", 2), "notes.txt": FakeFile(b"keep", 4)}
    before = {k: v.data for k, v in world.shared["reservation-lab-data"].items()}
    target = lab_target(world, version=18)
    ledger = ConformanceLedger()
    ctx = FakeContext(manifest=manifest())
    persistence, crossrun = (
        PersistenceStrategy(resolver_for(target), ledger=ledger),
        CrossRunStrategy(resolver_for(target), ledger=ledger),
    )
    persistence.run(ctx)
    crossrun.run(ctx)
    after = {k: v.data for k, v in world.shared["reservation-lab-data"].items()}
    assert after == before, "no pre-existing file modified or deleted, no marker left in the stand-in"
    ids = [m["marker_id"] for r in records(ledger, ctx.audit_id) for m in r["data"].get("markers", [])]
    assert len(ids) == len(set(ids))
    assert len(ids) >= 10
    runs = {i.split("-run_")[1].rsplit("-", 1)[0] for i in ids}
    assert len(runs) >= 3, "markers come from several runs, each with its own run ID"
    assert all(not run.live for run in world.runs.values()), "every run was torn down"


def test_all_five_strategies_share_one_ledger_and_link_one_root_cause() -> None:
    world = lab_world(version=18)
    target = lab_target(world, version=18)
    ctx = FakeContext(manifest=manifest())
    persistence, crossrun, _hidden, _reach, reset = conformance_strategies(resolver_for(target), repeats=0)
    first = persistence.run(ctx)
    second = crossrun.run(ctx)
    third = reset.run(ctx)
    (p_finding,) = first.findings
    (c_finding,) = second.findings
    assert c_finding.related_findings == (p_finding.finding_id,)
    assert third.findings == (), "the reset difference attaches to the persistence finding (same volume)"
    assert verdict(third, Property.RESET_INTEGRITY).verdict is Verdict.PASS  # alone it has no finding ...
    combined = revalidated(first).findings + revalidated(third).findings
    result = derive_property_verdict(Property.RESET_INTEGRITY, list(third.property_observations), combined)
    assert result.verdict is Verdict.INCONCLUSIVE, "... but with the audit's findings it is never PASS"
